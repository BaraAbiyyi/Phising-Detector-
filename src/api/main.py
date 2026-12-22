"""FastAPI Application for PhishGuard inference service."""

from __future__ import annotations

from contextlib import asynccontextmanager
import json
import logging
import os
from pathlib import Path
import secrets
import time
from urllib import error as url_error
from urllib import parse as url_parse
from urllib import request as url_request
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from src.api.auth_store import (
    GUEST_COOKIE_NAME,
    PAID_PLAN_IDS,
    PLANS,
    SESSION_COOKIE_NAME,
    SESSION_TTL_DAYS,
    auth_store,
)
from src.api.mailer import is_smtp_configured, send_otp_email
from src.api.midtrans import (
    create_snap_transaction,
    fetch_transaction_status,
    get_midtrans_config,
    is_paid_status,
    verify_webhook_signature,
)
from src.api.rate_limiter import limiter
from src.api.schemas import (
    CheckRequest,
    CheckResponse,
    CreatePaymentRequest,
    GoogleAuthRequest,
    LoginRequest,
    ModelInfoResponse,
    RegisterRequest,
    SelectPlanRequest,
    VerifyOtpRequest,
    VerifyPaymentRequest,
)
from src.features.reasons import generate_reasons
from src.model.predictor import PhishGuardModel

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger(__name__)

# Global model and metadata state
_MODEL_PREDICTOR: PhishGuardModel | None = None
_MODEL_METADATA: dict | None = None

MAX_URL_LENGTH = 2048
ALLOWED_SCHEMES = {"http", "https"}


def load_model_and_metadata() -> None:
    """Ensure model and metadata are loaded into memory."""
    global _MODEL_PREDICTOR, _MODEL_METADATA
    if _MODEL_PREDICTOR is not None:
        return

    model_path = Path("models/latest.joblib")
    if not model_path.exists():
        model_path = Path("models/best_model.joblib")

    if model_path.exists():
        try:
            _MODEL_PREDICTOR = PhishGuardModel(model_path)
            logger.info("Model %s loaded successfully.", _MODEL_PREDICTOR.model_name)
        except Exception as exc:
            logger.error("Failed to load model artifact: %s", exc)
            _MODEL_PREDICTOR = None

    metadata_path = Path("models/metadata.json")
    if metadata_path.exists():
        with open(metadata_path, encoding="utf-8") as f:
            _MODEL_METADATA = json.load(f)
    else:
        _MODEL_METADATA = {}


# Eager load on module import so TestClient works without explicit lifespan context
load_model_and_metadata()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan context manager for ASGI servers."""
    load_model_and_metadata()
    yield
    logger.info("Shutting down PhishGuard API service.")


app = FastAPI(
    title="PhishGuard API",
    description="Detektor Link Phishing berbasis Machine Learning pada Fitur Lexical & Host URL.",
    version="1.0.0",
    lifespan=lifespan,
)

# CORS configuration
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(RequestValidationError)
async def validation_exception_handler(request: Request, exc: RequestValidationError):
    """Return clean 422 JSON response."""
    return JSONResponse(
        status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
        content={"detail": exc.errors()[0]["msg"] if exc.errors() else "Validation error"},
    )


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    """Health check endpoint confirming API status and model readiness."""
    is_ready = _MODEL_PREDICTOR is not None and _MODEL_PREDICTOR.model is not None
    version = _MODEL_METADATA.get("version", "1.0.0") if _MODEL_METADATA else "1.0.0"
    return {
        "status": "ok",
        "model_loaded": is_ready,
        "version": version,
    }


def _set_session_cookie(response: Response, token: str) -> None:
    response.set_cookie(
        key=SESSION_COOKIE_NAME,
        value=token,
        max_age=SESSION_TTL_DAYS * 24 * 60 * 60,
        httponly=True,
        samesite="lax",
        path="/",
    )


def _set_guest_cookie(response: Response, guest_id: str) -> None:
    response.set_cookie(
        key=GUEST_COOKIE_NAME,
        value=guest_id,
        max_age=365 * 24 * 60 * 60,
        httponly=True,
        samesite="lax",
        path="/",
    )


def get_google_client_id() -> str:
    return os.environ.get("GOOGLE_CLIENT_ID", "").strip()


def verify_google_id_token(credential: str, expected_client_id: str) -> dict[str, Any]:
    """Verify a Google Identity Services ID token using Google's tokeninfo endpoint."""
    query = url_parse.urlencode({"id_token": credential})
    url = f"https://oauth2.googleapis.com/tokeninfo?{query}"
    req = url_request.Request(url, method="GET", headers={"Accept": "application/json"})

    try:
        with url_request.urlopen(req, timeout=10) as resp:
            info = json.loads(resp.read().decode("utf-8"))
    except url_error.HTTPError as exc:
        raise ValueError("Token login Google tidak valid atau sudah kedaluwarsa.") from exc
    except Exception as exc:
        raise RuntimeError(f"Gagal memverifikasi login Google: {exc}") from exc

    aud = str(info.get("aud") or "").strip()
    if aud != expected_client_id:
        raise ValueError("Client ID token Google tidak sesuai dengan konfigurasi aplikasi.")

    email = str(info.get("email") or "").strip().lower()
    email_verified = str(info.get("email_verified") or "").lower() == "true"
    if not email or not email_verified:
        raise ValueError("Akun Google harus memiliki alamat email yang terverifikasi.")

    return {
        "email": email,
        "name": str(info.get("name") or info.get("given_name") or email.split("@", 1)[0]).strip(),
        "picture": str(info.get("picture") or ""),
    }


@app.get("/api/auth/config")
def get_auth_config() -> dict[str, Any]:
    """Expose public authentication provider configuration (e.g. Google Client ID, OTP status)."""
    client_id = get_google_client_id()
    return {
        "google_enabled": bool(client_id),
        "google_client_id": client_id,
        "email_otp_enabled": is_smtp_configured(),
    }


@app.post("/api/auth/register/request-otp")
def request_registration_otp(payload: RegisterRequest) -> dict[str, Any]:
    """Generate a 6-digit OTP and send it to the user's email address to prevent fake emails."""
    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[-1]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Format alamat email tidak valid.",
        )

    if not is_smtp_configured():
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=(
                "Verifikasi OTP email belum dikonfigurasi di server. "
                "Isi SMTP_USER dan SMTP_PASSWORD di file .env, atau gunakan Login dengan Google."
            ),
        )

    try:
        otp_code = auth_store.create_registration_otp(payload.name, email, payload.password)
    except ValueError as exc:
        code = status.HTTP_409_CONFLICT if "sudah terdaftar" in str(exc).lower() else status.HTTP_429_TOO_MANY_REQUESTS
        raise HTTPException(status_code=code, detail=str(exc))

    try:
        send_otp_email(email, payload.name, otp_code, ttl_minutes=5)
    except RuntimeError as exc:
        logger.error("Failed to send OTP email to %s: %s", email, exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    return {
        "status": "otp_sent",
        "email": email,
        "expires_in_seconds": 300,
        "cooldown_seconds": 60,
        "message": f"Kode OTP 6 digit telah dikirim ke {email}. Periksa kotak masuk atau folder Spam.",
    }


@app.post("/api/auth/register/verify-otp")
def verify_registration_otp(payload: VerifyOtpRequest, response: Response) -> dict[str, Any]:
    """Verify the 6-digit email OTP, activate the account, and issue a session cookie."""
    otp_clean = payload.otp.strip()
    if not otp_clean.isdigit() or len(otp_clean) != 6:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Kode OTP harus berupa 6 digit angka.",
        )

    try:
        user, quota, token = auth_store.verify_registration_otp(payload.email, otp_clean)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    _set_session_cookie(response, token)
    return {
        "authenticated": True,
        "user": user,
        "quota": quota,
        "plans": list(PLANS.values()),
    }


@app.post("/api/auth/google")
def login_with_google(payload: GoogleAuthRequest, response: Response) -> dict[str, Any]:
    """Sign in or auto-register a LinkGuard account using a verified Google ID token."""
    client_id = get_google_client_id()
    if not client_id:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Login dengan Google belum dikonfigurasi (GOOGLE_CLIENT_ID belum diisi di .env).",
        )

    try:
        google_profile = verify_google_id_token(payload.credential, client_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc))
    except RuntimeError as exc:
        logger.error("Google token verification error: %s", exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    user, quota, token = auth_store.login_or_register_google_user(
        email=google_profile["email"],
        name=google_profile["name"],
    )
    _set_session_cookie(response, token)
    return {
        "authenticated": True,
        "user": user,
        "quota": quota,
        "plans": list(PLANS.values()),
    }


@app.post("/api/auth/register")
def register_account(payload: RegisterRequest, response: Response) -> dict[str, Any]:
    """Register a new LinkGuard user account (defaults to free 2x trial plan) and sign in."""
    if is_smtp_configured():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Pendaftaran email memerlukan verifikasi kode OTP. Gunakan alur kirim & verifikasi OTP.",
        )

    email = payload.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[-1]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Format alamat email tidak valid.",
        )
    try:
        user, quota, token = auth_store.register_user(payload.name, email, payload.password)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc))

    _set_session_cookie(response, token)
    return {
        "authenticated": True,
        "user": user,
        "quota": quota,
        "plans": list(PLANS.values()),
    }


@app.post("/api/auth/login")
def login_account(payload: LoginRequest, response: Response) -> dict[str, Any]:
    """Authenticate an existing LinkGuard account and issue a session cookie."""
    result = auth_store.authenticate_user(payload.email, payload.password)
    if result is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Email atau kata sandi salah.",
        )

    user, quota, token = result
    _set_session_cookie(response, token)
    return {
        "authenticated": True,
        "user": user,
        "quota": quota,
        "plans": list(PLANS.values()),
    }


@app.post("/api/auth/logout")
def logout_account(request: Request, response: Response) -> dict[str, Any]:
    """Revoke the current session token and return guest quota state."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    auth_store.delete_session(token)
    response.delete_cookie(key=SESSION_COOKIE_NAME, path="/")

    guest_id, guest_quota = auth_store.get_guest_quota(request.cookies.get(GUEST_COOKIE_NAME))
    _set_guest_cookie(response, guest_id)
    return {
        "authenticated": False,
        "user": None,
        "quota": guest_quota,
    }


@app.get("/api/auth/me")
def get_current_account(request: Request, response: Response) -> dict[str, Any]:
    """Return current logged-in account and remaining scan quota (or guest trial quota)."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session_info = auth_store.get_user_by_session(token)
    if session_info is not None:
        user, quota = session_info
        return {
            "authenticated": True,
            "user": user,
            "quota": quota,
            "plans": list(PLANS.values()),
        }

    guest_id, guest_quota = auth_store.get_guest_quota(request.cookies.get(GUEST_COOKIE_NAME))
    _set_guest_cookie(response, guest_id)
    return {
        "authenticated": False,
        "user": None,
        "quota": guest_quota,
        "plans": list(PLANS.values()),
    }


@app.post("/api/subscription/select")
def select_subscription_plan(payload: SelectPlanRequest, request: Request) -> dict[str, Any]:
    """Activate a monthly subscription plan (Plus, Pro, or Ultra) for the signed-in user."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session_info = auth_store.get_user_by_session(token)
    if session_info is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Silakan masuk atau daftar akun terlebih dahulu untuk mengaktifkan langganan.",
        )

    user, _ = session_info
    try:
        updated_user, updated_quota = auth_store.select_plan(int(user["id"]), payload.plan)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))

    return {
        "authenticated": True,
        "user": updated_user,
        "quota": updated_quota,
        "message": f"Paket {updated_user['plan_name']} berhasil diaktifkan untuk akun Anda.",
    }


@app.get("/api/payment/config")
def get_payment_config() -> dict[str, Any]:
    """Expose non-secret Midtrans client configuration for frontend Snap popup."""
    cfg = get_midtrans_config()
    return {
        "enabled": cfg["configured"],
        "is_production": cfg["is_production"],
        "client_key": cfg["client_key"],
        "snap_js_url": cfg["snap_js_url"],
    }


@app.post("/api/payment/create")
def create_midtrans_payment(payload: CreatePaymentRequest, request: Request) -> dict[str, Any]:
    """Create a Midtrans Snap Sandbox/Production transaction for a subscription tier."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session_info = auth_store.get_user_by_session(token)
    if session_info is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Silakan masuk atau daftar akun terlebih dahulu sebelum melakukan pembayaran.",
        )

    plan_id = payload.plan.strip().lower()
    if plan_id not in PAID_PLAN_IDS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Paket langganan tidak valid. Pilih Plus, Pro, atau Ultra.",
        )

    cfg = get_midtrans_config()
    if not cfg["configured"]:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Gateway pembayaran Midtrans belum dikonfigurasi pada server.",
        )

    user, _ = session_info
    plan_meta = PLANS[plan_id]
    amount = int(plan_meta["price_idr"])
    order_id = f"LG-{plan_id.upper()}-{user['id']}-{int(time.time())}-{secrets.token_hex(3)}"

    try:
        snap = create_snap_transaction(
            order_id=order_id,
            amount=amount,
            plan_id=plan_id,
            plan_name=plan_meta["name"],
            customer_name=user["name"],
            customer_email=user["email"],
        )
    except RuntimeError as exc:
        logger.error("Midtrans create transaction failed: %s", exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    auth_store.create_transaction(
        order_id=order_id,
        user_id=int(user["id"]),
        plan_id=plan_id,
        amount=amount,
        snap_token=snap["token"],
    )

    return {
        "order_id": order_id,
        "plan": plan_id,
        "plan_name": plan_meta["name"],
        "amount": amount,
        "snap_token": snap["token"],
        "redirect_url": snap["redirect_url"],
        "client_key": cfg["client_key"],
        "snap_js_url": cfg["snap_js_url"],
    }


@app.post("/api/payment/verify")
def verify_midtrans_payment(payload: VerifyPaymentRequest, request: Request) -> dict[str, Any]:
    """Verify transaction status directly against Midtrans Core API and activate plan if paid."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    session_info = auth_store.get_user_by_session(token)
    if session_info is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Silakan masuk ke akun Anda untuk memverifikasi pembayaran.",
        )

    user, current_quota = session_info
    tx = auth_store.get_transaction(payload.order_id.strip())
    if tx is None or int(tx["user_id"]) != int(user["id"]):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Data transaksi tidak ditemukan untuk akun ini.",
        )

    try:
        midtrans_status = fetch_transaction_status(tx["order_id"])
    except RuntimeError as exc:
        logger.error("Midtrans status check failed for %s: %s", tx["order_id"], exc)
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))

    tx_status = str(midtrans_status.get("transaction_status") or "pending").lower()
    fraud_status = str(midtrans_status.get("fraud_status") or "").lower()

    if is_paid_status(tx_status, fraud_status):
        activated = auth_store.mark_transaction_paid(tx["order_id"])
        if activated is not None:
            updated_user, updated_quota = activated
            return {
                "status": "paid",
                "transaction_status": tx_status,
                "order_id": tx["order_id"],
                "user": updated_user,
                "quota": updated_quota,
                "message": f"Pembayaran berhasil! Paket {updated_user['plan_name']} kini aktif di akun Anda.",
            }

    if tx_status in {"deny", "cancel", "expire", "failure"}:
        auth_store.update_transaction_status(tx["order_id"], tx_status)
        return {
            "status": "failed",
            "transaction_status": tx_status,
            "order_id": tx["order_id"],
            "user": user,
            "quota": current_quota,
            "message": f"Transaksi tidak berhasil ({tx_status}). Silakan coba pilih paket kembali.",
        }

    return {
        "status": "pending",
        "transaction_status": tx_status,
        "order_id": tx["order_id"],
        "user": user,
        "quota": current_quota,
        "message": "Pembayaran masih menunggu penyelesaian. Selesaikan pembayaran lalu klik Cek Status Pembayaran.",
    }


@app.post("/api/payment/webhook")
async def midtrans_webhook(request: Request) -> dict[str, Any]:
    """Handle asynchronous Midtrans Payment Notification webhook with SHA-512 verification."""
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Payload webhook tidak valid.")

    order_id = str(body.get("order_id") or "")
    status_code = str(body.get("status_code") or "")
    gross_amount = str(body.get("gross_amount") or "")
    signature_key = str(body.get("signature_key") or "")
    tx_status = str(body.get("transaction_status") or "").lower()
    fraud_status = str(body.get("fraud_status") or "").lower()

    if not verify_webhook_signature(order_id, status_code, gross_amount, signature_key):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Signature Midtrans tidak valid.")

    tx = auth_store.get_transaction(order_id)
    if tx is None:
        return {"status": "ignored", "order_id": order_id}

    if is_paid_status(tx_status, fraud_status):
        auth_store.mark_transaction_paid(order_id)
    elif tx_status in {"deny", "cancel", "expire", "failure"}:
        auth_store.update_transaction_status(order_id, tx_status)

    return {"status": "ok", "order_id": order_id}


@app.get("/api/model-info", response_model=ModelInfoResponse)
def get_model_info():
    """Return detailed metadata, hyperparameters, and test metrics of active model."""
    if not _MODEL_METADATA:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Informasi model belum tersedia.",
        )

    return ModelInfoResponse(
        model_name=_MODEL_METADATA.get("model_name", "LightGBM"),
        model_version=_MODEL_METADATA.get("version", "1.0.0"),
        trained_at=_MODEL_METADATA.get("trained_at", ""),
        feature_count=_MODEL_METADATA.get("feature_count", 49),
        train_samples=_MODEL_METADATA.get("train_samples", 7550),
        test_samples=_MODEL_METADATA.get("test_samples", 1690),
        metrics_test=_MODEL_METADATA.get("metrics_test", {}),
        metrics_validation=_MODEL_METADATA.get("metrics_validation", {}),
        threshold_config=_MODEL_METADATA.get("threshold_config", {}),
        top_features=_MODEL_METADATA.get("top_features", []),
    )


def sanitize_url_for_logging(url_str: str) -> str:
    """Mask sensitive query parameters and auth info before logging."""
    try:
        parsed = urlparse(url_str)
        safe_netloc = parsed.netloc.split("@")[-1] if "@" in parsed.netloc else parsed.netloc
        return f"{parsed.scheme}://{safe_netloc}{parsed.path}"
    except Exception:
        return "[redacted_url]"


@app.post("/api/check", response_model=CheckResponse)
def check_url(payload: CheckRequest, request: Request, response: Response):
    """
    Check if a given URL is phishing or legitimate based on lexical & host features.
    Does NOT open or download the target page (safe from SSRF).
    """
    limiter.check(request)

    global _MODEL_PREDICTOR
    if _MODEL_PREDICTOR is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Model belum siap dimuat.",
        )

    # Check account / guest quota before running inference
    session_token = request.cookies.get(SESSION_COOKIE_NAME)
    session_info = auth_store.get_user_by_session(session_token)
    is_web_client = (
        request.headers.get("x-linkguard-client", "").lower() == "web"
        or GUEST_COOKIE_NAME in request.cookies
    )

    active_user_id: int | None = None
    active_guest_id: str | None = None
    if session_info is not None:
        active_user_id = int(session_info[0]["id"])
        allowed, current_quota = auth_store.check_user_can_scan(active_user_id)
        if not allowed:
            plan_name = current_quota["plan_name"]
            limit_val = current_quota["limit"]
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    f"Batas deteksi paket {plan_name} ({limit_val}x) sudah habis. "
                    "Upgrade paket langganan Anda untuk melanjutkan pemeriksaan link."
                ),
            )
    elif is_web_client:
        allowed, active_guest_id, _ = auth_store.check_guest_can_scan(
            request.cookies.get(GUEST_COOKIE_NAME)
        )
        _set_guest_cookie(response, active_guest_id)
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=(
                    "Batas uji coba gratis (2 kali deteksi) sudah habis. "
                    "Masuk dan pilih paket langganan untuk melanjutkan pemeriksaan link."
                ),
            )

    raw_url = payload.url

    # 1. Check length (413 if too long)
    if len(raw_url) > MAX_URL_LENGTH:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"URL terlalu panjang ({len(raw_url)} karakter). Maksimum {MAX_URL_LENGTH} karakter.",
        )

    # 2. Check empty or whitespace
    clean_url = raw_url.strip()
    if not clean_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL tidak boleh kosong.",
        )

    # 3. Parse and validate scheme
    if ":" in clean_url:
        scheme_candidate = clean_url.split(":", 1)[0].lower()
        if (
            scheme_candidate
            and scheme_candidate[0].isalpha()
            and all(c.isalnum() or c in "+-." for c in scheme_candidate)
            and "/" not in scheme_candidate
            and "." not in scheme_candidate
        ):
            if scheme_candidate not in ALLOWED_SCHEMES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Skema URL '{scheme_candidate}' tidak didukung. Gunakan HTTP atau HTTPS.",
                )

    check_url_str = clean_url
    if "://" not in check_url_str:
        if check_url_str.startswith("//"):
            check_url_str = "http:" + check_url_str
        else:
            check_url_str = "http://" + check_url_str

    try:
        parsed = urlparse(check_url_str)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Format URL tidak valid.",
        )

    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Skema URL '{scheme}' tidak didukung. Gunakan HTTP atau HTTPS.",
        )

    netloc = parsed.netloc.strip()
    if not netloc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL tidak memiliki nama domain/host yang valid.",
        )

    # Check for non-printable control characters
    if any(ord(c) < 32 for c in clean_url):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="URL mengandung karakter kontrol ilegal.",
        )

    # 4. Predict using inference model
    try:
        prediction = _MODEL_PREDICTOR.predict_url(clean_url)
    except Exception as exc:
        logger.error("Inference error on URL '%s': %s", sanitize_url_for_logging(clean_url), exc)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Terjadi kesalahan internal saat memeriksa URL.",
        )

    score = float(prediction["phishing_probability"])
    risk_level = str(prediction["risk_level"]).lower()
    is_phishing = bool(prediction["is_phishing"])
    label = "phishing" if is_phishing else "legitimate"
    features = prediction["features"]
    contributions = prediction.get("contributions", {})

    # 5. Generate human-readable reasons in Indonesian
    reasons = generate_reasons(clean_url, features, score, risk_level, contributions=contributions)

    model_version = _MODEL_METADATA.get("version", "1.0.0") if _MODEL_METADATA else "1.0.0"
    disclaimer = (
        "Hasil ini merupakan perkiraan berbasis model machine learning pada struktur URL, "
        "bukan jaminan mutlak. Jangan memasukkan data rahasia atau kredensial pada situs yang mencurigakan."
    )

    # 6. Consume scan quota on successful inference
    updated_quota: dict[str, Any] | None = None
    if active_user_id is not None:
        updated_quota = auth_store.consume_user_scan(active_user_id)
    elif active_guest_id is not None:
        updated_quota = auth_store.consume_guest_scan(active_guest_id)
        _set_guest_cookie(response, active_guest_id)

    return CheckResponse(
        url=clean_url,
        label=label,
        score=score,
        risk_level=risk_level,
        reasons=reasons,
        model_version=model_version,
        disclaimer=disclaimer,
        quota=updated_quota,
    )


# Serve frontend static assets and UI
WEB_DIR = Path("web")
if WEB_DIR.exists() and (WEB_DIR / "index.html").exists():
    app.mount("/static", StaticFiles(directory=str(WEB_DIR)), name="static")

    def _serve_html_page(filename: str) -> FileResponse:
        """Serve a frontend HTML page without stale browser caching."""
        page_path = WEB_DIR / filename
        if not page_path.exists():
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Halaman tidak ditemukan.")
        return FileResponse(
            page_path,
            headers={"Cache-Control": "no-cache, no-store, must-revalidate"},
        )

    @app.get("/", include_in_schema=False)
    def serve_frontend_index():
        """Serve the single page frontend application."""
        return _serve_html_page("index.html")

    @app.get("/modus", include_in_schema=False)
    def serve_frontend_modus():
        """Serve the Indonesian phishing modus education page."""
        return _serve_html_page("modus.html")

    @app.get("/langganan", include_in_schema=False)
    def serve_frontend_pricing():
        """Serve the subscription plans page."""
        return _serve_html_page("langganan.html")

    @app.get("/tentang-kami", include_in_schema=False)
    def serve_frontend_about():
        """Serve the Tentang Kami project overview page."""
        return _serve_html_page("tentang-kami.html")
