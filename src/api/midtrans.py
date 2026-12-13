"""Midtrans Snap & Core API helper for LinkGuard subscription payments."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any
from urllib import error as url_error
from urllib import request as url_request


def load_dotenv_file(env_path: Path | str = ".env") -> None:
    """Load key=value pairs from a local .env file without overriding existing env vars."""
    path = Path(env_path)
    if not path.exists():
        return
    try:
        for raw_line in path.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            key = key.strip()
            value = value.strip().strip('"').strip("'")
            if key:
                os.environ.setdefault(key, value)
    except OSError:
        return


load_dotenv_file()


def get_midtrans_config() -> dict[str, Any]:
    """Return active Midtrans Sandbox/Production configuration from environment."""
    is_prod = os.environ.get("MIDTRANS_IS_PRODUCTION", "false").strip().lower() in {
        "1",
        "true",
        "yes",
    }
    server_key = os.environ.get("MIDTRANS_SERVER_KEY", "").strip()
    client_key = os.environ.get("MIDTRANS_CLIENT_KEY", "").strip()

    if is_prod:
        snap_api_url = "https://app.midtrans.com/snap/v1/transactions"
        core_api_base = "https://api.midtrans.com/v2"
        snap_js_url = "https://app.midtrans.com/snap/snap.js"
    else:
        snap_api_url = "https://app.sandbox.midtrans.com/snap/v1/transactions"
        core_api_base = "https://api.sandbox.midtrans.com/v2"
        snap_js_url = "https://app.sandbox.midtrans.com/snap/snap.js"

    return {
        "is_production": is_prod,
        "server_key": server_key,
        "client_key": client_key,
        "snap_api_url": snap_api_url,
        "core_api_base": core_api_base,
        "snap_js_url": snap_js_url,
        "configured": bool(server_key and client_key),
    }


def _auth_header(server_key: str) -> str:
    encoded = base64.b64encode(f"{server_key}:".encode("utf-8")).decode("ascii")
    return f"Basic {encoded}"


def create_snap_transaction(
    *,
    order_id: str,
    amount: int,
    plan_id: str,
    plan_name: str,
    customer_name: str,
    customer_email: str,
) -> dict[str, Any]:
    """Create a Midtrans Snap transaction and return token + redirect_url."""
    cfg = get_midtrans_config()
    if not cfg["configured"]:
        raise RuntimeError("Kredensial Midtrans belum dikonfigurasi di file .env.")

    payload = {
        "transaction_details": {
            "order_id": order_id,
            "gross_amount": int(amount),
        },
        "item_details": [
            {
                "id": f"linkguard-{plan_id}",
                "price": int(amount),
                "quantity": 1,
                "name": f"Langganan LinkGuard {plan_name} (1 Bulan)",
            }
        ],
        "customer_details": {
            "first_name": customer_name[:50] or "Pengguna LinkGuard",
            "email": customer_email,
        },
    }

    req = url_request.Request(
        cfg["snap_api_url"],
        data=json.dumps(payload).encode("utf-8"),
        method="POST",
        headers={
            "Accept": "application/json",
            "Content-Type": "application/json",
            "Authorization": _auth_header(cfg["server_key"]),
        },
    )

    try:
        with url_request.urlopen(req, timeout=15) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except url_error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
            messages = err_json.get("error_messages") or [err_json.get("status_message") or err_body]
            detail = "; ".join(str(m) for m in messages)
        except Exception:
            detail = err_body or str(exc)
        raise RuntimeError(f"Midtrans menolak permintaan transaksi ({exc.code}): {detail}") from exc
    except Exception as exc:
        raise RuntimeError(f"Gagal menghubungi server Midtrans: {exc}") from exc

    token = body.get("token")
    if not token:
        raise RuntimeError("Midtrans tidak mengembalikan Snap token.")

    return {
        "token": str(token),
        "redirect_url": str(body.get("redirect_url") or ""),
    }


def fetch_transaction_status(order_id: str) -> dict[str, Any]:
    """Query Midtrans Core API for the authoritative status of an order_id."""
    cfg = get_midtrans_config()
    if not cfg["configured"]:
        raise RuntimeError("Kredensial Midtrans belum dikonfigurasi di file .env.")

    url = f"{cfg['core_api_base']}/{order_id}/status"
    req = url_request.Request(
        url,
        method="GET",
        headers={
            "Accept": "application/json",
            "Authorization": _auth_header(cfg["server_key"]),
        },
    )

    try:
        with url_request.urlopen(req, timeout=15) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except url_error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        raise RuntimeError(f"Gagal mengecek status transaksi Midtrans ({exc.code}): {err_body}") from exc
    except Exception as exc:
        raise RuntimeError(f"Gagal menghubungi Midtrans untuk verifikasi status: {exc}") from exc


def verify_webhook_signature(
    order_id: str,
    status_code: str,
    gross_amount: str,
    signature_key: str,
) -> bool:
    """Validate Midtrans SHA-512 webhook signature."""
    cfg = get_midtrans_config()
    server_key = cfg["server_key"]
    if not server_key or not signature_key:
        return False
    raw = f"{order_id}{status_code}{gross_amount}{server_key}"
    expected = hashlib.sha512(raw.encode("utf-8")).hexdigest()
    return hmac.compare_digest(expected.lower(), signature_key.strip().lower())


def is_paid_status(transaction_status: str | None, fraud_status: str | None = None) -> bool:
    """Return True if Midtrans transaction status represents a completed payment."""
    tx = (transaction_status or "").strip().lower()
    fraud = (fraud_status or "").strip().lower()
    if tx == "settlement":
        return True
    if tx == "capture" and fraud in {"", "accept"}:
        return True
    return False
