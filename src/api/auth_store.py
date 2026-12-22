"""SQLite-backed account, session, subscription, and scan quota store for LinkGuard."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import os
from pathlib import Path
import secrets
import sqlite3
from typing import Any

DEFAULT_DB_PATH = Path(os.environ.get("LINKGUARD_DB_PATH", "data/linkguard_accounts.db"))

SESSION_COOKIE_NAME = "linkguard_session"
GUEST_COOKIE_NAME = "linkguard_guest"
SESSION_TTL_DAYS = 30

PLANS: dict[str, dict[str, Any]] = {
    "free": {
        "id": "free",
        "name": "Gratis",
        "price_idr": 0,
        "monthly_limit": 2,
        "period_label": "uji coba",
    },
    "plus": {
        "id": "plus",
        "name": "Plus",
        "price_idr": 19000,
        "monthly_limit": 10,
        "period_label": "per bulan",
    },
    "pro": {
        "id": "pro",
        "name": "Pro",
        "price_idr": 67000,
        "monthly_limit": 25,
        "period_label": "per bulan",
    },
    "ultra": {
        "id": "ultra",
        "name": "Ultra",
        "price_idr": 199000,
        "monthly_limit": None,
        "period_label": "per bulan",
    },
}

PAID_PLAN_IDS = {"plus", "pro", "ultra"}


def _now_utc() -> datetime:
    return datetime.now(timezone.utc)


def _current_period_key() -> str:
    return _now_utc().strftime("%Y-%m")


def _hash_password(password: str, salt_hex: str | None = None) -> str:
    salt = bytes.fromhex(salt_hex) if salt_hex else secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 120_000)
    return f"{salt.hex()}${digest.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        salt_hex, expected_hex = stored_hash.split("$", 1)
    except ValueError:
        return False
    computed = _hash_password(password, salt_hex=salt_hex)
    _, computed_hex = computed.split("$", 1)
    return hmac.compare_digest(computed_hex, expected_hex)


class AuthStore:
    """Thread-safe SQLite store for accounts, sessions, subscriptions, and scan quotas."""

    def __init__(self, db_path: Path | str | None = None) -> None:
        self.db_path = Path(db_path) if db_path else DEFAULT_DB_PATH
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'free',
                    scans_used INTEGER NOT NULL DEFAULT 0,
                    period_key TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS sessions (
                    token TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS guest_trials (
                    guest_id TEXT PRIMARY KEY,
                    scans_used INTEGER NOT NULL DEFAULT 0,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS transactions (
                    order_id TEXT PRIMARY KEY,
                    user_id INTEGER NOT NULL,
                    plan TEXT NOT NULL,
                    amount INTEGER NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending',
                    snap_token TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS email_otps (
                    email TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    otp_hash TEXT NOT NULL,
                    attempts INTEGER NOT NULL DEFAULT 0,
                    expires_at TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                """
            )

    def _build_quota_payload(self, plan_id: str, scans_used: int, is_guest: bool = False) -> dict[str, Any]:
        plan_meta = PLANS.get(plan_id, PLANS["free"])
        limit = plan_meta["monthly_limit"]
        unlimited = limit is None
        remaining = None if unlimited else max(0, int(limit) - int(scans_used))
        return {
            "plan": plan_meta["id"],
            "plan_name": plan_meta["name"],
            "price_idr": plan_meta["price_idr"],
            "limit": limit,
            "used": int(scans_used),
            "remaining": remaining,
            "unlimited": unlimited,
            "is_guest": is_guest,
            "period_label": plan_meta["period_label"],
        }

    def _serialize_user(self, row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "name": str(row["name"]),
            "email": str(row["email"]),
            "plan": str(row["plan"]),
            "plan_name": PLANS.get(str(row["plan"]), PLANS["free"])["name"],
        }

    def _sync_monthly_period(self, conn: sqlite3.Connection, row: sqlite3.Row) -> sqlite3.Row:
        """Reset monthly quota automatically for paid tiers when a new month starts."""
        plan = str(row["plan"])
        current_period = _current_period_key()
        if plan in PAID_PLAN_IDS and str(row["period_key"]) != current_period:
            conn.execute(
                "UPDATE users SET scans_used = 0, period_key = ? WHERE id = ?",
                (current_period, row["id"]),
            )
            refreshed = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            if refreshed is not None:
                return refreshed
        return row

    def register_user(self, name: str, email: str, password: str) -> tuple[dict[str, Any], dict[str, Any], str]:
        clean_name = name.strip()
        clean_email = email.strip().lower()
        now_iso = _now_utc().isoformat()
        period_key = _current_period_key()
        pw_hash = _hash_password(password)

        with self._connect() as conn:
            existing = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing is not None:
                raise ValueError("Email ini sudah terdaftar. Silakan masuk dengan akun Anda.")

            cursor = conn.execute(
                """
                INSERT INTO users (name, email, password_hash, plan, scans_used, period_key, created_at)
                VALUES (?, ?, ?, 'free', 0, ?, ?)
                """,
                (clean_name, clean_email, pw_hash, period_key, now_iso),
            )
            user_id = int(cursor.lastrowid)
            token = self._create_session(conn, user_id)
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        assert row is not None
        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
            token,
        )

    def create_registration_otp(
        self,
        name: str,
        email: str,
        password: str,
        ttl_seconds: int = 300,
        cooldown_seconds: int = 60,
    ) -> str:
        """Create and store a 6-digit OTP for email verification prior to account creation."""
        clean_name = name.strip()
        clean_email = email.strip().lower()
        now = _now_utc()

        with self._connect() as conn:
            existing_user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing_user is not None:
                raise ValueError("Email ini sudah terdaftar. Silakan masuk dengan akun Anda.")

            pending = conn.execute("SELECT created_at FROM email_otps WHERE email = ?", (clean_email,)).fetchone()
            if pending is not None:
                try:
                    last_created = datetime.fromisoformat(str(pending["created_at"]))
                    elapsed = (now - last_created).total_seconds()
                    if elapsed < cooldown_seconds:
                        wait_s = max(1, int(cooldown_seconds - elapsed))
                        raise ValueError(f"Tunggu {wait_s} detik sebelum meminta kode OTP baru.")
                except ValueError as exc:
                    if "Tunggu" in str(exc):
                        raise

            otp_code = f"{secrets.randbelow(900000) + 100000:06d}"
            pw_hash = _hash_password(password)
            otp_hash = _hash_password(otp_code)
            expires_iso = (now + timedelta(seconds=ttl_seconds)).isoformat()

            conn.execute(
                """
                INSERT INTO email_otps (email, name, password_hash, otp_hash, attempts, expires_at, created_at)
                VALUES (?, ?, ?, ?, 0, ?, ?)
                ON CONFLICT(email) DO UPDATE SET
                    name = excluded.name,
                    password_hash = excluded.password_hash,
                    otp_hash = excluded.otp_hash,
                    attempts = 0,
                    expires_at = excluded.expires_at,
                    created_at = excluded.created_at
                """,
                (clean_email, clean_name, pw_hash, otp_hash, expires_iso, now.isoformat()),
            )
        return otp_code

    def verify_registration_otp(
        self,
        email: str,
        otp_code: str,
        max_attempts: int = 5,
    ) -> tuple[dict[str, Any], dict[str, Any], str]:
        """Verify 6-digit OTP, create the verified user account, and open a session."""
        clean_email = email.strip().lower()
        clean_otp = otp_code.strip()
        now = _now_utc()
        period_key = _current_period_key()

        with self._connect() as conn:
            pending = conn.execute("SELECT * FROM email_otps WHERE email = ?", (clean_email,)).fetchone()
            if pending is None:
                raise ValueError("Kode OTP tidak ditemukan. Silakan kirim ulang kode OTP.")

            try:
                expires_at = datetime.fromisoformat(str(pending["expires_at"]))
            except ValueError:
                expires_at = now - timedelta(seconds=1)

            if expires_at <= now:
                conn.execute("DELETE FROM email_otps WHERE email = ?", (clean_email,))
                raise ValueError("Kode OTP sudah kedaluwarsa. Silakan kirim ulang kode baru.")

            attempts = int(pending["attempts"])
            if attempts >= max_attempts:
                conn.execute("DELETE FROM email_otps WHERE email = ?", (clean_email,))
                raise ValueError("Terlalu banyak percobaan OTP salah. Silakan minta kode OTP baru.")

            if not _verify_password(clean_otp, str(pending["otp_hash"])):
                new_attempts = attempts + 1
                conn.execute(
                    "UPDATE email_otps SET attempts = ? WHERE email = ?",
                    (new_attempts, clean_email),
                )
                remaining_try = max(0, max_attempts - new_attempts)
                raise ValueError(f"Kode OTP salah. Sisa percobaan: {remaining_try} kali.")

            existing_user = conn.execute("SELECT id FROM users WHERE email = ?", (clean_email,)).fetchone()
            if existing_user is not None:
                conn.execute("DELETE FROM email_otps WHERE email = ?", (clean_email,))
                raise ValueError("Email ini sudah terdaftar. Silakan masuk dengan akun Anda.")

            cursor = conn.execute(
                """
                INSERT INTO users (name, email, password_hash, plan, scans_used, period_key, created_at)
                VALUES (?, ?, ?, 'free', 0, ?, ?)
                """,
                (str(pending["name"]), clean_email, str(pending["password_hash"]), period_key, now.isoformat()),
            )
            user_id = int(cursor.lastrowid)
            conn.execute("DELETE FROM email_otps WHERE email = ?", (clean_email,))
            token = self._create_session(conn, user_id)
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        assert row is not None
        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
            token,
        )

    def authenticate_user(self, email: str, password: str) -> tuple[dict[str, Any], dict[str, Any], str] | None:
        clean_email = email.strip().lower()
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            if row is None or not _verify_password(password, str(row["password_hash"])):
                return None
            row = self._sync_monthly_period(conn, row)
            token = self._create_session(conn, int(row["id"]))

        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
            token,
        )

    def login_or_register_google_user(
        self,
        email: str,
        name: str,
    ) -> tuple[dict[str, Any], dict[str, Any], str]:
        """Sign in an existing account by Google email or register a new free-tier account."""
        clean_email = email.strip().lower()
        clean_name = (name or "").strip() or clean_email.split("@", 1)[0]
        now_iso = _now_utc().isoformat()
        period_key = _current_period_key()

        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE email = ?", (clean_email,)).fetchone()
            if row is None:
                # Unusable random password hash for Google-created accounts
                pw_hash = _hash_password(secrets.token_urlsafe(32))
                cursor = conn.execute(
                    """
                    INSERT INTO users (name, email, password_hash, plan, scans_used, period_key, created_at)
                    VALUES (?, ?, ?, 'free', 0, ?, ?)
                    """,
                    (clean_name[:80], clean_email, pw_hash, period_key, now_iso),
                )
                user_id = int(cursor.lastrowid)
                row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            else:
                row = self._sync_monthly_period(conn, row)

            assert row is not None
            token = self._create_session(conn, int(row["id"]))

        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
            token,
        )

    def _create_session(self, conn: sqlite3.Connection, user_id: int) -> str:
        token = secrets.token_urlsafe(32)
        now = _now_utc()
        expires = now + timedelta(days=SESSION_TTL_DAYS)
        conn.execute(
            "INSERT INTO sessions (token, user_id, created_at, expires_at) VALUES (?, ?, ?, ?)",
            (token, user_id, now.isoformat(), expires.isoformat()),
        )
        return token

    def delete_session(self, token: str | None) -> None:
        if not token:
            return
        with self._connect() as conn:
            conn.execute("DELETE FROM sessions WHERE token = ?", (token,))

    def get_user_by_session(self, token: str | None) -> tuple[dict[str, Any], dict[str, Any]] | None:
        if not token:
            return None
        with self._connect() as conn:
            sess = conn.execute("SELECT * FROM sessions WHERE token = ?", (token,)).fetchone()
            if sess is None:
                return None
            try:
                expires_at = datetime.fromisoformat(str(sess["expires_at"]))
            except ValueError:
                expires_at = _now_utc() - timedelta(seconds=1)

            if expires_at <= _now_utc():
                conn.execute("DELETE FROM sessions WHERE token = ?", (token,))
                return None

            row = conn.execute("SELECT * FROM users WHERE id = ?", (sess["user_id"],)).fetchone()
            if row is None:
                return None
            row = self._sync_monthly_period(conn, row)

        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
        )

    def select_plan(self, user_id: int, plan_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        normalized = plan_id.strip().lower()
        if normalized not in PAID_PLAN_IDS:
            raise ValueError("Paket langganan tidak valid. Pilih Plus, Pro, atau Ultra.")

        period_key = _current_period_key()
        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET plan = ?, scans_used = 0, period_key = ? WHERE id = ?",
                (normalized, period_key, user_id),
            )
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()

        if row is None:
            raise ValueError("Akun tidak ditemukan.")

        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
        )

    def get_guest_quota(self, guest_id: str | None) -> tuple[str, dict[str, Any]]:
        gid = guest_id if (guest_id and len(guest_id) >= 12) else secrets.token_urlsafe(18)
        with self._connect() as conn:
            row = conn.execute("SELECT scans_used FROM guest_trials WHERE guest_id = ?", (gid,)).fetchone()
            used = int(row["scans_used"]) if row is not None else 0
        return gid, self._build_quota_payload("free", used, is_guest=True)

    def check_user_can_scan(self, user_id: int) -> tuple[bool, dict[str, Any]]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                return False, self._build_quota_payload("free", 2, is_guest=False)
            row = self._sync_monthly_period(conn, row)
            quota = self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False)
            allowed = quota["unlimited"] or (quota["remaining"] is not None and quota["remaining"] > 0)
            return allowed, quota

    def consume_user_scan(self, user_id: int) -> dict[str, Any]:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
            if row is None:
                return self._build_quota_payload("free", 2, is_guest=False)
            row = self._sync_monthly_period(conn, row)
            new_used = int(row["scans_used"]) + 1
            conn.execute("UPDATE users SET scans_used = ? WHERE id = ?", (new_used, user_id))
            return self._build_quota_payload(str(row["plan"]), new_used, is_guest=False)

    def check_guest_can_scan(self, guest_id: str | None) -> tuple[bool, str, dict[str, Any]]:
        gid, quota = self.get_guest_quota(guest_id)
        allowed = quota["remaining"] is not None and quota["remaining"] > 0
        return allowed, gid, quota

    def consume_guest_scan(self, guest_id: str) -> dict[str, Any]:
        now_iso = _now_utc().isoformat()
        with self._connect() as conn:
            row = conn.execute("SELECT scans_used FROM guest_trials WHERE guest_id = ?", (guest_id,)).fetchone()
            new_used = (int(row["scans_used"]) + 1) if row is not None else 1
            conn.execute(
                """
                INSERT INTO guest_trials (guest_id, scans_used, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(guest_id) DO UPDATE SET scans_used = excluded.scans_used, updated_at = excluded.updated_at
                """,
                (guest_id, new_used, now_iso),
            )
        return self._build_quota_payload("free", new_used, is_guest=True)

    def create_transaction(
        self,
        *,
        order_id: str,
        user_id: int,
        plan_id: str,
        amount: int,
        snap_token: str = "",
    ) -> dict[str, Any]:
        now_iso = _now_utc().isoformat()
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO transactions (order_id, user_id, plan, amount, status, snap_token, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'pending', ?, ?, ?)
                """,
                (order_id, user_id, plan_id, int(amount), snap_token, now_iso, now_iso),
            )
        return {
            "order_id": order_id,
            "user_id": user_id,
            "plan": plan_id,
            "amount": int(amount),
            "status": "pending",
            "snap_token": snap_token,
        }

    def get_transaction(self, order_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM transactions WHERE order_id = ?", (order_id,)).fetchone()
        if row is None:
            return None
        return {
            "order_id": str(row["order_id"]),
            "user_id": int(row["user_id"]),
            "plan": str(row["plan"]),
            "amount": int(row["amount"]),
            "status": str(row["status"]),
            "snap_token": str(row["snap_token"] or ""),
        }

    def update_transaction_status(self, order_id: str, status_str: str) -> None:
        now_iso = _now_utc().isoformat()
        with self._connect() as conn:
            conn.execute(
                "UPDATE transactions SET status = ?, updated_at = ? WHERE order_id = ?",
                (status_str, now_iso, order_id),
            )

    def mark_transaction_paid(self, order_id: str) -> tuple[dict[str, Any], dict[str, Any]] | None:
        """Idempotently mark a transaction paid and activate the purchased plan for its user."""
        tx = self.get_transaction(order_id)
        if tx is None:
            return None

        if tx["status"] != "paid":
            self.update_transaction_status(order_id, "paid")
            return self.select_plan(tx["user_id"], tx["plan"])

        # Already marked paid: return current user & quota without resetting scans again
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (tx["user_id"],)).fetchone()
        if row is None:
            return None
        return (
            self._serialize_user(row),
            self._build_quota_payload(str(row["plan"]), int(row["scans_used"]), is_guest=False),
        )


auth_store = AuthStore()
