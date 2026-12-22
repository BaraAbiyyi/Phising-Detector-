"""SMTP email sender for LinkGuard 6-digit OTP verification codes."""

from __future__ import annotations

from email.message import EmailMessage
import os
import smtplib

from src.api.midtrans import load_dotenv_file

load_dotenv_file()


def get_smtp_config() -> dict[str, str | int | bool]:
    host = os.environ.get("SMTP_HOST", "smtp.gmail.com").strip()
    port = int(os.environ.get("SMTP_PORT", "587").strip() or "587")
    user = os.environ.get("SMTP_USER", "").strip()
    password = os.environ.get("SMTP_PASSWORD", "").strip()
    sender = os.environ.get("SMTP_FROM", "").strip() or user
    return {
        "host": host,
        "port": port,
        "user": user,
        "password": password,
        "sender": sender,
        "configured": bool(host and user and password),
    }


def is_smtp_configured() -> bool:
    return bool(get_smtp_config()["configured"])


def send_otp_email(to_email: str, name: str, otp_code: str, ttl_minutes: int = 5) -> None:
    """Send a 6-digit OTP verification email via SMTP STARTTLS (e.g. Gmail App Password)."""
    cfg = get_smtp_config()
    if not cfg["configured"]:
        raise RuntimeError(
            "Server email SMTP belum dikonfigurasi. Isi SMTP_USER dan SMTP_PASSWORD di file .env."
        )

    display_name = (name or "").strip() or "Pengguna"
    msg = EmailMessage()
    msg["Subject"] = f"Kode OTP Verifikasi LinkGuard: {otp_code}"
    msg["From"] = f"LinkGuard <{cfg['sender']}>"
    msg["To"] = to_email

    msg.set_content(
        f"Halo {display_name},\n\n"
        f"Kode OTP verifikasi pendaftaran akun LinkGuard Anda adalah: {otp_code}\n\n"
        f"Kode ini berlaku selama {ttl_minutes} menit. Jangan bagikan kode ini kepada siapa pun.\n\n"
        f"Salam aman,\nTim LinkGuard"
    )

    msg.add_alternative(
        f"""\
<!DOCTYPE html>
<html lang="id">
<body style="margin:0;padding:24px;background:#f8fafc;font-family:Arial,Helvetica,sans-serif;color:#0f172a;">
  <div style="max-width:460px;margin:0 auto;background:#ffffff;border:1px solid #e2e8f0;border-radius:16px;padding:28px;">
    <div style="font-size:20px;font-weight:700;margin-bottom:12px;">
      Link<span style="color:#2563eb;">Guard</span>
    </div>
    <p style="margin:0 0 12px;font-size:15px;line-height:1.5;">Halo <strong>{display_name}</strong>,</p>
    <p style="margin:0 0 18px;font-size:14px;line-height:1.6;color:#475569;">
      Gunakan kode OTP berikut untuk memverifikasi alamat email dan menyelesaikan pendaftaran akun LinkGuard Anda:
    </p>
    <div style="text-align:center;background:#eff6ff;border:1px solid #bfdbfe;border-radius:12px;padding:16px;margin-bottom:18px;">
      <span style="font-family:monospace;font-size:30px;font-weight:700;letter-spacing:8px;color:#1d4ed8;">{otp_code}</span>
    </div>
    <p style="margin:0;font-size:13px;line-height:1.5;color:#64748b;">
      Kode ini berlaku selama <strong>{ttl_minutes} menit</strong>. Jika Anda tidak merasa mendaftar di LinkGuard, abaikan email ini.
    </p>
  </div>
</body>
</html>
""",
        subtype="html",
    )

    try:
        with smtplib.SMTP(str(cfg["host"]), int(cfg["port"]), timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(str(cfg["user"]), str(cfg["password"]))
            server.send_message(msg)
    except smtplib.SMTPAuthenticationError as exc:
        raise RuntimeError(
            "Autentikasi SMTP gagal. Pastikan SMTP_USER dan App Password Gmail pada .env sudah benar."
        ) from exc
    except Exception as exc:
        raise RuntimeError(f"Gagal mengirim email OTP: {exc}") from exc
