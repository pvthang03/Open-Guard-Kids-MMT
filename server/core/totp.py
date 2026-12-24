"""TOTP hai yếu tố cho phụ huynh (F5 — điểm cộng). Hiện thực RFC 6238 / RFC 4226, không cần thư viện ngoài.

Tương thích Google Authenticator, Microsoft Authenticator, Aegis…: HMAC-SHA1, 6 chữ số, bước 30 giây.
- Bí mật 160 bit, lưu trong DB đã mã hóa AES-GCM (`encrypt_field`, AAD gắn với parent_id).
- Chấp nhận lệch ±1 bước (±30 s) cho đồng hồ điện thoại.
- Chống phát lại: lưu bước đã dùng gần nhất, mã của bước cũ hơn hoặc bằng bị từ chối.
"""
import base64
import hashlib
import hmac
import secrets
import struct
import time
from urllib.parse import quote

STEP_SEC = 30
DIGITS = 6
ISSUER = "OpenGuard Kids"


def generate_secret() -> str:
    """Base32 (không dấu '='), 160 bit như RFC 4226 khuyến nghị."""
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret_b32: str) -> bytes:
    s = secret_b32.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def hotp(secret_b32: str, counter: int) -> str:
    digest = hmac.new(_key(secret_b32), struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** DIGITS)
    return str(code).zfill(DIGITS)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP_SEC)


def totp(secret_b32: str, now: float | None = None) -> str:
    return hotp(secret_b32, current_step(now))


def verify(secret_b32: str, code: str | None, *, last_step: int | None = None, now: float | None = None,
           window: int = 1) -> int | None:
    """Trả về bước khớp (để lưu chống phát lại) hoặc None nếu sai / đã dùng."""
    if not code or not code.isdigit() or len(code) != DIGITS:
        return None
    step = current_step(now)
    for s in range(step - window, step + window + 1):
        if last_step is not None and s <= last_step:
            continue
        if hmac.compare_digest(hotp(secret_b32, s), code):
            return s
    return None


def provisioning_uri(email: str, secret_b32: str) -> str:
    """URI `otpauth://` để ứng dụng xác thực nhập (dán thủ công hoặc tạo mã QR)."""
    label = quote(f"{ISSUER}:{email}")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(ISSUER)}"
            f"&algorithm=SHA1&digits={DIGITS}&period={STEP_SEC}")
