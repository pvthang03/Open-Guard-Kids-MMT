"""Tất cả thao tác mật mã của server nằm trong file này để dễ rà soát:
  1. Băm mật khẩu Argon2id (passlib)
  2. JWT Access/Refresh token (PyJWT)
  3. Mã hóa trường nhạy cảm AES-256-GCM (cryptography)
  4. HMAC-SHA256 + sinh mã ghép đôi / bí mật thiết bị
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from passlib.context import CryptContext

from core.config import settings

# ───────────────────────── 1. Mật khẩu: Argon2id ─────────────────────────
# Argon2id là biến thể khuyến nghị (kháng cả tấn công GPU lẫn side-channel).
pwd_context = CryptContext(
    schemes=["argon2"],
    deprecated="auto",
    argon2__type="ID",
    argon2__memory_cost=settings.argon2_memory_kib,
    argon2__time_cost=3,
    argon2__parallelism=2,
)

MIN_PASSWORD_LEN = 10   # đề bài F5
MAX_PASSWORD_LEN = 128  # chặn DoS bằng mật khẩu khổng lồ


def validate_password_strength(password: str) -> str:
    if len(password) < MIN_PASSWORD_LEN:
        raise ValueError(f"Mật khẩu phải có tối thiểu {MIN_PASSWORD_LEN} ký tự")
    if len(password) > MAX_PASSWORD_LEN:
        raise ValueError(f"Mật khẩu tối đa {MAX_PASSWORD_LEN} ký tự")
    if len(set(password)) < 4:
        raise ValueError("Mật khẩu quá đơn giản")
    return password


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


def verify_password(password: str, hashed: str) -> bool:
    try:
        return pwd_context.verify(password, hashed)
    except Exception:  # hash hỏng -> coi như sai, không để lộ lỗi
        return False


def needs_rehash(hashed: str) -> bool:
    return pwd_context.needs_update(hashed)


# Hash giả để "tốn thời gian như thật" khi email không tồn tại -> chống dò email bằng thời gian phản hồi
DUMMY_HASH = pwd_context.hash("timing-equalizer-not-a-real-password")

# ───────────────────────── 2. JWT ─────────────────────────
class TokenError(Exception):
    """Token sai chữ ký / hết hạn / sai loại. Thông điệp KHÔNG đưa ra cho client."""


def create_token(*, subject: int, role: str, token_type: str, ttl: timedelta,
                 extra: dict | None = None) -> tuple[str, dict]:
    now = datetime.now(timezone.utc)
    claims = {
        "sub": str(subject),          # PyJWT yêu cầu sub là chuỗi
        "role": role,                 # "parent" | "device"
        "typ": token_type,            # "access" | "refresh"  (chống dùng refresh làm access)
        "jti": uuid.uuid4().hex,      # id duy nhất của token
        "iat": now,
        "exp": now + ttl,
        **(extra or {}),
    }
    return jwt.encode(claims, settings.jwt_secret, algorithm=settings.jwt_algorithm), claims


def decode_token(token: str, expected_type: str) -> dict:
    try:
        claims = jwt.decode(
            token, settings.jwt_secret,
            algorithms=[settings.jwt_algorithm],          # cố định thuật toán, chặn "alg: none"
            # Không kiểm "iat ở tương lai": token do chính server ký (HMAC), hạn dùng do `exp` + hash refresh trong DB
            # quyết định. Kiểm iat làm đồng hồ server bị lùi (vd chỉnh giờ máy) từ chối mọi token vừa cấp -> trước đây
            # Agent hiểu nhầm là bị thu hồi và tự bỏ ghép đôi (phát hiện khi nghiệm thu M6 2026-11-22).
            options={"require": ["exp", "iat", "sub", "typ", "role"], "verify_iat": False},
            leeway=10,
        )
    except jwt.PyJWTError as e:
        raise TokenError(str(e)) from e
    if claims["typ"] != expected_type:
        raise TokenError("sai loại token")
    return claims


def create_parent_access_token(parent_id: int, role: str = "parent", session_version: int = 0, *,
                               ttl_min: int | None = None, csrf: str | None = None) -> tuple[str, int]:
    """`sv` = Parent.session_version lúc cấp. Đăng xuất tăng session_version -> token cũ bị từ chối.

    Phiên dashboard (cookie) truyền thêm `csrf`: token chống CSRF gắn vào chính phiên. JWT nằm trong cookie
    HttpOnly nên trang web lạ không đọc được claim này, và không thể giả header `X-CSRF-Token` cho khớp."""
    ttl = timedelta(minutes=ttl_min or settings.parent_token_ttl_min)
    extra = {"sv": session_version}
    if csrf:
        extra["csrf"] = csrf
    token, _ = create_token(subject=parent_id, role=role, token_type="access", ttl=ttl, extra=extra)
    return token, int(ttl.total_seconds())


def create_child_view_token(device_id: int) -> tuple[str, int]:
    """Token CHỈ ĐỌC cho Tray UI / màn hình minh bạch của trẻ (vai trò `child-view`, F5).
    Tray UI chạy dưới quyền user (trẻ có thể đọc được bộ nhớ của nó), nên không được giữ token
    đầy đủ của Agent: token này không gửi được heartbeat/sự kiện/ACK, chỉ xem luật, báo cáo,
    nhật ký và gửi yêu cầu (NT3)."""
    ttl = timedelta(minutes=settings.child_view_ttl_min)
    token, _ = create_token(subject=device_id, role="child-view", token_type="access", ttl=ttl)
    return token, int(ttl.total_seconds())


def create_device_access_token(device_id: int) -> tuple[str, int]:
    ttl = timedelta(minutes=settings.device_access_ttl_min)       # 15 phút
    token, _ = create_token(subject=device_id, role="device", token_type="access", ttl=ttl)
    return token, int(ttl.total_seconds())


def create_device_refresh_token(device_id: int) -> str:
    ttl = timedelta(days=settings.device_refresh_ttl_days)
    token, _ = create_token(subject=device_id, role="device", token_type="refresh", ttl=ttl)
    return token


def hash_token(token: str) -> str:
    """SHA-256 của token — chỉ lưu hash trong DB, lộ DB không lộ được refresh token."""
    return hashlib.sha256(token.encode()).hexdigest()

# ───────────────────────── 3. AES-256-GCM ─────────────────────────
def encrypt_field(plaintext: str, aad: str) -> str:
    """Mã hóa chuỗi -> base64url(nonce(12B) || ciphertext || tag(16B)).

    `aad` (associated data) buộc bản mã vào đúng ngữ cảnh (vd 'device:5:secret'): nếu kẻ
    tấn công có quyền sửa DB và hoán đổi bản mã giữa hai dòng, giải mã sẽ thất bại.
    """
    nonce = os.urandom(12)                       # nonce PHẢI duy nhất cho mỗi lần mã hóa
    ct = AESGCM(settings.aes_key).encrypt(nonce, plaintext.encode(), aad.encode())
    return base64.urlsafe_b64encode(nonce + ct).decode()


def decrypt_field(token: str, aad: str) -> str:
    raw = base64.urlsafe_b64decode(token.encode())
    nonce, ct = raw[:12], raw[12:]
    try:
        return AESGCM(settings.aes_key).decrypt(nonce, ct, aad.encode()).decode()
    except InvalidTag as e:   # bản mã bị sửa, sai khóa hoặc sai aad
        raise ValueError("Giải mã thất bại: dữ liệu không toàn vẹn") from e

# ───────────────────────── 4. HMAC & mã ngẫu nhiên ─────────────────────────
def canonical_json(obj) -> bytes:
    """JSON 'chuẩn tắc' để ký: khóa sắp xếp, không khoảng trắng, UTF-8.
    Agent PHẢI dựng chuỗi y hệt (json.dumps(..., sort_keys=True, separators=(',',':'), ensure_ascii=False))."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def hmac_sha256_hex(key: bytes, message: bytes) -> str:
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def constant_time_equal(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


# Bỏ các ký tự dễ nhầm (0/O, 1/I/L) -> 31 ký tự, 8 ký tự ≈ 8.5e11 tổ hợp; kết hợp hạn 10 phút
# và giới hạn tần suất theo IP làm việc đoán mã gần như bất khả thi.
ENROLLMENT_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def generate_enrollment_code() -> str:
    return "".join(secrets.choice(ENROLLMENT_ALPHABET) for _ in range(settings.enrollment_code_len))


def generate_device_secret() -> str:
    return secrets.token_urlsafe(32)
