"""Cấu hình server — đọc từ biến môi trường (hoặc file .env), KHÔNG hardcode khóa.

- OGK_ENV=prod  : thiếu bất kỳ khóa nào là server từ chối khởi động.
- OGK_ENV=dev   : thiếu khóa thì sinh khóa tạm trong RAM + cảnh báo
                  (khởi động lại server sẽ làm token cũ vô hiệu).
"""
import base64
import logging
import os
import secrets
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("ogk.config")


def _load_dotenv(path: str = ".env") -> None:
    """Bộ đọc .env tối giản (khỏi cần thư viện ngoài). Biến môi trường thật luôn ưu tiên."""
    p = Path(path)
    if not p.is_file():
        return
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        v = v.split(" #")[0].strip().strip('"').strip("'")
        if v:
            os.environ.setdefault(k.strip(), v)


def _is_prod() -> bool:
    return os.environ.get("OGK_ENV", "dev").lower() == "prod"


def _secret(name: str) -> str:
    v = os.environ.get(name)
    if v:
        if len(v) < 32:
            raise RuntimeError(f"{name} phải dài tối thiểu 32 ký tự")
        return v
    if _is_prod():
        raise RuntimeError(f"Thiếu biến môi trường bắt buộc: {name}")
    log.warning("%s chưa đặt -> dùng khóa TẠM trong RAM (chỉ dành cho dev)", name)
    return secrets.token_urlsafe(48)


def _aes_key() -> bytes:
    v = os.environ.get("OGK_AES_KEY")
    if v:
        key = base64.urlsafe_b64decode(v + "=" * (-len(v) % 4))
        if len(key) != 32:
            raise RuntimeError("OGK_AES_KEY phải giải mã base64url ra đúng 32 byte (AES-256)")
        return key
    if _is_prod():
        raise RuntimeError("Thiếu biến môi trường bắt buộc: OGK_AES_KEY")
    log.warning("OGK_AES_KEY chưa đặt -> dùng khóa TẠM trong RAM (chỉ dành cho dev)")
    return secrets.token_bytes(32)


def _int(name: str, default: int) -> int:
    return int(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    env: str
    database_url: str
    jwt_secret: str
    jwt_algorithm: str
    policy_hmac_key: bytes
    aes_key: bytes
    # Thời hạn token
    device_access_ttl_min: int      # đề bài: 15 phút
    device_refresh_ttl_days: int
    parent_token_ttl_min: int       # Bearer token cho client API (script, test)
    parent_session_ttl_min: int     # F5: phiên dashboard bằng cookie HttpOnly, hạn 12 giờ
    cookie_secure: str              # "auto" (Secure khi request là HTTPS) | "1" luôn Secure | "0" không
    child_view_ttl_min: int         # token chỉ đọc của màn hình trẻ (Tray UI)
    # Ghép đôi
    enrollment_ttl_min: int         # đề bài: 10 phút
    enrollment_code_len: int        # đề bài: 8 ký tự
    # Khóa đăng nhập (F5): 5 lần sai -> khóa 15 phút
    login_max_failures: int
    login_lock_min: int
    # Giới hạn tần suất theo IP (số lần / cửa sổ giây)
    rate_limit_login: int
    rate_limit_enroll: int
    rate_limit_window_sec: int
    # Khác
    command_ttl_sec: int
    retention_days: int             # đề bài F3: 90 ngày
    audit_retention_days: int       # AuditLog: 12 tháng (quyết định của nhóm, xem WORKLOAD)
    ws_ping_interval_sec: int
    argon2_memory_kib: int
    cors_origins: tuple[str, ...]
    trust_proxy_headers: bool
    # NT3: chống trẻ "spam" phụ huynh — tối đa N yêu cầu đang chờ / thiết bị
    max_pending_requests: int
    # NT6: miền miễn chặn bổ sung (vd cổng thông tin trường của con), phân tách dấu phẩy
    extra_always_allow: tuple[str, ...]


def load_settings() -> Settings:
    _load_dotenv()
    return Settings(
        env=os.environ.get("OGK_ENV", "dev").lower(),
        database_url=os.environ.get("OGK_DATABASE_URL", "sqlite:///./openguard.db"),
        jwt_secret=_secret("OGK_JWT_SECRET"),
        jwt_algorithm="HS256",
        policy_hmac_key=_secret("OGK_POLICY_HMAC_KEY").encode(),
        aes_key=_aes_key(),
        device_access_ttl_min=_int("OGK_DEVICE_ACCESS_TTL_MIN", 15),
        device_refresh_ttl_days=_int("OGK_DEVICE_REFRESH_TTL_DAYS", 30),
        parent_token_ttl_min=_int("OGK_PARENT_TOKEN_TTL_MIN", 60),
        parent_session_ttl_min=_int("OGK_PARENT_SESSION_TTL_MIN", 720),
        cookie_secure=os.environ.get("OGK_COOKIE_SECURE", "auto").lower(),
        child_view_ttl_min=_int("OGK_CHILD_VIEW_TTL_MIN", 720),
        enrollment_ttl_min=_int("OGK_ENROLLMENT_TTL_MIN", 10),
        enrollment_code_len=8,
        login_max_failures=_int("OGK_LOGIN_MAX_FAILURES", 5),
        login_lock_min=_int("OGK_LOGIN_LOCK_MIN", 15),
        rate_limit_login=_int("OGK_RATE_LIMIT_LOGIN", 10),
        rate_limit_enroll=_int("OGK_RATE_LIMIT_ENROLL", 10),
        rate_limit_window_sec=_int("OGK_RATE_LIMIT_WINDOW_SEC", 60),
        command_ttl_sec=_int("OGK_COMMAND_TTL_SEC", 600),
        retention_days=_int("OGK_RETENTION_DAYS", 90),
        audit_retention_days=_int("OGK_AUDIT_RETENTION_DAYS", 365),
        ws_ping_interval_sec=_int("OGK_WS_PING_SEC", 30),
        argon2_memory_kib=_int("OGK_ARGON2_MEMORY_KIB", 65536),
        cors_origins=tuple(o.strip() for o in os.environ.get("OGK_CORS_ORIGINS", "").split(",") if o.strip()),
        trust_proxy_headers=os.environ.get("OGK_TRUST_PROXY", "0") == "1",
        max_pending_requests=_int("OGK_MAX_PENDING_REQUESTS", 5),
        extra_always_allow=tuple(d.strip().lower().rstrip(".") for d in
                                 os.environ.get("OGK_EXTRA_ALWAYS_ALLOW", "").split(",") if d.strip()),
    )


settings = load_settings()
