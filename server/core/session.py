"""Phiên đăng nhập dashboard bằng cookie (F5 — "Phiên làm việc").

Yêu cầu của đề: cookie HttpOnly, Secure, SameSite=Lax; hạn phiên 12 giờ; đăng xuất hủy phiên phía máy chủ;
chống CSRF cho mọi thao tác ghi.

Thiết kế:
- Cookie `ogk_session` chứa JWT phụ huynh (claim `sv` + `csrf`). HttpOnly -> JavaScript (kể cả mã XSS) không đọc
  được token. SameSite=Lax -> trình duyệt không gửi cookie kèm request POST/PUT/DELETE xuất phát từ trang khác.
- CSRF token ngẫu nhiên nằm TRONG JWT (claim `csrf`) và được trả cho dashboard qua body của `/auth/session`.
  Mọi request ghi dùng cookie phải gửi header `X-CSRF-Token` khớp claim đó ("synchronizer token" không cần lưu
  trạng thái). Trang lạ không đọc được cookie lẫn body trả về (same-origin policy) nên không giả được header.
- Hủy phiên phía server dùng lại cơ chế `Parent.session_version` (tăng số -> mọi JWT cũ bị từ chối).
- Secure: chế độ "auto" đặt Secure khi request đến qua HTTPS (triển khai thật luôn qua TLS). Khi chạy thử trên
  http://127.0.0.1 cookie không có Secure, nếu không trình duyệt / test client sẽ không gửi lại.
- Agent, Tray UI và client API vẫn dùng header `Authorization: Bearer` như cũ; Bearer không bị CSRF vì trình duyệt
  không tự đính kèm header này.
"""
import secrets

from fastapi import Request, Response

from core.config import settings

SESSION_COOKIE = "ogk_session"
CSRF_HEADER = "X-CSRF-Token"
SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def _secure(request: Request) -> bool:
    if settings.cookie_secure == "1":
        return True
    if settings.cookie_secure == "0":
        return False
    return request.url.scheme == "https" or settings.env == "prod"


def set_session_cookie(response: Response, request: Request, token: str, max_age: int) -> None:
    response.set_cookie(SESSION_COOKIE, token, max_age=max_age, path="/", httponly=True,
                        secure=_secure(request), samesite="lax")


def clear_session_cookie(response: Response, request: Request) -> None:
    response.delete_cookie(SESSION_COOKIE, path="/", httponly=True, secure=_secure(request), samesite="lax")
