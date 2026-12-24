"""FastAPI dependencies: xác thực (Bearer JWT hoặc cookie phiên dashboard) + phân quyền (chống IDOR).

Luồng: get_principal (giải mã JWT) -> get_current_parent / get_current_admin / get_current_device /
get_child_side_device (tải thực thể từ DB, kiểm tra còn hiệu lực) -> authorize_device_access
(kiểm tra QUYỀN trên một device_id cụ thể).

Ma trận vai trò (F5):
  parent      — phụ huynh: toàn quyền trên con/thiết bị CỦA MÌNH (ràng buộc ở tầng truy vấn).
  admin       — vận hành: mọi quyền của parent trên gia đình mình + API /admin (chỉ số liệu tổng hợp,
                KHÔNG đọc dữ liệu của gia đình khác — nguyên tắc tối thiểu dữ liệu).
  device      — Agent (Windows Service): heartbeat, sự kiện, ACK lệnh, đọc policy của chính nó.
  child-view  — Tray UI / màn hình trẻ: CHỈ ĐỌC luật, báo cáo, nhật ký của chính máy đó + gửi yêu cầu (NT3).
"""
from dataclasses import dataclass

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from core.constants import PARENT_ROLES, ROLE_ADMIN, ROLE_CHILD_VIEW, ROLE_DEVICE
from core.security import TokenError, constant_time_equal, decode_token
from core.session import CSRF_HEADER, SAFE_METHODS, SESSION_COOKIE
from database import get_db
from models import Device, Parent
from services.devices import get_owned_device

bearer_scheme = HTTPBearer(auto_error=False)


def _unauthorized(detail: str = "Chưa xác thực hoặc token không hợp lệ") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detail, headers={"WWW-Authenticate": "Bearer"})


@dataclass(frozen=True)
class Principal:
    role: str                        # "parent" | "admin" | "device" | "child-view"
    id: int                          # parent_id hoặc device_id (lấy từ claim `sub`, KHÔNG lấy từ body/URL)
    session_version: int | None = None   # claim `sv` (chỉ token phụ huynh/admin)
    csrf: str | None = None              # claim `csrf` (chỉ phiên cookie của dashboard)
    via_cookie: bool = False


def get_principal(request: Request,
                  creds: HTTPAuthorizationCredentials | None = Depends(bearer_scheme)) -> Principal:
    """Ưu tiên header Bearer (Agent, Tray UI, client API). Không có header thì đọc cookie phiên dashboard;
    khi đó request ghi (POST/PUT/PATCH/DELETE) bắt buộc có `X-CSRF-Token` khớp claim `csrf` của phiên."""
    via_cookie = creds is None
    raw = request.cookies.get(SESSION_COOKIE) if via_cookie else creds.credentials
    if not raw:
        raise _unauthorized()
    try:
        claims = decode_token(raw, expected_type="access")   # refresh token bị từ chối ở đây
        sv = claims.get("sv")
        principal = Principal(role=claims["role"], id=int(claims["sub"]),
                              session_version=int(sv) if sv is not None else None,
                              csrf=claims.get("csrf"), via_cookie=via_cookie)
    except (TokenError, ValueError, TypeError):
        raise _unauthorized()
    if via_cookie:
        # Cookie chỉ dành cho phiên phụ huynh có CSRF token; token thiết bị không bao giờ nằm trong cookie
        if principal.role not in PARENT_ROLES or not principal.csrf:
            raise _unauthorized()
        if request.method not in SAFE_METHODS and not constant_time_equal(
                request.headers.get(CSRF_HEADER, ""), principal.csrf):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Thiếu hoặc sai mã chống CSRF")
    return principal


def _load_parent(principal: Principal, db: Session) -> Parent:
    parent = db.get(Parent, principal.id)
    # Vai trò trong token phải khớp DB (hạ quyền admin có hiệu lực ngay) và phiên chưa bị đăng xuất
    if (parent is None or parent.role != principal.role
            or principal.session_version != parent.session_version):
        raise _unauthorized("Phiên đăng nhập đã hết hiệu lực")
    return parent


def get_current_parent(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> Parent:
    if principal.role not in PARENT_ROLES:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chức năng này chỉ dành cho phụ huynh")
    return _load_parent(principal, db)


def get_current_admin(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> Parent:
    if principal.role != ROLE_ADMIN:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chức năng này chỉ dành cho quản trị viên")
    return _load_parent(principal, db)


def _active_device(db: Session, device_id: int) -> Device:
    device = db.get(Device, device_id)
    # Kiểm tra is_active ở MỖI request -> gỡ thiết bị là token mất hiệu lực tức thì
    if device is None or not device.is_active:
        raise _unauthorized("Thiết bị chưa được ghép đôi hoặc đã bị thu hồi")
    return device


def get_current_device(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> Device:
    """Chỉ Agent (role=device). Token child-view của Tray UI KHÔNG gửi được heartbeat/sự kiện."""
    if principal.role != ROLE_DEVICE:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chức năng này chỉ dành cho thiết bị (agent)")
    return _active_device(db, principal.id)


def get_child_side_device(principal: Principal = Depends(get_principal), db: Session = Depends(get_db)) -> Device:
    """Agent HOẶC Tray UI (child-view) trên chính máy của trẻ — dùng cho các thao tác phía trẻ (NT3)."""
    if principal.role not in (ROLE_DEVICE, ROLE_CHILD_VIEW):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Chức năng này chỉ dành cho máy của trẻ")
    return _active_device(db, principal.id)


def authorize_device_access(device_id: int, principal: Principal = Depends(get_principal),
                            db: Session = Depends(get_db)) -> Device:
    """Chống IDOR cho các route ĐỌC /…/{device_id}: chỉ (a) chính thiết bị đó (agent hoặc child-view)
    hoặc (b) phụ huynh SỞ HỮU thiết bị mới được truy cập. Mọi trường hợp còn lại trả 404 (không phân
    biệt 'không tồn tại' với 'không phải của bạn' để kẻ tấn công không dò được id)."""
    not_found = HTTPException(status.HTTP_404_NOT_FOUND, "Không tìm thấy thiết bị")
    if principal.role in (ROLE_DEVICE, ROLE_CHILD_VIEW):
        if principal.id != device_id:
            raise not_found
        return _active_device(db, device_id)
    if principal.role in PARENT_ROLES:
        parent = _load_parent(principal, db)
        device = get_owned_device(db, parent.id, device_id)   # JOIN Child.parent_id == principal.id
        if device is None:
            raise not_found
        return device
    raise HTTPException(status.HTTP_403_FORBIDDEN, "Vai trò không được hỗ trợ")
