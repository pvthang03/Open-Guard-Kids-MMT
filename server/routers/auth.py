"""Xác thực: đăng ký/đăng nhập phụ huynh, ghép đôi thiết bị (enroll), làm mới token."""
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from core import totp
from core.config import settings
from core.constants import DEVICE_REVOKED_DETAIL
from core.ratelimit import client_ip, rate_limit
from core.deps import Principal, get_current_device, get_current_parent, get_principal
from core.security import (DUMMY_HASH, TokenError, constant_time_equal, create_child_view_token,
                           create_device_access_token, create_device_refresh_token,
                           create_parent_access_token, decode_token, decrypt_field, encrypt_field,
                           hash_password, hash_token, verify_password)
from core.session import clear_session_cookie, new_csrf_token, set_session_cookie
from database import get_db
from services.ws_manager import manager
from models import AuditLog, Child, Device, Event, Parent
from schemas import (EnrollRequest, EnrollResponse, ParentLogin, ParentOut, ParentRegister,
                     RefreshRequest, RefreshResponse, SessionOut, TokenResponse, TotpCode,
                     AccountDelete, AccountDeleted,
                     TotpDisable, TotpSetupOut)
from services.accounts import check_parent_password, record_login_failure
from services.audit import write_audit
from services.devices import enroll_device
from services.policy import ensure_default_policy

router = APIRouter(prefix="/auth", tags=["auth"])

_BAD_CREDENTIALS = HTTPException(status.HTTP_401_UNAUTHORIZED, "Email hoặc mật khẩu không đúng")
_BAD_TOTP = HTTPException(status.HTTP_401_UNAUTHORIZED, "Cần mã xác thực 2 bước (6 số trong ứng dụng xác thực) "
                          "hoặc mã không đúng", headers={"X-OGK-2FA": "required"})
_BAD_ENROLL = HTTPException(status.HTTP_401_UNAUTHORIZED, "Mã ghép đôi không hợp lệ hoặc đã hết hạn")


@router.post("/parent/register", response_model=ParentOut, status_code=status.HTTP_201_CREATED,
             dependencies=[Depends(rate_limit("register", 5))])
def register_parent(body: ParentRegister, request: Request, db: Session = Depends(get_db)):
    parent = Parent(email=body.email, hashed_password=hash_password(body.password))
    db.add(parent)
    try:
        db.flush()
    except IntegrityError:
        db.rollback()
        raise HTTPException(status.HTTP_409_CONFLICT, "Email đã được đăng ký")
    ensure_default_policy(db, parent.id)
    write_audit(db, user_id=parent.id, action="parent.register", ip_address=client_ip(request))
    db.commit()
    return parent


def _authenticate_parent(body: ParentLogin, request: Request, db: Session) -> Parent:
    """Kiểm tra email + mật khẩu. Các lớp phòng thủ:
    - Giới hạn tần suất theo IP (dependency của route).
    - Khóa tài khoản 15 phút sau 5 lần sai liên tiếp.
    - Email không tồn tại vẫn chạy một lần verify Argon2 với hash giả: thời gian phản hồi
      không tiết lộ email có tồn tại hay không.
    - Mọi lỗi sai thông tin đều trả cùng một thông điệp."""
    ip = client_ip(request)
    parent = db.scalar(select(Parent).where(Parent.email == body.email))

    if parent is None:
        verify_password(body.password, DUMMY_HASH)
        raise _BAD_CREDENTIALS

    # Tài khoản bật TOTP: chỉ reset bộ đếm sai khi cả mã TOTP đúng (mã sai cũng tính vào ngưỡng khóa 5 lần)
    if not check_parent_password(db, parent, body.password, ip=ip,
                                 reset_on_success=not parent.totp_enabled):   # đã commit bộ đếm sai bên trong
        raise _BAD_CREDENTIALS
    if parent.totp_enabled:
        step = _verify_totp(parent, body.otp)
        if step is None:
            record_login_failure(db, parent, ip=ip, failed_action="auth.totp_failed")
            raise _BAD_TOTP
        parent.totp_last_step = step
        parent.failed_login_count, parent.locked_until = 0, None
    return parent


def _totp_secret(parent: Parent) -> str | None:
    return decrypt_field(parent.totp_secret_enc, f"totp:{parent.id}") if parent.totp_secret_enc else None


def _verify_totp(parent: Parent, code: str | None) -> int | None:
    secret = _totp_secret(parent)
    return totp.verify(secret, code, last_step=parent.totp_last_step) if secret else None


@router.post("/parent/login", response_model=TokenResponse, dependencies=[Depends(rate_limit("login", settings.rate_limit_login))])
def login_parent(body: ParentLogin, request: Request, db: Session = Depends(get_db)):
    """Đăng nhập cho client API (script, test): trả Bearer JWT trong body. Dashboard KHÔNG dùng route này
    mà dùng `POST /auth/session` (cookie HttpOnly, token không bao giờ lộ cho JavaScript)."""
    parent = _authenticate_parent(body, request, db)
    write_audit(db, user_id=parent.id, action="auth.login", ip_address=client_ip(request))
    db.commit()
    token, ttl = create_parent_access_token(parent.id, parent.role, parent.session_version)
    return TokenResponse(access_token=token, expires_in=ttl)


@router.post("/session", response_model=SessionOut, dependencies=[Depends(rate_limit("login", settings.rate_limit_login))])
def create_session(body: ParentLogin, request: Request, response: Response, db: Session = Depends(get_db)):
    """Đăng nhập dashboard (F5): đặt cookie `ogk_session` HttpOnly + SameSite=Lax (+ Secure khi HTTPS), hạn
    12 giờ. Body chỉ trả mã chống CSRF, không trả JWT."""
    parent = _authenticate_parent(body, request, db)
    write_audit(db, user_id=parent.id, action="auth.login", ip_address=client_ip(request),
                new_value={"session": "cookie"})
    db.commit()
    csrf = new_csrf_token()
    token, ttl = create_parent_access_token(parent.id, parent.role, parent.session_version,
                                            ttl_min=settings.parent_session_ttl_min, csrf=csrf)
    set_session_cookie(response, request, token, ttl)
    return SessionOut(parent=ParentOut.model_validate(parent), csrf_token=csrf, expires_in=ttl)


@router.get("/session", response_model=SessionOut)
def current_session(principal: Principal = Depends(get_principal), parent: Parent = Depends(get_current_parent)):
    """Dashboard tải lại trang: cookie vẫn còn hạn thì lấy lại mã CSRF của phiên (JS không đọc được cookie)."""
    if not principal.via_cookie or not principal.csrf:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Route này chỉ dành cho phiên cookie của dashboard")
    return SessionOut(parent=ParentOut.model_validate(parent), csrf_token=principal.csrf, expires_in=None)


@router.post("/parent/logout", status_code=status.HTTP_204_NO_CONTENT)
@router.delete("/session", status_code=status.HTTP_204_NO_CONTENT)
def logout_parent(request: Request, response: Response, parent: Parent = Depends(get_current_parent),
                  db: Session = Depends(get_db)):
    """Đăng xuất HỦY PHIÊN PHÍA MÁY CHỦ (F5): tăng session_version -> mọi JWT đã cấp cho phụ huynh
    này (trên mọi trình duyệt, cả cookie lẫn Bearer) bị từ chối ngay ở request kế tiếp, không phải chờ hết hạn.
    Đồng thời xóa cookie trên trình duyệt hiện tại."""
    parent.session_version += 1
    write_audit(db, user_id=parent.id, action="auth.logout", ip_address=client_ip(request))
    db.commit()
    clear_session_cookie(response, request)


# ───────────── Xóa tài khoản (quyền được xóa — PRIVACY.md) ─────────────
@router.post("/account/delete", response_model=AccountDeleted)
async def delete_account(body: AccountDelete, request: Request, response: Response,
                         parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    """Xóa VĨNH VIỄN tài khoản phụ huynh và mọi dữ liệu kéo theo: hồ sơ con, thiết bị, policy, sự kiện, lệnh,
    yêu cầu, nhiệm vụ (khóa ngoại ON DELETE CASCADE) và nhật ký kiểm toán của gia đình.

    Phòng thủ: phải đang đăng nhập + nhập lại mật khẩu (+ TOTP nếu đã bật) + gõ đúng câu xác nhận; sai mật khẩu
    tính vào ngưỡng khóa 5 lần. Agent trên máy trẻ bị ngắt WebSocket (4403) và token chết ngay -> tự bỏ ghép đôi,
    xóa bí mật cục bộ. Chỉ để lại 1 dòng audit hệ thống KHÔNG chứa dữ liệu cá nhân (số lượng đã xóa)."""
    ip = client_ip(request)
    if not check_parent_password(db, parent, body.password, ip=ip, reset_on_success=not parent.totp_enabled):
        raise _BAD_CREDENTIALS
    if parent.totp_enabled:
        if _verify_totp(parent, body.otp) is None:
            record_login_failure(db, parent, ip=ip, failed_action="auth.totp_failed")
            raise _BAD_TOTP
    child_ids = list(db.scalars(select(Child.id).where(Child.parent_id == parent.id)))
    device_ids = list(db.scalars(select(Device.id).where(Device.child_id.in_(child_ids)))) if child_ids else []
    n_events = len(db.scalars(select(Event.id).where(Event.child_id.in_(child_ids))).all()) if child_ids else 0
    db.query(AuditLog).filter(AuditLog.user_id == parent.id).delete(synchronize_session=False)
    db.delete(parent)                      # ORM cascade: children -> devices; DB cascade: events, commands, ...
    write_audit(db, user_id=None, actor_type="system", action="parent.account_delete", ip_address=None,
                new_value={"children": len(child_ids), "devices": len(device_ids), "events": n_events})
    db.commit()
    for device_id in device_ids:
        await manager.kick(device_id, 4403, "account_deleted")
    clear_session_cookie(response, request)
    return AccountDeleted(children=len(child_ids), devices=len(device_ids), events=n_events)


# ───────────── TOTP hai yếu tố (F5 — điểm cộng) ─────────────
@router.post("/totp/setup", response_model=TotpSetupOut)
def totp_setup(request: Request, parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    """Bước 1: tạo bí mật mới (chưa bật). Phụ huynh nhập vào ứng dụng xác thực rồi gọi /totp/enable với mã 6 số."""
    if parent.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Xác thực 2 bước đã bật; tắt trước khi tạo khóa mới")
    secret = totp.generate_secret()
    parent.totp_secret_enc = encrypt_field(secret, f"totp:{parent.id}")
    parent.totp_last_step = None
    db.commit()
    return TotpSetupOut(secret=secret, otpauth_uri=totp.provisioning_uri(parent.email, secret))


@router.post("/totp/enable", response_model=ParentOut)
def totp_enable(body: TotpCode, request: Request, parent: Parent = Depends(get_current_parent),
                db: Session = Depends(get_db)):
    """Bước 2: xác nhận mã đầu tiên -> bật 2 bước. Ghi AuditLog."""
    if parent.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Xác thực 2 bước đã bật")
    step = _verify_totp(parent, body.code)
    if step is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Mã không đúng. Kiểm tra giờ trên điện thoại rồi thử lại")
    parent.totp_enabled, parent.totp_last_step = True, step
    write_audit(db, user_id=parent.id, action="auth.totp_enable", ip_address=client_ip(request))
    db.commit()
    return parent


@router.post("/totp/disable", response_model=ParentOut)
def totp_disable(body: TotpDisable, request: Request, parent: Parent = Depends(get_current_parent),
                 db: Session = Depends(get_db)):
    """Tắt 2 bước: cần CẢ mật khẩu và mã hiện tại (phiên bị đánh cắp không đủ để hạ bảo mật)."""
    ip = client_ip(request)
    if not parent.totp_enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Xác thực 2 bước chưa bật")
    if not check_parent_password(db, parent, body.password, ip=ip, reset_on_success=False):
        raise _BAD_CREDENTIALS
    step = _verify_totp(parent, body.code)
    if step is None:
        record_login_failure(db, parent, ip=ip, failed_action="auth.totp_failed")
        raise _BAD_TOTP
    parent.totp_enabled, parent.totp_secret_enc, parent.totp_last_step = False, None, None
    parent.failed_login_count = 0
    write_audit(db, user_id=parent.id, action="auth.totp_disable", ip_address=ip)
    db.commit()
    return parent


@router.post("/child-view-token", response_model=TokenResponse)
def child_view_token(device: Device = Depends(get_current_device)):
    """Agent (service SYSTEM) xin token CHỈ ĐỌC rồi chuyển cho Tray UI qua named pipe/localhost.
    Tray UI chạy quyền user nên chỉ được giữ token hạn chế này, không giữ token đầy đủ của Agent."""
    token, ttl = create_child_view_token(device.id)
    return TokenResponse(access_token=token, expires_in=ttl)


@router.post("/enroll", response_model=EnrollResponse, dependencies=[Depends(rate_limit("enroll", settings.rate_limit_enroll))])
def enroll(body: EnrollRequest, request: Request, db: Session = Depends(get_db)):
    """Agent ghép đôi bằng mã 8 ký tự do phụ huynh tạo (hạn 10 phút, dùng một lần).
    Đây cũng là thời điểm ghi nhận sự đồng ý của cha mẹ (Nghị định 13/2023) -> có ghi AuditLog."""
    result = enroll_device(db, body.enrollment_code.upper(), body.device_fingerprint)
    if result is None:
        raise _BAD_ENROLL
    device, device_secret, refresh_token = result
    write_audit(db, user_id=device.child.parent_id, actor_type="device", action="device.enroll",
                new_value={"device_id": device.id, "child_id": device.child_id},
                ip_address=client_ip(request))
    db.commit()
    access, ttl = create_device_access_token(device.id)
    return EnrollResponse(device_id=device.id, access_token=access, refresh_token=refresh_token,
                          device_secret=device_secret, expires_in=ttl)


@router.post("/refresh", response_model=RefreshResponse, dependencies=[Depends(rate_limit("refresh", 30))])
def refresh(body: RefreshRequest, db: Session = Depends(get_db)):
    """Đổi refresh token lấy cặp token mới (xoay vòng). Chỉ refresh token HIỆN HÀNH (khớp hash lưu
    trong DB) mới được chấp nhận; thiết bị bị thu hồi thì hash đã bị xóa nên không thể refresh.

    Lưu ý thiết kế: nếu refresh token cũ bị dùng lại ta chỉ từ chối (401) chứ không thu hồi cả thiết
    bị — tránh việc agent sập giữa lúc nhận token mới khiến máy trẻ bị 'brick' phải ghép đôi lại."""
    try:
        claims = decode_token(body.refresh_token, expected_type="refresh")
        device = db.get(Device, int(claims["sub"]))
    except (TokenError, ValueError):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token không hợp lệ")
    if claims.get("role") != "device":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token không hợp lệ")
    if device is None or not device.is_active or not device.refresh_token_hash:
        # Thu hồi THẬT (phụ huynh gỡ máy, gỡ hợp pháp, xóa tài khoản): báo rõ để Agent ngừng giám sát.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, DEVICE_REVOKED_DETAIL)
    if not constant_time_equal(device.refresh_token_hash, hash_token(body.refresh_token)):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token không hợp lệ")
    new_refresh = create_device_refresh_token(device.id)
    device.refresh_token_hash = hash_token(new_refresh)
    db.commit()
    access, ttl = create_device_access_token(device.id)
    return RefreshResponse(access_token=access, refresh_token=new_refresh, expires_in=ttl)
