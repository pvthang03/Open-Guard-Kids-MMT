"""Pydantic schemas — lớp validate đầu vào/đầu ra của mọi API."""
import re
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (BaseModel, ConfigDict, EmailStr, Field, PlainSerializer,
                      field_validator, model_validator)

from core.clock import iso_z, to_naive_utc
from core.constants import Category, CommandType, EventType, RequestType
from core.security import validate_password_strength

# Datetime xuất ra JSON luôn có hậu tố 'Z' (UTC) để agent/dashboard không hiểu nhầm múi giờ
UtcDatetime = Annotated[datetime, PlainSerializer(iso_z, return_type=str, when_used="json")]

DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def validate_subject(v: str) -> str:
    """NT2 — tối thiểu dữ liệu: chỉ nhận tên app / tên miền, từ chối URL đầy đủ, đường dẫn, query."""
    v = v.strip()
    if not v or re.search(r"[/\\?#@\s]|://", v):
        raise ValueError("subject chỉ được là tên ứng dụng hoặc tên miền, không phải URL/đường dẫn")
    return v


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# ───────────── Auth ─────────────
class ParentRegister(BaseModel):
    email: EmailStr
    password: str = Field(max_length=128)

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()

    @field_validator("password")
    @classmethod
    def _strong(cls, v: str) -> str:
        return validate_password_strength(v)


class ParentLogin(BaseModel):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)   # chặn mật khẩu khổng lồ làm tốn CPU Argon2
    otp: str | None = Field(None, max_length=6, description="Mã TOTP 6 số, bắt buộc nếu tài khoản đã bật 2 bước")

    @field_validator("email")
    @classmethod
    def _lower(cls, v: str) -> str:
        return v.lower()


class ParentOut(ORMModel):
    id: int
    email: EmailStr
    totp_enabled: bool = False


class TotpSetupOut(BaseModel):
    secret: str = Field(description="Khóa Base32 để nhập thủ công vào ứng dụng xác thực")
    otpauth_uri: str


class TotpCode(BaseModel):
    code: str = Field(pattern=r"^\d{6}$")


class AccountDelete(BaseModel):
    """Xóa tài khoản phụ huynh: nhập lại mật khẩu (+ mã TOTP nếu đã bật) và gõ xác nhận."""
    password: str = Field(min_length=1, max_length=128)
    otp: str | None = Field(None, max_length=6)
    confirm: Literal["XOA TAI KHOAN"]


class AccountDeleted(BaseModel):
    children: int
    devices: int
    events: int


class TotpDisable(BaseModel):
    password: str = Field(min_length=1, max_length=128)
    code: str = Field(pattern=r"^\d{6}$")


class SessionOut(BaseModel):
    """Phiên dashboard (cookie HttpOnly): body KHÔNG chứa JWT, chỉ chứa mã chống CSRF."""
    parent: ParentOut
    csrf_token: str
    expires_in: int | None = Field(default=None, description="Số giây phiên còn hiệu lực (chỉ trả lúc đăng nhập)")


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int = Field(description="Số giây token còn hiệu lực")


class EnrollRequest(BaseModel):
    enrollment_code: str = Field(min_length=8, max_length=8, pattern=r"^[A-Za-z0-9]{8}$")
    device_fingerprint: str = Field(min_length=16, max_length=128)


class EnrollResponse(BaseModel):
    device_id: int
    access_token: str
    refresh_token: str
    device_secret: str = Field(description="Khóa HMAC để agent xác thực policy. CHỈ trả về MỘT lần — "
                                           "agent phải lưu bằng DPAPI.")
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


class RefreshRequest(BaseModel):
    refresh_token: str = Field(min_length=20, max_length=2048)


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in: int


# ───────────── Heartbeat & Command ─────────────
class CommandOut(ORMModel):
    id: int
    type: CommandType
    created_at: UtcDatetime
    expires_at: UtcDatetime


class HeartbeatRequest(BaseModel):
    device_id: int
    current_quota_used: int = Field(ge=0, le=86400 * 2, description="Số GIÂY đã dùng trong ngày")
    current_policy_version: int = Field(ge=0)


class HeartbeatResponse(BaseModel):
    latest_policy_version: int
    policy_outdated: bool = Field(description="True nếu agent cần gọi GET /policy/{device_id}")
    pending_commands: list[CommandOut]
    server_time: UtcDatetime = Field(description="Dùng để đối chiếu lệch đồng hồ (M6)")


class CommandAck(BaseModel):
    command_ids: list[int] = Field(min_length=1, max_length=100)


# ───────────── Nhiệm vụ thưởng giờ (F1 CÓ THÌ TỐT) ─────────────
class TaskCreate(BaseModel):
    child_id: int
    title: str = Field(min_length=1, max_length=120)
    reward_minutes: Literal[15, 30, 45, 60] = 15

    @field_validator("title")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Tên nhiệm vụ không được để trống")
        return v


class TaskOut(ORMModel):
    id: int
    child_id: int
    title: str
    reward_minutes: int
    status: Literal["open", "claimed", "rewarded", "cancelled"]
    created_at: UtcDatetime
    claimed_at: UtcDatetime | None = None
    rewarded_at: UtcDatetime | None = None


class TaskRewardResult(TaskOut):
    command_ids: list[int] = Field(default_factory=list, description="Các lệnh ADD_TIME_15M đã tạo")


class CommandCreate(BaseModel):
    type: CommandType


class CommandCreated(CommandOut):
    delivered_realtime: bool = Field(description="True nếu đã đẩy được qua WebSocket ngay")


# ───────────── Policy ─────────────
class DailyQuota(BaseModel):
    weekday_minutes: int = Field(90, ge=0, le=1440)
    weekend_minutes: int = Field(120, ge=0, le=1440)


class AppRule(BaseModel):
    name: str = Field(min_length=1, max_length=260, description="Tên tiến trình, vd game.exe")
    sha256: str | None = Field(None, description="SHA-256 tệp thực thi — chống đổi tên để né")

    @field_validator("sha256")
    @classmethod
    def _sha(cls, v: str | None) -> str | None:
        if v is not None and not SHA256_RE.match(v.lower()):
            raise ValueError("sha256 phải là 64 ký tự hex")
        return v.lower() if v else v


class AppRules(BaseModel):
    mode: Literal["blacklist", "whitelist"] = "blacklist"
    blacklist: list[AppRule] = Field(default_factory=list, max_length=500)
    whitelist: list[AppRule] = Field(default_factory=list, max_length=500)


class DomainRules(BaseModel):
    blacklist: list[str] = Field(default_factory=list, max_length=2000)
    whitelist: list[str] = Field(default_factory=list, max_length=2000)
    blocked_categories: list[Category] = Field(default_factory=lambda: ["age_inappropriate"])
    enforce_safesearch: bool = True

    @field_validator("blacklist", "whitelist")
    @classmethod
    def _domains(cls, v: list[str]) -> list[str]:
        out = []
        for d in v:
            d = d.strip().lower().rstrip(".")
            if not DOMAIN_RE.match(d):
                raise ValueError(f"Tên miền không hợp lệ: {d!r} (chỉ nhận tên miền, không nhận URL)")
            out.append(d)
        return sorted(set(out))


class OfflineRules(BaseModel):
    """Hành vi khi mất kết nối server quá lâu — nhóm phải tự quyết định và bảo vệ lựa chọn khi vấn đáp."""
    max_days: int = Field(7, ge=1, le=90)
    on_expire: Literal["fail_closed", "fail_open"] = "fail_closed"


def _default_schedule() -> list[list[int]]:
    """Ma trận 7x48 (hàng 0 = Thứ Hai, cột i = khung 30 phút bắt đầu lúc i*30 phút). 1 = được dùng.
    Mặc định cho phép 07:00–21:00 mọi ngày."""
    day = [1 if 14 <= i < 42 else 0 for i in range(48)]
    return [day[:] for _ in range(7)]


class PolicyConfig(BaseModel):
    daily_quota: DailyQuota = Field(default_factory=DailyQuota)
    weekly_schedule: list[list[int]] = Field(default_factory=_default_schedule)
    apps: AppRules = Field(default_factory=AppRules)
    domains: DomainRules = Field(default_factory=DomainRules)
    category_budgets_minutes: dict[Category, int] = Field(default_factory=dict)
    warn_before_minutes: list[int] = Field(default_factory=lambda: [10, 5, 1])
    grace_seconds: int = Field(60, ge=0, le=600)
    idle_timeout_minutes: int = Field(5, ge=1, le=60)
    # F3 CÓ THÌ TỐT — nhắc nghỉ mắt 20-20-20: sau mỗi N phút dùng liên tục, nhìn xa 6 m trong 20 giây (0 = tắt)
    eye_break_minutes: int = Field(20, ge=0, le=120)
    offline: OfflineRules = Field(default_factory=OfflineRules)

    @field_validator("weekly_schedule")
    @classmethod
    def _schedule_shape(cls, m: list[list[int]]) -> list[list[int]]:
        if len(m) != 7 or any(len(r) != 48 for r in m):
            raise ValueError("weekly_schedule phải là ma trận 7 hàng x 48 cột")
        if any(c not in (0, 1) for r in m for c in r):
            raise ValueError("weekly_schedule chỉ nhận 0 hoặc 1")
        return m

    @field_validator("warn_before_minutes")
    @classmethod
    def _warn(cls, v: list[int]) -> list[int]:
        if any(x < 1 or x > 120 for x in v) or len(v) > 10:
            raise ValueError("warn_before_minutes không hợp lệ")
        return sorted(set(v), reverse=True)

    @field_validator("category_budgets_minutes")
    @classmethod
    def _budgets(cls, v: dict) -> dict:
        if any(x < 0 or x > 1440 for x in v.values()):
            raise ValueError("Ngân sách phải trong 0–1440 phút")
        return v


class PolicyUpdate(BaseModel):
    child_id: int | None = Field(None, description="None = policy mặc định cho mọi con của phụ huynh")
    config: PolicyConfig


class PolicyAdminOut(ORMModel):
    id: int
    child_id: int | None
    version: int
    config_data: dict[str, Any]
    created_at: UtcDatetime


class PolicyOut(BaseModel):
    """Policy gửi cho Agent. Agent dựng lại chuỗi
    canonical_json({"config": config, "device_id": device_id, "version": version})
    rồi tính HMAC-SHA256 bằng device_secret và so với `hmac_signature`."""
    device_id: int
    policy_id: int
    version: int
    config: dict[str, Any]
    hmac_signature: str


# ───────────── Events ─────────────
class EventIn(BaseModel):
    idempotency_key: str = Field(min_length=8, max_length=100, pattern=r"^[A-Za-z0-9._:-]+$")
    type: EventType
    subject: str = Field(min_length=1, max_length=253)
    duration_sec: int = Field(0, ge=0, le=86400)
    timestamp: datetime
    policy_id: int | None = None

    @field_validator("subject")
    @classmethod
    def _no_url(cls, v: str) -> str:
        return validate_subject(v)

    @field_validator("timestamp")
    @classmethod
    def _utc(cls, v: datetime) -> datetime:
        return to_naive_utc(v)


class EventBatch(BaseModel):
    events: list[EventIn] = Field(min_length=1, max_length=500)


class EventBatchResult(BaseModel):
    received: int
    inserted: int
    duplicates: int


class EventOut(ORMModel):
    id: int
    device_id: int
    child_id: int
    policy_id: int | None
    type: str
    subject: str
    duration_sec: int
    timestamp: UtcDatetime


# ───────────── Parent management ─────────────
class ChildCreate(BaseModel):
    name: str = Field(min_length=1, max_length=100)

    @field_validator("name")
    @classmethod
    def _strip(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Tên không được để trống")
        return v


class ChildOut(ORMModel):
    id: int
    name: str
    created_at: UtcDatetime


class EnrollmentCodeRequest(BaseModel):
    child_id: int
    device_name: str | None = Field(None, max_length=100)


class EnrollmentCodeOut(BaseModel):
    device_id: int
    enrollment_code: str
    expires_at: UtcDatetime


class DeviceOut(BaseModel):
    id: int
    child_id: int
    name: str | None
    is_active: bool
    online: bool = Field(description="Đang có kết nối WebSocket")
    last_seen_at: UtcDatetime | None
    quota_used_sec: int
    applied_policy_version: int


class AuditOut(ORMModel):
    id: int
    user_id: int | None
    actor_type: str
    action: str
    old_value: Any | None
    new_value: Any | None
    ip_address: str | None
    timestamp: UtcDatetime


class DeletedCount(BaseModel):
    deleted: int


# ───────────── NT3: Yêu cầu của trẻ ─────────────
class ChildRequestCreate(BaseModel):
    type: RequestType
    subject: str | None = Field(None, max_length=253, description="unblock: tên miền/tên app bị chặn")
    message: str | None = Field(None, max_length=200, description="Lời nhắn ngắn của trẻ (không bắt buộc)")

    @field_validator("subject")
    @classmethod
    def _subject(cls, v: str | None) -> str | None:
        return validate_subject(v).lower() if v is not None else None

    @field_validator("message")
    @classmethod
    def _msg(cls, v: str | None) -> str | None:
        v = v.strip() if v else None
        return v or None

    @model_validator(mode="after")
    def _need_subject(self):
        if self.type == "unblock" and not self.subject:
            raise ValueError("Yêu cầu 'bị chặn nhầm' cần có subject (tên miền hoặc ứng dụng)")
        return self


class ChildRequestOut(ORMModel):
    id: int
    device_id: int
    child_id: int
    type: str
    subject: str | None
    message: str | None
    status: str
    parent_reply: str | None
    created_at: UtcDatetime
    decided_at: UtcDatetime | None


class RequestDecision(BaseModel):
    approve: bool
    reply: str | None = Field(None, max_length=200, description="Lời phản hồi cho trẻ (NT3: mọi yêu cầu có phản hồi)")
    add_to_whitelist: bool = Field(True, description="unblock + approve + subject là tên miền: "
                                                     "tự thêm vào whitelist của con (tạo policy mới)")


class RequestDecisionResult(BaseModel):
    request: ChildRequestOut
    command_id: int | None = Field(None, description="Lệnh ADD_TIME_15M đã tạo (more_time được duyệt)")
    policy_version: int | None = Field(None, description="Phiên bản policy mới (unblock được duyệt)")


# ───────────── F3: Báo cáo ─────────────
class DailyUsage(BaseModel):
    date: str = Field(description="Ngày theo giờ địa phương, YYYY-MM-DD")
    usage_minutes: float
    blocked_count: int


class WeeklyUsage(BaseModel):
    week: str = Field(description="Tuần ISO, vd 2026-W45")
    usage_minutes: float


class RankedItem(BaseModel):
    subject: str
    count: int
    minutes: float = 0


class ReportOut(BaseModel):
    child_id: int
    period_start: str
    period_end: str
    tz_offset_minutes: int
    total_usage_minutes: float
    daily: list[DailyUsage]
    weekly: list[WeeklyUsage]
    top_apps: list[RankedItem]
    top_domains: list[RankedItem]
    top_blocked: list[RankedItem]
    blocked: dict[str, int] = Field(description="Số lần bị chặn theo loại: blocked_app, blocked_domain")
    counts_by_type: dict[str, int]
    requests: list[ChildRequestOut]


# ───────────── F4: Gỡ cài đặt hợp pháp ─────────────
class UninstallRequest(BaseModel):
    parent_password: str = Field(min_length=1, max_length=128)


# ───────────── Admin ─────────────
class AdminOverview(BaseModel):
    parents: int
    children: int
    devices_active: int
    devices_online: int
    events_last_24h: int
    pending_commands: int
    pending_requests: int
    policies_total: int
    policies_integrity_failed: list[int] = Field(description="id các policy có HMAC lưu trữ KHÔNG khớp (DB bị sửa)")
    retention_days: int
