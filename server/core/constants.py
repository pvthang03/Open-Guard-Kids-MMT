"""Hằng số dùng chung giữa schemas / services / routers."""
from typing import Literal, get_args

from core.config import settings

# Lược đồ sự kiện theo đặc tả F3 (đề bài) — không thêm loại nào khác
EventType = Literal[
    "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
    "quota_warning", "locked", "unlock_request", "override_granted",
]
EVENT_TYPES = get_args(EventType)

# Lệnh khẩn qua WebSocket. WIPE_LOCAL_DATA phục vụ nút "Xóa toàn bộ dữ liệu của con tôi".
# PAUSE_2H / RESUME_CONTROL: chế độ "tạm nghỉ của phụ huynh" (F4 CÓ THÌ TỐT) — tạm dừng toàn bộ kiểm soát 2 giờ,
# ghi AuditLog phía server + sự kiện override_granted phía agent, trẻ được báo trên Tray (NT1).
CommandType = Literal["LOCK_NOW", "UNLOCK", "ADD_TIME_15M", "WIPE_LOCAL_DATA", "PAUSE_2H", "RESUME_CONTROL"]
COMMAND_TYPES = get_args(CommandType)

# 6 nhóm phân loại theo F2
Category = Literal[
    "education", "entertainment", "social_network", "games",
    "age_inappropriate", "uncategorized",
]

# NT3 — loại yêu cầu trẻ gửi phụ huynh: "Xin thêm giờ" / "Em nghĩ trang này bị chặn nhầm"
RequestType = Literal["more_time", "unblock"]

# Vai trò (F5). `child-view` là token chỉ đọc cho Tray UI / màn hình của trẻ.
ROLE_PARENT, ROLE_ADMIN, ROLE_DEVICE, ROLE_CHILD_VIEW = "parent", "admin", "device", "child-view"
PARENT_ROLES = (ROLE_PARENT, ROLE_ADMIN)

# POST /auth/refresh trả `detail` này (401) CHỈ khi thiết bị thật sự đã bị thu hồi / gỡ / xóa cùng tài khoản.
# Agent chỉ xóa ghép đôi khi thấy đúng giá trị này; mọi 401 khác (token cũ, lệch giờ...) là lỗi tạm thời.
DEVICE_REVOKED_DETAIL = "device_revoked"

# NT6 — danh sách miễn chặn vĩnh viễn. Server từ chối policy chặn các miền này
# và luôn tự chèn chúng vào whitelist (kể cả mọi tên miền con, vd csdl.moet.gov.vn).
# Bổ sung cổng thông tin trường của từng gia đình qua biến môi trường OGK_EXTRA_ALWAYS_ALLOW.
_BASE_ALWAYS_ALLOW: tuple[str, ...] = (
    "tongdai111.vn",   # Tổng đài quốc gia bảo vệ trẻ em 111
    "moet.gov.vn",     # Bộ Giáo dục và Đào tạo (cổng thông tin, CSDL ngành)
    "hcm.edu.vn",      # Sở GD&ĐT TP.HCM — hệ thống cổng thông tin các trường tại TP.HCM
    "vnedu.vn",        # Sổ liên lạc điện tử / cổng trường học phổ biến
)
ALWAYS_ALLOW_DOMAINS: tuple[str, ...] = tuple(dict.fromkeys(_BASE_ALWAYS_ALLOW + settings.extra_always_allow))
