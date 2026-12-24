"""Hằng số và thông điệp tiếng Việt dùng chung cho các phần của Agent (agent.py + agent_*.py)."""
from __future__ import annotations

from .domains import DomainDecision


GAP_SEC = 5.0                 # một nhịp dài hơn 5 s = máy ngủ/treo -> không tính giờ quãng đó
PROBE_STALE_SEC = 10.0
LOCK_RETRY_SEC = 5.0          # tiêu chí F1: ngoài khung giờ máy bị khóa trong 5 giây
TRAY_GRACE_SEC = 20.0
TRAY_MAX_ATTEMPTS = 3
TRAY_RETRY_SEC = 30.0
TRAY_ALIVE_SEC = 60.0         # Tray long-poll /v1/notifications (≤ 30 s/lần) -> im lặng quá 60 s = không còn chạy
PROBE_ALIVE_SEC = 10.0        # probe POST /v1/probe mỗi 2 s
PAUSE_SEC = 2 * 3600          # F4: "tạm nghỉ của phụ huynh" — tạm dừng toàn bộ kiểm soát 2 giờ
PAUSED = "paused"

CATEGORY_VI = {"education": "Học tập", "entertainment": "Giải trí", "social_network": "Mạng xã hội",
               "games": "Trò chơi", "age_inappropriate": "Không phù hợp lứa tuổi", "uncategorized": "Chưa phân loại"}
SET_BY = "Bố/mẹ (tài khoản phụ huynh)"


def _domain_message(dec: DomainDecision) -> str:
    cat = CATEGORY_VI.get(dec.category, dec.category)
    return {
        "blacklist": "Bố mẹ đã chặn trang này.",
        "category": f"Trang thuộc nhóm “{cat}”, chưa phù hợp với lứa tuổi của em.",
        "budget": f"Em đã dùng hết thời gian dành cho nhóm “{cat}” hôm nay.",
        "offline": "Máy chưa kết nối được với bố mẹ nhiều ngày nên tạm thời chỉ mở các trang học tập.",
    }.get(dec.reason, "Trang này đang bị chặn theo luật của bố mẹ.")


def _app_message(reason: str, rule: str) -> str:
    return {
        "blacklist": f"Bố mẹ đã chặn ứng dụng “{rule}”.",
        "whitelist": "Ứng dụng này chưa có trong danh sách bố mẹ cho phép.",
        "budget": f"Em đã dùng hết thời gian dành cho nhóm “{CATEGORY_VI.get(rule, rule)}” hôm nay.",
    }.get(reason, "Ứng dụng này đang bị chặn theo luật của bố mẹ.")


LOCK_MESSAGES = {
    "quota": "Hôm nay em đã dùng hết thời gian dùng máy. Hẹn em ngày mai nhé!",
    "schedule": "Bây giờ là ngoài giờ được dùng máy theo lịch bố mẹ đặt.",
    "parent": "Bố/mẹ vừa khóa máy.",
}
