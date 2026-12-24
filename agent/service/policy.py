"""Policy: kiểm chữ ký HMAC (F4) và đọc luật theo đúng cấu trúc `PolicyConfig` của server (DOCUMENT §3).

Server ký: HMAC-SHA256(device_secret, canonical_json({"config", "device_id", "version"})).
Agent dựng lại đúng chuỗi đó và so sánh hằng thời gian. Sai chữ ký -> bỏ policy mới, giữ policy cũ.
"""
from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from datetime import datetime, timedelta

SLOT_MIN = 30          # lịch tuần độ phân giải 30 phút -> 48 khung/ngày
SLOTS_PER_DAY = 48


def canonical_json(obj) -> bytes:
    """PHẢI giống hệt server/core/security.py::canonical_json."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign(device_secret: str, device_id: int, version: int, config: dict) -> str:
    msg = canonical_json({"config": config, "device_id": device_id, "version": version})
    return hmac.new(device_secret.encode(), msg, hashlib.sha256).hexdigest()


def verify(policy_out: dict, device_secret: str, expected_device_id: int) -> bool:
    """Kiểm một phản hồi GET /policy/{device_id}. Kiểm cả device_id để không nhận nhầm policy
    của máy khác (dù chữ ký đúng với khóa của máy kia thì cũng không đúng với khóa của máy này)."""
    try:
        if int(policy_out["device_id"]) != int(expected_device_id):
            return False
        expected = sign(device_secret, int(policy_out["device_id"]), int(policy_out["version"]), policy_out["config"])
        return hmac.compare_digest(expected, str(policy_out["hmac_signature"]))
    except (KeyError, TypeError, ValueError):
        return False


def _default_schedule() -> list[list[int]]:
    day = [1 if 14 <= i < 42 else 0 for i in range(SLOTS_PER_DAY)]   # 07:00–21:00, giống server
    return [day[:] for _ in range(7)]


DEFAULT_CONFIG: dict = {
    "daily_quota": {"weekday_minutes": 90, "weekend_minutes": 120},
    "weekly_schedule": _default_schedule(),
    "apps": {"mode": "blacklist", "blacklist": [], "whitelist": []},
    "domains": {"blacklist": [], "whitelist": [], "blocked_categories": ["age_inappropriate"],
                "enforce_safesearch": True},
    "category_budgets_minutes": {},
    "warn_before_minutes": [10, 5, 1],
    "grace_seconds": 60,
    "idle_timeout_minutes": 5,
    "eye_break_minutes": 20,
    "offline": {"max_days": 7, "on_expire": "fail_closed"},
}


@dataclass(frozen=True)
class Policy:
    """Ảnh chụp BẤT BIẾN của policy đang áp dụng. Luồng DNS và luồng chính cùng đọc; khi có bản mới,
    Agent thay cả đối tượng (gán tham chiếu là nguyên tử) nên không cần khóa."""
    version: int
    policy_id: int | None
    config: dict

    @classmethod
    def from_server(cls, policy_out: dict) -> "Policy":
        cfg = {**DEFAULT_CONFIG, **policy_out["config"]}
        return cls(version=int(policy_out["version"]), policy_id=policy_out.get("policy_id"), config=cfg)

    @classmethod
    def default(cls) -> "Policy":
        return cls(version=0, policy_id=None, config=DEFAULT_CONFIG)

    # ───────── thời gian ─────────
    def quota_seconds(self, local: datetime) -> int:
        q = self.config["daily_quota"]
        minutes = q["weekend_minutes"] if local.weekday() >= 5 else q["weekday_minutes"]
        return int(minutes) * 60

    def schedule_allows(self, local: datetime) -> bool:
        slot = (local.hour * 60 + local.minute) // SLOT_MIN
        return bool(self.config["weekly_schedule"][local.weekday()][slot])   # hàng 0 = Thứ Hai

    def seconds_until_schedule_block(self, local: datetime, horizon_days: int = 7) -> float:
        """Số giây tới khi bước sang khung giờ KHÔNG được phép (0 nếu hiện tại đã bị cấm).
        Dùng để cảnh báo 10/5/1 phút trước cả khi hết giờ theo lịch, không chỉ khi hết quota."""
        if not self.schedule_allows(local):
            return 0.0
        start = local.replace(second=0, microsecond=0)
        start = start - timedelta(minutes=start.minute % SLOT_MIN)
        t = start + timedelta(minutes=SLOT_MIN)
        for _ in range(horizon_days * SLOTS_PER_DAY):
            if not self.schedule_allows(t):
                return (t - local).total_seconds()
            t += timedelta(minutes=SLOT_MIN)
        return float("inf")

    # ───────── tham số khác ─────────
    @property
    def warn_before_minutes(self) -> list[int]:
        return sorted({int(x) for x in self.config.get("warn_before_minutes", [10, 5, 1])}, reverse=True)

    @property
    def grace_seconds(self) -> int:
        return int(self.config.get("grace_seconds", 60))

    @property
    def idle_timeout_sec(self) -> int:
        return int(self.config.get("idle_timeout_minutes", 5)) * 60

    @property
    def eye_break_sec(self) -> int:
        """Quy tắc 20-20-20 (F3): 0 = tắt nhắc nghỉ mắt."""
        return int(self.config.get("eye_break_minutes", 20)) * 60

    @property
    def category_budgets_sec(self) -> dict[str, int]:
        return {k: int(v) * 60 for k, v in self.config.get("category_budgets_minutes", {}).items()}

    @property
    def domains(self) -> dict:
        return self.config["domains"]

    @property
    def apps(self) -> dict:
        return self.config["apps"]

    @property
    def offline_max_sec(self) -> int:
        return int(self.config["offline"]["max_days"]) * 86400

    @property
    def offline_on_expire(self) -> str:
        return self.config["offline"]["on_expire"]


def offline_mode(policy: Policy, last_sync_epoch: float | None, now_epoch: float) -> str | None:
    """None khi bình thường; 'fail_closed' / 'fail_open' khi mất kết nối quá `offline.max_days`.

    Thiết kế nhóm đề xuất (WORKLOAD "Quyết định cần chốt"): fail_closed = web chỉ còn whitelist +
    nhóm giáo dục + NT6 (vẫn làm được bài), luật thời gian giữ nguyên theo bản đệm.
    fail_open = ngừng lọc web theo nhóm, chỉ giữ blacklist tường minh. Lựa chọn do phụ huynh đặt trong policy."""
    if last_sync_epoch is None:
        return None
    if now_epoch - last_sync_epoch > policy.offline_max_sec:
        return policy.offline_on_expire
    return None
