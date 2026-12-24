"""Bộ đếm thời gian sử dụng thực (F1) — thuần logic, không gọi hệ điều hành nên kiểm thử được hoàn toàn.

Mỗi giây Agent gọi `ScreenTime.tick(...)` với:
  counted   số giây được tính (từ ActivityMeter: 0 khi máy khóa/không có người; ÂM khi vừa phát hiện
            không thao tác quá 5 phút -> trừ ngược phần đã lỡ tính)
  dt        số giây thực trôi qua (monotonic) — dùng cho đồng hồ ân hạn
  local     giờ địa phương theo đồng hồ TIN CẬY (clock.py), không phải giờ Windows

Máy trạng thái:
        còn thời gian                 hết thời gian                ân hạn hết
  OK ───────────────────► OK ─────────────────────► GRACE (60 s) ──────────────► LOCKED
   ▲  (cảnh báo 10/5/1')                                │                          │
   └────────────── được thêm giờ / sang ngày mới / sang khung giờ được phép ───────┘
  LOCK_NOW của phụ huynh -> LOCKED ngay (không ân hạn), chỉ UNLOCK mới gỡ.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from datetime import datetime

from .policy import Policy

OK, GRACE, LOCKED = "ok", "grace", "locked"
INF = float("inf")


class EyeBreakReminder:
    """F3 CÓ THÌ TỐT — quy tắc 20-20-20 cho học sinh tiểu học: cứ 20 phút nhìn màn hình thì nhìn một vật cách
    khoảng 6 m (20 feet) trong 20 giây. Chỉ đếm thời gian HOẠT ĐỘNG thật (đã trừ khóa máy / không thao tác);
    trẻ rời máy ≥ 20 giây được coi là đã nghỉ mắt nên bộ đếm về 0."""
    REST_SEC = 20.0

    def __init__(self) -> None:
        self.run = 0.0      # giây dùng liên tục kể từ lần nghỉ gần nhất
        self.rest = 0.0     # giây không hoạt động liên tục

    def tick(self, counted: float, step: float, every_sec: int) -> bool:
        """True nếu đến lúc nhắc nghỉ mắt."""
        if every_sec <= 0:
            self.run = self.rest = 0.0
            return False
        if counted > 0:
            self.run += counted
            self.rest = 0.0
        else:
            self.rest += step
            if self.rest >= self.REST_SEC:
                self.run = 0.0
        if self.run >= every_sec:
            self.run = 0.0
            return True
        return False


class ActivityMeter:
    """Quyết định giây nào được tính là "đang dùng máy".

    - Phiên bị khóa / không ai đăng nhập: không tính.
    - Không thao tác quá `idle_timeout` (mặc định 5 phút): toàn bộ quãng rảnh đó KHÔNG tính.
      Vì chỉ biết là "rảnh quá 5 phút" khi đã qua 5 phút, nên lúc vượt ngưỡng ta trả về số ÂM để trừ
      ngược phần đã lỡ cộng. Nhờ vậy sai số không phụ thuộc ngưỡng (đề yêu cầu ≤ ±30 s/giờ).
    - Không có số liệu thao tác (probe chưa chạy): tính như đang dùng — thận trọng, để giết probe
      không giúp trẻ "ăn gian" giờ.
    """

    def __init__(self) -> None:
        self._idle_counted = 0.0    # số giây đã tính kể từ lần thao tác cuối
        self._away = False

    def count(self, dt: float, active: bool, idle_sec: float | None, idle_timeout: float) -> float:
        if not active:
            self._idle_counted, self._away = 0.0, False
            return 0.0
        if idle_sec is None:
            return dt
        if idle_sec >= idle_timeout:
            if self._away:
                return 0.0
            self._away = True
            deduct, self._idle_counted = self._idle_counted, 0.0
            return -deduct
        self._away = False
        # Thời gian đã tính kể từ lần chạm phím/chuột gần nhất không thể lớn hơn chính idle_sec
        self._idle_counted = min(self._idle_counted + dt, idle_sec)
        return dt


@dataclass
class Notice:
    kind: str            # warning | grace | locked | unlocked | category_exhausted
    reason: str = ""     # quota | schedule | parent | games...
    seconds: float = 0   # số giây còn lại (warning, grace)


@dataclass
class Decision:
    state: str
    lock_reason: str | None
    remaining_sec: float          # min(quota còn lại, thời gian tới khung giờ cấm); inf nếu được miễn
    quota_sec: int
    used_sec: float
    grace_left: float
    exhausted_categories: frozenset[str]
    notices: list[Notice] = field(default_factory=list)


class ScreenTime:
    def __init__(self, state: dict | None = None):
        s = state or {}
        self.day: str | None = s.get("day")
        self.used: float = float(s.get("used", 0))
        self.extra: float = float(s.get("extra", 0))                 # giây được cộng (ADD_TIME_15M)
        self.override_today: bool = bool(s.get("override_today", False))
        self.category_used: dict[str, float] = dict(s.get("category_used", {}))
        self.manual_lock: bool = bool(s.get("manual_lock", False))   # LOCK_NOW còn hiệu lực qua khởi động lại
        self.warned: set[int] = set(s.get("warned", []))
        self.cat_notified: set[str] = set(s.get("cat_notified", []))
        self.state: str = s.get("state", OK)
        self.lock_reason: str | None = s.get("lock_reason")
        self.grace_left: float = float(s.get("grace_left", 0))
        # Ân hạn chỉ dành cho trường hợp HẾT GIỜ KHI ĐANG DÙNG (để lưu bài). Bật máy/đăng nhập khi đã hết
        # giờ hoặc ngoài khung giờ thì khóa ngay (tiêu chí F1: "ngoài khung giờ, máy bị khóa trong 5 giây").
        self._had_time = False

    def to_state(self) -> dict:
        return {"day": self.day, "used": round(self.used, 1), "extra": self.extra,
                "override_today": self.override_today, "category_used": self.category_used,
                "manual_lock": self.manual_lock, "warned": sorted(self.warned),
                "cat_notified": sorted(self.cat_notified), "state": self.state,
                "lock_reason": self.lock_reason, "grace_left": self.grace_left}

    # ───────── lệnh của phụ huynh ─────────
    def add_time(self, seconds: int) -> None:
        self.extra += seconds

    def lock_now(self) -> None:
        self.manual_lock = True

    def unlock(self, policy: Policy, local: datetime) -> None:
        """UNLOCK gỡ khóa của phụ huynh. Nếu máy CÒN đang bị khóa vì hết quota/ngoài lịch thì phụ huynh
        chủ động mở cho cả phần còn lại của ngày (ý định rõ ràng của người bấm nút)."""
        self.manual_lock = False
        if self.state in (GRACE, LOCKED) and self.lock_reason in ("quota", "schedule"):
            self.override_today = True
        elif self._remaining(policy, local)[0] <= 0:
            self.override_today = True

    def reset_usage(self) -> None:
        """WIPE_LOCAL_DATA: xóa số liệu cục bộ. Giữ khóa của phụ huynh."""
        self.used, self.category_used = 0.0, {}

    # ───────── tính toán ─────────
    def _roll_day(self, local: datetime) -> None:
        today = local.date().isoformat()
        if self.day != today:
            self.day = today
            self.used, self.extra, self.override_today = 0.0, 0.0, False
            self.category_used, self.warned, self.cat_notified = {}, set(), set()

    def _remaining(self, policy: Policy, local: datetime) -> tuple[float, str]:
        if self.override_today:
            return INF, "quota"
        quota_left = policy.quota_seconds(local) + self.extra - self.used
        sched_left = policy.seconds_until_schedule_block(local)
        return (sched_left, "schedule") if sched_left < quota_left else (quota_left, "quota")

    def tick(self, counted: float, dt: float, local: datetime, policy: Policy,
             fg_category: str | None = None) -> Decision:
        self._roll_day(local)
        notices: list[Notice] = []

        self.used = max(0.0, self.used + counted)
        if fg_category and counted:
            self.category_used[fg_category] = max(0.0, self.category_used.get(fg_category, 0.0) + counted)

        # Ngân sách theo nhóm ứng dụng (NÊN CÓ): bộ đếm độc lập với quota tổng
        exhausted = frozenset(c for c, budget in policy.category_budgets_sec.items()
                              if self.category_used.get(c, 0.0) >= budget)
        for c in sorted(exhausted - self.cat_notified):
            self.cat_notified.add(c)
            notices.append(Notice("category_exhausted", c))

        remaining, reason = self._remaining(policy, local)

        if self.manual_lock:
            if self.state != LOCKED or self.lock_reason != "parent":
                notices.append(Notice("locked", "parent"))
            self.state, self.lock_reason, self.grace_left = LOCKED, "parent", 0.0
        elif remaining > 0:
            if self.state in (GRACE, LOCKED):
                notices.append(Notice("unlocked", self.lock_reason or ""))
            self.state, self.lock_reason, self.grace_left = OK, None, 0.0
            self._had_time = True
            # Được thêm giờ -> các mốc cảnh báo phía trên thời gian còn lại được "nạp lại"
            self.warned = {w for w in self.warned if remaining <= w * 60}
            crossed = {w for w in policy.warn_before_minutes if remaining <= w * 60} - self.warned
            if crossed:
                self.warned |= crossed
                notices.append(Notice("warning", reason, remaining))
        else:
            if self.state == OK:
                self.lock_reason = reason
                if self._had_time and policy.grace_seconds > 0:
                    self.state, self.grace_left = GRACE, float(policy.grace_seconds)
                    notices.append(Notice("grace", reason, self.grace_left))
                else:
                    self.state, self.grace_left = LOCKED, 0.0
                    notices.append(Notice("locked", reason))
            elif self.state == GRACE:
                self.grace_left = max(0.0, self.grace_left - dt)
            if self.state == GRACE and self.grace_left <= 0:
                self.state = LOCKED
                notices.append(Notice("locked", self.lock_reason or reason))
            if self.state == LOCKED and self.lock_reason == "parent":   # vừa UNLOCK nhưng hết giờ
                self.lock_reason = reason
            self._had_time = False

        return Decision(state=self.state, lock_reason=self.lock_reason,
                        remaining_sec=max(0.0, remaining), quota_sec=policy.quota_seconds(local),
                        used_sec=self.used, grace_left=self.grace_left,
                        exhausted_categories=exhausted, notices=notices)


def minutes_text(seconds: float) -> int:
    """Số phút hiển thị cho trẻ (làm tròn lên: còn 61 giây là "còn 2 phút")."""
    return 0 if seconds <= 0 else math.ceil(seconds / 60)
