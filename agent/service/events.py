"""Tạo sự kiện đúng lược đồ F3 và đưa vào hàng đợi cục bộ.

Lược đồ (server tự điền device_id, child_id từ token):
  {idempotency_key, type, subject, duration_sec, timestamp, policy_id}
  type ∈ {app_start, app_stop, domain_query, blocked_app, blocked_domain, quota_warning, locked,
          unlock_request, override_granted}
  subject = tên ứng dụng (chrome.exe) hoặc tên miền cấp hai (youtube.com) — KHÔNG URL, KHÔNG tiêu đề cửa sổ.

Tối thiểu dữ liệu (NT2): truy vấn DNS chỉ ghi tên miền cấp hai, bỏ tên miền hạ tầng (CDN, cập nhật
Windows...), và gộp: mỗi tên miền tối đa 1 sự kiện / 10 phút. Chưa ghép đôi (chưa có sự đồng ý của
cha mẹ) thì KHÔNG ghi gì cả.
"""
from __future__ import annotations

import re
import threading
import time
from collections.abc import Callable

from .clock import TrustedClock
from .store import LocalStore

EVENT_TYPES = frozenset({"app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
                         "quota_warning", "locked", "unlock_request", "override_granted"})
DOMAIN_QUERY_WINDOW = 600      # giây
_BAD_SUBJECT = re.compile(r"[/\\?#@\s]")


def clean_subject(subject: str) -> str:
    """Bảo đảm subject qua được validate của server (không '/', '\\', '?', '#', '@', khoảng trắng)."""
    s = _BAD_SUBJECT.sub("_", subject.strip())[:253]
    return s or "unknown"


class EventRecorder:
    def __init__(self, store: LocalStore, clock: TrustedClock,
                 device_id: Callable[[], int | None], policy_id: Callable[[], int | None]):
        self.store, self.clock = store, clock
        self._device_id, self._policy_id = device_id, policy_id
        self._last: dict[str, float] = {}         # khóa gộp -> thời điểm monotonic ghi gần nhất
        self._lock = threading.Lock()

    def record(self, etype: str, subject: str, duration_sec: float = 0) -> dict | None:
        if etype not in EVENT_TYPES:
            raise ValueError(f"Loại sự kiện ngoài lược đồ F3: {etype}")
        device_id = self._device_id()
        if device_id is None:
            return None
        event = {
            # "{device_id}-{số thứ tự}" (DOCUMENT §5.4); đệm 8 chữ số để luôn đủ độ dài tối thiểu 8 ký tự
            "idempotency_key": f"{device_id}-{self.store.next_seq():08d}",
            "type": etype,
            "subject": clean_subject(subject),
            "duration_sec": max(0, min(86400, int(round(duration_sec)))),
            "timestamp": self.clock.iso_now(),        # đồng hồ TIN CẬY, không phải giờ Windows
            "policy_id": self._policy_id(),
        }
        self.store.enqueue(event)
        return event

    def throttled(self, key: str, window: float) -> bool:
        """True nếu `key` đã được ghi trong `window` giây gần đây (thì bỏ qua lần này)."""
        now = time.monotonic()
        with self._lock:
            last = self._last.get(key)
            if last is not None and now - last < window:
                return True
            self._last[key] = now
            if len(self._last) > 5000:              # chặn bảng phình vô hạn
                cutoff = now - 3600
                self._last = {k: v for k, v in self._last.items() if v > cutoff}
            return False

    def record_throttled(self, key: str, window: float, etype: str, subject: str,
                         duration_sec: float = 0) -> dict | None:
        if self.throttled(key, window):
            return None
        return self.record(etype, subject, duration_sec)
