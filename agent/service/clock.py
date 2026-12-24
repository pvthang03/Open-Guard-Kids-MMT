"""Đồng hồ tin cậy — chống chỉnh giờ hệ thống (F1, M6).

Vấn đề: trẻ có thể chỉnh đồng hồ Windows để (a) lùi giờ cho "còn sớm", lọt vào khung giờ được phép;
(b) tua sang ngày mai để quota reset. Nếu Agent tin `time.time()` thì cả hai đều thành công.

Giải pháp — Agent KHÔNG dùng giờ hệ thống để ra quyết định:
  trusted_now = mốc_tin_cậy + (monotonic_bây_giờ − monotonic_lúc_đặt_mốc)

  * `time.monotonic()` là bộ đếm tăng đều từ lúc khởi động máy, KHÔNG đổi khi ai đó chỉnh giờ.
  * Mốc tin cậy lấy từ `server_time` trong mỗi heartbeat (kênh TLS đã ghim chứng chỉ). Trước khi gặp
    server, mốc là giờ hệ thống lúc service khởi động (đã kiểm không lùi so với lần chạy trước).
  * Mỗi giây so Δ(giờ hệ thống) với Δ(monotonic): lệch > ngưỡng nghĩa là có người chỉnh giờ -> ghi sự kiện.

Thời lượng sử dụng thì luôn tính bằng hiệu monotonic (screentime.py), nên chỉnh giờ không làm quota tăng.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from datetime import datetime, timedelta, timezone


class TrustedClock:
    def __init__(self, wall: Callable[[], float] = time.time, mono: Callable[[], float] = time.monotonic,
                 jump_threshold: float = 60.0):
        self._wall, self._mono = wall, mono
        self.jump_threshold = jump_threshold
        self._anchor_wall = wall()
        self._anchor_mono = mono()
        self._last_wall, self._last_mono = self._anchor_wall, self._anchor_mono
        self.synced_with_server = False
        self.last_skew: float | None = None       # server − giờ hệ thống ở lần heartbeat gần nhất

    # ───────── đọc giờ ─────────
    def now(self) -> float:
        """Epoch UTC (giây) theo đồng hồ tin cậy."""
        return self._anchor_wall + (self._mono() - self._anchor_mono)

    def now_utc(self) -> datetime:
        return datetime.fromtimestamp(self.now(), tz=timezone.utc)

    def local(self, tz_offset_minutes: int) -> datetime:
        """Giờ địa phương CỐ ĐỊNH theo cấu hình (mặc định UTC+7), không theo múi giờ của Windows —
        đổi múi giờ máy cũng là một cách "tua ngày"."""
        return (self.now_utc() + timedelta(minutes=tz_offset_minutes)).replace(tzinfo=None)

    def iso_now(self) -> str:
        return self.now_utc().replace(microsecond=0).isoformat().replace("+00:00", "Z")

    # ───────── phát hiện chỉnh giờ ─────────
    def check_jump(self) -> float | None:
        """Gọi định kỳ (mỗi giây). Trả số giây đồng hồ hệ thống bị nhảy (âm = lùi) nếu vượt ngưỡng."""
        wall, mono = self._wall(), self._mono()
        jump = (wall - self._last_wall) - (mono - self._last_mono)
        self._last_wall, self._last_mono = wall, mono
        return jump if abs(jump) > self.jump_threshold else None

    # ───────── đồng bộ với server ─────────
    def sync_server(self, server_epoch: float, rtt: float = 0.0) -> float:
        """Đặt lại mốc theo giờ server (cộng nửa thời gian khứ hồi). Trả độ lệch server − giờ hệ thống."""
        mono = self._mono()
        self._anchor_wall = server_epoch + rtt / 2
        self._anchor_mono = mono
        self.synced_with_server = True
        self.last_skew = self._anchor_wall - self._wall()
        return self.last_skew

    # ───────── qua các lần khởi động ─────────
    def restore(self, last_trusted: float | None) -> float | None:
        """Gọi lúc service khởi động với thời điểm tin cậy cuối cùng đã lưu.

        Giờ hệ thống hiện tại NHỎ HƠN thời điểm đó (quá ngưỡng) nghĩa là đồng hồ đã bị lùi trong lúc
        Agent không chạy (vd chỉnh trong BIOS) -> dùng mốc đã lưu thay vì giờ hệ thống.
        Trả số giây bị lùi (để ghi sự kiện) hoặc None.

        Giới hạn thừa nhận: chỉnh TIẾN trong lúc tắt máy và không có mạng thì không phân biệt được
        với thời gian trôi thật; heartbeat đầu tiên khi có mạng sẽ sửa lại."""
        if last_trusted is None:
            return None
        wall = self._wall()
        if wall < last_trusted - self.jump_threshold:
            self._anchor_wall, self._anchor_mono = last_trusted, self._mono()
            return wall - last_trusted
        return None


def parse_iso(ts: str) -> float:
    """'2026-11-09T10:00:00Z' -> epoch giây."""
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()
