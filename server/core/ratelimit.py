"""Giới hạn tần suất theo IP (cửa sổ trượt, trong RAM).

Đủ cho đồ án chạy 1 tiến trình. Triển khai nhiều worker -> chuyển sang Redis hoặc reverse proxy.
"""
import threading
import time
from collections import defaultdict, deque

from fastapi import HTTPException, Request, status

from core.config import settings


class SlidingWindowLimiter:
    def __init__(self) -> None:
        self._hits: dict[tuple[str, str], deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, bucket: str, ip: str, limit: int, window: int) -> int | None:
        """Trả None nếu được phép; ngược lại trả số giây cần chờ."""
        now = time.monotonic()
        with self._lock:
            q = self._hits[(bucket, ip)]
            while q and now - q[0] >= window:
                q.popleft()
            if len(q) >= limit:
                return max(1, int(window - (now - q[0])))
            q.append(now)
            return None

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


limiter = SlidingWindowLimiter()


def client_ip(request: Request) -> str:
    """IP client. Chỉ tin X-Forwarded-For khi bật OGK_TRUST_PROXY=1 (đứng sau reverse proxy tin cậy)."""
    if settings.trust_proxy_headers:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


def rate_limit(bucket: str, limit: int):
    def dependency(request: Request) -> None:
        wait = limiter.check(bucket, client_ip(request), limit, settings.rate_limit_window_sec)
        if wait is not None:
            raise HTTPException(
                status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Quá nhiều yêu cầu, vui lòng thử lại sau",
                headers={"Retry-After": str(wait)},
            )
    return dependency
