"""Đồng bộ với server: nhịp tim 60 giây, tải policy khi lệch phiên bản, gửi sự kiện theo lô, ACK lệnh.

Một chu kỳ (DOCUMENT §2.2):
  1. POST /heartbeat {device_id, current_quota_used, current_policy_version}
  2. Đặt lại đồng hồ tin cậy theo server_time (M6) — đo RTT để bù nửa thời gian khứ hồi.
  3. policy_outdated -> GET /policy -> kiểm HMAC bằng device_secret -> đúng thì áp, sai thì giữ bản cũ.
  4. pending_commands -> chuyển cho Agent xử lý (khử trùng theo id) -> ACK.
  5. Gửi hàng đợi sự kiện theo lô ≤ 500. Chỉ xóa lô khỏi hàng đợi khi server trả 200 — gửi lại bao nhiêu
     lần cũng không đếm đôi nhờ idempotency_key (chế độ ngoại tuyến).
Mất mạng: chu kỳ thất bại êm, Agent tiếp tục chạy bằng policy trong bộ đệm; chu kỳ sau thử lại.
"""
from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

from . import policy as pol
from .api import ApiError, DeviceRevoked, NetworkError, ServerClient
from .clock import TrustedClock, parse_iso
from .store import LocalStore

log = logging.getLogger("ogk.sync")

BATCH = 500
MAX_BATCHES_PER_CYCLE = 20


RETRY_MIN_SEC = 5            # mất kết nối: thử lại sau 5, 10, 20, 30, 30 … giây
RETRY_MAX_SEC = 30

class SyncManager:
    def __init__(self, client: ServerClient, store: LocalStore, clock: TrustedClock, *,
                 interval: int = 60,
                 get_quota_used: Callable[[], float],
                 get_policy_version: Callable[[], int],
                 on_policy: Callable[[dict], None],
                 on_command: Callable[[dict, str], None],
                 on_clock_skew: Callable[[float], None],
                 on_revoked: Callable[[], None]):
        self.client, self.store, self.clock = client, store, clock
        self.interval = interval
        self.get_quota_used, self.get_policy_version = get_quota_used, get_policy_version
        self.on_policy, self.on_command = on_policy, on_command
        self.on_clock_skew, self.on_revoked = on_clock_skew, on_revoked
        self._wake, self._stop = threading.Event(), threading.Event()
        self._lock = threading.Lock()
        self._pending_acks: set[int] = set()
        self._child_token: dict | None = None
        self.online = False
        self.last_sync: float | None = store.get("last_sync")      # epoch tin cậy của lần đồng bộ thành công cuối
        self.last_error: str | None = None
        self._thread: threading.Thread | None = None

    # ───────── điều khiển luồng ─────────
    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, daemon=True, name="sync")
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()

    def trigger(self) -> None:
        """Chạy chu kỳ ngay (vd WebSocket báo policy_updated, vừa ghép đôi xong)."""
        self._wake.set()

    def _run(self) -> None:
        """Có kết nối: heartbeat đúng nhịp `interval` (60 s). Mất kết nối: thử lại nhanh dần 5 → 10 → 20 → 30 s để khi mạng
        / server trở lại thì đồng bộ trong vài giây. Đo M5 trước khi sửa: sau khi có mạng lại phải chờ tới 70 s (timeout
        10 s + chờ đủ nhịp 60 s) mới gửi được heartbeat và sự kiện đệm."""
        retry = RETRY_MIN_SEC
        while not self._stop.is_set():
            ok = self.cycle() if self.client.enrolled else True
            delay = self.interval if ok else min(retry, self.interval)
            retry = RETRY_MIN_SEC if ok else min(retry * 2, RETRY_MAX_SEC)
            self._wake.wait(delay)
            self._wake.clear()

    # ───────── một chu kỳ ─────────
    def cycle(self) -> bool:
        try:
            t0 = time.monotonic()
            hb = self.client.heartbeat(int(self.get_quota_used()), self.get_policy_version())
            rtt = time.monotonic() - t0
            skew = self.clock.sync_server(parse_iso(hb["server_time"]), rtt)
            self.on_clock_skew(skew)
            self.online, self.last_error = True, None
            self.last_sync = self.clock.now()
            self.store.set("last_sync", self.last_sync)

            if hb.get("policy_outdated"):
                self.fetch_policy()
            for cmd in hb.get("pending_commands", []):
                self.on_command(cmd, "heartbeat")
            self.flush_acks()
            self.upload_events()
            return True
        except DeviceRevoked:
            self.online = False
            self.on_revoked()
        except NetworkError as e:
            self.online, self.last_error = False, str(e)
            log.info("Không tới được server: %s (tiếp tục bằng policy đệm)", e)
        except ApiError as e:
            self.last_error = str(e)
            log.warning("Đồng bộ lỗi: %s", e)
        except Exception:
            log.exception("Lỗi không mong đợi trong chu kỳ đồng bộ")
        return False

    def fetch_policy(self) -> bool:
        p = self.client.get_policy()
        creds = self.client.creds
        if creds is None or not pol.verify(p, creds.device_secret, creds.device_id):
            log.error("Policy v%s có chữ ký HMAC SAI — bỏ qua, giữ policy hiện tại", p.get("version"))
            return False
        self.on_policy(p)
        return True

    def upload_events(self) -> int:
        sent = 0
        for _ in range(MAX_BATCHES_PER_CYCLE):
            batch = self.store.peek_events(BATCH)
            if not batch:
                break
            ids, events = [b[0] for b in batch], [b[1] for b in batch]
            try:
                r = self.client.post_events(events)
            except ApiError as e:
                if e.status == 422:
                    # Lô có sự kiện không hợp lệ (không thể xảy ra nếu events.py đúng) -> bỏ lô thay vì
                    # kẹt hàng đợi mãi mãi ("poison message"); ghi log để điều tra.
                    log.error("Server từ chối lô sự kiện (422): %s — bỏ %d sự kiện", e.detail, len(ids))
                    self.store.delete_events(ids)
                    continue
                raise
            self.store.delete_events(ids)       # chỉ xóa khi đã nhận 200
            sent += len(ids)
            log.debug("Gửi %d sự kiện: inserted=%s duplicates=%s", len(ids), r.get("inserted"), r.get("duplicates"))
        return sent

    # ───────── ACK lệnh ─────────
    def queue_ack(self, command_id: int) -> None:
        with self._lock:
            self._pending_acks.add(command_id)

    def flush_acks(self) -> None:
        with self._lock:
            ids = sorted(self._pending_acks)
        if ids:
            self.client.ack(ids)
            with self._lock:
                self._pending_acks -= set(ids)

    # ───────── token chỉ đọc cho Tray UI (DOCUMENT §5.5) ─────────
    def child_view_token(self) -> dict:
        """Token vai trò child-view (12 giờ). Cache và xin mới khi còn < 1 giờ. KHÔNG bao giờ đưa
        token đầy đủ của Agent cho Tray (Tray chạy quyền user, trẻ đọc được bộ nhớ của nó)."""
        with self._lock:
            tok = self._child_token
        if tok and tok["expires_at"] - time.time() > 3600:
            return tok
        r = self.client.child_view_token()
        tok = {"access_token": r["access_token"], "expires_at": time.time() + int(r["expires_in"]),
               "device_id": self.client.device_id, "server_url": self.client.cfg.server_url}
        with self._lock:
            self._child_token = tok
        return tok
