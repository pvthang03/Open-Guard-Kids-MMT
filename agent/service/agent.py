"""Bộ điều phối của OGK-Agent: nối các module lại và chạy vòng lặp 1 giây.

Các luồng (thread):
  main   vòng lặp 1 s — MỌI thay đổi trạng thái đếm giờ/khóa máy chỉ xảy ra ở đây (không cần khóa phức tạp);
         luồng khác muốn tác động thì bỏ việc vào hộp thư `inbox`, main xử lý ngay đầu nhịp kế tiếp.
  dns    DNS proxy 127.0.0.1:53 (UDP + TCP)
  sync   heartbeat 60 s, tải policy, gửi sự kiện, ACK
  ws     WebSocket nhận lệnh khẩn
  ipc    HTTP 127.0.0.1 + token cục bộ cho Tray UI / probe / CLI (đề mục 4.2)
  bg     việc chậm của hệ thống (PowerShell đặt DNS, tường lửa) để không làm khựng vòng lặp chính

Mỗi nhịp 1 s:
  1. xử lý inbox (lệnh khẩn, sự kiện phiên đăng nhập, ghép đôi/gỡ cài đặt)
  2. kiểm chỉnh giờ (clock.check_jump)
  3. tính giây "đang dùng" (ActivityMeter) -> ScreenTime.tick -> cảnh báo / ân hạn / khóa
  4. cộng thời gian tiền cảnh cho ứng dụng (AppUsage)
  5. mỗi 2 s quét tiến trình (AppController); mỗi 5 s canh Tray UI + probe; mỗi 15 s lưu trạng thái;
     mỗi 60 s kiểm lại DNS hệ thống và chế độ ngoại tuyến.

Mã nguồn chia theo nhóm chức năng (class Agent ghép từ các mixin, mỗi file < 400 dòng):
  agent.py           khởi động / dừng, policy + bộ lọc, nhịp 1 giây, đếm giờ, khóa máy, quét ứng dụng, chỉnh giờ
  agent_commands.py  lệnh khẩn (LOCK_NOW, UNLOCK, ADD_TIME_15M, WIPE_LOCAL_DATA) + tạm nghỉ của phụ huynh (F4)
  agent_ipc.py       phiên Windows, probe + Tray UI (NT1), API IPC cho Tray / CLI, trạng thái `status()`
  agent_network.py   ghi nhận DNS, giữ DNS hệ thống trỏ về proxy, ghép đôi / bỏ ghép đôi
  agent_common.py    hằng số + thông điệp tiếng Việt dùng chung
"""
from __future__ import annotations

import logging
import os
import queue
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime

from . import __version__, netguard, winsys
from . import policy as pol
from .api import ServerClient
from .apps import AppController, AppUsage
from .clock import TrustedClock
from .config import IS_WINDOWS, AgentConfig
from .dns_proxy import DnsProxy
from .domains import Classifier, DomainFilter, default_classifier
from .events import EventRecorder
from .ipc import IpcServer, write_info
from .screentime import INF, LOCKED, ActivityMeter, Decision, EyeBreakReminder, ScreenTime, minutes_text
from .store import LocalStore
from .sync import SyncManager
from .ws_client import WsClient

from .agent_commands import CommandsMixin
from .agent_common import (CATEGORY_VI, GAP_SEC, LOCK_MESSAGES, LOCK_RETRY_SEC, PAUSED, PROBE_ALIVE_SEC,
                           PROBE_STALE_SEC, SET_BY, _app_message)
from .agent_ipc import LocalMixin
from .agent_network import NetworkMixin

log = logging.getLogger("ogk.agent")


class Agent(CommandsMixin, LocalMixin, NetworkMixin):
    def __init__(self, cfg: AgentConfig, *, classifier: Classifier | None = None,
                 app_controller: AppController | None = None):
        self.cfg = cfg
        self.classifier = classifier or default_classifier()
        self.apps = app_controller or AppController(self.classifier)
        self.stop_event = threading.Event()
        self.exit_reason: str | None = None
        self.inbox: queue.Queue = queue.Queue()
        self._wake = threading.Event()
        self._bg = ThreadPoolExecutor(max_workers=1, thread_name_prefix="bg")
        self.started_at = time.time()
        # Trạng thái phiên (cập nhật bởi SCM qua on_session_change)
        self._session_id: int | None = None
        self._session_locked = False
        self._probe: tuple[float | None, int | None, float] | None = None   # (idle, fg_pid, lúc nhận)
        self._probe_pid: int | None = None
        self._last_probe_launch = -1e9
        self._tray_missing_since: float | None = None
        self._tray_attempts = 0
        self._last_tray_launch = -1e9
        self._tray_announced = False
        self._last_lock_attempt = -1e9
        self._exhausted: frozenset[str] = frozenset()
        self._offline: str | None = None
        self.decision: Decision | None = None
        self._timers: dict[str, float] = {}
        self._day: str | None = None
        self._applied_upstreams: list[str] | None = None
        self._uninstall_pending = False
        self._probe_cmd: dict[str, bool] = {}         # lệnh trả về cho probe ở lần POST /v1/probe kế tiếp
        self.child_is_admin: bool | None = None
        self._pause_until = 0.0                       # giờ tin cậy (epoch) kết thúc tạm nghỉ; 0 = không tạm nghỉ

    # ═════════════════════════ khởi động / dừng ═════════════════════════
    def start(self) -> None:
        cfg = self.cfg
        winsys.harden_dir(cfg.data_dir)                          # ACL: chỉ SYSTEM + Administrators
        winsys.harden_dir(cfg.public_dir, users_can_read=True)   # riêng ipc.json: Users chỉ đọc
        self.store = LocalStore(cfg.db_path)
        self.clock = TrustedClock(jump_threshold=cfg.clock_jump_threshold_sec)
        rolled_back = self.clock.restore(self.store.get("trusted_time"))
        self.client = ServerClient(cfg, self.store)
        self.policy = self._load_cached_policy()
        self.screen = ScreenTime(self.store.get("usage"))
        self.activity = ActivityMeter()
        self.eyes = EyeBreakReminder()
        self.recorder = EventRecorder(self.store, self.clock, lambda: self.client.device_id,
                                      lambda: self.policy.policy_id)
        self.usage = AppUsage(self.recorder.record)
        self.seen_commands: deque[int] = deque(self.store.get("seen_commands", []), maxlen=200)
        self._pause_until = float(self.store.get("parent_pause_until") or 0)   # tạm nghỉ còn hiệu lực qua khởi động lại
        self._rebuild_filter()
        if rolled_back:
            self._on_clock_jump(rolled_back, at_boot=True)

        self.ipc = IpcServer(cfg.ipc_host, cfg.ipc_port, token="", handler=self._on_ipc,
                             verify_probe=self._verify_probe if IS_WINDOWS else None)
        self.ipc.start()
        self.ipc.token = write_info(cfg.ipc_info_path, cfg.ipc_host, self.ipc.port)

        self.dns: DnsProxy | None = None
        if cfg.dns_enabled:
            self.dns = DnsProxy(lambda: self._filter, self._upstreams, self._on_dns,
                                listen=[(h, cfg.dns_port) for h in cfg.dns_listen])
            self.dns.start()

        self.sync = SyncManager(self.client, self.store, self.clock, interval=cfg.heartbeat_sec,
                                get_quota_used=lambda: self.screen.used,
                                get_policy_version=lambda: self.policy.version,
                                on_policy=self._apply_policy, on_command=self._queue_command,
                                on_clock_skew=self._on_server_skew,
                                on_revoked=lambda: self._post("revoked"))
        self.sync.start()
        self.ws = WsClient(self.client, self._on_ws_message, on_revoked=lambda: self._post("revoked"),
                           on_connected=self.sync.trigger)
        self.ws.start()
        if self.client.enrolled:
            self._bg.submit(self._guard_network)
        self._last_mono = time.monotonic()
        log.info("OGK-Agent %s khởi động (đã ghép đôi: %s, policy v%s)", __version__,
                 self.client.enrolled, self.policy.version)

    def run(self, stop_event: threading.Event | None = None) -> str | None:
        if stop_event is not None:
            self.stop_event = stop_event
        self.start()
        try:
            while not self.stop_event.is_set():
                self._wake.wait(1.0)
                self._wake.clear()
                if self.stop_event.is_set():
                    break
                try:
                    self.tick()
                except Exception:
                    log.exception("Lỗi trong nhịp xử lý")
        finally:
            self.shutdown()
        return self.exit_reason

    def stop(self, reason: str | None = None) -> None:
        self.exit_reason = self.exit_reason or reason
        self.stop_event.set()
        self._wake.set()

    def shutdown(self) -> None:
        log.info("OGK-Agent dừng (lý do: %s)", self.exit_reason or "dừng service")
        try:
            if self.client.enrolled:
                self.usage.flush_all()
            self._persist()
        except Exception:
            log.exception("Lưu trạng thái khi dừng lỗi")
        if getattr(self, "ipc", None) and self.ipc.alive("probe", PROBE_ALIVE_SEC):
            self._probe_cmd["bye"] = True            # probe đọc ở lần POST kế tiếp (≤ 2 s) rồi tự thoát
            end = time.monotonic() + 3
            while self._probe_cmd.get("bye") and time.monotonic() < end:
                time.sleep(0.1)
        for name in ("ws", "sync", "dns", "ipc"):
            comp = getattr(self, name, None)
            if comp:
                comp.stop()
        # Dừng có chủ đích (admin stop, gỡ cài đặt, tự dừng vì không hiện được biểu tượng): trả mạng về
        # nguyên trạng để máy không mất DNS. Nếu Agent CHẾT đột ngột thì DNS vẫn trỏ 127.0.0.1 (không ai
        # lách được lúc đó) và SCM khởi động lại Agent sau 5 s nhờ Recovery Options — xem M5.
        self._restore_network()
        self._bg.shutdown(wait=True)
        self.store.close()

    # ═════════════════════════ policy & bộ lọc ═════════════════════════
    def _load_cached_policy(self) -> pol.Policy:
        cached = self.store.get("policy")
        creds = self.client.creds
        if cached and creds and pol.verify(cached, creds.device_secret, creds.device_id):
            return pol.Policy.from_server(cached)
        if cached:
            log.error("Policy trong bộ đệm có chữ ký sai (bị sửa?) — dùng policy mặc định chờ server")
        return pol.Policy.default()

    def _apply_policy(self, policy_out: dict) -> None:
        """Gọi từ luồng sync sau khi HMAC đã được kiểm."""
        old = self.policy
        self.store.set("policy", policy_out)
        self.policy = pol.Policy.from_server(policy_out)
        self._rebuild_filter()
        if old.domains != self.policy.domains:
            self._bg.submit(netguard.flush_dns_cache)
        log.info("Áp policy v%s (trước: v%s)", self.policy.version, old.version)
        self._notify("policy_updated", f"Bố/mẹ vừa cập nhật luật (phiên bản {self.policy.version}).",
                     version=self.policy.version)

    def _rebuild_filter(self) -> None:
        if self.client.enrolled and not self.paused():
            self._filter = DomainFilter(self.classifier, self.policy.domains,
                                        exhausted_categories=self._exhausted, offline=self._offline)
        else:   # chưa ghép đôi = chưa có sự đồng ý của cha mẹ -> không lọc; đang tạm nghỉ -> không chặn
            self._filter = DomainFilter(self.classifier, {"blocked_categories": [], "enforce_safesearch": False})

    def _upstreams(self) -> list[str]:
        """Thứ tự: cấu hình tay > DNS gốc của máy (lưu lúc cài) > gateway của mạng nội bộ > dự phòng cấu hình.
        Không có dịch vụ DNS công cộng nào được dùng mặc định (không gửi dữ liệu cho bên thứ ba)."""
        if self.cfg.upstream_dns:
            return list(self.cfg.upstream_dns)
        orig = netguard.original_upstreams(self.store.get("dns_original") or [])
        return orig or list(self.store.get("dns_gateways") or []) or list(self.cfg.fallback_upstream_dns)

    # ═════════════════════════ nhịp 1 giây ═════════════════════════
    def _every(self, name: str, period: float, now: float) -> bool:
        if now - self._timers.get(name, -1e9) >= period:
            self._timers[name] = now
            return True
        return False

    def tick(self) -> None:
        now = time.monotonic()
        dt = now - self._last_mono
        self._last_mono = now
        self._drain_inbox()

        jump = self.clock.check_jump()
        if jump is not None:
            self._on_clock_jump(jump)
        if self._every("session", 5, now) or self._session_id is None:
            sid = winsys.active_console_session()
            if sid != self._session_id:
                self._session_id, self._tray_missing_since, self._tray_attempts = sid, None, 0
        local = self.clock.local(self.cfg.tz_offset_minutes)
        enrolled = self.client.enrolled

        if enrolled:
            self._tick_enrolled(now, dt, local)
        if self._every("persist", 15, now):
            self._persist()
        if self._every("admin_check", 60, now):
            self._check_child_account()
        if enrolled and self._every("net", 60, now):
            self._bg.submit(self._guard_network)
            mode = pol.offline_mode(self.policy, self.sync.last_sync, self.clock.now())
            if mode != self._offline:
                self._offline = mode
                self._rebuild_filter()
                if mode:
                    self._notify("offline", "Máy chưa kết nối được với bố mẹ nhiều ngày; một số trang tạm bị giới hạn.",
                                 mode=mode)

    def _tick_enrolled(self, now: float, dt: float, local: datetime) -> None:
        day = local.date().isoformat()
        if self._day is not None and day != self._day:
            self.usage.flush_all()          # chốt thời gian ứng dụng của ngày cũ
        self._day = day

        idle, fg_pid = None, None
        if self._probe and now - self._probe[2] < PROBE_STALE_SEC:
            idle, fg_pid = self._probe[0], self._probe[1]
        active = self._session_id is not None and not self._session_locked
        step = dt if dt <= GAP_SEC else 0.0
        counted = self.activity.count(step, active, idle, self.policy.idle_timeout_sec)
        fg = self.apps.lookup(fg_pid)
        fg_cat = self.classifier.app_category(fg.name) if fg else None

        self.usage.account(counted, fg)            # báo cáo vẫn ghi nhận (minh bạch), kể cả khi tạm nghỉ
        if self.eyes.tick(counted, step, self.policy.eye_break_sec):
            self._notify("eye_break", "Nghỉ mắt 20-20-20: em hãy nhìn một vật ở xa khoảng 6 mét trong 20 giây nhé!",
                         every_minutes=self.policy.eye_break_sec // 60)
        if self._check_pause():
            # Tạm nghỉ của phụ huynh: không đếm quota, không khóa, không chặn app/miền
            self.decision = Decision(PAUSED, None, INF, self.policy.quota_seconds(local), self.screen.used,
                                     0.0, frozenset())
        else:
            dec = self.screen.tick(counted, step, local, self.policy, fg_cat)
            self.decision = dec
            self._handle_notices(dec)
            if dec.exhausted_categories != self._exhausted:
                self._exhausted = dec.exhausted_categories
                self._rebuild_filter()
            if dec.state == LOCKED:
                self._enforce_lock(now)
            if self._every("apps", 2, now):
                self._scan_apps()
        if self._every("usage_flush", 60, now):
            self.usage.periodic_flush()
        if self._every("watchdog", 5, now):
            self._watch_probe(now)
            self._watch_tray(now)

    def _handle_notices(self, dec: Decision) -> None:
        for n in dec.notices:
            if n.kind == "warning":
                m = minutes_text(n.seconds)
                self.recorder.record("quota_warning", "screen_time", n.seconds)
                why = "hết giờ dùng máy hôm nay" if n.reason == "quota" else "hết khung giờ được dùng máy"
                self._notify("warning", f"Còn {m} phút nữa là {why}. Em nhớ lưu bài nhé!",
                             minutes_left=m, reason=n.reason)
            elif n.kind == "grace":
                self._notify("grace", f"Hết giờ rồi! Em có {int(n.seconds)} giây để lưu bài trước khi máy khóa.",
                             seconds=int(n.seconds), reason=n.reason)
            elif n.kind == "locked":
                self.recorder.record("locked", n.reason or "quota")
                self._notify("locked", LOCK_MESSAGES.get(n.reason, "Máy đã khóa."), reason=n.reason)
            elif n.kind == "unlocked":
                self._notify("unlocked", "Máy đã được mở khóa.")
            elif n.kind == "category_exhausted":
                self._notify("category_exhausted",
                             f"Em đã dùng hết thời gian nhóm “{CATEGORY_VI.get(n.reason, n.reason)}” hôm nay.",
                             category=n.reason)

    def _enforce_lock(self, now: float) -> None:
        """Khóa màn hình (như Win+L). Trẻ mở khóa lại khi vẫn hết giờ -> khóa lại sau tối đa 5 s."""
        if self._session_id is None or self._session_locked or now - self._last_lock_attempt < LOCK_RETRY_SEC:
            return
        self._last_lock_attempt = now
        if self.ipc.alive("probe", PROBE_ALIVE_SEC):
            self._probe_cmd["lock_screen"] = True    # probe gọi LockWorkStation() trong ≤ 2 s
        else:
            winsys.lock_session(self._session_id)

    def _scan_apps(self) -> None:
        protected = frozenset(p for p in (os.getpid(), self._probe_pid) if p)
        blocks = self.apps.scan(self._session_id, self.policy.apps, self._exhausted, protected)
        for b in blocks:
            subject = b.rule if b.reason == "blacklist" else b.proc.name
            key = f"ba:{subject.lower()}"
            if not self.recorder.throttled(key, 30):
                self.recorder.record("blocked_app", subject)
                self._notify("blocked_app", _app_message(b.reason, b.rule), subject=subject, reason=b.reason,
                             matched_by="sha256" if b.by_hash else "name", set_by=SET_BY,
                             policy_version=self.policy.version, can_report=True)
        self.usage.reap({p.key for p in self.apps.procs.values()})

    # ═════════════════════════ chỉnh giờ (M6) ═════════════════════════
    def _on_clock_jump(self, jump: float, at_boot: bool = False) -> None:
        log.warning("Phát hiện chỉnh đồng hồ hệ thống: %+.0f giây%s — quota KHÔNG đổi (đếm bằng monotonic)",
                    jump, " (lúc khởi động)" if at_boot else "")
        if self.recorder.record_throttled("clock_tamper", 60, "quota_warning", "clock_tamper", abs(jump)):
            self._notify("clock_tamper", "Đồng hồ của máy vừa bị chỉnh. Thời gian dùng máy vẫn được tính đúng "
                                         "và bố mẹ sẽ thấy sự kiện này.", seconds=round(jump))

    def _on_server_skew(self, skew: float) -> None:
        if abs(skew) > self.cfg.server_skew_warn_sec:
            log.warning("Giờ hệ thống lệch server %+.0f s — Agent dùng giờ server", skew)
            self.recorder.record_throttled("clock_skew", 3600, "quota_warning", "clock_skew", abs(skew))

    def _persist(self) -> None:
        self.store.set("usage", self.screen.to_state())
        self.store.set("trusted_time", self.clock.now())
