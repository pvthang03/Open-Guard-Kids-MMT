"""Phần Agent làm việc với máy cục bộ: phiên Windows, probe + Tray UI (NT1, F5) và API IPC 127.0.0.1
cho Tray / probe / CLI (đề mục 4.2), cùng ảnh chụp trạng thái `status()`.

Mixin của `Agent` (agent.py).
"""
from __future__ import annotations

import logging
import time
from datetime import datetime, timezone

from . import __version__, winsys
from .api import ApiError, NetworkError
from .config import PACKAGE_ROOT
from .domains import registrable_domain
from .ipc import Caller
from .screentime import GRACE, LOCKED
from .agent_common import (PROBE_ALIVE_SEC, TRAY_ALIVE_SEC, TRAY_GRACE_SEC, TRAY_MAX_ATTEMPTS, TRAY_RETRY_SEC)

log = logging.getLogger("ogk.agent")


class LocalMixin:
    # ═════════════════════════ phiên Windows ═════════════════════════
    def on_session_change(self, event_type: int, session_id: int) -> None:
        """Gọi từ luồng SCM (winservice.SvcOtherEx)."""
        self._post("session", (event_type, session_id))

    def _apply_session_event(self, event_type: int, session_id: int) -> None:
        if event_type == winsys.WTS_SESSION_LOCK:
            self._session_locked = True
        elif event_type in (winsys.WTS_SESSION_UNLOCK, winsys.WTS_SESSION_LOGON):
            self._session_locked = False
            if self.decision and self.decision.state == LOCKED:
                self._last_lock_attempt = -1e9       # vừa mở khóa khi vẫn hết giờ -> khóa lại ngay
        elif event_type in (winsys.WTS_SESSION_LOGOFF, winsys.WTS_CONSOLE_DISCONNECT):
            self._session_locked = True
            self.usage.flush_all()
        self._session_id = winsys.active_console_session()

    # ═════════════════════════ probe & Tray (NT1, F5) ═════════════════════════
    def _verify_probe(self, pid: int | None) -> bool:
        return pid is not None and pid == self._probe_pid

    def _watch_probe(self, now: float) -> None:
        if not self.cfg.probe_enabled or self._session_id is None or self.ipc.alive("probe", PROBE_ALIVE_SEC):
            return
        if now - self._last_probe_launch < 30:
            return
        self._last_probe_launch = now
        cmd = f'"{winsys.pythonw_path()}" -m agent.service.probe'
        pid = winsys.launch_in_session(self._session_id, cmd, cwd=str(PACKAGE_ROOT))
        if pid:
            self._probe_pid = pid
            log.info("Đã mở probe trong phiên %s (pid %s)", self._session_id, pid)

    def _watch_tray(self, now: float) -> None:
        """NT1 + chống lạm dụng (F5): trẻ phải LUÔN thấy biểu tượng. Tray bị tắt -> mở lại;
        mở 3 lần vẫn không được -> Agent tự dừng (không bao giờ chạy "ẩn")."""
        if not self.cfg.require_tray or self._session_id is None:
            return
        if self.ipc.alive("tray", TRAY_ALIVE_SEC):
            self._tray_missing_since, self._tray_attempts = None, 0
            return
        if self._tray_missing_since is None:
            self._tray_missing_since = now
            return
        if now - self._tray_missing_since < TRAY_GRACE_SEC or now - self._last_tray_launch < TRAY_RETRY_SEC:
            return
        if self._tray_attempts >= TRAY_MAX_ATTEMPTS:
            log.error("Không hiển thị được biểu tượng khay sau %d lần thử — Agent TỰ DỪNG (không chạy ẩn)",
                      self._tray_attempts)
            self.stop("tray_missing")
            return
        self._tray_attempts += 1
        self._last_tray_launch = now
        cmd = self.cfg.tray_command or f'"{winsys.pythonw_path()}" -m agent.tray'
        pid = winsys.launch_in_session(self._session_id, cmd, cwd=str(PACKAGE_ROOT))
        log.warning("Tray UI chưa chạy — mở lại lần %d (pid %s)", self._tray_attempts, pid)

    def _notify(self, kind: str, message: str, **extra) -> None:
        self.ipc.notify({"type": "notify", "kind": kind, "message": message, **extra})

    def _check_child_account(self) -> None:
        """Đề F5: tài khoản của trẻ KHÔNG được thuộc nhóm Administrators (nếu là admin thì trẻ gỡ/tắt được
        mọi thứ). Agent không tự đổi quyền tài khoản — chỉ kiểm tra, ghi log và báo trong trạng thái để
        phụ huynh sửa (lệnh `status`, Tray)."""
        if self._session_id is None:
            return
        is_admin = winsys.session_user_is_admin(self._session_id)
        if is_admin and not self.child_is_admin:
            log.warning("Tài khoản đang dùng máy (%s) thuộc nhóm Administrators — trái yêu cầu F5, "
                        "phụ huynh cần chuyển sang tài khoản thường", winsys.session_user(self._session_id))
        self.child_is_admin = is_admin

    # ═════════════════════════ IPC ═════════════════════════
    def _on_ipc(self, caller: Caller, method: str, path: str, query: dict, body: dict) -> tuple[int, dict]:
        """Định tuyến HTTP nội bộ (hợp đồng đầy đủ: agent/service/README.md §3)."""
        route = (method, path)
        if route == ("GET", "/v1/hello"):
            info = {"agent_version": __version__, "enrolled": self.client.enrolled,
                    "device_id": self.client.device_id, "boot_id": self.ipc.boot_id}
            if caller.role == "tray" and not self._tray_announced:
                self._tray_announced = True     # NT1: Tray hiện thông báo "Agent đang chạy" lần đầu kết nối
                info["announce"] = "OpenGuard Kids đang chạy để giúp em dùng máy tính an toàn. " \
                                   "Bấm vào biểu tượng để xem ứng dụng ghi nhận gì về em."
            return 200, info
        if route == ("POST", "/v1/probe"):
            if caller.role != "probe":
                return 403, {"error": "probe_only"}
            idle, fg = body.get("idle_sec"), body.get("fg_pid")
            self._probe = (float(idle) if isinstance(idle, (int, float)) else None,
                           int(fg) if isinstance(fg, int) else None, time.monotonic())
            reply = {"lock_screen": self._probe_cmd.pop("lock_screen", False),
                     "bye": self._probe_cmd.pop("bye", False)}
            return 200, reply
        if route == ("GET", "/v1/status"):
            return 200, self.status()
        if route == ("POST", "/v1/child-token"):
            if not self.client.enrolled:
                return 409, {"error": "not_enrolled"}
            try:
                tok = self.sync.child_view_token()
            except ApiError as e:
                return 503, {"error": "server_unreachable" if isinstance(e, NetworkError) else str(e)}
            # Mã ghim là thông tin công khai, để Tray kiểm TLS mà không đọc agent.json
            # (chứa trong thư mục chỉ SYSTEM/Administrators được truy cập).
            return 200, {**tok, "server_cert_sha256": self.cfg.server_cert_sha256}
        if route == ("POST", "/v1/child-request"):
            # Tray vừa gửi "Xin thêm giờ"/"Bị chặn nhầm" lên server -> ghi thêm sự kiện unlock_request (F3)
            subject = str(body.get("subject") or body.get("kind") or "more_time")
            self.recorder.record("unlock_request", registrable_domain(subject) if "." in subject else subject)
            return 200, {"ok": True}
        if route == ("POST", "/v1/enroll"):
            return self._ipc_enroll(str(body.get("code", "")))
        if route == ("POST", "/v1/uninstall"):
            return self._ipc_uninstall(str(body.get("parent_password", "")))
        return 404, {"error": "not_found"}

    def _ipc_enroll(self, code: str) -> tuple[int, dict]:
        if self.client.enrolled:
            return 409, {"error": "already_enrolled", "device_id": self.client.device_id}
        try:
            device_id = self.client.enroll(code, winsys.device_fingerprint())
        except NetworkError as e:
            return 503, {"error": "server_unreachable", "detail": str(e)}
        except ApiError as e:
            return 400, {"error": "invalid_code" if e.status in (401, 422) else str(e)}
        self._post("enrolled")
        return 200, {"enrolled": True, "device_id": device_id}

    def _ipc_uninstall(self, password: str) -> tuple[int, dict]:
        """F4: gỡ cài đặt hợp pháp — server kiểm mật khẩu phụ huynh, ghi sự kiện gỡ (cả hai bên thấy)."""
        if not self.client.enrolled:
            self.stop("uninstalled")
            return 200, {"ok": True}
        self._uninstall_pending = True
        try:
            self.client.uninstall(password)
        except NetworkError as e:
            self._uninstall_pending = False
            return 503, {"ok": False, "error": "server_unreachable", "detail": str(e)}
        except ApiError as e:
            self._uninstall_pending = False
            if e.status == 401:
                return 400, {"ok": False, "error": "wrong_password"}
            if e.status == 429:
                return 429, {"ok": False, "error": "locked", "retry_after": e.retry_after}
            return 502, {"ok": False, "error": str(e)}
        self._post("uninstalled")
        return 200, {"ok": True}

    # ═════════════════════════ trạng thái ═════════════════════════
    def status(self) -> dict:
        d = self.decision
        local = self.clock.local(self.cfg.tz_offset_minutes)
        remaining = None if d is None or d.remaining_sec == float("inf") else round(d.remaining_sec)
        return {
            "enrolled": self.client.enrolled,
            "device_id": self.client.device_id,
            "state": d.state if d else "ok",
            "lock_reason": d.lock_reason if d else None,
            "paused_until": self._pause_iso() if self.paused() else None,
            "used_sec": round(self.screen.used),
            "quota_sec": self.policy.quota_seconds(local),
            "remaining_sec": remaining,
            "grace_left_sec": round(d.grace_left) if d and d.state == GRACE else 0,
            "schedule_allowed_now": self.policy.schedule_allows(local),
            "categories": {c: {"used_sec": round(self.screen.category_used.get(c, 0)), "budget_sec": b}
                           for c, b in self.policy.category_budgets_sec.items()},
            "policy_version": self.policy.version,
            "server_online": self.sync.online,
            "ws_connected": self.ws.connected.is_set(),
            "last_sync": (datetime.fromtimestamp(self.sync.last_sync, timezone.utc).replace(microsecond=0)
                          .isoformat().replace("+00:00", "Z") if self.sync.last_sync else None),
            "offline_mode": self._offline,
            "queued_events": self.store.queued_count(),
            "trusted_time": self.clock.iso_now(),
            "child_account_is_admin": self.child_is_admin,     # True = trái F5, phụ huynh cần sửa
        }
