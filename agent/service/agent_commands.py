"""Phần Agent xử lý lệnh khẩn (WebSocket / heartbeat) và chế độ "tạm nghỉ của phụ huynh" (F4).

Mixin của `Agent` (agent.py): dùng chung trạng thái của Agent; mọi thay đổi trạng thái vẫn chạy trên luồng main
qua hộp thư `inbox`.
"""
from __future__ import annotations

import logging
import queue
from datetime import datetime, timedelta, timezone

from .clock import parse_iso
from .agent_common import PAUSE_SEC

log = logging.getLogger("ogk.agent")


class CommandsMixin:
    # ═════════════════════════ lệnh khẩn ═════════════════════════
    def _post(self, kind: str, payload=None) -> None:
        self.inbox.put((kind, payload))
        self._wake.set()

    def _queue_command(self, cmd: dict, via: str) -> None:
        self._post("command", (cmd, via))

    def _on_ws_message(self, msg: dict) -> None:
        t = msg.get("type")
        if t == "command" and isinstance(msg.get("command"), dict):
            self._queue_command(msg["command"], "ws")
        elif t == "policy_updated":
            self.sync.trigger()
        elif t == "task_rewarded":
            task = msg.get("task") or {}
            self._notify("task_rewarded", f"Bố/mẹ thưởng em {int(task.get('reward_minutes') or 0)} phút vì đã hoàn thành "
                                          f"nhiệm vụ “{str(task.get('title') or '')[:120]}”. Giỏi lắm!", task=task)
        elif t == "request_decided":
            req = msg.get("request") or {}
            ok = req.get("status") == "approved"
            self._notify("request_decided", ("Bố/mẹ đã đồng ý yêu cầu của em." if ok
                                             else "Bố/mẹ chưa đồng ý yêu cầu của em.")
                         + (f" Lời nhắn: {req['parent_reply']}" if req.get("parent_reply") else ""), request=req)

    def _drain_inbox(self) -> None:
        while True:
            try:
                kind, payload = self.inbox.get_nowait()
            except queue.Empty:
                return
            if kind == "command":
                self._execute_command(*payload)
            elif kind == "session":
                self._apply_session_event(*payload)
            elif kind == "enrolled":
                self._on_enrolled()
            elif kind in ("revoked", "uninstalled"):
                # Server ngắt WebSocket (4403) ngay khi chấp nhận gỡ, có thể TRƯỚC khi phản hồi HTTP 200 về tới
                # -> "revoked" trong lúc đang gỡ hợp pháp thực chất là "uninstalled".
                why = "uninstalled" if kind == "uninstalled" or self._uninstall_pending else kind
                self._become_unenrolled(why)
                if why == "uninstalled":
                    self.stop("uninstalled")

    def _execute_command(self, cmd: dict, via: str) -> None:
        cid = int(cmd["id"])
        if cid not in self.seen_commands:          # lệnh có thể đến 2 lần (WS + heartbeat)
            self.seen_commands.append(cid)
            now = self.clock.now()
            delay = now - parse_iso(cmd["created_at"])
            log.info("Lệnh #%s %s nhận qua %s, trễ %.2f s", cid, cmd.get("type"), via, delay)   # số liệu M4
            if now > parse_iso(cmd["expires_at"]) + 5:
                log.warning("Lệnh #%s đã hết hạn — bỏ qua", cid)
            else:
                self._run_command(cmd.get("type"))
            self.store.set("seen_commands", list(self.seen_commands))
            self._persist()
            self._wake.set()                         # đánh giá lại khóa NGAY, không chờ nhịp sau
        if not self.ws.ack([cid]):
            self.sync.queue_ack(cid)
            self.sync.trigger()

    def _run_command(self, ctype: str | None) -> None:
        local = self.clock.local(self.cfg.tz_offset_minutes)
        if ctype == "LOCK_NOW":
            self.screen.lock_now()
            self._last_lock_attempt = -1e9
        elif ctype == "UNLOCK":
            self.screen.unlock(self.policy, local)
            self.recorder.record("override_granted", "unlock")
        elif ctype == "ADD_TIME_15M":
            self.screen.add_time(900)
            self.recorder.record("override_granted", "add_time_15m", 900)
            self._notify("time_added", "Bố/mẹ đã cho em thêm 15 phút.", seconds=900)
        elif ctype == "WIPE_LOCAL_DATA":
            # "Xóa toàn bộ dữ liệu của con tôi": xóa trên máy trẻ, không phát sinh sự kiện mới cho dữ liệu cũ
            self.usage.sessions.clear()
            self.screen.reset_usage()
            self.store.wipe_child_data()
            log.info("Đã xóa dữ liệu cục bộ theo yêu cầu của phụ huynh")
        elif ctype == "PAUSE_2H":
            self._pause_until = self.clock.now() + PAUSE_SEC
            self.store.set("parent_pause_until", self._pause_until)
            self._rebuild_filter()
            self.recorder.record("override_granted", "parent_pause", PAUSE_SEC)
            until = datetime.fromtimestamp(self._pause_until, timezone.utc) + timedelta(minutes=self.cfg.tz_offset_minutes)
            self._notify("paused", f"Bố/mẹ đã bật chế độ tạm nghỉ: tạm dừng kiểm soát đến {until:%H:%M}. "
                                   "Thời gian này không tính vào giờ dùng máy.", until=self._pause_iso())
            log.info("Tạm nghỉ của phụ huynh tới %s", self._pause_iso())
        elif ctype == "RESUME_CONTROL":
            if self._pause_until:
                self._end_pause("parent")
        else:
            log.warning("Lệnh không hỗ trợ: %s", ctype)

    # ═════════════════════════ tạm nghỉ của phụ huynh (F4) ═════════════════════════
    def paused(self) -> bool:
        return bool(self._pause_until) and self.client.enrolled and self.clock.now() < self._pause_until

    def _pause_iso(self) -> str | None:
        if not self._pause_until:
            return None
        return (datetime.fromtimestamp(self._pause_until, timezone.utc).replace(microsecond=0)
                .isoformat().replace("+00:00", "Z"))

    def _check_pause(self) -> bool:
        if self._pause_until and self.clock.now() >= self._pause_until:
            self._end_pause("expired")
        return self.paused()

    def _end_pause(self, why: str) -> None:
        self._pause_until = 0.0
        self.store.set("parent_pause_until", 0)
        self._rebuild_filter()
        self._last_lock_attempt = -1e9
        log.info("Kết thúc tạm nghỉ của phụ huynh (%s)", why)
        self._notify("pause_ended", "Chế độ tạm nghỉ của bố mẹ đã kết thúc; luật gia đình được áp dụng lại.",
                     why=why)
