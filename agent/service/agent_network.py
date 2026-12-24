"""Phần Agent về mạng: ghi nhận truy vấn DNS (NT2, NT4), giữ DNS hệ thống trỏ về proxy (F2), ghép đôi / bỏ ghép đôi.

Mixin của `Agent` (agent.py).
"""
from __future__ import annotations

import logging

from . import dnswire as dw
from . import netguard
from . import policy as pol
from .config import IS_WINDOWS
from .domains import ALLOW, BLOCK, SAFESEARCH, DomainDecision, registrable_domain
from .agent_common import SET_BY, _domain_message
from .screentime import ScreenTime
from .ws_client import WsClient

log = logging.getLogger("ogk.agent")


class NetworkMixin:
    # ═════════════════════════ DNS ═════════════════════════
    def _on_dns(self, name: str, dec: DomainDecision, qtype: int) -> None:
        """Gọi từ luồng DNS cho MỖI truy vấn. Chỉ ghi khi đã ghép đôi và có người đang dùng máy."""
        if not self.client.enrolled or self._session_id is None:
            return
        reg = registrable_domain(name)
        if dec.action == BLOCK:
            if not self.recorder.throttled(f"bd:{reg}", 60):
                self.recorder.record("blocked_domain", reg)
                self._notify("blocked_domain", _domain_message(dec), subject=reg, reason=dec.reason,
                             category=dec.category, set_by=SET_BY, policy_version=self.policy.version,
                             can_report=True)
        elif dec.action in (ALLOW, SAFESEARCH) and qtype in (dw.TYPE_A, dw.TYPE_AAAA) \
                and not self.classifier.ignored_for_reports(name):
            self.recorder.record_throttled(f"dq:{reg}", 600, "domain_query", reg)

    # ═════════════════════════ mạng hệ thống ═════════════════════════
    def _guard_network(self) -> None:
        if not (self.cfg.manage_network and IS_WINDOWS and self.client.enrolled):
            return
        try:
            saved = self.store.get("dns_original")
            current = netguard.read_adapter_dns()
            if saved is None:
                saved = current
            else:   # card mạng mới (USB 4G, Wi-Fi khác) -> nhớ DNS gốc của nó
                known = {(a["ifindex"], a["family"]) for a in saved}
                saved = saved + [a for a in current if (a["ifindex"], a["family"]) not in known]
            self.store.set("dns_original", saved)
            if not netguard.original_upstreams(saved):
                self.store.set("dns_gateways", netguard.default_gateways())
            ups = self._upstreams()
            if ups != self._applied_upstreams:
                netguard.apply_firewall(ups, list(self.classifier.doh_ips))
                netguard.apply_browser_policies()
                self._applied_upstreams = ups
            changed = netguard.point_dns_to_agent()
            if changed and self._timers.get("net_first_done"):
                log.warning("DNS của card %s đã bị đổi — đặt lại 127.0.0.1 (M3: đổi DNS thủ công)", changed)
            self._timers["net_first_done"] = 1
        except Exception:
            log.exception("Không áp được cấu hình mạng")

    def _restore_network(self) -> None:
        if not (self.cfg.manage_network and IS_WINDOWS):
            return
        try:
            saved = self.store.get("dns_original")
            if saved:
                netguard.restore_dns(saved)
            netguard.remove_firewall_rules()
            netguard.remove_browser_policies()
        except Exception:
            log.exception("Không khôi phục được cấu hình mạng")

    # ═════════════════════════ ghép đôi / gỡ ═════════════════════════
    def _on_enrolled(self) -> None:
        log.info("Đã ghép đôi: device_id=%s", self.client.device_id)
        self.screen = ScreenTime()
        self._rebuild_filter()
        if self.ws._thread is None or not self.ws._thread.is_alive():    # luồng WS đã dừng sau lần bị gỡ trước
            self.ws = WsClient(self.client, self._on_ws_message, on_revoked=lambda: self._post("revoked"),
                               on_connected=self.sync.trigger)
            self.ws.start()
        self._bg.submit(self._guard_network)
        self.sync.trigger()

    def _become_unenrolled(self, why: str) -> None:
        """Thiết bị bị phụ huynh gỡ trên dashboard, hoặc gỡ cài đặt hợp pháp: không còn sự đồng ý ->
        ngừng thu thập, xóa dữ liệu cục bộ và bí mật, trả mạng về nguyên trạng."""
        if not self.client.enrolled:
            return
        log.warning("Ngừng giám sát: %s", why)
        self.usage.sessions.clear()
        self.client.forget()
        self.store.wipe_child_data()
        self.store.delete("policy")
        self.policy = pol.Policy.default()
        self.screen = ScreenTime()
        self._rebuild_filter()
        self._bg.submit(self._restore_network)
        self._notify("unenrolled", "Máy này đã được gỡ khỏi tài khoản phụ huynh. OpenGuard Kids không còn ghi nhận gì.",
                     reason=why)
