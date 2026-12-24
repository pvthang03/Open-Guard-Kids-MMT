"""netguard: tham số gửi cho netsh (không chạy netsh thật — chỉ ghi lại lệnh)."""
import ipaddress

from agent.service import netguard


def _valid_remoteip(value: str) -> bool:
    """netsh nhận: any | IP | dải a-b | danh sách các mục đó. Tiền tố "::/0" bị netsh TỪ CHỐI."""
    if value == "any":
        return True
    for item in value.split(","):
        parts = item.split("-")
        if len(parts) > 2 or "/" in item:
            return False
        try:
            addrs = [ipaddress.ip_address(p) for p in parts]
        except ValueError:
            return False
        if len(addrs) == 2 and (addrs[0].version != addrs[1].version or addrs[0] > addrs[1]):
            return False
    return True


def test_apply_firewall_uses_netsh_accepted_ranges(monkeypatch):
    calls = []
    monkeypatch.setattr(netguard, "IS_WINDOWS", True)
    monkeypatch.setattr(netguard, "_run", lambda args, timeout=30: calls.append(args))
    netguard.apply_firewall(["192.168.88.1"], ["1.1.1.1", "8.8.8.8"])
    adds = [a for a in calls if a[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]]
    names = {a[5] for a in adds}
    assert {"name=OGK-Block-DNS-Out", "name=OGK-Block-DNS-Out-v6", "name=OGK-Block-DoT", "name=OGK-Block-DoH-IP"} <= names
    for a in adds:
        remote = next(x.split("=", 1)[1] for x in a if x.startswith("remoteip="))
        assert _valid_remoteip(remote), a
    v6 = next(a for a in adds if a[5] == "name=OGK-Block-DNS-Out-v6")
    assert f"remoteip={netguard.IPV6_ALL}" in v6


def test_complement_ranges_keeps_upstream_and_loopback_open():
    r = netguard.complement_ranges(["192.168.88.1"])
    assert r == "0.0.0.0-126.255.255.255,128.0.0.0-192.168.88.0,192.168.88.2-255.255.255.255"
    assert _valid_remoteip(r)
