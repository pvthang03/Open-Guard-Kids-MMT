"""Chống vượt rào ở tầng hệ thống (F2 NÊN CÓ, M3). Chỉ chạy trên Windows; nơi khác mọi hàm là no-op.

  1. DNS hệ thống: đặt DNS của MỌI card mạng đang bật = 127.0.0.1 / ::1 (Agent). Lưu DNS gốc để
     (a) dùng làm upstream, (b) trả lại nguyên trạng khi dừng/gỡ. Kiểm lại mỗi 60 s: cắm USB 4G,
     đổi Wi-Fi, hay ai đó (có quyền admin) đổi DNS sang 8.8.8.8 -> Agent đặt lại.
  2. Tường lửa Windows (netsh advfirewall), tên quy tắc bắt đầu bằng "OGK-":
       OGK-Block-DNS-Out   chặn UDP/TCP 53 đi ra mọi địa chỉ TRỪ upstream của Agent
                           -> chương trình tự hỏi thẳng 8.8.8.8:53 cũng bị chặn
       OGK-Block-DoT       chặn TCP 853 (DNS-over-TLS)
       OGK-Block-DoH-IP    chặn TCP/UDP 443 tới IP của các dịch vụ DoH phổ biến (DoH cấu hình bằng IP)
     Lưu lượng loopback (127.0.0.1) không bị tường lửa lọc nên trình duyệt vẫn hỏi được Agent.
  3. Chính sách trình duyệt (registry HKLM\\SOFTWARE\\Policies): tắt DoH của Chrome, Edge, Firefox
     (đề bài: "khuyến nghị thiết lập chính sách trình duyệt" — Agent áp luôn).

Giới hạn (ghi trong M3): VPN/proxy dùng cổng 443 tới IP lạ thì DNS proxy không thấy; tài khoản trẻ phải
là tài khoản THƯỜNG (không phải Administrators) — đây là giả định nền của toàn bộ thiết kế.
"""
from __future__ import annotations

import ipaddress
import json
import logging
import subprocess
import sys

log = logging.getLogger("ogk.netguard")
IS_WINDOWS = sys.platform == "win32"
RULE_PREFIX = "OGK-"
_NO_WINDOW = 0x08000000      # CREATE_NO_WINDOW

BROWSER_POLICIES = [
    # (khóa registry, tên giá trị, kiểu, giá trị)
    (r"SOFTWARE\Policies\Google\Chrome", "DnsOverHttpsMode", "REG_SZ", "off"),
    (r"SOFTWARE\Policies\Microsoft\Edge", "DnsOverHttpsMode", "REG_SZ", "off"),
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Enabled", "REG_DWORD", 0),
    (r"SOFTWARE\Policies\Mozilla\Firefox\DNSOverHTTPS", "Locked", "REG_DWORD", 1),
]


def _run(args: list[str], timeout: float = 30) -> subprocess.CompletedProcess | None:
    if not IS_WINDOWS:
        return None
    try:   # pragma: no cover
        return subprocess.run(args, capture_output=True, text=True, timeout=timeout, creationflags=_NO_WINDOW)
    except (OSError, subprocess.SubprocessError) as e:
        log.warning("Lệnh %s lỗi: %s", args[0], e)
        return None


def _ps(script: str) -> str | None:
    r = _run(["powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", script])
    if r is None or r.returncode != 0:
        if r is not None:
            log.warning("PowerShell lỗi: %s", (r.stderr or "").strip()[:300])
        return None
    return r.stdout


# ───────────────────────── 1. DNS hệ thống ─────────────────────────
def read_adapter_dns() -> list[dict]:
    """[{"ifindex", "alias", "family": 2|23, "servers": [...], "static": bool}] của các card đang Up.

    `static` cho biết DNS được đặt tay (giá trị NameServer trong registry) hay lấy tự động qua DHCP —
    để khi gỡ Agent trả lại ĐÚNG kiểu cấu hình ban đầu."""
    out = _ps(
        "Get-NetAdapter | Where-Object Status -eq 'Up' | ForEach-Object { $a = $_; "
        "foreach ($fam in 2, 23) { "
        "$d = Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily $fam -ErrorAction SilentlyContinue; "
        "$svc = if ($fam -eq 2) {'Tcpip'} else {'Tcpip6'}; "
        "$p = Get-ItemProperty ('HKLM:\\SYSTEM\\CurrentControlSet\\Services\\' + $svc + "
        "'\\Parameters\\Interfaces\\' + $a.InterfaceGuid) -ErrorAction SilentlyContinue; "
        "[pscustomobject]@{ifindex=$a.ifIndex; alias=$a.Name; family=$fam; "
        "servers=@($d.ServerAddresses); static=[bool]$p.NameServer} } } | ConvertTo-Json -Compress")
    if not out or not out.strip():
        return []
    data = json.loads(out)
    data = data if isinstance(data, list) else [data]
    return [{"ifindex": d["ifindex"], "alias": d.get("alias"), "family": d["family"],
             "servers": [x for x in (d.get("servers") or []) if x], "static": bool(d.get("static"))}
            for d in data]


def original_upstreams(saved: list[dict]) -> list[str]:
    """DNS gốc IPv4 (không phải loopback) — dùng làm upstream cho DNS proxy."""
    seen: list[str] = []
    for a in saved:
        for s in a.get("servers", []):
            try:
                ip = ipaddress.ip_address(s)
            except ValueError:
                continue
            if ip.version == 4 and not ip.is_loopback and s not in seen:
                seen.append(s)
    return seen


def default_gateways() -> list[str]:
    """Gateway IPv4 mặc định (router nhà/trường) — thường cũng là máy chủ DNS do DHCP cấp.
    Dùng làm upstream khi không còn biết DNS gốc, để truy vấn KHÔNG đi tới dịch vụ bên thứ ba."""
    out = _ps("Get-NetRoute -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | "
              "Sort-Object RouteMetric | Select-Object -ExpandProperty NextHop | ConvertTo-Json -Compress")
    if not out or not out.strip():
        return []
    data = json.loads(out)
    data = data if isinstance(data, list) else [data]
    return [ip for ip in dict.fromkeys(data) if ip and ip != "0.0.0.0"]


def point_dns_to_agent() -> list[int]:
    """Đặt DNS mọi card đang Up = 127.0.0.1, ::1. Trả danh sách ifindex vừa phải sửa (để ghi log/M3)."""
    changed = []
    for a in read_adapter_dns():
        want = ["127.0.0.1"] if a["family"] == 2 else ["::1"]
        if a["servers"] != want:
            changed.append(a["ifindex"])
    for idx in sorted(set(changed)):
        _ps(f"Set-DnsClientServerAddress -InterfaceIndex {int(idx)} -ServerAddresses ('127.0.0.1','::1')")
    if changed:
        flush_dns_cache()
    return sorted(set(changed))


def restore_dns(saved: list[dict]) -> None:
    """Trả DNS về nguyên trạng: card nào ban đầu đặt tay thì đặt lại đúng các địa chỉ đó,
    card nào ban đầu dùng DHCP thì trả về chế độ tự động."""
    static: dict[int, list[str]] = {}
    for a in saved:
        if a.get("static"):
            static.setdefault(int(a["ifindex"]), []).extend(
                x for x in a.get("servers", []) if not ipaddress.ip_address(x).is_loopback)
    for idx in sorted({int(a["ifindex"]) for a in saved}):
        if static.get(idx):
            lst = ",".join(f"'{x}'" for x in static[idx])
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ServerAddresses ({lst})")
        else:
            _ps(f"Set-DnsClientServerAddress -InterfaceIndex {idx} -ResetServerAddresses")
    flush_dns_cache()


def flush_dns_cache() -> None:
    """Xóa bộ đệm DNS của Windows để luật mới (chặn/bỏ chặn) có hiệu lực ngay."""
    _run(["ipconfig", "/flushdns"])


# ───────────────────────── 2. Tường lửa ─────────────────────────
def complement_ranges(allowed: list[str]) -> str:
    """Chuỗi dải IPv4 cho netsh = toàn bộ không gian IPv4 TRỪ các địa chỉ `allowed` và 127.0.0.0/8.
    vd allowed=['192.168.1.1'] -> '0.0.0.0-126.255.255.255,128.0.0.0-192.168.1.0,192.168.1.2-255.255.255.255'"""
    excluded = sorted({int(ipaddress.IPv4Address(a)) for a in allowed
                       if ipaddress.ip_address(a).version == 4})
    holes = [(int(ipaddress.IPv4Address("127.0.0.0")), int(ipaddress.IPv4Address("127.255.255.255")))]
    holes += [(x, x) for x in excluded]
    holes.sort()
    ranges, cur = [], 0
    for lo, hi in holes:
        if lo > cur:
            ranges.append((cur, lo - 1))
        cur = max(cur, hi + 1)
    if cur <= 0xFFFFFFFF:
        ranges.append((cur, 0xFFFFFFFF))
    fmt = ipaddress.IPv4Address
    return ",".join(f"{fmt(a)}-{fmt(b)}" if a != b else f"{fmt(a)}" for a, b in ranges)


# Toàn bộ IPv6 dạng DẢI: netsh từ chối tiền tố "::/0" ("One or more of the address prefixes is invalid") nên luật
# chặn DNS IPv6 trước đây không được tạo (phát hiện khi nghiệm thu với service thật 2026-11-22). Loopback ::1 không
# bị tường lửa lọc nên trình duyệt vẫn hỏi được Agent qua ::1.
IPV6_ALL = "::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"


def _add_rule(name: str, protocol: str, remoteport: str, remoteip: str) -> None:
    _run(["netsh", "advfirewall", "firewall", "add", "rule", f"name={name}", "dir=out", "action=block",
          f"protocol={protocol}", f"remoteport={remoteport}", f"remoteip={remoteip}", "enable=yes"])


def remove_firewall_rules() -> None:
    for name in ("OGK-Block-DNS-Out", "OGK-Block-DNS-Out-v6", "OGK-Block-DoT", "OGK-Block-DoH-IP"):
        _run(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={name}"])


def apply_firewall(upstreams: list[str], doh_ips: list[str]) -> None:
    """Xóa rồi tạo lại (idempotent) — gọi khi khởi động và khi danh sách upstream đổi."""
    if not IS_WINDOWS:
        return
    remove_firewall_rules()
    v4 = complement_ranges(upstreams)
    for proto in ("UDP", "TCP"):
        _add_rule("OGK-Block-DNS-Out", proto, "53", v4)
        _add_rule("OGK-Block-DNS-Out-v6", proto, "53", IPV6_ALL)
        _add_rule("OGK-Block-DoH-IP", proto, "443", ",".join(ip for ip in doh_ips if ip not in upstreams))
    _add_rule("OGK-Block-DoT", "TCP", "853", "any")


# ───────────────────────── 3. Chính sách trình duyệt ─────────────────────────
def apply_browser_policies() -> None:
    if not IS_WINDOWS:
        return
    import winreg   # pragma: no cover
    for path, name, kind, value in BROWSER_POLICIES:
        try:
            with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.SetValueEx(k, name, 0, getattr(winreg, kind), value)
        except OSError as e:
            log.warning("Không đặt được chính sách %s\\%s: %s", path, name, e)


def remove_browser_policies() -> None:
    if not IS_WINDOWS:
        return
    import winreg   # pragma: no cover
    for path, name, _kind, _value in BROWSER_POLICIES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_SET_VALUE) as k:
                winreg.DeleteValue(k, name)
        except OSError:
            pass
