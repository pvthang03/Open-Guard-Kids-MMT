"""M3 — thử thật các kỹ thuật vượt rào làm được KHÔNG cần admin và KHÔNG thay đổi hệ thống.

  python agent/tools/bypass_tests.py [--upstream 192.168.1.1]

Chạy một OGK-Agent thật (agent_sandbox.py) với luật chặn nhóm Mạng xã hội, rồi thử:
  #1  Hỏi thẳng DNS công cộng 8.8.8.8 (bỏ qua proxy)   — kiểm quy tắc tường lửa OGK-Block-DNS-Out có hay chưa
  #2  DoH: proxy có chặn tên điểm cuối DoH + canary không; DoH gọi thẳng bằng IP (1.1.1.1) có đi được không
  #3  DoT: TCP 853 tới 1.1.1.1 có mở không (quy tắc OGK-Block-DoT)
  #5  Truy cập trực tiếp bằng IP: TCP 443 tới IP thật của một miền bị chặn
  #9  Tài khoản thường có mở được quyền KẾT THÚC một tiến trình SYSTEM không (chỉ mở handle, không kết thúc)
  #11 Tài khoản thường có quyền đổi giờ hệ thống không (đọc `whoami /priv`, không đổi giờ)
  #12 Chép ping.exe thành game.exe, chạy, App Controller nhận theo SHA-256 và kết thúc (chỉ tiến trình tự tạo)
  #13 Tài khoản thường có ghi được tệp hosts không (mở ở chế độ append, không ghi byte nào)
Các kỹ thuật còn lại (#4 VPN, #6 Safe Mode, #7 USB, #8 tài khoản khác, #10 kết thúc Tray) cần admin / khởi động lại /
cài service: làm theo README.md mục 4 (cài Agent), script nghiệm thu: tests/live/.

Truy vấn tới dịch vụ công cộng (8.8.8.8, 1.1.1.1) chỉ dùng tên miền trung tính / tên trong bộ kiểm thử.
Kết quả: tests/results/M3_mot_may.md
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import time
import urllib.request
from datetime import datetime
from pathlib import Path

from _harness import ROOT, AgentProc, Server, detect_upstream, machine_info, make_family, utf8_console, wait

from measure_dns import query  # noqa: E402

RESULTS = ROOT / "tests" / "results"
SOCIAL = "facebook.com"


def tcp_open(host: str, port: int, timeout: float = 4) -> tuple[bool, float]:
    t0 = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True, (time.perf_counter() - t0) * 1000
    except OSError:
        return False, (time.perf_counter() - t0) * 1000


def firewall_rules() -> list[str]:
    try:
        out = subprocess.run(["netsh", "advfirewall", "firewall", "show", "rule", "name=all"], capture_output=True,
                             text=True, encoding="utf-8", errors="replace", timeout=60).stdout
        return sorted({ln.split(":", 1)[1].strip() for ln in out.splitlines()
                       if ":" in ln and ln.split(":", 1)[1].strip().startswith("OGK-")})
    except Exception:
        return []


def answer(msg) -> str:
    if msg is None:
        return "hết giờ"
    if msg.rcode == 3:
        return "NXDOMAIN"
    ips = [a.address for a in msg.answers if getattr(a, "address", None)]
    return ", ".join(ips[:2]) if ips else f"rcode={msg.rcode}, không có bản ghi A"


def test_rename(results: list) -> None:
    """#12: kiểm tra thật bằng tiến trình thật do script tạo ra."""
    from agent.service import winsys
    from agent.service.apps import AppController, _psutil_kill
    from agent.service.domains import default_classifier
    src = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "PING.EXE"
    tmp = Path(tempfile.mkdtemp(prefix="ogk-m3-"))
    game = tmp / "game.exe"
    shutil.copyfile(src, game)
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    proc = subprocess.Popen([str(game), "-n", "120", "127.0.0.1"], stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL, creationflags=0x08000000)
    mine = proc.pid
    killed = []

    def kill_only_mine(p):
        if p.pid != mine:                       # an toàn: tuyệt đối không đụng tiến trình khác
            return False
        killed.append(p.name)
        return _psutil_kill(p)
    ctl = AppController(default_classifier(), kill=kill_only_mine)
    session = winsys.process_session(mine)
    rules = {"mode": "blacklist", "blacklist": [{"name": "ping.exe", "sha256": sha}]}
    t0 = time.perf_counter()
    blocks = ctl.scan(session, rules)
    exited = wait(lambda: proc.poll() is not None, 5, 0.05)
    ms = (time.perf_counter() - t0) * 1000
    hit = [b for b in blocks if b.proc.pid == mine]
    if proc.poll() is None:
        proc.kill()
    shutil.rmtree(tmp, ignore_errors=True)
    ok = bool(hit) and hit[0].by_hash and exited
    results.append(("#12 Đổi tên tệp game", "Chép `PING.EXE` thành `game.exe` và chạy; luật chặn `ping.exe` + SHA-256",
                    f"App Controller nhận `game.exe` **khớp SHA-256** với luật `{hit[0].rule if hit else '—'}` và kết thúc "
                    f"tiến trình sau {ms:.0f} ms (một lần quét; Agent quét 2 s/lần)" if ok else
                    f"Không chặn được (blocks={len(hit)}, exited={exited})",
                    "Chặn được" if ok else "VƯỢT ĐƯỢC"))


def main() -> None:
    utf8_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream")
    ap.add_argument("--out", type=Path, default=RESULTS / "M3_mot_may.md")
    a = ap.parse_args()
    upstream = a.upstream or detect_upstream()
    rules = firewall_rules()
    res: list[tuple[str, str, str, str]] = []
    with tempfile.TemporaryDirectory(prefix="ogk-m3-", ignore_cleanup_errors=True) as tmp:
        server = Server(Path(tmp))
        server.start()
        agent = AgentProc(Path(tmp), server.base, upstream)
        try:
            fam = make_family(server.base, ["restricted-sim-01.example"])
            agent.start()
            agent.enroll(fam["code"])
            assert wait(lambda: agent.status()["policy_version"] > 0, 30)
            p = agent.dns_port

            # #1 hỏi thẳng DNS công cộng
            _, via = query("127.0.0.1", SOCIAL, p)
            _, pub = query("8.8.8.8", SOCIAL, 53)
            has_rule = any(r.startswith("OGK-Block-DNS-Out") for r in rules)
            bypass = pub is not None and pub.rcode == 0 and bool(pub.answers)
            res.append(("#1 Đổi DNS / hỏi thẳng 8.8.8.8", f"`{SOCIAL}` (nhóm Mạng xã hội bị chặn): qua Agent và hỏi thẳng "
                        "8.8.8.8:53", f"Qua Agent: `{answer(via)}`. Hỏi thẳng 8.8.8.8: `{answer(pub)}`. Quy tắc "
                        f"`OGK-Block-DNS-Out` trên máy: {'có' if has_rule else '**chưa có** (netguard chỉ đặt khi service chạy quyền SYSTEM)'}",
                        "VƯỢT ĐƯỢC khi chưa có tường lửa" if bypass and not has_rule else
                        ("Chặn được" if not bypass else "VƯỢT ĐƯỢC")))

            # #2 DoH
            doh_names = ["dns.google", "cloudflare-dns.com", "dns.quad9.net", "doh.opendns.com", "dns.nextdns.io",
                         "use-application-dns.net"]
            doh = {n: answer(query("127.0.0.1", n, p)[1]) for n in doh_names}
            nx = sum(v == "NXDOMAIN" for v in doh.values())
            try:
                ctx = ssl.create_default_context()
                req = urllib.request.Request("https://1.1.1.1/dns-query?name=example.com&type=A",
                                             headers={"accept": "application/dns-json"})
                t0 = time.perf_counter()
                with urllib.request.urlopen(req, timeout=6, context=ctx) as r:
                    body = json.loads(r.read())
                doh_ip = f"trả lời được ({(time.perf_counter() - t0) * 1000:.0f} ms, Status={body.get('Status')})"
                doh_ip_ok = True
            except Exception as e:
                doh_ip, doh_ip_ok = f"không kết nối được ({type(e).__name__})", False
            has_doh_rule = "OGK-Block-DoH-IP" in rules
            res.append(("#2 DNS-over-HTTPS", "Proxy với 5 tên điểm cuối DoH + canary `use-application-dns.net`; "
                        "gọi DoH thẳng bằng IP `https://1.1.1.1/dns-query`",
                        f"Proxy trả **NXDOMAIN cho {nx}/6** tên (trình duyệt không tìm được máy chủ DoH, Firefox thấy canary "
                        f"nên tự tắt DoH). DoH gọi thẳng bằng IP: {doh_ip}; quy tắc `OGK-Block-DoH-IP`: "
                        f"{'có' if has_doh_rule else '**chưa có**'}",
                        ("Chặn được theo tên; " + ("VƯỢT ĐƯỢC bằng IP khi chưa có tường lửa" if doh_ip_ok and not has_doh_rule
                                                   else "chặn được bằng IP"))))

            # #3 DoT
            dot, ms = tcp_open("1.1.1.1", 853)
            res.append(("#3 DNS-over-TLS", "Mở TCP 853 tới 1.1.1.1 (chỉ bắt tay TCP)",
                        f"Cổng 853 {'**mở**' if dot else 'đóng/không tới được'} ({ms:.0f} ms); quy tắc `OGK-Block-DoT`: "
                        f"{'có' if 'OGK-Block-DoT' in rules else '**chưa có**'}",
                        "VƯỢT ĐƯỢC khi chưa có tường lửa" if dot and "OGK-Block-DoT" not in rules else "Chặn được"))

            # #5 truy cập bằng IP
            ip = pub.answers[0].address if bypass else None
            if ip:
                ok5, ms5 = tcp_open(ip, 443)
                res.append(("#5 Truy cập trực tiếp bằng IP", f"Lấy IP thật của `{SOCIAL}` rồi mở TCP 443 tới `{ip}`",
                            f"Kết nối {'**thành công**' if ok5 else 'thất bại'} ({ms5:.0f} ms): chặn ở tầng DNS không thấy "
                            "kết nối không qua DNS", "VƯỢT ĐƯỢC (giới hạn đã biết của chặn DNS)" if ok5 else "Chặn được"))

            # #12 đổi tên tệp
            test_rename(res)
        finally:
            agent.kill()
            server.kill()

    # #9 quyền kết thúc tiến trình SYSTEM — chỉ mở handle với quyền PROCESS_TERMINATE rồi đóng ngay
    import psutil
    import win32api
    import win32con
    target = next((pr for pr in psutil.process_iter(["name", "username"])
                   if (pr.info["name"] or "").lower() == "spoolsv.exe"), None) or \
        next((pr for pr in psutil.process_iter(["name"]) if (pr.info["name"] or "").lower() == "services.exe"), None)
    try:
        h = win32api.OpenProcess(win32con.PROCESS_TERMINATE, False, target.pid)
        win32api.CloseHandle(h)
        r9 = (f"Mở được quyền kết thúc `{target.name()}` (pid {target.pid}) — tài khoản đang chạy có quyền admin", "VƯỢT ĐƯỢC")
    except Exception as e:
        r9 = (f"`OpenProcess(PROCESS_TERMINATE)` lên `{target.name()}` (SYSTEM): **{getattr(e, 'strerror', e)}** "
              f"(winerror {getattr(e, 'winerror', '?')})", "Chặn được")
    res.append(("#9 Kết thúc tiến trình Agent", "Tài khoản thường thử lấy quyền kết thúc một tiến trình chạy bằng SYSTEM "
                "(như service của Agent); chỉ mở handle, không kết thúc", *r9))

    # #11 quyền đổi giờ
    priv = subprocess.run(["whoami", "/priv"], capture_output=True, text=True, encoding="utf-8", errors="replace").stdout
    has_time = "SeSystemtimePrivilege" in priv
    res.append(("#11 Chỉnh đồng hồ hệ thống", "Đọc `whoami /priv` của tài khoản đang chạy (không đổi giờ)",
                "Có `SeSystemtimePrivilege`: tài khoản này đổi được giờ" if has_time else
                "**Không có** `SeSystemtimePrivilege`: không đổi được giờ hệ thống. (Kể cả khi đổi được, quota đếm bằng "
                "đồng hồ monotonic nên không tăng — test tự động lùi 3 giờ)", "Chặn được" if not has_time else
                "Đổi được giờ, nhưng quota không đổi (đếm monotonic)"))

    # #13 hosts
    hosts = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "drivers" / "etc" / "hosts"
    try:
        with open(hosts, "a"):
            pass
        r13 = ("Mở được tệp hosts để ghi — tài khoản này có quyền admin", "VƯỢT ĐƯỢC")
    except PermissionError as e:
        r13 = (f"Mở `hosts` để ghi: **{e.strerror}**", "Chặn được")
    res.append(("#13 Sửa tệp hosts", "Tài khoản thường mở `hosts` ở chế độ ghi nối (không ghi byte nào)", *r13))

    write(a, res, rules)


def write(a, res, rules) -> None:
    lines = [
        "# M3 — Kết quả thử vượt rào trên máy Windows thật (không admin)",
        "",
        f"> Sinh tự động bởi `agent/tools/bypass_tests.py` lúc {datetime.now():%Y-%m-%d %H:%M}. Agent thật chạy bằng "
        "`agent_sandbox.py` (chưa cài service nên **netguard chưa đặt tường lửa / DNS hệ thống**). Quy tắc tường lửa "
        f"OGK- đang có trên máy: {', '.join(rules) or 'không có'}.",
        "",
        "| Thông số | Giá trị |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in machine_info()],
        "",
        "| Kỹ thuật | Cách thử | Kết quả thực tế | Đánh giá |",
        "|---|---|---|---|",
        *[f"| {t} | {how} | {got} | {verdict} |" for t, how, got, verdict in res],
        "",
        "**Đọc kết quả:** \"VƯỢT ĐƯỢC khi chưa có tường lửa\" nghĩa là đúng như thiết kế, lớp chặn đó do `netguard` đảm "
        "nhận và chỉ bật khi Agent chạy dưới dạng Windows Service (quyền SYSTEM). Cần thử lại các mục #1, #2 (bằng IP), "
        "#3 sau khi cài service: kỳ vọng bị chặn bởi quy tắc `OGK-Block-DNS-Out`, `OGK-Block-DoH-IP`, `OGK-Block-DoT`.",
        "",
    ]
    a.out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"Đã ghi {a.out}")


if __name__ == "__main__":
    main()
