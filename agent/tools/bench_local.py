"""M4 — đo hiệu năng trên MỘT máy Windows, không cần cài service / quyền admin.

  python agent/tools/bench_local.py                          # tự tìm DNS gốc của card mạng
  python agent/tools/bench_local.py --upstream 192.168.1.1 --dns-samples 100

Script dựng OGK-Server thật (tiến trình con) và OGK-Agent thật ở TIẾN TRÌNH RIÊNG (`agent_sandbox.py`: giống service,
chỉ không đặt ACL / khóa phiên / kết thúc tiến trình / sửa DNS hệ thống), rồi đo đủ 4 phép của đề:
  1. CPU / RAM của RIÊNG tiến trình Agent lúc rảnh và lúc cao điểm (tải DNS sinh từ một tiến trình khác).
  2. Độ trễ phân giải DNS p50/p95: hỏi thẳng DNS gốc · qua Agent (được phép) · qua Agent (bị chặn).
  3. Độ trễ lệnh khẩn: `created_at` → `acked_at` của lệnh trong DB server (Agent đã thực thi và ACK).
  4. Độ trễ áp dụng chính sách: PUT /policies → Agent báo phiên bản mới qua IPC (đã kiểm HMAC).
Kèm nghiệm thu F2: bộ 60 tên miền qua DNS proxy với DNS gốc thật.

Kết quả: tests/results/M4_mot_may.md + dữ liệu thô tests/results/m4_raw/*.csv
"""
from __future__ import annotations

import argparse
import csv
import os
import re
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from pathlib import Path

from _harness import (ROOT, TOOLS, AgentProc, Server, call, detect_upstream, kill_tree, machine_info, make_family,
                      stats, utf8_console, wait)

import psutil  # noqa: E402

from measure_dns import load_testset, query  # noqa: E402

BLOCKED = "restricted-sim-01.example"
RESULTS = ROOT / "tests" / "results"


def write_csv(path: Path, header: list[str], rows: list) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(header)
        w.writerows(rows)


def sample_resources(pid: int, n: int, label: str) -> tuple[dict, dict, list]:
    proc = psutil.Process(pid)
    proc.cpu_percent(None)
    cpu, ram, rows = [], [], []
    for i in range(n):
        time.sleep(1)
        c, r = proc.cpu_percent(None), proc.memory_info().rss / 2 ** 20
        cpu.append(c)
        ram.append(r)
        rows.append([label, i + 1, round(c, 2), round(r, 2)])
    return stats(cpu), stats(ram), rows


def main() -> None:
    utf8_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream")
    ap.add_argument("--dns-samples", type=int, default=100)
    ap.add_argument("--resource-seconds", type=int, default=60)
    ap.add_argument("--latency-samples", type=int, default=50)
    ap.add_argument("--out", type=Path, default=RESULTS / "M4_mot_may.md")
    a = ap.parse_args()
    if min(a.dns_samples, a.resource_seconds, a.latency_samples) < 30:
        sys.exit("Đề bài M4 yêu cầu tối thiểu 30 mẫu.")
    upstream = a.upstream or detect_upstream()
    if not upstream:
        sys.exit("Không tìm được DNS gốc, hãy truyền --upstream <ip router>")
    raw = RESULTS / "m4_raw"
    r: dict = {"upstream": upstream}

    with tempfile.TemporaryDirectory(prefix="ogk-m4-", ignore_cleanup_errors=True) as tmp:
        server = Server(Path(tmp))
        server.start()
        agent = AgentProc(Path(tmp), server.base, upstream)
        try:
            fam = make_family(server.base, [BLOCKED])
            r["agent_start_sec"] = agent.start()
            agent.enroll(fam["code"])
            assert wait(lambda: agent.status()["policy_version"] > 0 and agent.status()["ws_connected"], 30)
            device = agent.status()["device_id"]
            print(f"Agent PID {agent.pid}, device {device}, DNS proxy 127.0.0.1:{agent.dns_port}, upstream {upstream}")

            # 1. Tài nguyên lúc rảnh
            time.sleep(5)
            print(f"[1/5] CPU/RAM lúc rảnh ({a.resource_seconds} s)…")
            r["idle_cpu"], r["idle_ram"], res_rows = sample_resources(agent.pid, a.resource_seconds, "ranh")

            # 2. DNS — làm nóng rồi xen kẽ, đổi thứ tự luân phiên
            print(f"[2/5] Độ trễ DNS ({a.dns_samples} mẫu mỗi loạt)…")
            names = [x["domain"] for x in load_testset() if x["expected"].startswith("allow")]
            for name in {names[i % len(names)] for i in range(a.dns_samples)}:
                query(upstream, name, 53)
            series = {"direct": [], "via": [], "blocked": []}
            fails = {k: 0 for k in series}
            dns_rows = []
            for i in range(a.dns_samples):
                name = names[i % len(names)]
                order = [("direct", upstream, 53, name), ("via", "127.0.0.1", agent.dns_port, name)]
                for kind, host, port, qname in (order if i % 2 == 0 else order[::-1]) + [
                        ("blocked", "127.0.0.1", agent.dns_port, f"www{i}.{BLOCKED}")]:
                    ms, msg = query(host, qname, port)
                    ok = msg is not None and (msg.rcode == 0 if kind != "blocked"
                                              else bool(msg.answers) and msg.answers[0].address == "0.0.0.0")
                    dns_rows.append([kind, i + 1, qname, round(ms, 3), ok])
                    (series[kind].append(ms) if ok else fails.__setitem__(kind, fails[kind] + 1))
                time.sleep(0.05)
            r["dns"] = {k: stats(v) for k, v in series.items()}
            r["dns_fails"] = fails

            # 1b. Tài nguyên lúc cao điểm: tải DNS liên tục từ tiến trình khác
            print(f"[3/5] CPU/RAM lúc cao điểm ({a.resource_seconds} s, tải DNS không nghỉ từ tiến trình khác)…")
            load = subprocess.Popen([sys.executable, str(TOOLS / "measure_dns.py"), "latency", "--server", "127.0.0.1",
                                     "--port", str(agent.dns_port), "--samples", "1000000", "--interval", "0"],
                                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            try:
                time.sleep(3)
                r["peak_cpu"], r["peak_ram"], peak_rows = sample_resources(agent.pid, a.resource_seconds, "cao_diem")
                res_rows += peak_rows
            finally:
                kill_tree(load)
            write_csv(raw / "cpu_ram.csv", ["trang_thai", "mau", "cpu_phan_tram_1_loi", "ram_mb"], res_rows)
            write_csv(raw / "dns.csv", ["loai", "mau", "ten_mien", "ms", "thanh_cong"], dns_rows)

            # 3. Lệnh khẩn: created_at → acked_at (giờ server, cùng đồng hồ)
            print(f"[4/5] Độ trễ lệnh khẩn ({a.latency_samples} lệnh ADD_TIME_15M)…")
            ids, realtime = [], 0
            for _ in range(a.latency_samples):
                c = call(server.base, "POST", f"/devices/{device}/commands", {"type": "ADD_TIME_15M"}, fam["token"])
                ids.append(c["id"])
                realtime += bool(c["delivered_realtime"])
                time.sleep(0.25)
            wait(lambda: server.query(f"SELECT COUNT(*) FROM commands WHERE status='acked' AND id IN "
                                      f"({','.join(map(str, ids))})")[0][0] == len(ids), 90, 0.2)
            rows = server.query(f"SELECT id, created_at, acked_at FROM commands WHERE id IN ({','.join(map(str, ids))})")
            cmd_ms, cmd_rows = [], []
            for cid, created, acked in rows:
                if acked:
                    d = (datetime.fromisoformat(acked) - datetime.fromisoformat(created)).total_seconds() * 1000
                    cmd_ms.append(d)
                    cmd_rows.append([cid, created, acked, round(d, 2)])
            agent_delays = [float(x) * 1000 for x in re.findall(r"nhận qua ws, trễ ([0-9.]+) s",
                                                                 agent.log.read_text(encoding="utf-8"))]
            r["cmd"] = stats(cmd_ms)
            r["cmd_realtime"] = f"{realtime}/{a.latency_samples}"
            r["cmd_agent_log"] = stats(agent_delays)
            write_csv(raw / "lenh_khan.csv", ["command_id", "created_at", "acked_at", "ms"], cmd_rows)

            # 4. Policy: PUT → Agent dùng phiên bản mới
            print(f"[5/5] Độ trễ áp dụng chính sách ({a.latency_samples} lần)…")
            pol_ms, pol_rows = [], []
            for i in range(a.latency_samples):
                cfg = dict(fam["config"])
                cfg["daily_quota"] = {"weekday_minutes": 1000 + i, "weekend_minutes": 1440}
                t0 = time.perf_counter()
                v = call(server.base, "PUT", "/policies", {"child_id": fam["child"], "config": cfg}, fam["token"])["version"]
                if wait(lambda: agent.status()["policy_version"] >= v, 70, 0.005):
                    d = (time.perf_counter() - t0) * 1000
                    pol_ms.append(d)
                    pol_rows.append([v, round(d, 2)])
                time.sleep(0.2)
            r["pol"] = stats(pol_ms)
            write_csv(raw / "ap_chinh_sach.csv", ["policy_version", "ms"], pol_rows)

            # F2: bộ 60 miền qua proxy với DNS gốc thật
            out = subprocess.run([sys.executable, str(TOOLS / "measure_dns.py"), "accuracy", "--server", "127.0.0.1",
                                  "--port", str(agent.dns_port)], capture_output=True, text=True, encoding="utf-8",
                                 env={**os.environ, "PYTHONUTF8": "1"})
            r["accuracy"] = out.stdout.strip()
            (raw / "f2_accuracy.txt").write_text(r["accuracy"], encoding="utf-8")
        finally:
            agent.kill()
            server.kill()
    write_report(a, r)


def _f(s: dict, unit: str, nd: int = 2) -> str:
    if not s["n"]:
        return "0 | – | – | – | –"
    return (f"{s['n']} | {s['p50']:.{nd}f} {unit} | {s['p95']:.{nd}f} {unit} | {s['mean']:.{nd}f} {unit} | "
            f"{s['max']:.{nd}f} {unit}")


def write_report(a, r: dict) -> None:
    d = r["dns"]
    lines = [
        "# M4 — Số đo hiệu năng trên máy Windows thật (một máy)",
        "",
        f"> Sinh tự động bởi `agent/tools/bench_local.py` lúc {datetime.now():%Y-%m-%d %H:%M}. Dữ liệu thô: "
        "`tests/results/m4_raw/`.",
        "",
        "| Thông số | Giá trị |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in machine_info()],
        f"| Mạng | Wi-Fi, DNS gốc `{r['upstream']}` (router) |",
        "| Cách chạy | Server (uvicorn) và Agent cùng máy, mỗi bên một tiến trình. Agent chạy bằng `agent_sandbox.py`: "
        "đúng mã của service, chỉ bỏ ACL / khóa phiên / kết thúc tiến trình / sửa DNS hệ thống (cần admin) |",
        f"| Thời gian Agent khởi động tới khi DNS proxy trả lời | {r['agent_start_sec']:.2f} s |",
        "",
        "## 1. CPU và RAM của tiến trình Agent",
        "",
        f"`psutil.Process(pid)` của riêng tiến trình Agent, mỗi giây 1 mẫu, {a.resource_seconds} mẫu mỗi trạng thái. "
        "CPU tính theo % của **một lõi**; RAM là RSS. Cao điểm: một tiến trình khác bắn truy vấn DNS liên tục không "
        "nghỉ vào proxy; Agent vẫn quét tiến trình thật 2 s/lần, đếm giờ, heartbeat.",
        "",
        "| Trạng thái | Số mẫu | CPU p50 | CPU p95 | CPU TB | CPU max |",
        "|---|---|---|---|---|---|",
        f"| Rảnh | {_f(r['idle_cpu'], '%', 1)} |",
        f"| Cao điểm | {_f(r['peak_cpu'], '%', 1)} |",
        "",
        "| Trạng thái | Số mẫu | RAM p50 | RAM p95 | RAM TB | RAM max |",
        "|---|---|---|---|---|---|",
        f"| Rảnh | {_f(r['idle_ram'], 'MB', 1)} |",
        f"| Cao điểm | {_f(r['peak_ram'], 'MB', 1)} |",
        "",
        "## 2. Độ trễ phân giải DNS",
        "",
        "Truy vấn A qua UDP, `time.perf_counter` từ lúc gửi tới khi nhận phản hồi khớp ID. Tên miền lấy vòng tròn từ "
        "các miền *được phép* của bộ kiểm thử; trước khi đo mỗi tên được hỏi DNS gốc 1 lần (làm nóng, không tính); "
        "hai loạt \"không / có Agent\" chạy xen kẽ từng mẫu và đổi thứ tự luân phiên. Tên bị chặn là tên con khác nhau "
        f"của miền mô phỏng `{BLOCKED}`.",
        "",
        "| Cấu hình | Số mẫu | p50 | p95 | TB | max |",
        "|---|---|---|---|---|---|",
        f"| Không Agent (hỏi thẳng `{r['upstream']}`) | {_f(d['direct'], 'ms')} |",
        f"| Có Agent (127.0.0.1 → `{r['upstream']}`) | {_f(d['via'], 'ms')} |",
        f"| Có Agent, tên bị chặn (trả lời tại chỗ) | {_f(d['blocked'], 'ms')} |",
        "",
        f"Mẫu lỗi / hết giờ (không tính): không Agent {r['dns_fails']['direct']}, có Agent {r['dns_fails']['via']}, "
        f"bị chặn {r['dns_fails']['blocked']}.",
    ]
    if d["direct"]["n"] and d["via"]["n"]:
        lines += ["", f"Agent cộng thêm **{d['via']['p50'] - d['direct']['p50']:+.2f} ms** ở p50 và "
                      f"**{d['via']['p95'] - d['direct']['p95']:+.2f} ms** ở p95."]
    lines += [
        "",
        "## 3. Độ trễ áp dụng chính sách từ dashboard tới Agent",
        "",
        "| Phép đo | Số mẫu | p50 | p95 | TB | max | Yêu cầu đề |",
        "|---|---|---|---|---|---|---|",
        f"| Lệnh khẩn `ADD_TIME_15M`: `created_at` → `acked_at` trong DB server (đẩy qua WS: {r['cmd_realtime']}) | "
        f"{_f(r['cmd'], 'ms')} | < 5 s |",
        f"| Lệnh khẩn, theo log Agent (giờ tin cậy của Agent − `created_at`, độ phân giải 10 ms) | {_f(r['cmd_agent_log'], 'ms')} | < 5 s |",
        f"| Thay đổi policy: `PUT /policies` → Agent báo phiên bản mới (đã kiểm HMAC) | {_f(r['pol'], 'ms')} | ≤ 60 s |",
        "",
        "Lệnh khẩn đo bằng hai mốc giờ của **cùng đồng hồ server** (không có sai số lệch đồng hồ): gồm đẩy qua "
        "WebSocket, Agent thực thi, gửi ACK, server ghi DB. Policy đo bằng `perf_counter` ở phía \"dashboard\": gồm "
        "server tạo phiên bản + ký HMAC, đẩy `policy_updated`, Agent tải + kiểm chữ ký + áp dụng.",
        "",
        "## 4. Nghiệm thu F2 qua DNS proxy với DNS gốc thật",
        "",
        "```",
        r["accuracy"],
        "```",
        "",
        "**Giới hạn:** server và Agent cùng một máy nên mục 3 không có độ trễ mạng LAN giữa hai máy; Agent không chạy "
        "dưới dạng Windows Service (cần admin). Các con số mục 1–2 là của chính tiến trình Agent trên máy này.",
        "",
    ]
    a.out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))
    print(f"\nĐã ghi {a.out}")


if __name__ == "__main__":
    main()
