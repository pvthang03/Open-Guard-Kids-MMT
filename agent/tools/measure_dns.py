"""Công cụ đo cho báo cáo M4 và kiểm tra nghiệm thu F2 (chạy trên máy trẻ khi Agent đang chạy).

  # M4: độ trễ phân giải DNS p50/p95, có agent (127.0.0.1) và không agent (DNS gốc, vd router)
  python agent/tools/measure_dns.py latency --server 127.0.0.1 --samples 60 --out co_agent.csv
  python agent/tools/measure_dns.py latency --server 192.168.1.1 --samples 60 --out khong_agent.csv

  # F2: chạy bộ 60 tên miền kiểm thử qua DNS proxy thật -> tỉ lệ chặn đúng, dương tính giả trên nhóm giáo dục
  python agent/tools/measure_dns.py accuracy --server 127.0.0.1

Phương pháp (ghi vào M4): mỗi mẫu = 1 truy vấn A qua UDP, đo bằng time.perf_counter từ lúc gửi tới lúc
nhận phản hồi khớp ID; tên miền lấy vòng tròn từ danh sách tên miền được phép trong bộ kiểm thử; lần
lượt chạy "lạnh" (lần đầu) và "nóng" (lặp lại) được tính chung, có ghi cột `round`.
"""
from __future__ import annotations

import argparse
import csv
import random
import socket
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agent.service import dnswire as dw   # noqa: E402

TESTSET = Path(__file__).resolve().parents[2] / "tests" / "agent" / "data" / "test_domains.csv"


def query(server: str, name: str, port: int = 53, timeout: float = 3.0) -> tuple[float, dw.Message | None]:
    qid = random.randint(0, 0xFFFF)
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        t0 = time.perf_counter()
        s.sendto(dw.build_query(name, dw.TYPE_A, qid), (server, port))
        try:
            while True:
                data = s.recv(4096)
                msg = dw.parse(data)
                if msg.id == qid:
                    return (time.perf_counter() - t0) * 1000, msg
        except socket.timeout:
            return timeout * 1000, None


def load_testset() -> list[dict]:
    with open(TESTSET, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def percentile(values: list[float], p: float) -> float:
    s = sorted(values)
    k = (len(s) - 1) * p / 100
    lo, hi = int(k), min(int(k) + 1, len(s) - 1)
    return s[lo] + (s[hi] - s[lo]) * (k - lo)


def cmd_latency(a) -> None:
    names = [r["domain"] for r in load_testset() if r["expected"].startswith("allow")]
    rows, ms = [], []
    for i in range(a.samples):
        name = names[i % len(names)]
        latency, msg = query(a.server, name, a.port)
        ok = msg is not None and msg.rcode == 0
        rows.append({"i": i + 1, "round": i // len(names) + 1, "domain": name, "ms": round(latency, 2), "ok": ok})
        if ok:
            ms.append(latency)
        time.sleep(a.interval)
    if a.out:
        with open(a.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    print(f"Máy chủ DNS: {a.server}  |  mẫu thành công: {len(ms)}/{a.samples}")
    if ms:
        print(f"p50 = {percentile(ms, 50):.2f} ms   p95 = {percentile(ms, 95):.2f} ms   "
              f"trung bình = {statistics.mean(ms):.2f} ms   max = {max(ms):.2f} ms")


def cmd_accuracy(a) -> None:
    rows = load_testset()
    correct, fp, should_block, blocked = 0, [], 0, 0
    for r in rows:
        _, msg = query(a.server, r["domain"], a.port)
        if msg is None:
            got = "timeout"
        elif msg.rcode == dw.RCODE_NXDOMAIN:
            got = "nxdomain"
        elif any(x.address == "0.0.0.0" for x in msg.answers):
            got = "block"
        else:
            got = "allow"
        exp = r["expected"].replace("allow_budget", "allow")
        correct += got == exp
        if exp in ("block", "nxdomain"):
            should_block += 1
            blocked += got in ("block", "nxdomain")
        if r["group"] == "education" and got == "block":
            fp.append(r["domain"])
        print(f"{r['domain']:40s} {r['group']:15s} mong đợi={exp:9s} thực tế={got:9s} {'OK' if got == exp else 'SAI'}")
    print(f"\nĐúng {correct}/{len(rows)} ({100 * correct / len(rows):.1f}%)  |  chặn được {blocked}/{should_block} "
          f"miền cần chặn ({100 * blocked / max(1, should_block):.1f}%)  |  dương tính giả giáo dục: {len(fp)} {fp}")


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    lat = sub.add_parser("latency")
    lat.add_argument("--server", default="127.0.0.1")
    lat.add_argument("--port", type=int, default=53)
    lat.add_argument("--samples", type=int, default=60)
    lat.add_argument("--interval", type=float, default=0.2)
    lat.add_argument("--out")
    acc = sub.add_parser("accuracy")
    acc.add_argument("--server", default="127.0.0.1")
    acc.add_argument("--port", type=int, default=53)
    a = p.parse_args()
    if a.cmd == "latency" and a.samples < 30:
        sys.exit("Đề bài M4 yêu cầu tối thiểu 30 mẫu.")
    {"latency": cmd_latency, "accuracy": cmd_accuracy}[a.cmd](a)


if __name__ == "__main__":
    main()
