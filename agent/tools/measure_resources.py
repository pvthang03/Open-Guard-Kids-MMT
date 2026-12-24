"""M4 — đo CPU và RAM của tiến trình Agent (lúc rảnh và lúc cao điểm), mỗi giây 1 mẫu.

  # Tìm PID: Get-Process pythonservice | Select Id   (hoặc Task Manager > Details)
  python agent/tools/measure_resources.py --pid 1234 --samples 60 --label ranh --out ranh.csv
  # Cao điểm: trong lúc đo, ở cửa sổ khác chạy
  #   python agent/tools/measure_dns.py latency --samples 300 --interval 0
  # và mở/đóng vài ứng dụng.
  python agent/tools/measure_resources.py --pid 1234 --samples 60 --label cao_diem --out cao_diem.csv

CPU% là phần trăm của MỘT lõi (psutil.Process.cpu_percent), RAM là RSS (MB). Báo cáo p50/p95/max.
"""
from __future__ import annotations

import argparse
import csv
import statistics
import sys
import time

import psutil


def find_pid() -> int:
    for p in psutil.process_iter(["pid", "name", "cmdline"]):
        name = (p.info["name"] or "").lower()
        cmd = " ".join(p.info["cmdline"] or [])
        if name == "pythonservice.exe" or ("agent.service" in cmd and " run" in cmd):
            return p.info["pid"]
    sys.exit("Không tìm thấy tiến trình Agent — dùng --pid")


def pct(values, p):
    s = sorted(values)
    return s[min(len(s) - 1, int(round((len(s) - 1) * p / 100)))]


def main() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--pid", type=int)
    ap.add_argument("--samples", type=int, default=60)
    ap.add_argument("--label", default="")
    ap.add_argument("--out")
    a = ap.parse_args()
    if a.samples < 30:
        sys.exit("Đề bài M4 yêu cầu tối thiểu 30 mẫu.")
    proc = psutil.Process(a.pid or find_pid())
    name = proc.name()
    proc.cpu_percent(None)
    rows = []
    for i in range(a.samples):
        time.sleep(1)
        try:
            rows.append({"i": i + 1, "label": a.label, "cpu_percent": proc.cpu_percent(None),
                         "rss_mb": round(proc.memory_info().rss / 2**20, 2), "threads": proc.num_threads()})
        except psutil.NoSuchProcess:
            print(f"Tiến trình đã kết thúc sau {len(rows)} mẫu (ghi lại để dùng cho M5: agent bị kết thúc).")
            break
    if not rows:
        sys.exit("Không có mẫu nào.")
    if a.out:
        with open(a.out, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader()
            w.writerows(rows)
    cpu, ram = [r["cpu_percent"] for r in rows], [r["rss_mb"] for r in rows]
    print(f"PID {proc.pid} ({name}) — {len(rows)} mẫu, nhãn '{a.label}'")
    print(f"CPU %: p50={pct(cpu, 50):.1f} p95={pct(cpu, 95):.1f} max={max(cpu):.1f} tb={statistics.mean(cpu):.2f}")
    print(f"RAM MB: p50={pct(ram, 50):.1f} p95={pct(ram, 95):.1f} max={max(ram):.1f}")


if __name__ == "__main__":
    main()
