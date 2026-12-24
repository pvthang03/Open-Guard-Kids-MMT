"""M6 — đo cơ chế chống lệch / chống chỉnh đồng hồ bằng tiến trình thật, KHÔNG cần đổi giờ máy (không cần admin).

  python agent/tools/clock_tests.py [--upstream 192.168.1.1]

Mỗi kịch bản dựng OGK-Server thật với đồng hồ LỆCH đi một khoảng (thay `core.clock.utcnow`) và một OGK-Agent thật
(agent_sandbox.py) đọc đồng hồ máy bình thường. Đối với Agent, như vậy tương đương đồng hồ máy trẻ bị chỉnh sai đúng
khoảng đó so với server:
  +3 giờ  ≈ trẻ LÙI đồng hồ máy 3 giờ (để lọt khung giờ / tưởng còn sớm)
  −3 giờ  ≈ trẻ TUA đồng hồ máy 3 giờ
  +60 s   — lệch nhỏ, dưới ngưỡng cảnh báo 120 s (không được báo động giả)
Đo: Agent có phát hiện ở heartbeat đầu tiên không, sau bao lâu; có ghi sự kiện `clock_skew` lên server không; giờ tin cậy
của Agent có theo giờ server không; quota có bị đổi không.
Kết quả: tests/results/M6_mot_may.md
"""
from __future__ import annotations

import argparse
import re
import tempfile
import time
from datetime import datetime
from pathlib import Path

from _harness import ROOT, AgentProc, Server, detect_upstream, machine_info, make_family, utf8_console, wait

CASES = [(3 * 3600, "Server nhanh hơn máy 3 giờ (≈ trẻ lùi đồng hồ 3 giờ)"),
         (-3 * 3600, "Server chậm hơn máy 3 giờ (≈ trẻ tua đồng hồ 3 giờ)"),
         (60, "Lệch 60 s (dưới ngưỡng 120 s)")]


def iso_epoch(v: str) -> float:
    return datetime.fromisoformat(v.replace("Z", "+00:00")).timestamp()


def run_case(offset: int, label: str, upstream: str) -> dict:
    with tempfile.TemporaryDirectory(prefix="ogk-m6-", ignore_cleanup_errors=True) as tmp:
        server = Server(Path(tmp), clock_offset_sec=offset)
        server.start()
        agent = AgentProc(Path(tmp), server.base, upstream)
        try:
            fam = make_family(server.base, ["restricted-sim-01.example"])
            agent.start()
            used0 = agent.status()["used_sec"]
            t0 = time.perf_counter()
            agent.enroll(fam["code"])           # ghép đôi xong Agent đồng bộ ngay = heartbeat đầu tiên

            def skew_logged():
                return "lệch server" in agent.log.read_text(encoding="utf-8")
            detected = wait(skew_logged, 30, 0.05)
            t_detect = time.perf_counter() - t0 if detected else None
            wait(lambda: agent.status()["policy_version"] > 0, 30)
            st = agent.status()
            device = st["device_id"]

            def event_on_server():
                return server.query("SELECT duration_sec FROM events WHERE device_id=? AND subject='clock_skew'",
                                    (device,))
            got = wait(lambda: bool(event_on_server()), 20, 0.1) if abs(offset) > 120 else (time.sleep(3) or False)
            ev = event_on_server()
            # giờ tin cậy của Agent so với giờ máy và giờ (lệch) của server
            trusted = iso_epoch(st["trusted_time"])
            now = time.time()
            m = re.search(r"lệch server ([+-]?\d+) s", agent.log.read_text(encoding="utf-8"))
            return {"offset": offset, "label": label, "detected": detected, "t_detect": t_detect,
                    "logged_skew": int(m.group(1)) if m else None,
                    "event": bool(ev), "event_value": ev[0][0] if ev else None, "event_wait_ok": got,
                    "trusted_minus_wall": trusted - now, "used_before": used0, "used_after": st["used_sec"],
                    "quota_sec": st["quota_sec"]}
        finally:
            agent.kill()
            server.kill()


def main() -> None:
    utf8_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream")
    ap.add_argument("--out", type=Path, default=ROOT / "tests" / "results" / "M6_mot_may.md")
    a = ap.parse_args()
    upstream = a.upstream or detect_upstream()
    rows = []
    for offset, label in CASES:
        print(f"• {label} …")
        r = run_case(offset, label, upstream)
        print("  ", r)
        rows.append(r)
    lines = [
        "# M6 — Kết quả đo chống lệch / chống chỉnh đồng hồ (một máy, không admin)", "",
        f"> Sinh tự động bởi `agent/tools/clock_tests.py` lúc {datetime.now():%Y-%m-%d %H:%M}. Server thật chạy với đồng hồ "
        "lệch (thay `core.clock.utcnow`), Agent thật đọc đồng hồ máy bình thường; ngưỡng cảnh báo `server_skew_warn_sec` "
        "= 120 s.", "",
        "| Thông số | Giá trị |", "|---|---|", *[f"| {k} | {v} |" for k, v in machine_info()], "",
        "| Kịch bản | Agent phát hiện ở heartbeat đầu? | Thời gian từ ghép đôi | Độ lệch Agent ghi log | Sự kiện `clock_skew` "
        "trên server | Giờ tin cậy của Agent − giờ máy | Thời gian dùng máy |",
        "|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        lines.append(
            f"| {r['label']} | {'Có' if r['detected'] else 'Không'} | "
            f"{'%.2f s' % r['t_detect'] if r['t_detect'] is not None else '—'} | "
            f"{'%+d s' % r['logged_skew'] if r['logged_skew'] is not None else 'không ghi (đúng: dưới ngưỡng)'} | "
            f"{'Có, ' + str(r['event_value']) + ' s' if r['event'] else 'Không'} | "
            f"{r['trusted_minus_wall']:+.0f} s | {r['used_before']} s → {r['used_after']} s |")
    lines += ["", "**Đọc kết quả:** \"Giờ tin cậy − giờ máy\" ≈ độ lệch của server nghĩa là Agent đã bỏ giờ máy, dùng giờ "
              "server để tính ngày / lịch; thời gian dùng máy không bị cộng hay trừ theo độ lệch vì quota đếm bằng "
              "`time.monotonic()`.", ""]
    a.out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
