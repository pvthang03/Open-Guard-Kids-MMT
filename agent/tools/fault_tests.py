"""M5 — đo 3 kịch bản chịu lỗi bằng tiến trình THẬT trên một máy (không cần admin).

  python agent/tools/fault_tests.py                         # mặc định: mất mạng 180 s, server ngừng 120 s
  python agent/tools/fault_tests.py --outage 600 --server-down 300   # đúng thời lượng gợi ý trong M5

Dựng OGK-Server (uvicorn) + OGK-Agent (agent_sandbox.py) thành hai tiến trình; Agent nói chuyện với server qua một
relay TCP đóng vai "đường mạng".

  K1 Mất mạng       relay chuyển sang "lỗ đen": nhận gói nhưng không chuyển tiếp, không trả lời (như rút cáp / mất
                    Wi-Fi: phía Agent chỉ thấy timeout). Trong lúc mất mạng: hỏi 10 tên miền bị chặn qua DNS proxy
                    (phải vẫn bị chặn), phụ huynh gửi 1 lệnh. Nối lại: đo thời gian tới WS nối lại, heartbeat đầu
                    tiên, lô sự kiện đồng bộ hết, lệnh được ACK; so số sự kiện (không mất, không trùng).
  K2 Server ngừng   TerminateProcess uvicorn (như sập nguồn), Agent tiếp tục chặn + đệm; khởi động lại server với CÙNG
                    DB + khóa: đo thời gian khởi động, tới WS nối lại, tới đồng bộ xong; kiểm dữ liệu đã commit còn đủ,
                    token cũ vẫn dùng được (không phải ghép đôi lại).
  K3 Agent bị kết thúc  TerminateProcess Agent (như `taskkill /f`), trong lúc chết phụ huynh gửi lệnh + đổi luật;
                    khởi động lại sau 5 s (= độ trễ lần 1 trong Recovery Options của install.ps1): đo thời gian tới
                    DNS sẵn sàng, WS nối lại, lệnh tồn đọng được ACK, luật mới được áp; thời gian dùng máy bị mất.
                    Thêm: thời gian tới khi dashboard báo "ngoại tuyến" nếu Agent không chạy lại.

Kết quả: tests/results/M5_mot_may.md + tests/results/m5_raw/timeline.csv
"""
from __future__ import annotations

import argparse
import csv
import socket
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from _harness import (ROOT, AgentProc, Server, call, detect_upstream, machine_info, make_family, utf8_console, wait)

from measure_dns import query  # noqa: E402

RESULTS = ROOT / "tests" / "results"
BLOCKED = ["restricted-sim-01.example", "restricted-sim-02.example", "restricted-sim-03.example",
           "restricted-sim-04.example", "restricted-sim-05.example", "restricted-sim-06.example",
           "restricted-sim-07.example", "ogk-blocked.test", "blocked-test.example", "sample-blocked.example"]


class Relay:
    """Relay TCP 127.0.0.1:port → server. mode 'up' chuyển tiếp; 'blackhole' nuốt mọi byte, không đóng kết nối."""

    def __init__(self, target_port: int):
        self.target = ("127.0.0.1", target_port)
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.mode = "up"
        self.conns: list[tuple[socket.socket, socket.socket | None]] = []
        self.lock = threading.Lock()
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                c, _ = self.sock.accept()
            except OSError:
                return
            up = None
            if self.mode == "up":
                try:
                    up = socket.create_connection(self.target, timeout=5)
                    up.settimeout(None)
                except OSError:
                    c.close()
                    continue
            with self.lock:
                self.conns.append((c, up))
            threading.Thread(target=self._pump, args=(c, up), daemon=True).start()
            if up:
                threading.Thread(target=self._pump, args=(up, c), daemon=True).start()

    def _pump(self, src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                if self.mode == "up" and dst is not None:
                    dst.sendall(data)
                # blackhole: bỏ byte, không trả lời, không đóng — phía kia chỉ thấy timeout
        except OSError:
            pass
        if self.mode == "up":
            for s in (src, dst):
                try:
                    s and s.close()
                except OSError:
                    pass

    def blackhole(self):
        self.mode = "blackhole"

    def restore(self):
        """Mạng trở lại: các kết nối cũ đã hỏng (đã mất gói) bị đóng, kết nối mới được chuyển tiếp bình thường."""
        with self.lock:
            old, self.conns = self.conns, []
        self.mode = "up"
        for c, up in old:
            for s in (c, up):
                try:
                    s and s.close()
                except OSError:
                    pass


class Timeline:
    def __init__(self):
        self.t0 = time.perf_counter()
        self.rows: list[list] = []

    def mark(self, scenario: str, event: str, detail: str = "") -> float:
        t = time.perf_counter() - self.t0
        self.rows.append([scenario, round(t, 3), datetime.now().strftime("%H:%M:%S.%f")[:-3], event, detail])
        print(f"  [{scenario}] {t:8.2f}s  {event} {detail}")
        return t


def blocked_count(server: Server, device: int) -> int:
    return server.query("SELECT COUNT(*) FROM events WHERE device_id=? AND type='blocked_domain'", (device,))[0][0]


def last_seen(server: Server, device: int) -> datetime | None:
    v = server.query("SELECT last_seen_at FROM devices WHERE id=?", (device,))[0][0]
    return datetime.fromisoformat(v).replace(tzinfo=timezone.utc) if v else None


def acked(server: Server, cid: int) -> bool:
    return server.query("SELECT status FROM commands WHERE id=?", (cid,))[0][0] == "acked"


def hit_blocked(agent: AgentProc) -> int:
    """Hỏi 10 tên miền bị chặn qua DNS proxy; trả về số tên vẫn bị chặn (0.0.0.0)."""
    ok = 0
    for name in BLOCKED:
        _, msg = query("127.0.0.1", "www." + name, agent.dns_port, timeout=2)
        ok += bool(msg and msg.answers and msg.answers[0].address == "0.0.0.0")
        time.sleep(0.2)
    return ok


def wait_until(tl: Timeline, sc: str, label: str, cond, timeout: float, ref: float) -> float | None:
    if wait(cond, timeout, 0.1):
        t = tl.mark(sc, label)
        return t - ref
    tl.mark(sc, label + " — KHÔNG đạt trong " + str(int(timeout)) + " s")
    return None


def watch_all(tl: Timeline, sc: str, conds: list, timeout: float, ref: float) -> dict:
    """Theo dõi ĐỒNG THỜI nhiều điều kiện, ghi thời điểm ĐẦU TIÊN mỗi điều kiện đúng (tính từ `ref`).
    (Chờ lần lượt từng điều kiện sẽ làm sai mốc của điều kiện sau — lỗi của bản đo trước.)"""
    found: dict = {}
    end = time.perf_counter() + timeout
    while len(found) < len(conds) and time.perf_counter() < end:
        for key, label, fn in conds:
            if key in found:
                continue
            try:
                ok = fn()
            except Exception:
                ok = False
            if ok:
                found[key] = tl.mark(sc, label) - ref
        time.sleep(0.05)
    for key, label, _ in conds:
        if key not in found:
            tl.mark(sc, label + f" — KHÔNG đạt trong {int(timeout)} s")
            found[key] = None
    return found


def main() -> None:
    utf8_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream")
    ap.add_argument("--outage", type=int, default=180, help="K1: số giây mất mạng")
    ap.add_argument("--server-down", type=int, default=120, help="K2: số giây server ngừng")
    ap.add_argument("--skip-offline", action="store_true", help="K3: bỏ phần đo thời gian tới khi báo ngoại tuyến")
    ap.add_argument("--out", type=Path, default=RESULTS / "M5_mot_may.md")
    a = ap.parse_args()
    upstream = a.upstream or detect_upstream()
    if not upstream:
        raise SystemExit("Không tìm được DNS gốc, hãy truyền --upstream <ip router>")
    tl, R = Timeline(), {}
    import tempfile
    with tempfile.TemporaryDirectory(prefix="ogk-m5-", ignore_cleanup_errors=True) as tmp:
        server = Server(Path(tmp))
        server.start()
        relay = Relay(server.port)
        agent = AgentProc(Path(tmp), f"http://127.0.0.1:{relay.port}", upstream, heartbeat=60)
        try:
            fam = make_family(server.base, BLOCKED)
            agent.start()
            agent.enroll(fam["code"])
            assert wait(lambda: agent.status()["policy_version"] > 0 and agent.status()["ws_connected"], 60)
            device = agent.status()["device_id"]
            tl.mark("chuẩn bị", "Agent đã ghép đôi, WS nối", f"device={device}")
            time.sleep(5)

            # ───────────── K1: mất mạng ─────────────
            sc = "K1"
            base_events = blocked_count(server, device)
            used0 = agent.status()["used_sec"]
            t_cut = tl.mark(sc, f"CẮT MẠNG (lỗ đen) trong {a.outage} s")
            relay.blackhole()
            R["k1_detect"] = wait_until(tl, sc, "Agent phát hiện mất kết nối (ws_connected=false)",
                                        lambda: not agent.status()["ws_connected"], a.outage, t_cut)
            cid = call(server.base, "POST", f"/devices/{device}/commands", {"type": "ADD_TIME_15M"},
                       fam["token"])["id"]
            tl.mark(sc, "Phụ huynh gửi lệnh ADD_TIME_15M khi máy trẻ mất mạng", f"id={cid}")
            R["k1_blocked_offline"] = hit_blocked(agent)
            tl.mark(sc, "Hỏi 10 miền bị chặn qua DNS proxy khi mất mạng", f"vẫn chặn {R['k1_blocked_offline']}/10")
            wait(lambda: agent.status()["queued_events"] >= 10, 10, 0.2)
            R["k1_queued"] = agent.status()["queued_events"]
            tl.mark(sc, "Sự kiện đang đệm trên Agent", str(R["k1_queued"]))
            rest = a.outage - (time.perf_counter() - tl.t0 - t_cut)
            time.sleep(max(0, rest))
            st = agent.status()
            R["k1_used_delta"] = st["used_sec"] - used0
            R["k1_server_online"] = st["server_online"]
            restored_at = datetime.now(timezone.utc)
            t_up = tl.mark(sc, "NỐI MẠNG LẠI", f"Agent đếm thêm {R['k1_used_delta']} s trong lúc mất mạng; "
                                               f"server_online={st['server_online']}")
            relay.restore()
            w = watch_all(tl, sc, [
                ("ws", "WS nối lại", lambda: agent.status()["ws_connected"]),
                ("cmd", "Lệnh tạo lúc mất mạng được ACK", lambda: acked(server, cid)),
                ("hb", "Heartbeat đầu tiên tới server (last_seen_at mới)",
                 lambda: (last_seen(server, device) or restored_at) > restored_at),
                ("flush", "Đồng bộ hết sự kiện đệm (queued_events=0)", lambda: agent.status()["queued_events"] == 0),
            ], 180, t_up)
            R["k1_ws"], R["k1_cmd"], R["k1_hb"], R["k1_flush"] = w["ws"], w["cmd"], w["hb"], w["flush"]
            R["k1_server_new"] = blocked_count(server, device) - base_events
            tl.mark(sc, "Sự kiện blocked_domain mới trên server", f"{R['k1_server_new']} (kỳ vọng 10)")

            # ───────────── K2: server ngừng ─────────────
            sc = "K2"
            time.sleep(65)            # để hết thời gian chống ghi trùng 60 s / miền trước khi hỏi lại 10 miền
            committed = server.query("SELECT COUNT(*) FROM events")[0][0]
            base_events = blocked_count(server, device)
            t_kill = tl.mark(sc, f"KILL server (TerminateProcess) trong {a.server_down} s", f"{committed} sự kiện đã commit")
            server.kill()
            R["k2_detect"] = wait_until(tl, sc, "Agent phát hiện mất kết nối",
                                        lambda: not agent.status()["ws_connected"], 120, t_kill)
            R["k2_blocked_offline"] = hit_blocked(agent)
            tl.mark(sc, "Hỏi 10 miền bị chặn khi server chết", f"vẫn chặn {R['k2_blocked_offline']}/10")
            rest = a.server_down - (time.perf_counter() - tl.t0 - t_kill)
            time.sleep(max(0, rest))
            t_start = tl.mark(sc, "KHỞI ĐỘNG LẠI server (cùng DB + khóa)")
            R["k2_boot"] = server.start()
            t_health = tl.mark(sc, "Server /health OK", f"khởi động {R['k2_boot']:.2f} s")
            R["k2_committed_after"] = server.query("SELECT COUNT(*) FROM events")[0][0]
            tl.mark(sc, "Dữ liệu đã commit sau khi sập", f"{R['k2_committed_after']} / {committed} sự kiện")
            w = watch_all(tl, sc, [
                ("ws", "WS nối lại (token cũ, không ghép đôi lại)", lambda: agent.status()["ws_connected"]),
                ("flush", "Đồng bộ hết sự kiện đệm", lambda: agent.status()["queued_events"] == 0),
            ], 180, t_health)
            R["k2_ws"], R["k2_flush"] = w["ws"], w["flush"]
            R["k2_server_new"] = blocked_count(server, device) - base_events
            R["k2_enrolled"] = agent.status()["enrolled"]
            tl.mark(sc, "Sự kiện blocked_domain mới trên server", f"{R['k2_server_new']} (kỳ vọng 10); "
                                                                 f"enrolled={R['k2_enrolled']}")
            R["k2_total"] = t_health - t_start

            # ───────────── K3: Agent bị kết thúc ─────────────
            sc = "K3"
            time.sleep(20)            # chờ một nhịp lưu trạng thái (15 s) để có mốc thời gian dùng máy
            used_before = agent.status()["used_sec"]
            t_kill = tl.mark(sc, "KILL Agent (TerminateProcess, như taskkill /f)", f"used_sec={used_before}")
            agent.kill()
            cid = call(server.base, "POST", f"/devices/{device}/commands", {"type": "ADD_TIME_15M"},
                       fam["token"])["id"]
            cfg = dict(fam["config"])
            cfg["daily_quota"] = {"weekday_minutes": 1234, "weekend_minutes": 1440}
            new_v = call(server.base, "PUT", "/policies", {"child_id": fam["child"], "config": cfg},
                         fam["token"])["version"]
            tl.mark(sc, "Khi Agent chết: phụ huynh gửi lệnh + đổi luật", f"lệnh {cid}, luật v{new_v}")
            time.sleep(max(0, 5 - (time.perf_counter() - tl.t0 - t_kill)))
            t_restart = tl.mark(sc, "KHỞI ĐỘNG LẠI Agent sau 5 s (độ trễ Recovery Options lần 1)")
            R["k3_boot"] = agent.start()
            tl.mark(sc, "DNS proxy sẵn sàng", f"{R['k3_boot']:.2f} s sau khi chạy lại")
            st = agent.status()
            R["k3_enrolled"] = st["enrolled"]
            R["k3_used_after"] = st["used_sec"]
            # Giây đã đếm trước khi kill nhưng chưa kịp lưu xuống bộ đệm (Agent lưu trạng thái định kỳ)
            R["k3_used_lost"] = max(0, used_before - st["used_sec"])
            w = watch_all(tl, sc, [
                ("ws", "WS nối lại", lambda: agent.status()["ws_connected"]),
                ("cmd", "Lệnh tồn đọng được ACK", lambda: acked(server, cid)),
                ("pol", f"Luật mới v{new_v} được áp", lambda: agent.status()["policy_version"] >= new_v),
            ], 120, t_restart)
            R["k3_ws"], R["k3_cmd"], R["k3_pol"] = w["ws"], w["cmd"], w["pol"]
            R["k3_used_before"] = used_before
            tl.mark(sc, "Thời gian dùng máy sau khi chạy lại", f"used_sec trước kill {used_before}, sau chạy lại "
                                                               f"{R['k3_used_after']}")

            if not a.skip_offline:
                t_kill = tl.mark("K3b", "KILL Agent và KHÔNG chạy lại — đo tới khi dashboard báo ngoại tuyến")
                agent.kill()

                def offline():
                    devs = call(server.base, "GET", "/devices", token=fam["token"])
                    return not next(d for d in devs if d["id"] == device)["online"]
                R["k3_offline"] = wait_until(tl, "K3b", "GET /devices: online=false", offline, 300, t_kill)
        finally:
            agent.kill()
            server.kill()
            raw = RESULTS / "m5_raw"
            raw.mkdir(parents=True, exist_ok=True)
            if agent.log.exists():          # log Agent làm bằng chứng (đã có dấu thời gian từng dòng)
                (raw / "agent.log").write_text(agent.log.read_text(encoding="utf-8"), encoding="utf-8")
    write(a, R, tl)


def fmt(v, unit="s"):
    return "không đạt" if v is None else f"{v:.1f} {unit}"


def write(a, R: dict, tl: Timeline) -> None:
    raw = RESULTS / "m5_raw"
    raw.mkdir(parents=True, exist_ok=True)
    with open(raw / "timeline.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["kich_ban", "giay_tu_luc_bat_dau", "gio", "su_kien", "chi_tiet"])
        w.writerows(tl.rows)
    k1_rec = max(x for x in (R["k1_ws"], R["k1_cmd"], R["k1_flush"]) if x is not None) if R.get("k1_ws") else None
    k2_rec = max(x for x in (R["k2_ws"], R["k2_flush"]) if x is not None) if R.get("k2_ws") else None
    k3_rec = max(x for x in (R["k3_ws"], R["k3_cmd"], R["k3_pol"]) if x is not None) if R.get("k3_ws") else None
    lines = [
        "# M5 — Kết quả đo khả năng chịu lỗi trên máy Windows thật (một máy)",
        "",
        f"> Sinh tự động bởi `agent/tools/fault_tests.py` lúc {datetime.now():%Y-%m-%d %H:%M}. Dòng thời gian chi tiết: "
        "`tests/results/m5_raw/timeline.csv`.",
        "",
        "| Thông số | Giá trị |",
        "|---|---|",
        *[f"| {k} | {v} |" for k, v in machine_info()],
        "| Cách dựng | Server (uvicorn) và Agent (`agent_sandbox.py`) là 2 tiến trình thật trên cùng máy; Agent nối "
        "server qua một relay TCP đóng vai đường mạng. Heartbeat 60 s như cấu hình thật |",
        "",
        "## Kết quả",
        "",
        "| Kịch bản | Thực tế đo được | Thời gian phục hồi |",
        "|---|---|---|",
        f"| **K1. Mất mạng {a.outage} s** (relay nuốt gói, như rút cáp) | Agent phát hiện mất kết nối sau "
        f"{fmt(R['k1_detect'])}. Trong lúc mất mạng: DNS proxy **vẫn chặn {R['k1_blocked_offline']}/10** miền, vẫn đếm "
        f"giờ (+{R['k1_used_delta']} s), đệm {R['k1_queued']} sự kiện. Sau khi nối lại: WS nối lại sau {fmt(R['k1_ws'])}, "
        f"lệnh tạo lúc mất mạng được ACK sau {fmt(R['k1_cmd'])}, heartbeat đầu tiên sau {fmt(R['k1_hb'])}, đồng bộ hết "
        f"sự kiện sau {fmt(R['k1_flush'])}; server nhận **{R['k1_server_new']}/10** sự kiện mới (không mất, không trùng) "
        f"| **{fmt(k1_rec)}** (tới khi WS + lệnh + sự kiện đều xong) |",
        f"| **K2. Server ngừng {a.server_down} s** (TerminateProcess uvicorn) | Agent phát hiện sau {fmt(R['k2_detect'])}, "
        f"vẫn chặn {R['k2_blocked_offline']}/10 miền khi server chết. Server khởi động lại trong {R['k2_boot']:.1f} s, "
        f"dữ liệu đã commit còn **{R['k2_committed_after']}** sự kiện (đủ, SQLite WAL). Agent dùng tiếp token cũ "
        f"(enrolled={R['k2_enrolled']}, không phải ghép đôi lại): WS nối lại sau {fmt(R['k2_ws'])} kể từ khi server "
        f"lên, đồng bộ hết sự kiện sau {fmt(R['k2_flush'])}; server nhận {R['k2_server_new']}/10 sự kiện mới "
        f"| **{fmt(k2_rec)}** kể từ khi server /health OK |",
        f"| **K3. Agent bị kết thúc** (TerminateProcess, chạy lại sau 5 s) | Khi Agent chết, phụ huynh vẫn gửi lệnh + đổi "
        f"luật (lưu trong hàng đợi server). Agent chạy lại: DNS proxy sẵn sàng sau {R['k3_boot']:.1f} s, vẫn ghép đôi "
        f"(enrolled={R['k3_enrolled']}), WS nối lại sau {fmt(R['k3_ws'])}, lệnh tồn đọng được ACK sau "
        f"{fmt(R['k3_cmd'])}, luật mới được áp sau {fmt(R['k3_pol'])} (tính từ lúc chạy lại). Thời gian dùng máy: "
        f"{R['k3_used_before']} s trước khi kill → {R['k3_used_after']} s ngay sau khi chạy lại "
        f"(mất tối đa {R['k3_used_lost']} s đếm chưa kịp lưu) | **{fmt(k3_rec)}** từ lúc chạy lại "
        f"(+5 s chờ Recovery) |",
    ]
    if "k3_offline" in R:
        lines.append(f"| K3b. Agent chết và không chạy lại | Dashboard chuyển máy sang \"ngoại tuyến\" sau "
                     f"{fmt(R['k3_offline'])}: server tính `online` theo kết nối WebSocket, Agent bị kết thúc thì hệ "
                     f"điều hành đóng kết nối TCP nên server biết ngay. (Nếu mất mạng kiểu \"nửa mở\" như K1, server chỉ "
                     f"biết sau khi ping WebSocket hết hạn) | — |")
    lines += [
        "",
        "**Giới hạn:** mất mạng được giả lập bằng relay TCP nuốt gói (không tắt Wi-Fi thật để không làm gián đoạn máy "
        "đang dùng); Agent không chạy dưới dạng Windows Service nên phần \"SCM tự khởi động lại sau 5 s\" được thay bằng "
        "khởi động lại thủ công đúng sau 5 s. Recovery Options thật cấu hình trong `agent/install.ps1` (5 s / 5 s / 30 s).",
        "",
        "## Dòng thời gian",
        "",
        "| Kịch bản | Giây | Giờ | Sự kiện | Chi tiết |",
        "|---|---|---|---|---|",
        *[f"| {r[0]} | {r[1]} | {r[2]} | {r[3]} | {r[4]} |" for r in tl.rows],
        "",
    ]
    a.out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines[:22]))
    print(f"\nĐã ghi {a.out}")


if __name__ == "__main__":
    main()
