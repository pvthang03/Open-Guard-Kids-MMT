"""Chạy Tray UI THẬT (biểu tượng khay + cửa sổ) bằng tài khoản thường, tái hiện các tình huống của trẻ và chụp ảnh từng
cửa sổ — bằng chứng nghiệm thu Tray (NT1, NT3, NT4, NT5, F1, F3, F4) khi chưa cài service.

  python agent/tools/tray_showcase.py [--upstream 192.168.1.1]

Tiến trình này CHÍNH LÀ Tray (`agent.tray.__main__.TrayApp`, đúng mã thật), nói chuyện với một OGK-Agent thật
(agent_sandbox.py) qua IPC và với OGK-Server thật. Một luồng phụ đóng vai phụ huynh (gọi API như dashboard) và đóng vai
trẻ (gọi đúng các hàm mà nút bấm trên Tray gọi), rồi chụp cửa sổ bằng PrintWindow — chỉ chụp cửa sổ của Tray, không chụp
phần còn lại của màn hình. Cửa sổ Tray và popup sẽ hiện trên màn hình trong ~3 phút rồi tự đóng.
Kết quả: tests/results/tray/*.png + tests/results/tray/README.md
"""
from __future__ import annotations

import argparse
import ctypes
import ctypes.wintypes
import os
import tempfile
import threading
import time
from datetime import datetime
from pathlib import Path

from _harness import ROOT, AgentProc, Server, call, detect_upstream, make_family, utf8_console, wait

from measure_dns import query  # noqa: E402

OUT = ROOT / "tests" / "results" / "tray"
TABS = ["Thông báo", "Hôm nay của em", "Luật của gia đình", "Nhiệm vụ của em", "Bố mẹ thay đổi gì?",
        "Lời nhắn của em", "Riêng tư"]


def capture(hwnd: int, path: Path) -> None:
    """Chụp đúng một cửa sổ (kể cả khi bị che) bằng PrintWindow + PW_RENDERFULLCONTENT."""
    import win32gui
    import win32ui
    from PIL import Image
    left, top, right, bottom = win32gui.GetWindowRect(hwnd)
    w, h = right - left, bottom - top
    hdc = win32gui.GetWindowDC(hwnd)
    src = win32ui.CreateDCFromHandle(hdc)
    mem = src.CreateCompatibleDC()
    bmp = win32ui.CreateBitmap()
    bmp.CreateCompatibleBitmap(src, w, h)
    mem.SelectObject(bmp)
    ctypes.windll.user32.PrintWindow(hwnd, mem.GetSafeHdc(), 2)
    info = bmp.GetInfo()
    img = Image.frombuffer("RGB", (info["bmWidth"], info["bmHeight"]), bmp.GetBitmapBits(True), "raw", "BGRX", 0, 1)
    win32gui.DeleteObject(bmp.GetHandle())
    mem.DeleteDC()
    src.DeleteDC()
    win32gui.ReleaseDC(hwnd, hdc)
    # Windows 11 có viền vô hình quanh cửa sổ (PrintWindow vẽ thành đen): cắt theo khung thật của DWM
    # (DWMWA_EXTENDED_FRAME_BOUNDS = 9). Tiến trình đã bật nhận biết DPI nên hai hệ tọa độ trùng nhau.
    rect = ctypes.wintypes.RECT()
    if ctypes.windll.dwmapi.DwmGetWindowAttribute(hwnd, 9, ctypes.byref(rect), ctypes.sizeof(rect)) == 0:
        img = img.crop((rect.left - left, rect.top - top, rect.right - left, rect.bottom - top))
    img.save(path)


def main() -> None:
    utf8_console()
    # Nhận biết DPI theo từng màn hình: GetWindowRect, DWM và PrintWindow cùng dùng pixel vật lý (ảnh nét, cắt đúng)
    ctypes.windll.shcore.SetProcessDpiAwareness(2)
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream")
    a = ap.parse_args()
    upstream = a.upstream or detect_upstream()
    OUT.mkdir(parents=True, exist_ok=True)
    shots: list[tuple[str, str]] = []
    tmp = tempfile.mkdtemp(prefix="ogk-tray-")
    server = Server(Path(tmp))
    server.start()
    agent = AgentProc(Path(tmp), server.base, upstream)
    try:
        fam = make_family(server.base, ["restricted-sim-01.example"])
        cfg = dict(fam["config"])
        cfg.update({"daily_quota": {"weekday_minutes": 10, "weekend_minutes": 10}, "eye_break_minutes": 1})
        call(server.base, "PUT", "/policies", {"child_id": fam["child"], "config": cfg}, fam["token"])
        agent.start()
        agent.enroll(fam["code"])
        wait(lambda: agent.status()["policy_version"] > 0 and agent.status()["ws_connected"], 60)
    except BaseException:
        agent.kill()                            # không để lại server / Agent mồ côi khi dựng thất bại
        server.kill()
        raise
    device = agent.status()["device_id"]
    t_enroll = time.monotonic()

    os.environ["OGK_AGENT_DATA"] = str(agent.data)      # Tray đọc public/ipc.json của Agent này
    import sys
    sys.path.insert(0, str(ROOT))
    from agent.tray.__main__ import TrayApp
    from tkinter import messagebox
    problems: list[str] = []

    def log_box(kind):
        def box(title, message, **_):
            # Hộp thoại modal sẽ chặn vòng lặp Tk khi chạy tự động: ghi lại nội dung thay vì hiện
            problems.append(f"{kind}: {title} — {message}")
            print("  [hộp thoại]", kind, title, "—", message)
            return True
        return box
    for name in ("showwarning", "showinfo", "showerror", "askokcancel"):
        setattr(messagebox, name, log_box(name))
    app = TrayApp(window_only=False)
    _notify = app.notify

    def notify_logged(note):
        t0 = time.perf_counter()
        _notify(note)
        print(f"  [{time.strftime('%H:%M:%S')}] Tray xử lý thông báo {note.get('kind')} trong "
              f"{(time.perf_counter() - t0) * 1000:.0f} ms")
    app.notify = notify_logged

    def ui(fn):
        """Chạy fn trên luồng Tk (Tkinter không an toàn đa luồng) và chờ kết quả."""
        box, done = {}, threading.Event()

        def run():
            try:
                box["v"] = fn()
            finally:
                done.set()
        app.messages.put(("callback", run))
        done.wait(60)            # máy bận (DWM tải nặng) thì PrintWindow có thể chậm vài giây
        return box.get("v")

    def popup_text(w) -> str:
        texts = []
        for child in w.winfo_children():
            for sub in child.winfo_children():
                try:
                    texts.append(str(sub.cget("text")))
                except Exception:
                    pass
        return " ".join(texts)

    def shot(name: str, what: str, popup: bool = False, match: str = "") -> None:
        def hwnd():
            if popup:
                alive = [w for w in app.popups if w.winfo_exists() and match in popup_text(w)]
                return int(alive[-1].wm_frame(), 16) if alive else None
            return int(app.root.wm_frame(), 16)
        time.sleep(0.8)

        def grab():
            # Chụp NGAY TRÊN luồng Tk: gọi PrintWindow từ luồng khác phải chờ luồng Tk trả lời WM_PRINT và đã gây
            # kẹt vòng lặp Tk hàng phút ở các lần chạy trước.
            app.root.update_idletasks()
            h = hwnd()
            if h:
                capture(h, OUT / f"{name}.png")
            return bool(h)
        if ui(grab):
            shots.append((f"{name}.png", what))
            print(f"  [{time.strftime('%H:%M:%S')}] chụp", name)
        else:
            print(f"  [{time.strftime('%H:%M:%S')}] KHÔNG chụp được", name)

    def tab(name: str) -> None:
        ui(lambda: app.book.select(TABS.index(name)))

    def close_popups() -> None:
        ui(lambda: [w.destroy() for w in app.popups if w.winfo_exists()])

    def notices_contain(text: str) -> bool:
        return any(text in n for n in app.notices)

    def seed_today_usage() -> None:
        """Số liệu MẪU trong ngày cho tab "Hôm nay của em" (đồng hồ + thanh màu): Agent sandbox mới ghép đôi vài phút
        nên chưa có số liệu đáng kể. Ghi thẳng vào DB của server tạm, cùng cách server/seed.py tạo dữ liệu mẫu."""
        import sqlite3
        from datetime import timedelta, timezone
        now = datetime.now(timezone.utc).replace(tzinfo=None)
        since_midnight = (datetime.now() - datetime.now().replace(hour=0, minute=0, second=0, microsecond=0))
        span = max(60, min(3000, int(since_midnight.total_seconds()) - 60))   # chỉ trong hôm nay (giờ máy)
        apps = [("winword.exe", 1320), ("scratch.exe", 840), ("chrome.exe", 480), ("calc.exe", 240), ("mspaint.exe", 120)]
        sites = [("wikipedia.org", 12), ("khanacademy.org", 9), ("hocmai.vn", 6), ("vietjack.com", 4), ("youtube.com", 3)]
        rows, n = [], 0
        for subject, sec in apps:
            n += 1
            rows.append(("app_stop", subject, sec, now - timedelta(seconds=span * n / 12)))
        for subject, count in sites:
            for _ in range(count):
                n += 1
                rows.append(("domain_query", subject, 0, now - timedelta(seconds=span * (n % 11 + 1) / 12)))
        con = sqlite3.connect(server.db, timeout=10)
        try:
            con.executemany("INSERT INTO events (device_id, child_id, type, subject, duration_sec, timestamp, received_at,"
                            " idempotency_key) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            [(device, fam["child"], typ, subj, sec, ts.strftime("%Y-%m-%d %H:%M:%S.%f"),
                              now.strftime("%Y-%m-%d %H:%M:%S.%f"), f"showcase-{i:04d}")
                             for i, (typ, subj, sec, ts) in enumerate(rows)])
            con.commit()
        finally:
            con.close()

    def scenario():
        try:
            time.sleep(6)
            tab("Thông báo")
            shot("01_khoi_dong", "NT1: Tray vừa mở — đồng hồ thời gian còn lại, thông báo \"ứng dụng đang chạy\"")
            wait(lambda: notices_contain("phút nữa"), 20, 0.2)
            shot("08_canh_bao", "F1: cảnh báo \"Còn 10 phút nữa là hết giờ dùng máy hôm nay\" (quota thử 10 phút)",
                 popup=True, match="phút nữa")
            close_popups()

            # NT4: bị chặn → cửa sổ lý do + ai đặt luật + nút báo chặn nhầm
            query("127.0.0.1", "www.facebook.com", agent.dns_port)
            wait(lambda: notices_contain("Mạng xã hội") or len(app.popups) > 0, 15, 0.2)
            shot("02_popup_bi_chan", "NT4: mở facebook.com (nhóm Mạng xã hội bị chặn) → lý do, \"Luật do bố mẹ đặt\", nút "
                 "\"Em nghĩ bị chặn nhầm\"", popup=True, match="Mạng xã hội")
            close_popups()

            # F1: nhiệm vụ thưởng giờ
            task = call(server.base, "POST", "/tasks", {"child_id": fam["child"], "title": "Đọc sách 20 trang",
                                                        "reward_minutes": 30}, fam["token"])
            ui(app.refresh)
            time.sleep(2.5)
            tab("Nhiệm vụ của em")
            shot("03_tab_nhiem_vu", "F1: tab Nhiệm vụ của em — bố mẹ vừa giao \"Đọc sách 20 trang\" (+30 phút)")
            app.controller.claim_task(task["id"])                  # đúng hàm nút "Em đã làm xong" gọi
            call(server.base, "POST", f"/tasks/{task['id']}/reward", None, fam["token"])
            wait(lambda: notices_contain("thưởng em"), 15, 0.2)
            shot("04_popup_thuong_gio", "F1: bố mẹ xác nhận → Tray báo \"Bố/mẹ thưởng em 30 phút…\"", popup=True, match="thưởng")
            close_popups()

            # NT3: xin thêm giờ → bố mẹ phản hồi
            r = app.controller.request("more_time", message="Con xin thêm 15 phút để làm xong bài toán")
            call(server.base, "POST", f"/requests/{r.request['id']}/decision",
                 {"approve": True, "reply": "Ừ, con làm xong bài rồi nghỉ mắt nhé", "add_to_whitelist": True}, fam["token"])
            wait(lambda: notices_contain("đồng ý"), 15, 0.2)
            shot("05_popup_bo_me_tra_loi", "NT3: em xin thêm 15 phút → bố mẹ đồng ý kèm lời nhắn", popup=True, match="đồng ý")
            close_popups()
            ui(app.refresh)
            time.sleep(2.5)
            tab("Lời nhắn của em")
            shot("06_tab_loi_nhan", "NT3: tab Lời nhắn của em — trạng thái yêu cầu và lời nhắn của bố mẹ")

            # F4: tạm nghỉ của phụ huynh
            call(server.base, "POST", f"/devices/{device}/commands", {"type": "PAUSE_2H"}, fam["token"])
            wait(lambda: notices_contain("tạm nghỉ"), 15, 0.2)
            time.sleep(3.5)                                         # chờ 1 nhịp trạng thái (3 s) để dòng trạng thái đổi
            tab("Thông báo")
            shot("07_tam_nghi", "F4: bố mẹ bật tạm nghỉ 2 giờ — dòng trạng thái + thông báo cho em biết")
            call(server.base, "POST", f"/devices/{device}/commands", {"type": "RESUME_CONTROL"}, fam["token"])
            wait(lambda: notices_contain("kết thúc"), 15, 0.2)
            close_popups()

            # F1 cảnh báo + F3 nghỉ mắt (quota 11 phút, nhắc nghỉ mắt mỗi 1 phút)
            left = 75 - (time.monotonic() - t_enroll)
            if left > 0:
                time.sleep(left)
            wait(lambda: notices_contain("Nghỉ mắt"), 60, 0.5)
            tab("Thông báo")
            shot("09_thong_bao_nghi_mat", "F3: tab Thông báo — có nhắc nghỉ mắt 20-20-20, cảnh báo, tạm nghỉ, thưởng giờ…")

            seed_today_usage()
            what = {10: "NT5, F3: tab Hôm nay của em — đồng hồ tổng thời gian, thanh màu 5 ứng dụng và 5 trang web "
                        "nhiều nhất (số liệu mẫu trong ngày)"}
            for i, name in enumerate(["Hôm nay của em", "Luật của gia đình", "Bố mẹ thay đổi gì?", "Riêng tư"], 10):
                ui(app.refresh) if i == 10 else None
                time.sleep(2 if i == 10 else 0.3)
                tab(name)
                shot(f"{i}_tab_{['hom_nay', 'luat', 'nhat_ky', 'rieng_tu'][i - 10]}", what.get(i, f"NT5: tab {name}"))
                if i == 10:                                     # phần "Trang web em đã mở" nằm dưới, cuộn xuống chụp tiếp
                    ui(lambda: app.views["Hôm nay của em"].yview_moveto(0.33))
                    shot("10b_tab_hom_nay_trang_web", "NT5, F3: tab Hôm nay của em (cuộn xuống) — thanh màu 5 trang web "
                         "mở nhiều nhất, phần chi tiết viết bằng lời dễ hiểu")
                    ui(lambda: app.views["Hôm nay của em"].yview_moveto(0))
        except Exception as e:
            print("Lỗi kịch bản:", type(e).__name__, e)
        finally:
            app.messages.put(("callback", app._quit))

    threading.Thread(target=scenario, daemon=True).start()
    try:
        app.run()
    finally:
        agent.kill()
        server.kill()
    lines = ["# Tray UI chạy thật trên Windows 11 (tài khoản thường)", "",
             f"> Sinh bởi `agent/tools/tray_showcase.py` lúc {datetime.now():%Y-%m-%d %H:%M}. Tray là đúng mã `agent/tray/`, nối "
             "IPC tới OGK-Agent thật (`agent_sandbox.py`) và OGK-Server thật; ảnh chụp riêng từng cửa sổ bằng PrintWindow.", "",
             "| Ảnh | Nội dung |", "|---|---|", *[f"| ![{n}]({n}) `{n}` | {w} |" for n, w in shots], "",
             "Hộp thoại xuất hiện trong lúc chạy: " + ("; ".join(problems) if problems else "không có"), ""]
    (OUT / "README.md").write_text("\n".join(lines), encoding="utf-8")
    print(f"Đã chụp {len(shots)} ảnh vào {OUT}")


if __name__ == "__main__":
    main()
