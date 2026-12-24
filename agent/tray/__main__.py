"""Chạy: python -m agent.tray. Windows: icon thật; --window để xem cửa sổ trên máy dev."""
from __future__ import annotations

import argparse
import math
import queue
import sys
import threading
import time

from .controller import TrayController, countdown, minutes_text, notice_text, status_text, transparency_text
from agent.service.ipc import IpcClient

PRIVACY = """OpenGuard Kids đồng hành cùng em

Ứng dụng ghi lại gì?
• Tên ứng dụng và thời gian em hoạt động.
• Tên miền trang web, không phải nội dung trang hay đường dẫn đầy đủ.
• Những lần bị chặn, luật bố mẹ đặt và lời nhắn em tự gửi.

Ứng dụng KHÔNG đọc tin nhắn, email, tài liệu; không ghi phím hay chụp màn hình.

Ai được xem?
Em và bố mẹ xem cùng báo cáo về em. Quản trị viên chỉ xem số liệu tổng hợp.

Em có quyền gì?
Em được xem luật, xem bố mẹ đã thay đổi gì, xin thêm giờ hoặc báo chặn nhầm.
Khi bị chặn, em được biết lý do và biết đó là luật của bố mẹ.
Tổng đài bảo vệ trẻ em 111 và các cổng giáo dục được bảo vệ không bị chặn.

Lưu bao lâu?
Sự kiện và yêu cầu trên máy chủ tự xóa sau 90 ngày. Bộ đệm trên máy xóa khi gửi thành công.
Nhật ký thay đổi được lưu riêng; hiện chưa có hạn tự xóa.
Bố mẹ có thể xóa dữ liệu hoạt động hoặc gỡ ứng dụng bằng mật khẩu của bố mẹ.

Biểu tượng luôn hiện để em biết. Khi chưa ghép đôi, ứng dụng chưa ghi nhận hoạt động.
"""


class TrayApp:
    def __init__(self, window_only: bool = False):
        import tkinter as tk
        from tkinter import ttk

        self.tk, self.ttk = tk, ttk
        self.root = tk.Tk()
        self.root.title("OpenGuard Kids · Góc của em")
        # Kích thước theo tỉ lệ màn hình (Tray nhận biết DPI, xem main()): laptop scaling 125–150 % vẫn đủ chỗ cho tab
        self.scale = max(1.0, self.root.winfo_fpixels("1i") / 96)
        self.root.geometry(self.px(720, 650))
        self.root.minsize(int(550 * self.scale), int(470 * self.scale))
        self.root.configure(bg="#f7f8f2")
        self.stop = threading.Event()
        self.icon_ready = threading.Event()
        self.messages = queue.Queue()
        self.icon = None
        self.status = {}
        self.last_status_at = time.monotonic()
        self.blocked_subject = ""
        self.notices = []
        self.window_only = window_only or sys.platform != "win32"
        self.controller = TrayController(lambda: IpcClient.from_info(
            "tray" if self.window_only or self.icon_ready.is_set() else "cli", timeout=8))
        self.popups = []
        self.data_generation = 0
        self._build()
        self.root.protocol("WM_DELETE_WINDOW", self.hide)
        self.root.after(100, self._drain)
        self.root.after(1000, self._countdown)

    def px(self, w: int, h: int) -> str:
        """Chuỗi geometry "WxH" đã nhân tỉ lệ DPI (kích thước thiết kế ở 96 DPI)."""
        return f"{int(w * self.scale)}x{int(h * self.scale)}"

    def _build(self):
        tk, ttk = self.tk, self.ttk
        style = ttk.Style()
        style.configure("TFrame", background="#f7f8f2")
        style.configure("TLabel", background="#f7f8f2", foreground="#184d3e", font=("Segoe UI", 10))
        style.configure("Title.TLabel", font=("Segoe UI", 22, "bold"))
        style.configure("Clock.TLabel", font=("Segoe UI", 35, "bold"))
        body = ttk.Frame(self.root, padding=22)
        body.pack(fill="both", expand=True)
        ttk.Label(body, text="◈ OpenGuard Kids", style="Title.TLabel").pack(anchor="w")
        ttk.Label(body, text="Rõ ràng với em. Cùng em cân bằng mỗi ngày.").pack(anchor="w", pady=(6, 12))
        self.clock_var = tk.StringVar(value="Đang kết nối…")
        self.status_var = tk.StringVar(value="Đang chờ service trên máy của em.")
        self.connection_var = tk.StringVar(value="")
        ttk.Label(body, textvariable=self.clock_var, style="Clock.TLabel").pack(anchor="w")
        ttk.Label(body, textvariable=self.status_var, wraplength=int(640 * self.scale)).pack(anchor="w", pady=4)
        ttk.Label(body, textvariable=self.connection_var, wraplength=int(640 * self.scale)).pack(anchor="w", pady=(0, 12))
        actions = ttk.Frame(body)
        actions.pack(fill="x", pady=(0, 15))
        ttk.Button(actions, text="Xin thêm 15 phút", command=lambda: self.request_dialog("more_time")).pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="Em nghĩ bị chặn nhầm", command=lambda: self.request_dialog("unblock", self.blocked_subject)).pack(side="left")
        ttk.Button(actions, text="Em đã làm xong nhiệm vụ", command=self.task_dialog).pack(side="left", padx=8)
        self.book = ttk.Notebook(body)
        self.book.pack(fill="both", expand=True)
        self.views = {}
        for name in ("Thông báo", "Hôm nay của em", "Luật của gia đình", "Nhiệm vụ của em", "Bố mẹ thay đổi gì?", "Lời nhắn của em", "Riêng tư"):
            frame = ttk.Frame(self.book)
            self.book.add(frame, text=name)
            text = tk.Text(frame, wrap="word", font=("Segoe UI", 10), bg="white", fg="#243d35", relief="flat", padx=14, pady=14)
            scroll = ttk.Scrollbar(frame, command=text.yview)
            text.configure(yscrollcommand=scroll.set)
            scroll.pack(side="right", fill="y")
            text.pack(fill="both", expand=True)
            text.configure(state="disabled")
            self.views[name] = text
        self._text("Riêng tư", PRIVACY)
        bottom = ttk.Frame(body)
        bottom.pack(fill="x", pady=(12, 0))
        self.refresh_button = ttk.Button(bottom, text="Làm mới báo cáo & luật", command=self.refresh)
        self.refresh_button.pack(side="left")
        ttk.Button(bottom, text="Ghép đôi", command=self.enroll_dialog).pack(side="left", padx=8)
        ttk.Button(bottom, text="Gỡ hợp pháp", command=self.uninstall_dialog).pack(side="right")

    def _text(self, name, value):
        widget = self.views[name]
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", value)
        widget.configure(state="disabled")

    def show(self):
        self.root.deiconify()
        self.root.lift()

    def hide(self):
        if self.icon and self.icon_ready.is_set():
            self.root.withdraw()
        else:
            self.close()

    def close(self):
        from tkinter import messagebox
        if not messagebox.askokcancel("Đóng giao diện?", "Service có thể mở lại giao diện để luôn minh bạch với em. Muốn gỡ ứng dụng, dùng nút Gỡ hợp pháp.", parent=self.root):
            return
        self._quit()

    def _quit(self):
        self.stop.set()
        if self.icon:
            self.icon.stop()
        self.root.destroy()

    def work(self, action, success, button=None):
        if button:
            button.configure(state="disabled")
        def run():
            try:
                result = action()
                self.messages.put(("callback", lambda result=result: success(result)))
            except Exception as error:
                # Không log request/response: có thể chứa token hoặc mật khẩu phụ huynh.
                message = str(error) if not isinstance(error, OSError) else "Chưa kết nối được service hoặc máy chủ. Em thử lại sau nhé."
                self.messages.put(("error", message))
            finally:
                if button:
                    self.messages.put(("callback", lambda: button.configure(state="normal") if button.winfo_exists() else None))
        threading.Thread(target=run, daemon=True).start()

    def refresh(self):
        generation = self.data_generation
        def show(data):
            if generation != self.data_generation:
                return
            for name, value in transparency_text(data).items():
                self._text(name, value)
            self._draw_today(data.get("report") or {})
        self.work(self.controller.transparency, show, self.refresh_button)

    def _draw_today(self, report):
        """F3: tab 'Hôm nay của em' có hình minh họa (đồng hồ + thanh màu) đặt phía trên phần chữ."""
        view = self.views["Hôm nay của em"]
        for old in view.winfo_children():          # hình của lần làm mới trước
            old.destroy()
        s = self.scale
        apps = list(report.get("top_apps") or [])[:5]
        sites = list(report.get("top_domains") or [])[:5]
        width = max(int(520 * s), view.winfo_width() - int(50 * s))
        height = int((112 + 2 * 40 + (max(1, len(apps)) + max(1, len(sites))) * 32) * s)
        canvas = self.tk.Canvas(view, width=width, height=height, bg="white", highlightthickness=0)
        green, muted = "#184d3e", "#748079"
        # Đồng hồ: hình tròn, vạch giờ, kim chỉ 10 giờ 10 phút
        cx, cy, r = 44 * s, 50 * s, 34 * s
        canvas.create_oval(cx - r, cy - r, cx + r, cy + r, fill="#e6efc5", outline=green, width=max(2, int(3 * s)))
        for k in range(12):
            angle = math.radians(k * 30)
            canvas.create_line(cx + 0.78 * r * math.sin(angle), cy - 0.78 * r * math.cos(angle),
                               cx + 0.92 * r * math.sin(angle), cy - 0.92 * r * math.cos(angle), fill=green, width=2)
        canvas.create_line(cx, cy, cx - 0.42 * r, cy - 0.28 * r, fill=green, width=max(3, int(4 * s)), capstyle="round")
        canvas.create_line(cx, cy, cx + 0.55 * r, cy - 0.40 * r, fill=green, width=max(2, int(3 * s)), capstyle="round")
        canvas.create_oval(cx - 4 * s, cy - 4 * s, cx + 4 * s, cy + 4 * s, fill=green, outline=green)
        canvas.create_text(96 * s, 30 * s, anchor="w", text="Hôm nay em đã dùng máy", font=("Segoe UI", 11), fill=muted)
        canvas.create_text(96 * s, 62 * s, anchor="w", text=minutes_text(report.get("total_usage_minutes")),
                           font=("Segoe UI", 22, "bold"), fill=green)
        colors = ["#98b477", "#e7b75f", "#6fa8c9", "#d98c7a", "#a58cc9"]

        def bars(top, title, rows, key, label, none):
            canvas.create_text(4 * s, top + 14 * s, anchor="w", text=title, font=("Segoe UI", 11, "bold"), fill=green)
            y = top + 40 * s
            if not rows:
                canvas.create_text(4 * s, y + 8 * s, anchor="w", text=none, font=("Segoe UI", 10), fill=muted)
                return y + 32 * s
            biggest = max(1.0, *(float(row.get(key) or 0) for row in rows))
            x0, x1, h = 190 * s, width - 120 * s, 14 * s
            for i, row in enumerate(rows):
                color = colors[i % len(colors)]
                name = str(row.get("subject", ""))
                name = name if len(name) <= 22 else name[:21] + "…"
                canvas.create_oval(4 * s, y, 4 * s + h, y + h, fill=color, outline=color)
                canvas.create_text(26 * s, y + h / 2, anchor="w", text=name, font=("Segoe UI", 10), fill="#243d35")
                canvas.create_rectangle(x0, y, x1, y + h, fill="#eef1e9", outline="")
                end = x0 + max(h, (x1 - x0) * float(row.get(key) or 0) / biggest)
                canvas.create_rectangle(x0, y, end, y + h, fill=color, outline="")
                canvas.create_text(x1 + 10 * s, y + h / 2, anchor="w", text=label(row.get(key)),
                                   font=("Segoe UI", 10), fill="#243d35")
                y += 32 * s
            return y

        y = bars(112 * s, "Ứng dụng em dùng nhiều nhất", apps, "minutes", minutes_text, "Hôm nay em chưa dùng ứng dụng nào.")
        bars(y + 8 * s, "Trang web em đã mở", sites, "count", lambda n: f"{n} lần", "Hôm nay em chưa mở trang web nào.")
        view.configure(state="normal")
        view.window_create("1.0", window=canvas)
        view.insert("1.1", "\n\n")
        view.configure(state="disabled")

    def _poll_status(self):
        while not self.stop.is_set():
            try:
                status = self.controller.ipc("GET", "/v1/status", timeout=8)
                self.messages.put(("status", status))
            except Exception:
                self.messages.put(("connection", "Chưa liên lạc được service. Đồng hồ tạm dừng; đang thử kết nối lại."))
            self.stop.wait(3)

    def _poll_notices(self):
        after, boot = 0, None
        while not self.stop.is_set():
            try:
                info = self.controller.ipc("GET", "/v1/hello")
                if info.get("boot_id") != boot:
                    boot, after = info.get("boot_id"), 0
                if info.get("announce"):
                    self.messages.put(("notice", {"kind": "announce", "message": info["announce"]}))
                result = self.controller.ipc("GET", f"/v1/notifications?after={after}&wait=25", timeout=35)
                after = result["last"]
                for note in result.get("items", []):
                    self.messages.put(("notice", note))
            except Exception:
                self.stop.wait(3)

    def _drain(self):
        from tkinter import messagebox
        try:
            for _ in range(100):
                kind, value = self.messages.get_nowait()
                if kind == "callback":
                    value()
                elif kind == "status":
                    was_enrolled = self.status.get("enrolled")
                    self.status, self.last_status_at = value, time.monotonic()
                    self.status_var.set(status_text(value))
                    connection = "Đã kết nối máy chủ" if value.get("server_online") else "Máy đang ngoại tuyến — vẫn dùng luật đã lưu"
                    if value.get("child_account_is_admin"):
                        connection += ". Bố mẹ cần chuyển tài khoản của em sang tài khoản thường."
                    self.connection_var.set(connection if value.get("enrolled") else "Nhờ bố mẹ tạo mã ghép đôi trên dashboard.")
                    if value.get("enrolled") and not was_enrolled:
                        self.refresh()
                    if not value.get("enrolled") and was_enrolled:
                        self.data_generation += 1
                        self.notices.clear()
                        self.blocked_subject = ""
                        self._text("Thông báo", "Máy đã được gỡ. Không còn ghi nhận hoạt động.")
                        for popup in self.popups:
                            if popup.winfo_exists():
                                popup.destroy()
                        self.popups.clear()
                        for name in ("Hôm nay của em", "Luật của gia đình", "Bố mẹ thay đổi gì?", "Lời nhắn của em"):
                            self._text(name, "Máy đã được gỡ. Không còn ghi nhận hoạt động.")
                elif kind == "connection":
                    self.connection_var.set(value)
                elif kind == "notice":
                    self.notify(value)
                elif kind == "error":
                    messagebox.showwarning("OpenGuard Kids", value, parent=self.root)
                elif kind == "show":
                    self.show()
                elif kind == "exit":
                    self.close()
        except queue.Empty:
            pass
        if not self.stop.is_set():
            self.root.after(100, self._drain)

    def _countdown(self):
        remaining = self.status.get("remaining_sec")
        elapsed = time.monotonic() - self.last_status_at
        # Service là nguồn sự thật: không tiếp tục suy đoán khi mẫu trạng thái đã cũ.
        if elapsed > 10:
            self.clock_var.set("Đang kết nối…")
        elif not self.status.get("enrolled"):
            self.clock_var.set("Chưa ghép đôi")
        else:
            self.clock_var.set(countdown(remaining))
        if self.icon:
            self.icon.title = ("OpenGuard Kids · " + self.clock_var.get())[:127]
        self.root.after(1000, self._countdown)

    def notify(self, note):
        message = notice_text(note)
        self.notices.append(time.strftime("%H:%M") + " · " + message)
        self.notices = self.notices[-100:]
        self._text("Thông báo", "\n\n".join(reversed(self.notices)))
        if note.get("kind") in ("blocked_domain", "blocked_app"):
            self.blocked_subject = note.get("subject", "")
        if self.icon:
            try:
                self.icon.notify(message, "OpenGuard Kids")
            except Exception:
                pass
        # Cảnh báo quan trọng vẫn hiện rõ ngay cả khi thông báo hệ điều hành bị tắt.
        if note.get("kind") in ("warning", "grace", "blocked_domain", "blocked_app", "locked", "announce", "request_decided",
                                "paused", "pause_ended", "task_rewarded"):
            self.popup(note)
        if note.get("kind") in ("policy_updated", "request_decided"):
            self.refresh()

    def popup(self, note):
        tk, ttk = self.tk, self.ttk
        self.popups = [window for window in self.popups if window.winfo_exists()]
        if len(self.popups) >= 3:
            self.popups.pop(0).destroy()
        window = tk.Toplevel(self.root)
        self.popups.append(window)
        window.title("OpenGuard Kids · Lời nhắc cho em")
        window.attributes("-topmost", True)
        window.geometry(self.px(420, 230))
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=notice_text(note), wraplength=int(375 * self.scale)).pack(anchor="w", pady=(0, 15))
        if note.get("kind") in ("blocked_domain", "blocked_app"):
            ttk.Label(frame, text="Luật do bố mẹ đặt · " + str(note.get("subject", "")), wraplength=int(375 * self.scale)).pack(anchor="w")
            ttk.Button(frame, text="Em nghĩ bị chặn nhầm", command=lambda: (window.destroy(), self.request_dialog("unblock",note.get("subject", "")))).pack(anchor="w", pady=10)
        ttk.Button(frame, text="Em đã hiểu", command=window.destroy).pack(anchor="e", pady=5)

    def request_dialog(self, kind, subject=""):
        tk, ttk = self.tk, self.ttk
        window = tk.Toplevel(self.root)
        window.title("Xin thêm giờ" if kind == "more_time" else "Em nghĩ bị chặn nhầm")
        window.geometry(self.px(440, 300))
        frame = ttk.Frame(window, padding=20)
        frame.pack(fill="both", expand=True)
        subject_var = tk.StringVar(value=subject)
        if kind == "unblock":
            ttk.Label(frame, text="Tên miền hoặc ứng dụng bị chặn").pack(anchor="w")
            ttk.Entry(frame, textvariable=subject_var).pack(fill="x", pady=(5, 12))
        ttk.Label(frame, text="Em muốn nhắn gì với bố mẹ? (tối đa 200 ký tự)").pack(anchor="w")
        message = tk.Text(frame, height=5, wrap="word", font=("Segoe UI",10))
        message.pack(fill="x", pady=8)
        def sent(result):
            from tkinter import messagebox
            window.destroy()
            messagebox.showinfo("Đã gửi lời nhắn", "Bố mẹ đã nhận yêu cầu. Em xem câu trả lời ở tab Lời nhắn của em nhé.", parent=self.root)
            self.refresh()
        def submit():
            # Đọc widget trên luồng Tk; luồng mạng chỉ nhận bản sao giá trị.
            requested_subject, requested_message = subject_var.get(), message.get("1.0", "end").strip()
            self.work(lambda: self.controller.request(kind, requested_subject, requested_message), sent, send)
        send = ttk.Button(frame, text="Gửi cho bố mẹ", command=submit)
        send.pack(anchor="e", pady=8)

    def task_dialog(self):
        """F1: danh sách nhiệm vụ đang mở, mỗi nhiệm vụ một nút 'Em đã làm xong'."""
        def show(tasks):
            tk, ttk = self.tk, self.ttk
            from tkinter import messagebox
            open_tasks = [t for t in tasks if t.get("status") == "open"]
            if not open_tasks:
                messagebox.showinfo("Nhiệm vụ", "Hiện em không có nhiệm vụ nào đang chờ.", parent=self.root)
                return
            window = tk.Toplevel(self.root)
            window.title("Nhiệm vụ của em")
            frame = ttk.Frame(window, padding=20)
            frame.pack(fill="both", expand=True)
            ttk.Label(frame, text="Em làm xong việc nào thì bấm vào đó. Bố mẹ sẽ xác nhận rồi thưởng giờ.").pack(anchor="w", pady=(0, 10))
            def done(_):
                window.destroy()
                messagebox.showinfo("Đã báo bố mẹ", "Bố mẹ đã nhận được. Khi bố mẹ xác nhận, em sẽ được cộng giờ.", parent=self.root)
                self.refresh()
            for task in open_tasks:
                row = ttk.Frame(frame)
                row.pack(fill="x", pady=4)
                ttk.Label(row, text=f"{task['title']} (+{task['reward_minutes']} phút)", wraplength=int(330 * self.scale)).pack(side="left")
                button = ttk.Button(row, text="Em đã làm xong")
                button.configure(command=lambda t=task, b=button: self.work(lambda: self.controller.claim_task(t["id"]), done, b))
                button.pack(side="right")
        self.work(self.controller.tasks, show)

    def enroll_dialog(self):
        from tkinter import simpledialog
        code = simpledialog.askstring("Ghép đôi với bố mẹ", "Nhập mã 8 ký tự bố mẹ tạo trên dashboard:", parent=self.root)
        if not code:
            return
        code = code.strip().upper()
        if len(code) != 8 or not code.isalnum() or not code.isascii():
            from tkinter import messagebox
            messagebox.showwarning("Mã chưa đúng", "Mã gồm đúng 8 chữ cái hoặc chữ số.", parent=self.root)
            return
        self.work(lambda: self.controller.ipc("POST", "/v1/enroll", {"code":code}), lambda _: self.notify({"message":"Đã ghép đôi. Em xem luật cùng bố mẹ nhé!"}))

    def uninstall_dialog(self):
        from tkinter import simpledialog, messagebox
        if not messagebox.askokcancel("Gỡ hợp pháp", "Nhờ bố mẹ xác nhận bằng mật khẩu. Sau khi được máy chủ chấp nhận, service trả mạng về nguyên trạng và dừng. Bố mẹ chạy lệnh remove để xóa đăng ký service.", parent=self.root):
            return
        password = simpledialog.askstring("Xác nhận của phụ huynh", "Mật khẩu tài khoản phụ huynh:", show="*", parent=self.root)
        if password:
            self.work(lambda: self.controller.ipc("POST", "/v1/uninstall", {"parent_password":password}, timeout=30), lambda _: (messagebox.showinfo("Đã xác nhận", "Service đang dừng và khôi phục mạng. Sau khi service dừng, bố mẹ chạy python -m agent.service remove bằng quyền quản trị để hoàn tất.", parent=self.root), self._quit()))

    def _start_icon(self):
        if self.window_only:
            return
        try:
            import pystray
            from PIL import Image, ImageDraw
            image = Image.new("RGBA", (64,64), (0,0,0,0))
            draw = ImageDraw.Draw(image)
            draw.rounded_rectangle((2,2,62,62), radius=15, fill="#184d3e")
            draw.polygon([(32,12),(49,20),(47,40),(32,53),(17,40),(15,20)], fill="#deebba")
            draw.line([(23,32),(30,39),(42,25)], fill="#184d3e", width=5)
            def open_ui(*_): self.messages.put(("show",None))
            self.icon = pystray.Icon("OpenGuardKids", image, "OpenGuard Kids", pystray.Menu(
                pystray.MenuItem("Mở góc của em", open_ui, default=True),
                pystray.MenuItem("Đóng giao diện", lambda *_: self.messages.put(("exit",None)))))
            def run_icon():
                try:
                    def ready(icon):
                        icon.visible = True
                        self.icon_ready.set()
                    self.icon.run(setup=ready)
                except Exception:
                    self.icon = None
                finally:
                    self.icon_ready.clear()
                    if not self.stop.is_set():
                        self.messages.put(("show",None))
            threading.Thread(target=run_icon, daemon=True, name="tray-icon").start()
        except ImportError:
            self.icon = None
            self.connection_var.set("Thiếu pystray/Pillow: giữ cửa sổ hiện để em luôn thấy ứng dụng.")

    def run(self):
        self._start_icon()
        threading.Thread(target=self._poll_status, daemon=True, name="tray-status").start()
        threading.Thread(target=self._poll_notices, daemon=True, name="tray-notices").start()
        self.root.mainloop()


def main():
    parser = argparse.ArgumentParser(description="OpenGuard Kids · Giao diện của trẻ")
    parser.add_argument("--window", action="store_true", help="Chỉ hiện cửa sổ (máy dev không có khay hệ thống)")
    args = parser.parse_args()
    mutex = None
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes
        try:
            # Nhận biết DPI theo từng màn hình: chữ nét trên laptop scaling 125–150 % thay vì bị Windows phóng mờ
            ctypes.windll.shcore.SetProcessDpiAwareness(2)
        except (AttributeError, OSError):
            pass
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateMutexW.restype = wintypes.HANDLE
        kernel.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        mutex = kernel.CreateMutexW(None, False, "Local\\OpenGuardKidsTray")
        if not mutex:
            raise OSError(ctypes.get_last_error(), "Không tạo được mutex Tray")
        if ctypes.get_last_error() == 183:
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle(mutex)
            return
    try:
        TrayApp(args.window).run()
    finally:
        if mutex:
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle(mutex)


if __name__ == "__main__":
    main()
