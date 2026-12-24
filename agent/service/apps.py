"""App Controller (F2) và thống kê thời gian tiền cảnh của ứng dụng (F3).

Nhận diện ứng dụng bằng HAI dấu hiệu:
  1. tên tiến trình (game.exe)                — dễ hiểu, nhưng đổi tên tệp là né được;
  2. SHA-256 của tệp thực thi (nếu phụ huynh khai) — đổi tên, chép sang thư mục khác vẫn cùng mã băm.
Kiểm thử nghiệm thu: chép notepad.exe thành game.exe -> vẫn bị nhận ra đúng (mã băm trùng).

An toàn khi kết thúc tiến trình:
  * CHỈ xét tiến trình thuộc phiên của trẻ (không đụng dịch vụ hệ thống ở phiên 0).
  * KHÔNG BAO GIỜ kết thúc tiến trình lõi của Windows (danh sách CRITICAL) và tiến trình của chính Agent.
  * Chế độ whitelist chỉ áp lên chương trình nằm NGOÀI thư mục Windows, nên không làm hỏng hệ điều hành.
Mỗi lần chặn đều sinh sự kiện blocked_app và gửi lý do cho Tray UI (NT4: không chặn im lặng).
"""
from __future__ import annotations

import hashlib
import logging
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from . import winsys
from .domains import Classifier

log = logging.getLogger("ogk.apps")

CRITICAL = frozenset({
    "system", "system idle process", "registry", "memory compression", "secure system",
    "smss.exe", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe", "lsaiso.exe",
    "svchost.exe", "explorer.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "ctfmon.exe",
    "taskhostw.exe", "runtimebroker.exe", "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "searchhost.exe", "searchapp.exe", "lockapp.exe", "logonui.exe", "userinit.exe", "conhost.exe",
    "dllhost.exe", "textinputhost.exe", "applicationframehost.exe", "securityhealthsystray.exe",
    "audiodg.exe", "spoolsv.exe", "wudfhost.exe", "consent.exe", "pythonservice.exe",
})
NOTIFY_WINDOW = 30          # giây: cùng một ứng dụng bị mở lại liên tục thì chỉ báo/ghi 1 lần mỗi 30 s
HASH_MAX_BYTES = 1 << 30    # bỏ qua tệp > 1 GB (game khổng lồ) để không đọc đĩa quá lâu


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    name: str
    exe: str | None
    create_time: float

    @property
    def key(self) -> tuple[int, float]:
        return self.pid, self.create_time       # PID có thể bị tái sử dụng -> ghép thêm thời điểm tạo


@dataclass(frozen=True)
class Block:
    proc: ProcInfo
    reason: str          # blacklist | whitelist | budget
    rule: str            # tên luật khớp (tên ứng dụng phụ huynh đặt, hoặc tên nhóm)
    by_hash: bool = False


def _psutil_list() -> list[ProcInfo]:
    import psutil
    out = []
    for p in psutil.process_iter(["pid", "name", "exe", "create_time"]):
        info = p.info
        if info.get("name"):
            out.append(ProcInfo(info["pid"], info["name"], info.get("exe"), info.get("create_time") or 0.0))
    return out


def _psutil_kill(proc: ProcInfo) -> bool:
    import psutil
    try:
        p = psutil.Process(proc.pid)
        if abs(p.create_time() - proc.create_time) > 1:     # PID đã thuộc tiến trình khác
            return False
        p.kill()                                             # TerminateProcess
        return True
    except (psutil.NoSuchProcess, psutil.AccessDenied):
        return False


class AppController:
    def __init__(self, classifier: Classifier, *,
                 list_processes: Callable[[], list[ProcInfo]] = _psutil_list,
                 kill: Callable[[ProcInfo], bool] = _psutil_kill,
                 session_of: Callable[[int], int | None] = winsys.process_session,
                 system_root: str | None = None):
        self.classifier = classifier
        self._list, self._kill, self._session_of = list_processes, kill, session_of
        root = system_root if system_root is not None else os.environ.get("SystemRoot", r"C:\Windows")
        self.system_root = os.path.normcase(root) if root else None
        self._hash_cache: dict[tuple[str, int, int], str] = {}
        self.procs: dict[int, ProcInfo] = {}           # ảnh chụp lần quét gần nhất (pid -> tiến trình)

    # ───────── băm tệp ─────────
    def sha256_of(self, exe: str | None) -> str | None:
        """SHA-256 của tệp thực thi, có cache theo (đường dẫn, kích thước, thời điểm sửa)."""
        if not exe:
            return None
        try:
            st = os.stat(exe)
        except OSError:
            return None
        key = (exe, st.st_size, int(st.st_mtime))
        if key in self._hash_cache:
            return self._hash_cache[key]
        if st.st_size > HASH_MAX_BYTES:
            return None
        h = hashlib.sha256()
        try:
            with open(exe, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        except OSError:
            return None
        digest = h.hexdigest()
        if len(self._hash_cache) > 2000:
            self._hash_cache.clear()
        self._hash_cache[key] = digest
        return digest

    def _in_system_dir(self, exe: str | None) -> bool:
        if not exe or not self.system_root:
            return False
        return os.path.normcase(exe).startswith(self.system_root + os.sep)

    # ───────── luật ─────────
    def violation(self, proc: ProcInfo, rules: dict, exhausted: frozenset[str]) -> Block | None:
        name = proc.name.lower()
        mode = rules.get("mode", "blacklist")
        if mode == "blacklist":
            blacklist = rules.get("blacklist", [])
            for r in blacklist:
                if r["name"].lower() == name:
                    return Block(proc, "blacklist", r["name"])
            hashes = {r["sha256"].lower(): r["name"] for r in blacklist if r.get("sha256")}
            if hashes:
                digest = self.sha256_of(proc.exe)
                if digest in hashes:
                    return Block(proc, "blacklist", hashes[digest], by_hash=True)
        else:   # whitelist: chỉ cho chạy ứng dụng trong danh sách
            if not self._in_system_dir(proc.exe):
                allowed = False
                for r in rules.get("whitelist", []):
                    if r.get("sha256"):
                        # Có mã băm thì BẮT BUỘC khớp mã băm: không né được bằng cách đặt tên game thành tên được phép
                        if self.sha256_of(proc.exe) == r["sha256"].lower():
                            allowed = True
                            break
                    elif r["name"].lower() == name:
                        allowed = True
                        break
                if not allowed:
                    return Block(proc, "whitelist", proc.name)
        if exhausted:
            cat = self.classifier.app_category(name)
            if cat in exhausted:
                return Block(proc, "budget", cat)
        return None

    def scan(self, session_id: int | None, rules: dict, exhausted: frozenset[str] = frozenset(),
             protected_pids: frozenset[int] = frozenset(), enforce: bool = True) -> list[Block]:
        """Quét tiến trình của phiên `session_id`; kết thúc tiến trình vi phạm. Trả danh sách đã chặn."""
        procs = self._list()
        self.procs = {p.pid: p for p in procs}
        if session_id is None or not enforce:
            return []
        blocked = []
        for p in procs:
            if p.pid in protected_pids or p.name.lower() in CRITICAL or p.pid == os.getpid():
                continue
            if self._session_of(p.pid) != session_id:
                continue
            b = self.violation(p, rules, exhausted)
            if b and self._kill(p):
                log.info("Đã chặn %s (pid %s): %s/%s%s", p.name, p.pid, b.reason, b.rule,
                         " [khớp SHA-256]" if b.by_hash else "")
                blocked.append(b)
        return blocked

    def lookup(self, pid: int | None) -> ProcInfo | None:
        if pid is None:
            return None
        return self.procs.get(pid)


class AppUsage:
    """Cộng thời gian TIỀN CẢNH (đã trừ rảnh/khóa máy) cho từng ứng dụng -> app_start / app_stop.

    Báo cáo của server lấy tổng `app_stop.duration_sec` làm thời lượng dùng máy, nên tại mỗi giây chỉ
    MỘT ứng dụng (ứng dụng đang ở tiền cảnh) được cộng — hai ứng dụng chạy song song không bị đếm đôi.
    Ứng dụng chạy lâu được "chốt" mỗi 10 phút để báo cáo của phụ huynh luôn gần thời gian thực và để
    Agent bị tắt đột ngột cũng mất tối đa 10 phút số liệu ứng dụng (tổng thời gian vẫn còn nguyên)."""

    def __init__(self, record: Callable[..., object], flush_interval: float = 600,
                 clock: Callable[[], float] = time.monotonic):
        self._record, self.flush_interval, self._clock = record, flush_interval, clock
        self.sessions: dict[tuple[int, float], dict] = {}

    def account(self, counted: float, fg: ProcInfo | None) -> None:
        if fg is None or counted == 0:
            return
        s = self.sessions.get(fg.key)
        if s is None:
            if counted < 0:
                return
            s = self.sessions[fg.key] = {"name": Path(fg.name).name.lower(), "fg": 0.0, "since": self._clock()}
            self._record("app_start", s["name"])
        s["fg"] = max(0.0, s["fg"] + counted)

    def _emit(self, s: dict) -> None:
        if s["fg"] >= 1:
            self._record("app_stop", s["name"], s["fg"])
        s["fg"], s["since"] = 0.0, self._clock()

    def reap(self, alive: set[tuple[int, float]]) -> None:
        """Ứng dụng đã thoát -> app_stop với thời gian tiền cảnh tích lũy."""
        for key in [k for k in self.sessions if k not in alive]:
            self._emit(self.sessions.pop(key))

    def periodic_flush(self) -> None:
        now = self._clock()
        for s in self.sessions.values():
            if now - s["since"] >= self.flush_interval:
                self._emit(s)

    def flush_all(self) -> None:
        """Dừng service / sang ngày mới / xóa dữ liệu."""
        for s in self.sessions.values():
            self._emit(s)
        self.sessions.clear()
