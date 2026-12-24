"""Toàn bộ lời gọi Win32 của Agent nằm trong file này (dễ rà soát, dễ giải thích khi vấn đáp).

Trên hệ điều hành khác Windows (máy dev, CI chạy test) mọi hàm có bản thay thế an toàn, nên các
module logic (đếm giờ, DNS, policy...) kiểm thử được ở bất kỳ đâu.

Nội dung:
  1. DPAPI (phạm vi máy, đúng DOCUMENT §5.1): mã hóa bí mật thiết bị — khóa do Windows quản lý, KHÔNG hardcode.
  2. ACL: thư mục dữ liệu chỉ SYSTEM + Administrators được truy cập.
  3. Phiên người dùng: phiên console đang hoạt động, tên người dùng, phiên của một tiến trình.
  4. Mở tiến trình trong phiên của trẻ (Tray UI, probe) từ service chạy ở phiên 0.
  5. Khóa màn hình từ service (dự phòng khi probe không chạy).
"""
from __future__ import annotations

import base64
import hashlib
import logging
import os
import sys
from pathlib import Path

log = logging.getLogger("ogk.winsys")
IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:   # pragma: no cover - chỉ chạy trên Windows
    import ntsecuritycon
    import win32con
    import win32crypt
    import win32process
    import win32profile
    import win32security
    import win32ts

# Mã sự kiện phiên (WTSSESSION_NOTIFICATION) — service nhận qua SERVICE_CONTROL_SESSIONCHANGE
WTS_CONSOLE_CONNECT, WTS_CONSOLE_DISCONNECT = 1, 2
WTS_SESSION_LOGON, WTS_SESSION_LOGOFF = 5, 6
WTS_SESSION_LOCK, WTS_SESSION_UNLOCK = 7, 8


# ───────────────────────── 1. DPAPI ─────────────────────────
_PLAIN_PREFIX = b"OGK-PLAIN:"   # chỉ xuất hiện khi chạy dev ngoài Windows
CRYPTPROTECT_LOCAL_MACHINE = 0x4


def protect(data: bytes) -> bytes:
    """Mã hóa bằng DPAPI, PHẠM VI MÁY (CRYPTPROTECT_LOCAL_MACHINE) đúng hợp đồng DOCUMENT §5.1.

    Phạm vi máy nghĩa là khóa giải mã gắn với chiếc máy (không gắn với một tài khoản), nên lớp bảo vệ
    thứ hai là ACL: tệp agent.db nằm trong thư mục chỉ SYSTEM + Administrators đọc được -> tài khoản
    thường của trẻ không lấy được bản mã để giải. Mọi thao tác cần bí mật (ghép đôi, gỡ cài đặt) vẫn
    chạy BÊN TRONG service; lệnh CLI chỉ gửi yêu cầu qua IPC.
    """
    if IS_WINDOWS:   # pragma: no cover
        return win32crypt.CryptProtectData(data, "OpenGuardKids", None, None, None, CRYPTPROTECT_LOCAL_MACHINE)
    log.warning("Không có DPAPI (không phải Windows): lưu bí mật dạng thô — CHỈ dùng khi phát triển")
    return _PLAIN_PREFIX + base64.b64encode(data)


def unprotect(blob: bytes) -> bytes:
    if blob.startswith(_PLAIN_PREFIX):
        return base64.b64decode(blob[len(_PLAIN_PREFIX):])
    if IS_WINDOWS:   # pragma: no cover
        _desc, data = win32crypt.CryptUnprotectData(blob, None, None, None, CRYPTPROTECT_LOCAL_MACHINE)
        return data
    raise ValueError("Bản mã DPAPI chỉ giải được trên Windows")


# ───────────────────────── 2. ACL ─────────────────────────
def harden_dir(path: Path, users_can_read: bool = False) -> bool:
    """Đặt DACL được bảo vệ (không kế thừa): SYSTEM + Administrators toàn quyền.

    users_can_read=True thêm quyền ĐỌC cho BUILTIN\\Users — chỉ dùng cho thư mục `public`
    (token IPC để Tray UI kết nối). Trả False nếu không đặt được (không phải Windows).
    """
    path.mkdir(parents=True, exist_ok=True)
    if not IS_WINDOWS:
        try:
            os.chmod(path, 0o755 if users_can_read else 0o700)
        except OSError:
            pass
        return False
    try:   # pragma: no cover
        inherit = win32security.OBJECT_INHERIT_ACE | win32security.CONTAINER_INHERIT_ACE
        dacl = win32security.ACL()
        for well_known in (win32security.WinLocalSystemSid, win32security.WinBuiltinAdministratorsSid):
            sid = win32security.CreateWellKnownSid(well_known, None)
            dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit, ntsecuritycon.FILE_ALL_ACCESS, sid)
        if users_can_read:
            users = win32security.CreateWellKnownSid(win32security.WinBuiltinUsersSid, None)
            dacl.AddAccessAllowedAceEx(win32security.ACL_REVISION, inherit,
                                       ntsecuritycon.FILE_GENERIC_READ | ntsecuritycon.FILE_GENERIC_EXECUTE, users)
        win32security.SetNamedSecurityInfo(
            str(path), win32security.SE_FILE_OBJECT,
            win32security.DACL_SECURITY_INFORMATION | win32security.PROTECTED_DACL_SECURITY_INFORMATION,
            None, None, dacl, None)
        return True
    except Exception:
        log.exception("Không đặt được ACL cho %s", path)
        return False


# ───────────────────────── 3. Phiên người dùng ─────────────────────────
def active_console_session() -> int | None:
    """Id phiên đang ngồi trước màn hình CÓ người đăng nhập; None nếu đang ở màn hình đăng nhập.

    Service chạy ở phiên 0 (cô lập), nên phải hỏi Windows phiên nào là phiên của trẻ."""
    if not IS_WINDOWS:
        return 1                                  # dev: giả lập luôn có người dùng
    try:   # pragma: no cover
        sid = win32ts.WTSGetActiveConsoleSessionId()
        if sid == 0xFFFFFFFF:
            return None
        user = win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, sid, win32ts.WTSUserName)
        return sid if user else None
    except Exception:
        log.debug("WTSGetActiveConsoleSessionId lỗi", exc_info=True)
        return None


def session_user(session_id: int) -> str | None:
    if not IS_WINDOWS:
        return os.environ.get("USER")
    try:   # pragma: no cover
        return win32ts.WTSQuerySessionInformation(win32ts.WTS_CURRENT_SERVER_HANDLE, session_id,
                                                  win32ts.WTSUserName) or None
    except Exception:
        return None


def session_user_is_admin(session_id: int) -> bool | None:
    """Tài khoản đang đăng nhập ở phiên này có thuộc BUILTIN\\Administrators không (đề F5 yêu cầu KHÔNG).

    Đọc danh sách nhóm trong token đăng nhập. Khi bật UAC, token "đã lọc" của admin vẫn chứa SID
    Administrators (thuộc tính deny-only) nên vẫn bị nhận ra là admin. None = không xác định được."""
    if not IS_WINDOWS:
        return None
    try:   # pragma: no cover
        token = win32ts.WTSQueryUserToken(session_id)
        try:
            admins = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)
            groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
            return any(sid == admins for sid, _attrs in groups)
        finally:
            token.Close()
    except Exception:
        log.debug("Không kiểm được nhóm của tài khoản phiên %s", session_id, exc_info=True)
        return None


def process_session(pid: int) -> int | None:
    """Phiên mà tiến trình đang chạy. Dùng để App Controller CHỈ đụng tới tiến trình của trẻ,
    không bao giờ đụng tiến trình hệ thống ở phiên 0."""
    if not IS_WINDOWS:
        return 1
    try:   # pragma: no cover
        return win32ts.ProcessIdToSessionId(pid)
    except Exception:
        return None


# ───────────────────────── 4. Mở tiến trình trong phiên của trẻ ─────────────────────────
def launch_in_session(session_id: int, cmdline: str, cwd: str | None = None) -> int | None:
    """Service (SYSTEM, phiên 0) mở một tiến trình chạy BẰNG QUYỀN CỦA TRẺ trong phiên của trẻ.

    WTSQueryUserToken lấy token đăng nhập của người dùng (cần đặc quyền SE_TCB mà LocalSystem có),
    CreateProcessAsUser chạy tiến trình trên desktop "winsta0\\default". Tiến trình KHÔNG có quyền
    SYSTEM — đúng nguyên tắc đặc quyền tối thiểu. Trả PID hoặc None."""
    if not IS_WINDOWS:
        return None
    try:   # pragma: no cover
        token = win32ts.WTSQueryUserToken(session_id)
        env = win32profile.CreateEnvironmentBlock(token, False)
        si = win32process.STARTUPINFO()
        si.lpDesktop = "winsta0\\default"
        flags = win32con.CREATE_NO_WINDOW | win32con.CREATE_UNICODE_ENVIRONMENT
        h_proc, h_thread, pid, _tid = win32process.CreateProcessAsUser(
            token, None, cmdline, None, None, False, flags, env, cwd, si)
        h_thread.Close()
        h_proc.Close()
        token.Close()
        return pid
    except Exception:
        log.exception("Không mở được tiến trình trong phiên %s: %s", session_id, cmdline)
        return None


# ───────────────────────── 5. Khóa màn hình ─────────────────────────
def lock_session(session_id: int) -> bool:
    """Dự phòng khi probe không chạy: ngắt kết nối phiên console -> Windows quay về màn hình khóa.

    Ứng dụng của trẻ KHÔNG bị đóng (bài đang làm còn nguyên), và màn hình khóa của Windows vẫn
    cho phép các chức năng khẩn cấp của hệ điều hành (NT6) — Agent không chặn gì ở đó."""
    if not IS_WINDOWS:
        return False
    try:   # pragma: no cover
        win32ts.WTSDisconnectSession(win32ts.WTS_CURRENT_SERVER_HANDLE, session_id, False)
        return True
    except Exception:
        log.exception("WTSDisconnectSession lỗi")
        return False


def machine_guid() -> str:
    """MachineGuid do Windows sinh lúc cài đặt (HKLM\\SOFTWARE\\Microsoft\\Cryptography)."""
    if IS_WINDOWS:   # pragma: no cover
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0,
                            winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            return winreg.QueryValueEx(k, "MachineGuid")[0]
    for p in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            return Path(p).read_text().strip()
        except OSError:
            continue
    import uuid
    return str(uuid.getnode())


def device_fingerprint() -> str:
    """sha256(MachineGuid + "ogk") — DOCUMENT §5.1. Gửi GIÁ TRỊ BĂM, không gửi định danh thô của máy (NT2)."""
    return hashlib.sha256((machine_guid() + "ogk").encode()).hexdigest()


def pythonw_path() -> str:
    """Đường dẫn pythonw.exe (không mở cửa sổ console). Trong service, sys.executable là
    pythonservice.exe nên phải suy từ sys.exec_prefix."""
    base = Path(sys.exec_prefix)
    for cand in (base / "pythonw.exe", base / "Scripts" / "pythonw.exe"):
        if cand.is_file():
            return str(cand)
    return sys.executable
