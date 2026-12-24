"""Kiểm chứng thủ công phần gọi Win32 của Agent trên máy Windows thật — chỉ các phép KHÔNG cần admin và KHÔNG để lại
thay đổi trên máy.

  python agent/tools/win32_checks.py

Kiểm: DPAPI phạm vi máy (protect/unprotect), phiên console + người dùng + có phải Administrators không (F5), phiên của
tiến trình, MachineGuid / dấu vân tay thiết bị, probe (GetLastInputInfo, GetForegroundWindow), ACL `harden_dir` trên một
thư mục tạm (rồi trả quyền + xóa), đọc DNS card mạng (netguard), đọc chính sách trình duyệt hiện có.
KHÔNG chạy: khóa phiên (LockWorkStation / WTSDisconnectSession — sẽ khóa màn hình của bạn), đặt tường lửa, ghi registry
HKLM, cài service — các phần này cần admin, kiểm bằng tests/live/ (kết quả tests/results/live/).
Kết quả: tests/results/win32_checks.md
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import time
from datetime import datetime
from pathlib import Path

from _harness import ROOT, machine_info, utf8_console

from agent.service import netguard, winsys  # noqa: E402

rows: list[tuple[str, str, str, str]] = []


def check(name: str, func_desc: str):
    def deco(fn):
        t0 = time.perf_counter()
        try:
            result, ok = fn()
        except Exception as e:                      # ghi lại đúng lỗi thật, không che
            result, ok = f"Lỗi: {type(e).__name__}: {e}", False
        rows.append((name, func_desc, f"{result} ({(time.perf_counter() - t0) * 1000:.0f} ms)",
                     "✅" if ok else ("⚠️" if ok is None else "❌")))
        return fn
    return deco


@check("DPAPI phạm vi máy", "`winsys.protect` / `unprotect` (CryptProtectData, LOCAL_MACHINE)")
def _dpapi():
    secret = os.urandom(32)
    blob = winsys.protect(secret)
    back = winsys.unprotect(blob)
    return f"mã hóa 32 byte → blob {len(blob)} byte, giải lại khớp={back == secret}, blob khác bản rõ={secret not in blob}", \
        back == secret and secret not in blob


@check("Phiên console đang dùng", "`winsys.active_console_session` (WTSGetActiveConsoleSessionId)")
def _session():
    sid = winsys.active_console_session()
    return f"session id = {sid}", sid is not None


@check("Người dùng của phiên", "`winsys.session_user` (WTSQuerySessionInformation)")
def _user():
    sid = winsys.active_console_session()
    user = winsys.session_user(sid) if sid is not None else None
    return f"có tên người dùng: {'có' if user else 'không'} (không in tên để giữ riêng tư)", bool(user)


@check("Tài khoản đang dùng máy có thuộc Administrators? (F5)", "`winsys.session_user_is_admin`")
def _admin():
    import win32api
    import win32security
    sid = winsys.active_console_session()
    v = winsys.session_user_is_admin(sid)
    # Cùng logic so nhóm, chạy trên token của chính tiến trình này (không cần đặc quyền)
    token = win32security.OpenProcessToken(win32api.GetCurrentProcess(), win32security.TOKEN_QUERY)
    admins = win32security.CreateWellKnownSid(win32security.WinBuiltinAdministratorsSid, None)
    groups = win32security.GetTokenInformation(token, win32security.TokenGroups)
    in_admins = any(s == admins for s, _a in groups)
    if v is None:
        note = ("`WTSQueryUserToken` trả lỗi khi không chạy bằng SYSTEM (cần SeTcbPrivilege) — **đúng như thiết kế**, service "
                "thật chạy LocalSystem nên gọi được. Cùng logic so nhóm trên token tiến trình hiện tại: tài khoản này "
                f"{'**thuộc** Administrators (SID deny-only khi UAC lọc) → Agent sẽ báo `child_account_is_admin=true`' if in_admins else 'không thuộc Administrators'}")
        return note, None
    return f"{'thuộc' if v else 'không thuộc'} Administrators", True


@check("Phiên của một tiến trình", "`winsys.process_session(os.getpid())` (ProcessIdToSessionId)")
def _proc_session():
    s1, s2 = winsys.process_session(os.getpid()), winsys.active_console_session()
    return f"tiến trình hiện tại ở session {s1}, console session {s2}", s1 is not None


@check("MachineGuid + dấu vân tay thiết bị", "`winsys.machine_guid`, `device_fingerprint`")
def _fp():
    g, fp = winsys.machine_guid(), winsys.device_fingerprint()
    return f"đọc được MachineGuid ({len(g)} ký tự); fingerprint là SHA-256 {len(fp)} hex, không chứa GUID thô={g not in fp}", \
        bool(g) and len(fp) == 64 and g not in fp


@check("Probe: thời gian không thao tác", "`probe.idle_seconds` (GetLastInputInfo)")
def _idle():
    from agent.service import probe
    a = probe.idle_seconds()
    time.sleep(1.2)
    b = probe.idle_seconds()
    return f"idle {a:.1f} s → {b:.1f} s sau 1,2 s (tăng khi không chạm chuột/phím)", b >= 0


@check("Probe: ứng dụng tiền cảnh", "`probe.foreground_pid` (GetForegroundWindow)")
def _fg():
    import psutil
    from agent.service import probe
    pid = probe.foreground_pid()
    name = psutil.Process(pid).name() if pid else None
    return f"pid {pid} → `{name}`", pid is not None


@check("ACL thư mục dữ liệu (F5)", "`winsys.harden_dir` trên thư mục tạm, rồi trả quyền + xóa")
def _acl():
    d = Path(tempfile.mkdtemp(prefix="ogk-acl-"))
    try:
        ok_set = winsys.harden_dir(d)
        try:
            (d / "thu.txt").write_text("x")
            blocked = False
        except PermissionError:
            blocked = True
        out = subprocess.run(["icacls", str(d)], capture_output=True, text=True, encoding="utf-8",
                             errors="replace").stdout
        aces = [ln.strip().split(" ")[-1] for ln in out.splitlines()[0:4] if ":" in ln]
        return (f"đặt DACL={ok_set}; tài khoản không elevated ghi vào thư mục: "
                f"{'**bị từ chối**' if blocked else 'vẫn ghi được'}; ACE: {', '.join(aces) or '?'}"), ok_set and blocked
    finally:
        # Chủ sở hữu luôn có WRITE_DAC: trả về quyền kế thừa rồi xóa, không để lại gì trên máy
        subprocess.run(["icacls", str(d), "/reset", "/T", "/Q"], capture_output=True)
        subprocess.run(["icacls", str(d), "/grant", f"{os.environ.get('USERNAME', '')}:(OI)(CI)F", "/T", "/Q"],
                       capture_output=True)
        import shutil
        shutil.rmtree(d, ignore_errors=True)


@check("Đọc DNS của card mạng (netguard)", "`netguard.read_adapter_dns` (PowerShell Get-NetAdapter / Get-DnsClientServerAddress)")
def _dns():
    ad = netguard.read_adapter_dns()
    ups = netguard.original_upstreams(ad)
    return f"{len(ad)} mục card/họ địa chỉ, DNS gốc IPv4: {', '.join(ups) or 'không đọc được'}", bool(ups)


@check("Chính sách DoH của trình duyệt đang có", "đọc HKLM\\SOFTWARE\\Policies (không ghi)")
def _policies():
    import winreg
    found = []
    for path, name, *_ in netguard.BROWSER_POLICIES:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as k:
                found.append(f"{name}={winreg.QueryValueEx(k, name)[0]}")
        except OSError:
            pass
    return (f"đang đặt: {', '.join(found)}" if found else
            "chưa có chính sách nào (đúng: chỉ service quyền SYSTEM mới đặt)"), None


def main() -> None:
    utf8_console()
    lines = [
        "# Kiểm chứng thủ công phần Win32 của Agent (máy Windows thật, không admin)", "",
        f"> Sinh bởi `agent/tools/win32_checks.py` lúc {datetime.now():%Y-%m-%d %H:%M}. ✅ đạt · ⚠️ cần lưu ý · ❌ lỗi.", "",
        "| Thông số | Giá trị |", "|---|---|", *[f"| {k} | {v} |" for k, v in machine_info()], "",
        "| Hạng mục | Hàm | Kết quả thật | |", "|---|---|---|---|",
        *[f"| {a} | {b} | {c} | {d} |" for a, b, c, d in rows], "",
        "**Chưa kiểm ở đây (cần admin hoặc sẽ khóa màn hình của người chạy):** `lock_session` / `LockWorkStation`, "
        "`launch_in_session` (cần quyền SYSTEM), `netguard.apply_firewall`, `apply_browser_policies`, đặt DNS card mạng, "
        "cài và gỡ Windows Service, Recovery Options. Kiểm bằng tests/live/ (ca 1, 4, 13, 16, 20, 21 trong tests/results/live/README.md).", ""]
    out = ROOT / "tests" / "results" / "win32_checks.md"
    out.write_text("\n".join(lines), encoding="utf-8")
    print("\n".join(lines))


if __name__ == "__main__":
    main()
