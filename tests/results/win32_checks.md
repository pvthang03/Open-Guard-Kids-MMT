# Kiểm chứng thủ công phần Win32 của Agent (máy Windows thật, không admin)

> Sinh bởi `agent/tools/win32_checks.py` lúc 2026-11-22 14:52. ✅ đạt · ⚠️ cần lưu ý · ❌ lỗi.

| Thông số | Giá trị |
|---|---|
| Hệ điều hành | Windows-11-10.0.26200-SP0 |
| CPU | Intel(R) Core(TM) 7 240H · 16 luồng |
| RAM | 15.6 GB |
| Python | 3.13.7 |
| Commit | `9e97ef7` (+ thay đổi chưa commit của đợt 2026-11-19) |

| Hạng mục | Hàm | Kết quả thật | |
|---|---|---|---|
| DPAPI phạm vi máy | `winsys.protect` / `unprotect` (CryptProtectData, LOCAL_MACHINE) | mã hóa 32 byte → blob 288 byte, giải lại khớp=True, blob khác bản rõ=True (1 ms) | ✅ |
| Phiên console đang dùng | `winsys.active_console_session` (WTSGetActiveConsoleSessionId) | session id = 1 (1 ms) | ✅ |
| Người dùng của phiên | `winsys.session_user` (WTSQuerySessionInformation) | có tên người dùng: có (không in tên để giữ riêng tư) (0 ms) | ✅ |
| Tài khoản đang dùng máy có thuộc Administrators? (F5) | `winsys.session_user_is_admin` | `WTSQueryUserToken` trả lỗi khi không chạy bằng SYSTEM (cần SeTcbPrivilege) — **đúng như thiết kế**, service thật chạy LocalSystem nên gọi được. Cùng logic so nhóm trên token tiến trình hiện tại: tài khoản này **thuộc** Administrators (SID deny-only khi UAC lọc) → Agent sẽ báo `child_account_is_admin=true` (24 ms) | ⚠️ |
| Phiên của một tiến trình | `winsys.process_session(os.getpid())` (ProcessIdToSessionId) | tiến trình hiện tại ở session 1, console session 1 (0 ms) | ✅ |
| MachineGuid + dấu vân tay thiết bị | `winsys.machine_guid`, `device_fingerprint` | đọc được MachineGuid (36 ký tự); fingerprint là SHA-256 64 hex, không chứa GUID thô=True (0 ms) | ✅ |
| Probe: thời gian không thao tác | `probe.idle_seconds` (GetLastInputInfo) | idle 2.0 s → 3.2 s sau 1,2 s (tăng khi không chạm chuột/phím) (1227 ms) | ✅ |
| Probe: ứng dụng tiền cảnh | `probe.foreground_pid` (GetForegroundWindow) | pid 14592 → `Code.exe` (9 ms) | ✅ |
| ACL thư mục dữ liệu (F5) | `winsys.harden_dir` trên thư mục tạm, rồi trả quyền + xóa | đặt DACL=True; tài khoản không elevated ghi vào thư mục: **bị từ chối**; ACE: AUTHORITY\SYSTEM:(OI)(CI)(F), BUILTIN\Administrators:(OI)(CI)(F) (27 ms) | ✅ |
| Đọc DNS của card mạng (netguard) | `netguard.read_adapter_dns` (PowerShell Get-NetAdapter / Get-DnsClientServerAddress) | 2 mục card/họ địa chỉ, DNS gốc IPv4: 192.168.88.1 (1252 ms) | ✅ |
| Chính sách DoH của trình duyệt đang có | đọc HKLM\SOFTWARE\Policies (không ghi) | chưa có chính sách nào (đúng: chỉ service quyền SYSTEM mới đặt) (0 ms) | ⚠️ |

**Chưa kiểm ở đây (cần admin hoặc sẽ khóa màn hình của người chạy):** `lock_session` / `LockWorkStation`, `launch_in_session` (cần quyền SYSTEM), `netguard.apply_firewall`, `apply_browser_policies`, đặt DNS card mạng, cài và gỡ Windows Service, Recovery Options. Kiểm theo HUONG_DAN Phần C (ca 1, 4, 13, 16, 20, 21).
