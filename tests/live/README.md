# Nghiệm thu với service THẬT (cần quyền admin)

Bộ script đã dùng ngày 2026-11-22 để chạy 26 ca nghiệm thu (theo tiêu chí của đề) cùng M1/M3/M4/M6 trên một máy Windows thật
có cài service. Kết quả nằm ở [`tests/results/live/README.md`](../results/live/README.md).

> ⚠️ Các script này **đổi DNS card mạng, thêm luật tường lửa, khóa màn hình (4 lần), lùi đồng hồ 3 giờ, tạo rồi xóa
> một tài khoản Windows tạm** (`ogk-be-na`). Nên chạy trên máy ảo hoặc máy lab. Bước cuối gỡ hợp pháp và kiểm máy
> đã về nguyên trạng. Bộ test tự động (`python tests/run_all.py`) **không** gọi các script này.

## Chuẩn bị

- Một venv đã cài `pip install -r tests\requirements.txt playwright`, cùng Chrome hoặc Edge.
- Gọi `<py>` là đường dẫn `python.exe` của venv đó. Script admin phải nhận `-Py <py>`, vì PowerShell admin không kế thừa
  venv đang kích hoạt.
- Tên card mạng mặc định là `Wi-Fi`; khác thì truyền thêm `-Wifi "Ethernet"`.
- Trạng thái chạy (DB server, chứng chỉ, `family.json`) nằm trong `%TEMP%\ogk-live` (đổi bằng `OGK_LIVE_STATE`).

## Trình tự

| Bước | Lệnh | Quyền | Làm gì |
|---|---|---|---|
| 0 | `<py> tests\live\run_server.py` (để chạy suốt) | thường | Server TLS `https://127.0.0.1:8443`, chứng chỉ tự ký + mã ghim |
| 1 | `.\tests\live\1_admin_cai_dat.ps1 -Py <py>` | **admin** | Cài Python 3.12 "for all users" + Wireshark (winget), `agent\install.ps1`, ghép đôi |
| 2 | `<py> tests\live\accept_a.py` | thường | Ca 1, 8–18, 20a, 22–24; dùng `sleep.exe` của Git làm "game.exe" |
| 3 | `<py> tests\live\lock_seq.py` rồi `<py> tests\live\case04.py` | thường | Ca 2–3 (quota), 16 (Khóa ngay), 5b (Win+L), 4 (lịch). **Máy khóa 4 lần**, mở khóa như bình thường |
| 4 | `<py> tests\live\case25.py`, `<py> tests\live\scenes.py` | thường | Ca 25 qua HTTPS; ảnh popup Tray + Chrome cho video |
| 5 | `.\tests\live\3_admin_m1_kill_taikhoan.ps1 -Py <py>` | **admin** | M1 (`pktmon` → `.pcapng`), M3 #9 (kill service), M3 #8 / ca 19 (tài khoản thường) |
| 6 | `.\tests\live\4_admin_m6_dns_tray.ps1 -Py <py>` | **admin** | M6 (`Set-Date` −3 giờ rồi trả lại), ca 13 (đổi DNS), DNS của tài khoản khác, ca 20b, đồng bộ giờ |
| 7 | `<py> tests\live\ws_shot.py <pcapng> "<bộ lọc>" <ảnh.png>` | thường | Ảnh Wireshark cho M1 |
| 8 | `<py> tests\live\final_cases.py` | thường | Ca 26 (xóa tài khoản) → ghép đôi lại → ca 21 (gỡ hợp pháp) |
| 9 | `.\tests\live\6_admin_go_cai_dat.ps1 -Py <py>` | **admin** | Ca 21 lần nữa (1 lần sai = 1 lần đếm), xóa service + thư mục, **kiểm máy về nguyên trạng** |

Mỗi bước ghi log/JSON vào `tests/results/live/`. `lib.py` chứa tiện ích chung (API HTTPS, IPC tới service, phát hiện
màn hình khóa qua input desktop, `nslookup`).
