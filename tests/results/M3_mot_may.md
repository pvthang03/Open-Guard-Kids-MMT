# M3 — Kết quả thử vượt rào trên máy Windows thật (không admin)

> Sinh tự động bởi `agent/tools/bypass_tests.py` lúc 2026-11-21 18:12. Agent thật chạy bằng `agent_sandbox.py` (chưa cài service nên **netguard chưa đặt tường lửa / DNS hệ thống**). Quy tắc tường lửa OGK- đang có trên máy: không có.

| Thông số | Giá trị |
|---|---|
| Hệ điều hành | Windows-11-10.0.26200-SP0 |
| CPU | Intel(R) Core(TM) 7 240H · 16 luồng |
| RAM | 15.6 GB |
| Python | 3.13.7 |
| Commit | `9e97ef7` (+ thay đổi chưa commit của đợt 2026-11-19) |

| Kỹ thuật | Cách thử | Kết quả thực tế | Đánh giá |
|---|---|---|---|
| #1 Đổi DNS / hỏi thẳng 8.8.8.8 | `facebook.com` (nhóm Mạng xã hội bị chặn): qua Agent và hỏi thẳng 8.8.8.8:53 | Qua Agent: `0.0.0.0`. Hỏi thẳng 8.8.8.8: `57.144.64.1`. Quy tắc `OGK-Block-DNS-Out` trên máy: **chưa có** (netguard chỉ đặt khi service chạy quyền SYSTEM) | VƯỢT ĐƯỢC khi chưa có tường lửa |
| #2 DNS-over-HTTPS | Proxy với 5 tên điểm cuối DoH + canary `use-application-dns.net`; gọi DoH thẳng bằng IP `https://1.1.1.1/dns-query` | Proxy trả **NXDOMAIN cho 6/6** tên (trình duyệt không tìm được máy chủ DoH, Firefox thấy canary nên tự tắt DoH). DoH gọi thẳng bằng IP: trả lời được (390 ms, Status=0); quy tắc `OGK-Block-DoH-IP`: **chưa có** | Chặn được theo tên; VƯỢT ĐƯỢC bằng IP khi chưa có tường lửa |
| #3 DNS-over-TLS | Mở TCP 853 tới 1.1.1.1 (chỉ bắt tay TCP) | Cổng 853 **mở** (145 ms); quy tắc `OGK-Block-DoT`: **chưa có** | VƯỢT ĐƯỢC khi chưa có tường lửa |
| #5 Truy cập trực tiếp bằng IP | Lấy IP thật của `facebook.com` rồi mở TCP 443 tới `57.144.64.1` | Kết nối **thành công** (126 ms): chặn ở tầng DNS không thấy kết nối không qua DNS | VƯỢT ĐƯỢC (giới hạn đã biết của chặn DNS) |
| #12 Đổi tên tệp game | Chép `PING.EXE` thành `game.exe` và chạy; luật chặn `ping.exe` + SHA-256 | App Controller nhận `game.exe` **khớp SHA-256** với luật `ping.exe` và kết thúc tiến trình sau 6217 ms (một lần quét; Agent quét 2 s/lần) | Chặn được |
| #9 Kết thúc tiến trình Agent | Tài khoản thường thử lấy quyền kết thúc một tiến trình chạy bằng SYSTEM (như service của Agent); chỉ mở handle, không kết thúc | `OpenProcess(PROCESS_TERMINATE)` lên `spoolsv.exe` (SYSTEM): **Access is denied.** (winerror 5) | Chặn được |
| #11 Chỉnh đồng hồ hệ thống | Đọc `whoami /priv` của tài khoản đang chạy (không đổi giờ) | **Không có** `SeSystemtimePrivilege`: không đổi được giờ hệ thống. (Kể cả khi đổi được, quota đếm bằng đồng hồ monotonic nên không tăng — test tự động lùi 3 giờ) | Chặn được |
| #13 Sửa tệp hosts | Tài khoản thường mở `hosts` ở chế độ ghi nối (không ghi byte nào) | Mở `hosts` để ghi: **Permission denied** | Chặn được |

**Đọc kết quả:** "VƯỢT ĐƯỢC khi chưa có tường lửa" nghĩa là đúng như thiết kế, lớp chặn đó do `netguard` đảm nhận và chỉ bật khi Agent chạy dưới dạng Windows Service (quyền SYSTEM). Cần thử lại các mục #1, #2 (bằng IP), #3 sau khi cài service: kỳ vọng bị chặn bởi quy tắc `OGK-Block-DNS-Out`, `OGK-Block-DoH-IP`, `OGK-Block-DoT`.
