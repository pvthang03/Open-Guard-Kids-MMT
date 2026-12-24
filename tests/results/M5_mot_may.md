# M5 — Kết quả đo khả năng chịu lỗi trên máy Windows thật (một máy)

> Sinh tự động bởi `agent/tools/fault_tests.py` lúc 2026-11-21 18:55. Dòng thời gian chi tiết: `tests/results/m5_raw/timeline.csv`.

| Thông số | Giá trị |
|---|---|
| Hệ điều hành | Windows-11-10.0.26200-SP0 |
| CPU | Intel(R) Core(TM) 7 240H · 16 luồng |
| RAM | 15.6 GB |
| Python | 3.13.7 |
| Commit | `9e97ef7` (+ thay đổi chưa commit của đợt 2026-11-19) |
| Cách dựng | Server (uvicorn) và Agent (`agent_sandbox.py`) là 2 tiến trình thật trên cùng máy; Agent nối server qua một relay TCP đóng vai đường mạng. Heartbeat 60 s như cấu hình thật |

## Kết quả

| Kịch bản | Thực tế đo được | Thời gian phục hồi |
|---|---|---|
| **K1. Mất mạng 180 s** (relay nuốt gói, như rút cáp) | Agent phát hiện mất kết nối sau 88.0 s. Trong lúc mất mạng: DNS proxy **vẫn chặn 10/10** miền, vẫn đếm giờ (+180 s), đệm 10 sự kiện. Sau khi nối lại: WS nối lại sau 21.1 s, lệnh tạo lúc mất mạng được ACK sau 20.2 s, heartbeat đầu tiên sau 20.1 s, đồng bộ hết sự kiện sau 20.1 s; server nhận **10/10** sự kiện mới (không mất, không trùng) | **21.1 s** (tới khi WS + lệnh + sự kiện đều xong) |
| **K2. Server ngừng 120 s** (TerminateProcess uvicorn) | Agent phát hiện sau 0.1 s, vẫn chặn 10/10 miền khi server chết. Server khởi động lại trong 2.2 s, dữ liệu đã commit còn **11** sự kiện (đủ, SQLite WAL). Agent dùng tiếp token cũ (enrolled=True, không phải ghép đôi lại): WS nối lại sau 0.0 s kể từ khi server lên, đồng bộ hết sự kiện sau 0.1 s; server nhận 10/10 sự kiện mới | **0.1 s** kể từ khi server /health OK |
| **K3. Agent bị kết thúc** (TerminateProcess, chạy lại sau 5 s) | Khi Agent chết, phụ huynh vẫn gửi lệnh + đổi luật (lưu trong hàng đợi server). Agent chạy lại: DNS proxy sẵn sàng sau 0.6 s, vẫn ghép đôi (enrolled=True), WS nối lại sau 0.6 s, lệnh tồn đọng được ACK sau 0.6 s, luật mới được áp sau 0.6 s (tính từ lúc chạy lại). Thời gian dùng máy: 418 s trước khi kill → 410 s ngay sau khi chạy lại (mất tối đa 8 s đếm chưa kịp lưu) | **0.6 s** từ lúc chạy lại (+5 s chờ Recovery) |
| K3b. Agent chết và không chạy lại | Dashboard chuyển máy sang "ngoại tuyến" sau 0.0 s: server tính `online` theo kết nối WebSocket, Agent bị kết thúc thì hệ điều hành đóng kết nối TCP nên server biết ngay. (Nếu mất mạng kiểu "nửa mở" như K1, server chỉ biết sau khi ping WebSocket hết hạn) | — |

**Giới hạn:** mất mạng được giả lập bằng relay TCP nuốt gói (không tắt Wi-Fi thật để không làm gián đoạn máy đang dùng); Agent không chạy dưới dạng Windows Service nên phần "SCM tự khởi động lại sau 5 s" được thay bằng khởi động lại thủ công đúng sau 5 s. Recovery Options thật cấu hình trong `agent/install.ps1` (5 s / 5 s / 30 s).

## Dòng thời gian

| Kịch bản | Giây | Giờ | Sự kiện | Chi tiết |
|---|---|---|---|---|
| chuẩn bị | 6.484 | 18:48:42.748 | Agent đã ghép đôi, WS nối | device=1 |
| K1 | 11.505 | 18:48:47.769 | CẮT MẠNG (lỗ đen) trong 180 s |  |
| K1 | 99.471 | 18:50:15.735 | Agent phát hiện mất kết nối (ws_connected=false) |  |
| K1 | 99.477 | 18:50:15.741 | Phụ huynh gửi lệnh ADD_TIME_15M khi máy trẻ mất mạng | id=1 |
| K1 | 101.49 | 18:50:17.754 | Hỏi 10 miền bị chặn qua DNS proxy khi mất mạng | vẫn chặn 10/10 |
| K1 | 101.52 | 18:50:17.784 | Sự kiện đang đệm trên Agent | 10 |
| K1 | 191.531 | 18:51:47.795 | NỐI MẠNG LẠI | Agent đếm thêm 180 s trong lúc mất mạng; server_online=False |
| K1 | 211.636 | 18:52:07.900 | Heartbeat đầu tiên tới server (last_seen_at mới) |  |
| K1 | 211.657 | 18:52:07.921 | Đồng bộ hết sự kiện đệm (queued_events=0) |  |
| K1 | 211.724 | 18:52:07.988 | Lệnh tạo lúc mất mạng được ACK |  |
| K1 | 212.662 | 18:52:08.926 | WS nối lại |  |
| K1 | 212.729 | 18:52:08.993 | Sự kiện blocked_domain mới trên server | 10 (kỳ vọng 10) |
| K2 | 277.741 | 18:53:14.005 | KILL server (TerminateProcess) trong 120 s | 11 sự kiện đã commit |
| K2 | 277.805 | 18:53:14.069 | Agent phát hiện mất kết nối |  |
| K2 | 279.824 | 18:53:16.087 | Hỏi 10 miền bị chặn khi server chết | vẫn chặn 10/10 |
| K2 | 397.741 | 18:55:14.005 | KHỞI ĐỘNG LẠI server (cùng DB + khóa) |  |
| K2 | 399.915 | 18:55:16.179 | Server /health OK | khởi động 2.17 s |
| K2 | 399.92 | 18:55:16.184 | Dữ liệu đã commit sau khi sập | 11 / 11 sự kiện |
| K2 | 399.946 | 18:55:16.209 | WS nối lại (token cũ, không ghép đôi lại) |  |
| K2 | 400.024 | 18:55:16.287 | Đồng bộ hết sự kiện đệm |  |
| K2 | 400.102 | 18:55:16.366 | Sự kiện blocked_domain mới trên server | 10 (kỳ vọng 10); enrolled=True |
| K3 | 420.108 | 18:55:36.371 | KILL Agent (TerminateProcess, như taskkill /f) | used_sec=418 |
| K3 | 420.177 | 18:55:36.441 | Khi Agent chết: phụ huynh gửi lệnh + đổi luật | lệnh 2, luật v3 |
| K3 | 425.108 | 18:55:41.372 | KHỞI ĐỘNG LẠI Agent sau 5 s (độ trễ Recovery Options lần 1) |  |
| K3 | 425.682 | 18:55:41.945 | DNS proxy sẵn sàng | 0.57 s sau khi chạy lại |
| K3 | 425.701 | 18:55:41.964 | WS nối lại |  |
| K3 | 425.706 | 18:55:41.969 | Lệnh tồn đọng được ACK |  |
| K3 | 425.73 | 18:55:41.994 | Luật mới v3 được áp |  |
| K3 | 425.781 | 18:55:42.045 | Thời gian dùng máy sau khi chạy lại | used_sec trước kill 418, sau chạy lại 410 |
| K3b | 425.781 | 18:55:42.045 | KILL Agent và KHÔNG chạy lại — đo tới khi dashboard báo ngoại tuyến |  |
| K3b | 425.794 | 18:55:42.057 | GET /devices: online=false |  |
