"""OGK-Agent Service — lõi chạy trên máy Windows của trẻ (phụ trách: Hùng).

Các module (đọc theo thứ tự này để hiểu luồng):
  config.py      cấu hình + đường dẫn %ProgramData%\\OpenGuardKids
  winsys.py      MỌI lời gọi Win32 (DPAPI, ACL, phiên người dùng, khóa máy) — có bản thay thế khi không phải Windows
  store.py       bộ đệm SQLite cục bộ: policy, hàng đợi sự kiện, bộ đếm, bí mật (DPAPI)
  clock.py       đồng hồ tin cậy (monotonic + giờ máy chủ) — chống chỉnh giờ (M6)
  policy.py      kiểm HMAC policy + đọc luật (quota, lịch 7×48, ngoại tuyến)
  screentime.py  bộ đếm thời gian thực, cảnh báo 10/5/1, ân hạn 60 s, khóa
  apps.py        App Controller: nhận diện bằng SHA-256, kết thúc tiến trình + lý do
  domains.py     quyết định chặn/cho phép tên miền, SafeSearch, DoH, phân loại 6 nhóm
  dnswire.py     mã hóa/giải mã gói tin DNS (RFC 1035)
  dns_proxy.py   DNS proxy 127.0.0.1:53 (UDP + TCP)
  events.py      tạo sự kiện đúng lược đồ F3 (idempotency_key, tối thiểu dữ liệu)
  api.py         HTTPS tới server, ghim chứng chỉ, tự refresh token
  ws_client.py   WebSocket nhận lệnh khẩn (< 5 s)
  sync.py        vòng heartbeat 60 s, tải policy, gửi sự kiện, xử lý lệnh
  ipc.py         kênh 127.0.0.1 + token cục bộ cho Tray UI (Vinh) và session probe
  probe.py       tiến trình nhỏ trong phiên của trẻ: đo thời gian rảnh, ứng dụng tiền cảnh
  netguard.py    đặt DNS hệ thống = 127.0.0.1, tường lửa chặn DNS/DoT/DoH vượt rào
  agent.py       bộ điều phối: nối tất cả lại, vòng lặp 1 giây
  winservice.py  vỏ Windows Service (pywin32) + Recovery Options
  __main__.py    dòng lệnh: install / run / enroll / status / uninstall ...
"""
__version__ = "1.0.0"
