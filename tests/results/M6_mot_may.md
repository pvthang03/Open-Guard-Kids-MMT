# M6 — Kết quả đo chống lệch / chống chỉnh đồng hồ (một máy, không admin)

> Sinh tự động bởi `agent/tools/clock_tests.py` lúc 2026-11-22 14:51. Server thật chạy với đồng hồ lệch (thay `core.clock.utcnow`), Agent thật đọc đồng hồ máy bình thường; ngưỡng cảnh báo `server_skew_warn_sec` = 120 s.

| Thông số | Giá trị |
|---|---|
| Hệ điều hành | Windows-11-10.0.26200-SP0 |
| CPU | Intel(R) Core(TM) 7 240H · 16 luồng |
| RAM | 15.6 GB |
| Python | 3.13.7 |
| Commit | `9e97ef7` (+ thay đổi chưa commit của đợt 2026-11-19) |

| Kịch bản | Agent phát hiện ở heartbeat đầu? | Thời gian từ ghép đôi | Độ lệch Agent ghi log | Sự kiện `clock_skew` trên server | Giờ tin cậy của Agent − giờ máy | Thời gian dùng máy |
|---|---|---|---|---|---|---|
| Server nhanh hơn máy 3 giờ (≈ trẻ lùi đồng hồ 3 giờ) | Có | 0.10 s | +10800 s | Có, 10800 s | +10800 s | 0 s → 0 s |
| Server chậm hơn máy 3 giờ (≈ trẻ tua đồng hồ 3 giờ) | Có | 0.12 s | -10800 s | Có, 10800 s | -10800 s | 0 s → 0 s |
| Lệch 60 s (dưới ngưỡng 120 s) | Không | — | không ghi (đúng: dưới ngưỡng) | Không | +56 s | 0 s → 30 s |

**Đọc kết quả:** "Giờ tin cậy − giờ máy" ≈ độ lệch của server nghĩa là Agent đã bỏ giờ máy, dùng giờ server để tính ngày / lịch; thời gian dùng máy không bị cộng hay trừ theo độ lệch vì quota đếm bằng `time.monotonic()`.
