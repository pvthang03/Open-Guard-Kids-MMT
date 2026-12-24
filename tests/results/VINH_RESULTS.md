# Kết quả phần Vinh — 2026-11-13

Hiện thực trong repository, không xuất bản website, không thay DB thật, không commit/push.
Dashboard phục vụ bởi FastAPI tại `/`. Tray dùng IPC và token child-view.

## Kiểm thử đã chạy

| Bộ kiểm thử | Kết quả | Bằng chứng |
|---|---|---|
| `python -m pytest tests/server -q` | 44 pass (41 backend + 3 static/session UI) | [server_pytest.txt](server_pytest.txt) |
| `python -m pytest tests/agent` | 89 pass (79 cũ + 10 Tray; mở rộng I7) | [agent_pytest.txt](agent_pytest.txt) |
| `node --test tests/dashboard/*.test.mjs` | 8 pass | [dashboard_unit.txt](dashboard_unit.txt) |
| `python tests/dashboard/browser_smoke.py --screenshots tests/results` | 10 kịch bản pass, không lỗi JavaScript | [dashboard_browser.txt](dashboard_browser.txt) |
| Parse Python, `node --check`, `git diff --check` | Không lỗi cú pháp/khoảng trắng | Kiểm trong phiên làm việc |

**Tổng: 141 test tự động + 10 kịch bản browser.** Log agent chạy thêm `-q` ngoài tests/pytest.ini nên
in progress và cảnh báo mà không in dòng tổng kết; exit code 0, 89 test được thu thập và chạy.

Môi trường: macOS ARM64, Python 3.14, Node 26.12.1, Chromium headless có sẵn.
Dependencies cài trong virtualenv tạm `/private/tmp/ogk-vinh-venv`, không sửa Python hệ thống.
Test DNS/TLS/IPC cần socket loopback; sandbox ban đầu chặn bind, sau đó chạy lại với quyền socket.
Browser tạo DB SQLite demo riêng, chạy FastAPI thật, tự dọn server/DB sau khi xong.
Đây không phải xác nhận tương thích trên mọi phiên bản Python/Windows.

## Browser và hình ảnh thực

- Đăng nhập; báo cáo ngày/tuần; tải CSV có xác thực.
- Đủ 336 ô lịch; sửa quota/lịch và lưu API; rời form chưa lưu có xác nhận, hủy vẫn giữ nội dung.
- Duyệt yêu cầu kèm lời nhắn và tạo lệnh thêm 15 phút.
- Mã ghép đôi 8 ký tự, countdown; gửi lệnh khi máy ngoại tuyến.
- Tên hồ sơ chứa HTML hiển thị như văn bản, không tạo phần tử/script.
- Góc của con lấy báo cáo/luật/audit thật; mở trang nhật ký và quyền riêng tư.
- Viewport 390×844: tổng quan và lưới lịch không làm tràn ngang trang.
- Đăng xuất xóa sessionStorage; dùng JWT cũ gọi `/children` bị 401.

Ảnh chụp từ Chromium với dữ liệu seed:

- [Đăng nhập](dashboard_login.png)
- [Tổng quan desktop 1440px](dashboard_desktop.png)
- [Luật và lịch 7×48](dashboard_policy.png)
- [Tổng quan điện thoại 390px](dashboard_mobile.png)

## Tích hợp Tray đã kiểm

I7 khởi động agent với DNS/IPC thật trên loopback và server FastAPI thật, không thay mạng máy chủ.
TrayController nhận token child-view + mã ghim công khai từ IPC, đọc report/policy/audit/requests,
gửi yêu cầu và ghi sự kiện sau khi server chấp nhận. Test riêng kiểm validation, cảnh báo/đồng hồ,
không ghi sự kiện thành công khi server lỗi, không báo gửi thất bại khi chỉ bước ghi sự kiện lỗi,
giới hạn tài nguyên theo device và từ chối HTTP không phải loopback.

## Còn phải làm ngoài môi trường này

- **V9:** kiểm GUI/icon pystray, thông báo Tk, tài khoản thường, SCM mở lại Tray,
  sleep/wake và gỡ hợp pháp trên **Windows thật**. Controller/unit/integration pass không thay thế kiểm GUI.
- **V13:** quay và dựng video 5–7 phút. Đã có kịch bản 6:30
  và phụ đề nháp, **chưa có `video.mp4`**.
- Nhóm review mã và các quyết định quyền riêng tư trước khi nộp; kiểm các giới hạn backend đã biết
  về xóa dữ liệu ngoại tuyến/audit. UI trình bày các giới hạn này, không sửa ngầm logic backend.
