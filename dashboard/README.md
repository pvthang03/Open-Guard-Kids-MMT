# OGK-Dashboard — phần việc của Vinh

Giao diện tiếng Việt, responsive, HTML/CSS/JavaScript ES modules. Không cần Node để chạy,
không dùng CDN. FastAPI phục vụ UI tại `/`, cùng origin với API.

## Chạy

Tại thư mục gốc:

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r tests/requirements.txt
cd server
python gen_env.py
python seed.py                 # thêm demo nếu chưa có; --reset XÓA DB, không dùng với dữ liệu thật
uvicorn main:app --port 8000
```

Mở **http://127.0.0.1:8000/**. Demo: `demo@example.com` / `DemoPass#2026`.
Triển khai thật dùng HTTPS theo `server/README.md`.

## Các màn hình

- Đăng ký, đăng nhập, đăng xuất hủy phiên. Bearer token trong `sessionStorage`, không lưu mật khẩu.
- Báo cáo 7 ngày: biểu đồ ngày/tuần, top 10 ứng dụng/miền/nội dung chặn, xuất CSV có xác thực.
- Hồ sơ con, danh sách máy, trạng thái theo heartbeat ≤120 giây; mã ghép đôi đếm ngược 10 phút.
- Khóa / mở / thêm 15 phút. Mở khóa khi hết quota/ngoài lịch có xác nhận vì miễn giới hạn đến hết ngày.
- Luật riêng: quota ngày thường/cuối tuần, lịch 7×48, app tên/SHA-256, whitelist/blacklist miền,
  SafeSearch, nhóm nội dung/ngân sách và ngoại tuyến. Xóa dòng/bỏ chọn rồi lưu để gỡ luật đó.
  Không có API xóa hẳn policy; giữ lịch sử phiên bản.
- Lời nhắn của con: duyệt/từ chối, bắt buộc viết lời phản hồi trong UI.
- Nhật ký gia đình; góc của con xem cùng báo cáo, luật và nhật ký liên quan tới con.
- Quyền riêng tư; xóa dữ liệu có xác nhận, nói rõ máy ngoại tuyến cần kiểm tra lại và audit được giữ riêng.

Góc của con trên web là phụ huynh xem cùng con, cần phiên phụ huynh. Trẻ mở giao diện độc lập
qua `python -m agent.tray`, dùng token **child-view**, không cần biết mật khẩu bố mẹ.

Tự làm mới trang chỉ đọc mỗi 60 giây khi tab đang hiện; không ghi đè form luật đang sửa.
Nút ↻ tải ngay. Nhật ký/hộp yêu cầu hiển thị tối đa 200 mục gần nhất theo API.
Lỗi mạng, validation, 429 và phiên hết hạn được hiển thị; 401 đưa về đăng nhập.

## Kiểm thử

```bash
# tại thư mục gốc dự án
node --test tests/dashboard/core.test.mjs    # 9 unit test; Node 20+
python -m pytest tests/server -q             # gồm test phục vụ tài nguyên + bảo mật UI
python tests/run_all.py                      # chạy cả 4 bộ, lưu log vào tests/results/
```

Chromium với DB thử đã chạy seed (script **thay đổi dữ liệu demo**, không dùng DB thật):

```bash
pip install -r tests/requirements.txt
python -m playwright install chromium
# Script tự tạo server và DB demo tạm, tự dọn sau khi chạy.
python tests/dashboard/browser_smoke.py --screenshots tests/results
```

Kiểm đăng nhập, CSV, luật/lịch, duyệt yêu cầu, ghép máy/lệnh, chống chèn HTML, góc trẻ,
audit/privacy, responsive 390px và logout. Ảnh thật ở `tests/results/dashboard_*.png`.

## Cấu trúc

| File | Vai trò |
|---|---|
| `index.html` | Khung trang: màn đăng nhập (có ô mã 2 bước), thanh bên, hộp xác nhận |
| `app.mjs` | Điểm vào: điều hướng giữa các màn hình, xử lý nút và form, hẹn giờ làm mới |
| `session.mjs` | Trạng thái dùng chung, `api()` (cookie phiên + header `X-CSRF-Token`), toast, hộp xác nhận |
| `views.mjs` | Dựng HTML cho từng màn hình; mọi giá trị từ API đi qua `escapeHtml` |
| `core.mjs` | Hàm thuần có unit test: định dạng thời gian, đọc form luật, thông báo lỗi |
| `style.css` | Thiết kế + responsive (390 px) |
| `favicon.svg` | Biểu tượng tab |

`server/routers/dashboard.py` chỉ phục vụ đúng danh sách tài nguyên trên, kèm CSP `script-src 'self'` và chống
nhúng iframe. Không cần bước build; mỗi dòng mã ≤ 120 ký tự để dễ đọc khi vấn đáp.
