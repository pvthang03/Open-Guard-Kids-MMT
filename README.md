# OpenGuard Kids

Ứng dụng giúp cha mẹ quản lý thời gian dùng máy tính Windows của con: hạn mức, lịch dùng máy, chặn ứng dụng và trang
web. Khác phần mềm theo dõi lén: **trẻ luôn thấy biểu tượng, xem cùng báo cáo với bố mẹ, biết vì sao bị chặn và có thể
xin thêm giờ.**

Đồ án môn Mạng máy tính, Khoa CNTT, ĐH Khoa học Tự nhiên TP.HCM. Nhóm: Thắng (Server) · Hùng (Windows Agent) · Vinh
(Dashboard, Tray UI).

```
Máy của trẻ (Windows)              Máy chủ                      Phụ huynh
┌────────────────────┐ HTTPS + WS ┌──────────────────┐  HTTPS   ┌─────────────────┐
│ Agent (service)    │◄──────────►│ OGK-Server       │◄────────►│ Dashboard (web) │
│ DNS proxy, đếm giờ │            │ FastAPI + SQLite │          │ máy tính / điện │
│ Tray UI cho trẻ    │            └──────────────────┘          │ thoại           │
└────────────────────┘                                          └─────────────────┘
```

**Cần có:** Windows 10/11, [Python 3.11+](https://www.python.org/downloads/) (tick *Add to PATH*), Chrome hoặc Edge.
Bộ test giao diện cần thêm [Node.js 20+](https://nodejs.org/). Mục 1–4 **không cần quyền admin** và không thay đổi
cấu hình máy.

## 1. Cài đặt (một lần)

Giải nén `OpenGuard_Kids_Project.zip`, mở PowerShell trong thư mục vừa giải nén (thư mục có `README.md`):

```powershell
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass   # chỉ cho cửa sổ này, không cần admin
.venv\Scripts\activate
$env:PYTHONUTF8 = "1"
pip install -r tests\requirements.txt
```

Mỗi khi mở cửa sổ PowerShell mới: chạy lại 3 dòng `Set-ExecutionPolicy`, `activate`, `PYTHONUTF8`.

## 2. Chạy server + dashboard

```powershell
cd server
python gen_env.py            # tạo .env với khóa ngẫu nhiên
python seed.py --reset       # tạo CSDL + dữ liệu mẫu 7 ngày
uvicorn main:app --port 8000
```

Mở **http://localhost:8000/** và đăng nhập:

| Tài khoản | Mật khẩu | Vai trò |
|---|---|---|
| `demo@example.com` | `DemoPass#2026` | Phụ huynh: 2 con, 2 máy đã ghép, 7 ngày dữ liệu, 2 yêu cầu của trẻ đang chờ |
| `admin@example.com` | `AdminPass#2026` | Quản trị: chỉ xem số liệu tổng hợp (qua http://localhost:8000/docs) |

**Thử nhanh trên dashboard:**

1. **Tổng quan**: thời gian dùng máy 7 ngày, ứng dụng và trang web nhiều nhất, nút xuất CSV.
2. **Luật gia đình**: đổi hạn mức, bấm vài ô trong lịch 7 × 48, thêm trang web bị chặn, rồi lưu.
3. **Lời nhắn của con**: trả lời yêu cầu "xin thêm giờ" của trẻ; giao một nhiệm vụ thưởng giờ.
4. **Nhật ký thay đổi**: thấy đúng thay đổi vừa làm, kèm giá trị cũ và mới.
5. **Góc của con**: đúng những gì trẻ thấy trên máy. Mở "Xem đầy đủ luật và lịch" để xem lịch tô màu và luật viết thành câu.
6. **Quyền riêng tư**: bật xác thực 2 bước (TOTP), xóa tài khoản.

Danh sách API và thử trực tiếp: http://localhost:8000/docs.

## 3. Chạy kiểm thử tự động

Mở cửa sổ PowerShell thứ hai tại thư mục gốc dự án (làm lại 3 dòng ở cuối mục 1), rồi:

```powershell
python tests\run_all.py
```

Lệnh chạy cả 4 bộ (vài phút), in bảng tổng kết và lưu log + ảnh vào `tests\results\`. Kết quả mong đợi:

| Bộ test | Mong đợi | Nội dung chính |
|---|---|---|
| Server | 51 passed | ghép đôi, chống IDOR, luật ký HMAC, WebSocket < 5 s, cookie + CSRF, TOTP, nhiệm vụ, xóa tài khoản |
| Agent + Tray | 93 passed | đếm giờ, chống lùi đồng hồ, nhận ứng dụng bằng SHA-256, DNS proxy trên socket thật, chạy cùng server thật |
| Dashboard unit | 9 pass | chống chèn HTML, đọc/ghi luật và lịch 7 × 48, trạng thái máy, đếm ngược mã ghép đôi |
| Dashboard trình duyệt | 14 scenarios passed | thao tác thật trên Chrome/Edge: đăng nhập, sửa luật, duyệt yêu cầu, TOTP, giao diện điện thoại |

Test Agent không đổi DNS, không đặt ACL, không khóa màn hình của người chạy (đã giả lập). Chạy riêng một bộ:
`python -m pytest tests\server -q`, `python -m pytest tests\agent -q`, `node --test tests\dashboard\core.test.mjs`.

## 4. Xem Tray của trẻ (không cần admin)

```powershell
python agent\tools\tray_showcase.py
```

Chạy Tray thật, nối với một Agent thật (chế độ sandbox: không đổi DNS, không khóa máy) và một server tạm. Cửa sổ Tray và
các thông báo tự hiện khoảng 3 phút: cảnh báo sắp hết giờ, trang bị chặn kèm lý do, nhiệm vụ, lời nhắn của bố mẹ, tạm
nghỉ, nhắc nghỉ mắt. Ảnh từng cửa sổ được lưu vào `tests\results\tray\` (ghi đè ảnh có sẵn).

## 5. Cài Agent thật (tùy chọn, nên dùng máy ảo)

> Agent đổi DNS của card mạng, thêm luật tường lửa và có thể khóa màn hình. Cần quyền admin.

**Chuẩn bị:** Python cài cho mọi người dùng (`winget install Python.Python.3.12 --scope machine`; bản Microsoft Store
không chạy được dưới service). Tài khoản Windows của trẻ là tài khoản thường.

**Bước 1. Server có TLS** (trên máy chủ, trong thư mục `server`):

```powershell
python gen_cert.py           # chứng chỉ tự ký; in mã ghim SHA-256 và lệnh mở tường lửa
$env:OGK_ENV = "prod"
uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem --workers 1
```

Dashboard lúc này mở tại `https://<IP máy chủ>:8443/`. Vào **Con & thiết bị → Tạo mã ghép đôi** (mã hết hạn sau 10 phút).

**Bước 2. Cài trên máy của trẻ** (PowerShell **Run as Administrator**, thư mục gốc dự án):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
pip install -r agent\requirements.txt
.\agent\install.ps1 -Server https://<IP máy chủ>:8443 -Pin <mã ghim SHA-256> -Code <mã ghép đôi> -Python "C:\Program Files\Python312\python.exe"
python -m agent.service status       # mong đợi: enrolled: true
```

Khi trẻ đăng nhập Windows, biểu tượng Tray tự hiện. **Gỡ cài đặt:** `python -m agent.service uninstall` (admin, hỏi
mật khẩu phụ huynh); Agent trả DNS và tường lửa về như cũ. Hoặc gỡ từ dashboard: **Con & thiết bị → Gỡ thiết bị**.

Kết quả nhóm đã nghiệm thu trên service thật (26/26 ca, kèm log, gói tin `.pcapng` và ảnh):
[tests/results/live/README.md](tests/results/live/README.md).

## Sự cố thường gặp

| Hiện tượng | Cách xử lý |
|---|---|
| "running scripts is disabled on this system" | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` rồi chạy lại |
| `UnicodeEncodeError` khi chạy script | `$env:PYTHONUTF8 = "1"` |
| Bộ test trình duyệt không tìm thấy Chrome | `python tests\run_all.py --browser-executable "<đường dẫn chrome.exe hoặc msedge.exe>"` |
| Dashboard qua `http://<IP>` bị đăng xuất ngay | Server chạy `OGK_ENV=prod` dùng cookie Secure: mở bằng `https://` |
| Mã ghép đôi không hợp lệ | Mã dùng một lần, hết hạn sau 10 phút: tạo mã mới |
| Cần làm lại dữ liệu demo | `python seed.py --reset` (xóa sạch CSDL) |

## Tài liệu

| Tệp | Nội dung |
|---|---|
| [docs/BaoCao.docx](docs/BaoCao.docx) | Báo cáo đồ án |
| [docs/BaoCaoKyThuatMang.pdf](docs/BaoCaoKyThuatMang.pdf) | Báo cáo kỹ thuật mạng M1–M6 (luồng gói, phương án chặn, đường vòng, hiệu năng, chịu lỗi, đồng bộ thời gian) |
| [docs/PRIVACY.md](docs/PRIVACY.md) · [docs/THREATMODEL.md](docs/THREATMODEL.md) | Dữ liệu thu thập và thời hạn lưu · mô hình mối đe dọa |
| [docs/AI_USAGE.md](docs/AI_USAGE.md) | Khai báo sử dụng công cụ AI |
| [demo/video.mp4](demo/video.mp4) | Video demo (khoảng 5 phút, nhóm tự thuyết minh, có phụ đề) |
| [server/README.md](server/README.md) · [agent/README.md](agent/README.md) · [dashboard/README.md](dashboard/README.md) · [tests/README.md](tests/README.md) | Chi tiết từng thành phần |

## Phạm vi sử dụng hợp pháp

Chỉ dành cho cha mẹ/người giám hộ hợp pháp, trên máy của trẻ do mình giám hộ (Nghị định 13/2023/NĐ-CP). Sản phẩm không
đọc tin nhắn hay tài liệu, không chụp màn hình, không ghi phím, không ẩn tiến trình, không gửi dữ liệu cho bên thứ ba.
