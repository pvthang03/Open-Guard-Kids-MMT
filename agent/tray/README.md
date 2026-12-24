# OGK Tray — góc của trẻ (Vinh)

Tkinter + pystray/Pillow trên Windows. Service chạy SYSTEM; Tray chạy bằng tài khoản
thường của trẻ. **Không chạy Tray bằng quyền Administrator.**

## Chạy

```powershell
pip install -r agent/requirements.txt
python -m agent.tray
```

Python Windows cần Tcl/Tk (bản cài chuẩn python.org). `agent/install.ps1` chép Tray cùng agent.
Service tự mở lại `pythonw -m agent.tray` trong phiên của trẻ sau khi ghép đôi.
Nếu chưa ghép, mở Tray thủ công và nhập mã dashboard; có thể dùng `-Code` trong installer.

macOS/Linux chỉ xem cửa sổ phát triển: `python -m agent.tray --window`, cần Tkinter.
Không kiểm được icon Windows/SCM bằng chế độ này.

## Chức năng

- Icon khay; bấm đôi/menu **Mở góc của em** mở cửa sổ. Đóng cửa sổ thu về khay.
  Menu đóng có giải thích service có thể mở lại để bảo đảm minh bạch.
- Đồng hồ theo service mỗi 3 giây; không tự suy đoán khi mất liên lạc >10 giây.
- Long-poll ≤25 giây/lần: cảnh báo 10/5/1 phút, ân hạn, khóa, lý do chặn, người đặt luật, phản hồi bố mẹ.
  Lý do quan trọng có cửa sổ hiện rõ kể cả khi thông báo hệ điều hành bị tắt.
- Xin thêm 15 phút / báo chặn nhầm bằng tên app/miền + lời nhắn ≤200 ký tự.
- Báo cáo hôm nay, luật/lịch, nhật ký của chính trẻ, lịch sử yêu cầu và phản hồi.
- Ghép đôi; gỡ hợp pháp qua mật khẩu phụ huynh. Khi service dừng và trả mạng,
  phụ huynh chạy `python -m agent.service remove` bằng quyền quản trị để xóa đăng ký service.
- Mutex Windows ngăn nhiều Tray cùng phiên; Tk chạy luồng GUI, mạng chạy luồng riêng.

## Hợp đồng và bảo mật

Chỉ đọc `%ProgramData%\OpenGuardKids\public\ipc.json`; gọi localhost với Bearer token +
`X-OGK-Role: tray`. Không đọc `agent.json`, `agent.db` hoặc bí mật DPAPI.

`POST /v1/child-token` trả token child-view trong RAM, `device_id`, `server_url`, `expires_at`,
**`server_cert_sha256`** công khai. Tray dùng `api.open_socket` kiểm TLS/pin trước khi gửi token.
Không đặt token trên URL, không lưu token ra đĩa, không log mật khẩu.
HTTP chỉ chấp nhận loopback khi phát triển.

Gửi `POST /requests` trước, thành công mới ghi sự kiện `/v1/child-request`.
Nếu bước ghi sự kiện lỗi sau khi server đã nhận, UI vẫn báo đã gửi để tránh gửi trùng.
Service khởi động lại: đọc lại IPC và đặt cursor theo `boot_id`.

## Kiểm thử

```bash
# tại thư mục gốc dự án
python -m pytest tests/agent/test_tray.py -q   # 10 unit test, không cần desktop
python -m pytest tests/agent                   # Tray → IPC → server thật trong I7
```