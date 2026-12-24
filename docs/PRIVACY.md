# PRIVACY — OpenGuard Kids

> **Trạng thái:** Phần A (bảng dữ liệu phía server) do Thắng soạn từ lược đồ thật trong `server/models.py`. Phần B (dữ liệu cục bộ của Agent) do **Hùng** bổ sung. Phần C (phiên bản dành cho trẻ) do **Vinh** soạn, phụ trách chính của tài liệu này.

## Phạm vi sử dụng hợp pháp

Sản phẩm chỉ dành cho **cha mẹ/người giám hộ hợp pháp** dùng trên máy tính của **trẻ vị thành niên** mà họ giám hộ. Việc ghép đôi thiết bị (nhập mã trên chính máy của trẻ) là thời điểm ghi nhận sự đồng ý của cha mẹ theo Nghị định 13/2023/NĐ-CP. Sản phẩm **không có chế độ ẩn**. Dùng để theo dõi người lớn là trái mục đích và trái pháp luật.

**Không bao giờ thu thập:** URL đầy đủ, tiêu đề cửa sổ, nội dung gõ phím, ảnh chụp màn hình, nội dung tin nhắn/email/tài liệu. Hệ thống không gửi dữ liệu tới bên thứ ba.

## A. Dữ liệu lưu trên máy chủ

| Bảng.trường | Mục đích | Thời hạn lưu | Ai xem được |
|---|---|---|---|
| `parents.email` | Định danh đăng nhập | Đến khi xóa tài khoản | Chính phụ huynh |
| `parents.hashed_password` | Xác thực (Argon2id, không đảo ngược được) | Đến khi xóa tài khoản | Không ai (chỉ dùng để so khớp) |
| `parents.failed_login_count`, `locked_until` | Chống dò mật khẩu (khóa 15 phút sau 5 lần sai) | Reset khi đăng nhập đúng | Không hiển thị |
| `parents.role`, `session_version` | Phân quyền; hủy phiên khi đăng xuất | Đến khi xóa tài khoản | Không hiển thị |
| `parents.totp_secret_enc`, `totp_enabled`, `totp_last_step` | Xác thực 2 bước (TOTP, tùy chọn). Bí mật mã hóa AES-256-GCM; `totp_last_step` chống dùng lại mã cũ | Xóa ngay khi tắt 2 bước | Không ai (chỉ hiện khóa **một lần** lúc bật) |
| `children.name` | Phân biệt các con trên dashboard (**khuyến nghị dùng biệt danh**) | Đến khi phụ huynh xóa | Phụ huynh |
| `devices.name` | Phân biệt các máy ("Máy phòng khách") | Đến khi gỡ thiết bị | Phụ huynh |
| `devices.device_fingerprint` | Nhận diện cài lại trên cùng máy để vô hiệu bản ghi cũ. Agent gửi **giá trị băm**, không gửi số serial thô | Đến khi gỡ thiết bị | Không hiển thị |
| `devices.device_secret_enc` | Khóa HMAC xác thực policy (mã hóa AES-256-GCM) | Xóa ngay khi gỡ thiết bị | Không ai |
| `devices.refresh_token_hash` | Xác thực Agent (chỉ lưu SHA-256) | Xóa ngay khi gỡ thiết bị | Không ai |
| `devices.last_seen_at`, `quota_used_sec`, `applied_policy_version` | Hiển thị máy đang hoạt động/ngoại tuyến, thời gian đã dùng hôm nay, luật đã áp dụng | Ghi đè mỗi heartbeat | Phụ huynh |
| `policies.config_data` | Luật: hạn mức, lịch tuần, danh sách app/miền | Giữ lịch sử phiên bản | Phụ huynh; trẻ (luật đang áp dụng cho mình) |
| `events.timestamp`, `type`, `subject`, `duration_sec`, `policy_id` | Báo cáo thời lượng, top ứng dụng/tên miền, số lần bị chặn. `subject` chỉ là tên app hoặc tên miền, URL bị server từ chối | **90 ngày**, tự xóa (tính theo `received_at`) | Phụ huynh; trẻ (của chính mình) |
| `events.device_id`, `child_id`, `idempotency_key`, `received_at` | Gắn sự kiện đúng máy/đúng con; chống đếm trùng; tính hạn xóa | 90 ngày | Không hiển thị |
| `commands.*` | Hàng đợi lệnh khẩn (khóa / mở / thêm giờ / xóa dữ liệu cục bộ) | Xóa 1 ngày sau khi hết hạn | Phụ huynh (qua nhật ký) |
| `child_requests.type`, `subject`, `message` | Trẻ xin thêm giờ hoặc báo chặn nhầm (NT3). `message` ≤ 200 ký tự, do trẻ tự viết | **90 ngày**, hoặc khi bấm "Xóa dữ liệu của con" | Phụ huynh; trẻ (của chính mình) |
| `child_requests.status`, `parent_reply`, `decided_at` | Phản hồi bắt buộc cho mọi yêu cầu (NT3) | 90 ngày | Phụ huynh; trẻ |
| `tasks.title`, `reward_minutes`, `status`, `created_at`, `claimed_at`, `rewarded_at` | Nhiệm vụ thưởng giờ (F1): phụ huynh giao việc, trẻ báo xong, phụ huynh thưởng | Nhiệm vụ đã thưởng/đã hủy: **90 ngày** | Phụ huynh; trẻ (của chính mình) |
| `audit_logs.action`, `old_value`, `new_value`, `timestamp` | Minh bạch: ai đổi luật gì, lúc nào, cũ → mới (F4, NT5) | **12 tháng**, tự xóa (`OGK_AUDIT_RETENTION_DAYS=365`) | Phụ huynh; trẻ xem phần **liên quan tới mình** |
| `audit_logs.ip_address` | Điều tra khi tài khoản bị chiếm | Như trên | **Chỉ phụ huynh**, ẩn khỏi màn hình của trẻ |

**Quyền của phụ huynh và trẻ:**

| Quyền | Cách thực hiện |
|---|---|
| Xem dữ liệu | Dashboard. Trẻ xem màn hình "Hôm nay em đã dùng gì" (cùng số liệu với phụ huynh) |
| Xuất dữ liệu | `GET /reports/children/{id}/export.csv` (mỗi lần xuất đều được ghi nhật ký) |
| Xóa dữ liệu | Nút "Xóa toàn bộ dữ liệu của con tôi" xóa sự kiện và yêu cầu trên server, đồng thời gửi lệnh `WIPE_LOCAL_DATA` để xóa bộ đệm trên máy trẻ |
| Gỡ thiết bị | Phụ huynh gỡ trên dashboard, hoặc gỡ trên máy trẻ bằng mật khẩu phụ huynh. Bí mật và token của thiết bị bị xóa ngay |
| Xóa tài khoản | Trang Quyền riêng tư → "Xóa tài khoản" (`POST /auth/account/delete`, cần mật khẩu + mã 2 bước nếu bật + gõ câu xác nhận). Xóa vĩnh viễn hồ sơ con, thiết bị, luật, sự kiện, lệnh, lời nhắn, nhiệm vụ và nhật ký của gia đình; Agent trên máy trẻ bị ngắt và tự bỏ ghép đôi. Chỉ giữ 1 dòng nhật ký hệ thống chứa **số lượng** đã xóa, không có dữ liệu cá nhân |

## B. Dữ liệu lưu cục bộ trên máy trẻ (Agent) — *Hùng*

Toàn bộ nằm trong `%ProgramData%\OpenGuardKids\` (ACL chỉ SYSTEM + Administrators; tài khoản của trẻ không đọc/sửa được), trừ `public\ipc.json`. **Trước khi ghép đôi (chưa có sự đồng ý của cha mẹ), Agent không ghi bất kỳ dữ liệu sử dụng nào.**

| Dữ liệu (`agent.db` trừ khi ghi khác) | Mục đích | Thời hạn | Bảo vệ | Ai xem được |
|---|---|---|---|---|
| `secrets`: device_id, access/refresh token, `device_secret` | Xác thực với server, kiểm HMAC policy | Tới khi gỡ thiết bị (xóa ngay khi bị thu hồi/gỡ) | **DPAPI phạm vi máy** (DOCUMENT §5.1) + ACL chỉ SYSTEM/Administrators | Không ai (chỉ service dùng) |
| `policy`: bản sao policy đã ký gần nhất | Áp luật khi mất mạng (chế độ ngoại tuyến) | Tới khi có bản mới / gỡ | ACL + **kiểm lại HMAC** mỗi lần nạp | Trẻ xem luật của mình qua Tray |
| `events`: hàng đợi sự kiện chưa gửi (đúng 7 trường F3) | Đồng bộ lại khi có mạng, không mất/không trùng | **Xóa ngay khi server trả 200**; tối đa 20 000 dòng; xóa khi có lệnh `WIPE_LOCAL_DATA` | ACL | Không hiển thị (sau khi gửi thì xem trên báo cáo) |
| `usage`: giây đã dùng hôm nay, giây theo nhóm ứng dụng, trạng thái khóa | Đếm quota, không mất khi Agent khởi động lại | Ghi đè hằng ngày; xóa khi `WIPE_LOCAL_DATA` | ACL | Trẻ (đồng hồ trên Tray), phụ huynh (heartbeat) |
| `event_seq`, `seen_commands` (≤ 200 id), `last_sync`, `trusted_time` | Khóa chống trùng sự kiện; khử trùng lệnh; tính hạn ngoại tuyến; chống chỉnh giờ | Ghi đè liên tục | ACL | Không hiển thị |
| `dns_original`: DNS gốc của từng card mạng | Làm upstream, trả lại nguyên trạng khi gỡ | Tới khi gỡ | ACL | Không hiển thị |
| `logs\agent.log` (xoay vòng 5 × 1 MB) | Gỡ lỗi, bằng chứng đo M4 | ≈ vài tuần (xoay vòng) | ACL; **không ghi token, mật khẩu, bí mật** | Quản trị viên máy |
| `public\ipc.json`: địa chỉ + token HTTP nội bộ 127.0.0.1 | Tray UI kết nối service | Tới khi gỡ | Users chỉ **đọc**; chỉ có tác dụng trên 127.0.0.1 | Tiến trình trên máy |

**Không thu thập:** URL đầy đủ, tiêu đề cửa sổ, phím gõ, ảnh màn hình, nội dung tệp/tin nhắn. Probe trong phiên của trẻ chỉ gửi *số giây không thao tác* và *PID ứng dụng tiền cảnh* (để tính thời gian của ứng dụng), không gửi lên server. Truy vấn DNS chỉ ghi **tên miền cấp hai**, bỏ tên miền hạ tầng (CDN, cập nhật Windows), tối đa 1 sự kiện / tên miền / 10 phút.

## C. Phiên bản dành cho trẻ — Vinh

### ☀ Chào em! OpenGuard Kids giúp em dùng máy cân bằng hơn.

**◷ Ứng dụng ghi lại gì về em?**

Ứng dụng nhớ tên ứng dụng và thời gian em dùng. Ứng dụng nhớ tên miền trang web,
như `wikipedia.org`, cùng những lần bị chặn. Không ghi cả đường dẫn trang.
Lời nhắn em tự gửi cho bố mẹ cũng được lưu để bố mẹ trả lời.

Ứng dụng **không** đọc tin nhắn, email hay bài làm của em. Không chụp màn hình,
không ghi phím em gõ. Khi chưa ghép đôi, ứng dụng chưa ghi nhận hoạt động.

**♡ Ai được xem?**

Em và bố mẹ xem cùng báo cáo về em. Bấm biểu tượng OpenGuard Kids trên máy,
chọn **Hôm nay của em**. Người vận hành máy chủ chỉ xem số liệu tổng hợp,
không được xem báo cáo gia đình khác. Anh chị em không xem dữ liệu riêng của nhau.

**✉ Em được làm gì?**

- Xem thời gian còn lại và luật bố mẹ đặt.
- Xem bố mẹ đã đổi luật gì, vào lúc nào.
- Bấm **Xin thêm 15 phút** khi cần làm xong bài.
- Bấm **Em nghĩ bị chặn nhầm** nếu trang học tập hoặc ứng dụng bị chặn.
- Đọc câu trả lời trong **Lời nhắn của em**.

Khi bị chặn, em thấy lý do và biết đó là luật của bố mẹ. Ứng dụng không chạy ẩn.
Tổng đài bảo vệ trẻ em **111** và các cổng giáo dục được bảo vệ không bị chặn.

**⌁ Dữ liệu có được giữ mãi không?**

Sự kiện và yêu cầu trên máy chủ tự xóa sau 90 ngày. Dữ liệu chờ gửi trên máy
xóa khi gửi thành công; lúc mất mạng có thể còn trong bộ đệm.
Nhật ký thay đổi (bố mẹ đổi luật gì) được giữ 12 tháng rồi tự xóa.
Em có thể nhờ bố mẹ xuất/xóa dữ liệu hoạt động hoặc gỡ ứng dụng.

## D. Giao diện và phiên đăng nhập — Vinh

- Dashboard/API cùng origin. Phiên phụ huynh nằm trong cookie `ogk_session` **HttpOnly, SameSite=Lax,
  Secure** (khi chạy HTTPS), hạn **12 giờ** (F5). JavaScript không đọc được token; trang chỉ giữ mã chống
  CSRF trong bộ nhớ và gửi kèm header `X-CSRF-Token` cho mọi thao tác ghi. Không lưu gì trong
  `localStorage`/`sessionStorage`. Đăng xuất gọi server hủy phiên (tăng `session_version`) rồi xóa cookie.
- Phụ huynh có thể bật xác thực 2 bước (TOTP) ở trang Quyền riêng tư.
- Tray chỉ nhận token **child-view** hạn chế trong RAM; không nhận device secret/access/refresh token của agent.
  SHA-256 chứng chỉ là thông tin công khai được chuyển qua IPC để kiểm TLS.
- Không dùng font/ảnh/analytics/JavaScript từ CDN. Tên/lời nhắn API được escape trước khi đưa vào HTML.
  API vẫn kiểm quyền sở hữu và vai trò.
- Xóa hoạt động có xác nhận và nêu rõ: máy ngoại tuyến có thể chưa nhận lệnh, audit giữ riêng.
  Không tuyên bố nút này xóa tài khoản hoặc mọi bản sao ngay lập tức.
- Hạn lưu AuditLog: 12 tháng. Giới hạn còn lại: lệnh xóa gửi tới máy ngoại tuyến lâu hơn hạn của lệnh (10 phút)
  có thể không tới được máy đó (thuộc backend/agent).
