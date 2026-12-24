# Tray UI chạy thật trên Windows 11 (tài khoản thường)

> Sinh bởi `agent/tools/tray_showcase.py` lúc 2026-11-27 20:17. Tray là đúng mã `agent/tray/`, nối IPC tới OGK-Agent thật (`agent_sandbox.py`) và OGK-Server thật; ảnh chụp riêng từng cửa sổ bằng PrintWindow.

| Ảnh | Nội dung |
|---|---|
| ![01_khoi_dong.png](01_khoi_dong.png) `01_khoi_dong.png` | NT1: Tray vừa mở — đồng hồ thời gian còn lại, thông báo "ứng dụng đang chạy" |
| ![08_canh_bao.png](08_canh_bao.png) `08_canh_bao.png` | F1: cảnh báo "Còn 10 phút nữa là hết giờ dùng máy hôm nay" (quota thử 10 phút) |
| ![02_popup_bi_chan.png](02_popup_bi_chan.png) `02_popup_bi_chan.png` | NT4: mở facebook.com (nhóm Mạng xã hội bị chặn) → lý do, "Luật do bố mẹ đặt", nút "Em nghĩ bị chặn nhầm" |
| ![03_tab_nhiem_vu.png](03_tab_nhiem_vu.png) `03_tab_nhiem_vu.png` | F1: tab Nhiệm vụ của em — bố mẹ vừa giao "Đọc sách 20 trang" (+30 phút) |
| ![04_popup_thuong_gio.png](04_popup_thuong_gio.png) `04_popup_thuong_gio.png` | F1: bố mẹ xác nhận → Tray báo "Bố/mẹ thưởng em 30 phút…" |
| ![05_popup_bo_me_tra_loi.png](05_popup_bo_me_tra_loi.png) `05_popup_bo_me_tra_loi.png` | NT3: em xin thêm 15 phút → bố mẹ đồng ý kèm lời nhắn |
| ![06_tab_loi_nhan.png](06_tab_loi_nhan.png) `06_tab_loi_nhan.png` | NT3: tab Lời nhắn của em — trạng thái yêu cầu và lời nhắn của bố mẹ |
| ![07_tam_nghi.png](07_tam_nghi.png) `07_tam_nghi.png` | F4: bố mẹ bật tạm nghỉ 2 giờ — dòng trạng thái + thông báo cho em biết |
| ![09_thong_bao_nghi_mat.png](09_thong_bao_nghi_mat.png) `09_thong_bao_nghi_mat.png` | F3: tab Thông báo — có nhắc nghỉ mắt 20-20-20, cảnh báo, tạm nghỉ, thưởng giờ… |
| ![10_tab_hom_nay.png](10_tab_hom_nay.png) `10_tab_hom_nay.png` | NT5, F3: tab Hôm nay của em — đồng hồ tổng thời gian, thanh màu 5 ứng dụng và 5 trang web nhiều nhất (số liệu mẫu trong ngày) |
| ![10b_tab_hom_nay_trang_web.png](10b_tab_hom_nay_trang_web.png) `10b_tab_hom_nay_trang_web.png` | NT5, F3: tab Hôm nay của em (cuộn xuống) — thanh màu 5 trang web mở nhiều nhất, phần chi tiết viết bằng lời dễ hiểu |
| ![11_tab_luat.png](11_tab_luat.png) `11_tab_luat.png` | NT5: tab Luật của gia đình |
| ![12_tab_nhat_ky.png](12_tab_nhat_ky.png) `12_tab_nhat_ky.png` | NT5: tab Bố mẹ thay đổi gì? |
| ![13_tab_rieng_tu.png](13_tab_rieng_tu.png) `13_tab_rieng_tu.png` | NT5: tab Riêng tư |

Hộp thoại xuất hiện trong lúc chạy: không có
