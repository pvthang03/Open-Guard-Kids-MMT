# /tests — Kiểm thử tự động

Theo **mục 8 của đề**, mọi test nằm trong thư mục này: tối thiểu 15 unit test + 5 kịch bản tích hợp, nộp kèm ảnh chụp kết quả chạy.

```
tests/
├── server/        OGK-Server (Thắng, + test phục vụ dashboard của Vinh)
├── agent/         OGK-Agent: service (Hùng) + Tray (Vinh); data/test_domains.csv = bộ 60 tên miền kiểm thử
├── dashboard/     Dashboard (Vinh): unit test JavaScript + kiểm thử trình duyệt
├── results/       Bằng chứng nộp bài: log + ảnh chụp (do run_all.py sinh ra)
├── run_all.py     Chạy cả 4 bộ, lưu log + ảnh vào results/
└── requirements.txt
```

## Chạy (tại thư mục gốc dự án)

```powershell
pip install -r tests\requirements.txt
python tests\run_all.py                       # cả 4 bộ, mỗi bộ một tiến trình, tự bật PYTHONUTF8=1
```

Hoặc chạy từng bộ:

| Bộ | Lệnh | Số test | Kết quả trên Windows 11 (2026-11-23) |
|---|---|---|---|
| Server | `python -m pytest tests/server -v` | 51 | ✅ 51/51 |
| Agent + Tray | `python -m pytest tests/agent -v` | 93 (service, Tray, netguard, kịch bản tích hợp với server thật) | ✅ 93/93, không cần admin, không khóa màn hình |
| Dashboard unit | `node --test tests/dashboard/core.test.mjs` | 9 | ✅ 9/9 (Node 20+) |
| Dashboard browser | `python tests/dashboard/browser_smoke.py --screenshots tests/results` | 14 kịch bản | ✅ 14/14 (thêm `--browser-executable <chrome.exe>` nếu chưa tải Chromium) |

**Tổng: 142 test tự động + 10 kịch bản trình duyệt.**

Cấu hình pytest dùng chung nằm ở [`tests/pytest.ini`](pytest.ini). Riêng bộ agent khởi động OGK-Server thật ngay trong tiến trình test.

## Bằng chứng trong `results/`

| File | Nội dung |
|---|---|
| `server_pytest.txt`, `agent_pytest.txt`, `dashboard_unit.txt`, `dashboard_browser.txt` | Log của từng bộ |
| `dashboard_login.png`, `dashboard_desktop.png`, `dashboard_policy.png`, `dashboard_mobile.png` | Ảnh do kiểm thử trình duyệt chụp |
| [`VINH_RESULTS.md`](results/VINH_RESULTS.md) | Ghi chép kết quả lần chạy của Vinh (macOS, 2026-11-13) |

Đề yêu cầu **ảnh chụp** kết quả chạy: chụp thêm cửa sổ terminal sau khi chạy `run_all.py`.

Nghiệm thu thủ công trên Windows thật với service đã cài (26 ca theo tiêu chí của đề): script trong [live/README.md](live/README.md), kết quả trong [results/live/README.md](results/live/README.md).
