# OGK-Agent — Windows Agent (Windows 10/11 x64)

| Thư mục con | Phụ trách | Nội dung |
|---|---|---|
| `service/` | **Hùng** | Windows Service chạy LocalSystem (pywin32, psutil): Policy Enforcer, Screen-time Counter, App Controller (SHA-256), DNS Proxy `127.0.0.1:53`, bộ đệm SQLite trong `%ProgramData%\OpenGuardKids`. **Hướng dẫn cài + hợp đồng IPC cho Tray: [service/README.md](service/README.md)** |
| `tray/` | **Vinh** | Tkinter + icon pystray: đồng hồ, cảnh báo/lý do chặn, yêu cầu, báo cáo/luật/audit child-view. [Hướng dẫn chạy](tray/README.md). Nói chuyện với service qua IPC, HTTPS ghim chứng chỉ |
| [`../tests/agent/`](../tests/agent/) | Hùng + Vinh | **93 test** (service, tích hợp với server thật, Tray, netguard). Chạy tại gốc dự án: `python -m pytest tests/agent`. Test nằm trong `/tests` theo mục 8 của đề |
| `tools/` | Hùng | Công cụ đo M4 (`measure_resources.py`, `measure_dns.py latency`) và kiểm tra nghiệm thu F2 (`measure_dns.py accuracy`) |
| `install.ps1`, `requirements.txt` | Hùng (+ Vinh bổ sung thư viện Tray) | Cài service trên máy Windows sạch |

**Hợp đồng với server:** danh sách API ở [../server/README.md](../server/README.md) mục 3 (chi tiết từng tham số: Swagger UI `/docs` của server). Cách cài service, IPC với Tray, WebSocket, token `child-view` và gỡ cài đặt: [service/README.md](service/README.md). Hướng dẫn cài từng bước cho máy của trẻ: [../README.md](../README.md) mục 4.