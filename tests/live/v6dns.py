"""M3: chương trình hỏi THẲNG DNS IPv6 ngoài (Google 2001:4860:4860::8888, UDP 53) — có vòng qua Agent được không?"""
import socket
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agent.service import dnswire as dw  # noqa: E402

for srv in ("2001:4860:4860::8888", "2606:4700:4700::1111"):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.settimeout(3)
    t0 = time.perf_counter()
    try:
        s.sendto(dw.build_query("restricted-sim-01.example", dw.TYPE_A, 0x1234), (srv, 53))
        data = s.recvfrom(1024)[0]
        print(f"UDP53 IPv6 {srv}: TRẢ LỜI {len(data)} byte sau {1000 * (time.perf_counter() - t0):.0f} ms (vòng qua được)")
    except Exception as e:
        print(f"UDP53 IPv6 {srv}: {type(e).__name__} {e}")
    finally:
        s.close()
