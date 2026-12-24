"""M1 (bằng chứng phụ) — ghi lại byte thật của truy vấn / phản hồi DNS đi qua DNS proxy của Agent và giải mã từng trường.

  python agent/tools/dns_dump.py [--upstream 192.168.1.1]

Dựng server + Agent thật (agent_sandbox.py), gửi 3 truy vấn qua proxy: miền bị chặn, miền được phép, máy tìm kiếm
(SafeSearch), in hexdump + các trường header/question/answer. Đây là bản ghi ở tầng ứng dụng (socket của chính công cụ),
KHÔNG thay ảnh Wireshark mà đề yêu cầu — ảnh Wireshark cần cài Npcap (quyền admin), xem docs/BaoCaoKyThuatMang.pdf mục M1.
Kết quả: tests/results/M1_dns_dump.md
"""
from __future__ import annotations

import argparse
import random
import socket
import tempfile
import time
from datetime import datetime
from pathlib import Path

from _harness import ROOT, AgentProc, Server, detect_upstream, make_family, utf8_console, wait

from agent.service import dnswire as dw  # noqa: E402

TYPES = {1: "A", 5: "CNAME", 28: "AAAA"}
RCODES = {0: "NOERROR", 3: "NXDOMAIN", 2: "SERVFAIL", 5: "REFUSED"}


def hexdump(b: bytes) -> str:
    out = []
    for i in range(0, len(b), 16):
        chunk = b[i:i + 16]
        hx = " ".join(f"{x:02x}" for x in chunk)
        asc = "".join(chr(x) if 32 <= x < 127 else "." for x in chunk)
        out.append(f"{i:04x}  {hx:<47}  {asc}")
    return "\n".join(out)


def describe(raw: bytes) -> list[str]:
    m = dw.parse(raw)
    flags = int.from_bytes(raw[2:4], "big")
    lines = [f"ID=0x{m.id:04x}  QR={'phản hồi' if flags >> 15 else 'truy vấn'}  RD={(flags >> 8) & 1}  "
             f"RA={(flags >> 7) & 1}  RCODE={RCODES.get(m.rcode, m.rcode)}  "
             f"QDCOUNT={len(m.questions)}  ANCOUNT={len(m.answers)}"]
    for q in m.questions:
        lines.append(f"  Question: {q.name}  type={TYPES.get(q.qtype, q.qtype)}")
    for r in m.answers:
        val = r.address or r.target or "?"
        lines.append(f"  Answer:   {r.name}  type={TYPES.get(r.rtype, r.rtype)}  TTL={r.ttl}  → {val}")
    return lines


def exchange(port: int, name: str) -> tuple[bytes, bytes, float]:
    qid = random.randint(0, 0xFFFF)
    q = dw.build_query(name, dw.TYPE_A, qid)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        t0 = time.perf_counter()
        s.sendto(q, ("127.0.0.1", port))
        r = s.recv(4096)
        return q, r, (time.perf_counter() - t0) * 1000


def main() -> None:
    utf8_console()
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--upstream")
    ap.add_argument("--out", type=Path, default=ROOT / "tests" / "results" / "M1_dns_dump.md")
    a = ap.parse_args()
    upstream = a.upstream or detect_upstream()
    cases = [("Miền bị chặn (blacklist)", "www.restricted-sim-01.example"),
             ("Miền được phép (giáo dục)", "vi.wikipedia.org"),
             ("Máy tìm kiếm → SafeSearch", "www.google.com")]
    parts = []
    with tempfile.TemporaryDirectory(prefix="ogk-m1-", ignore_cleanup_errors=True) as tmp:
        server = Server(Path(tmp))
        server.start()
        agent = AgentProc(Path(tmp), server.base, upstream)
        try:
            fam = make_family(server.base, ["restricted-sim-01.example"])
            agent.start()
            agent.enroll(fam["code"])
            assert wait(lambda: agent.status()["policy_version"] > 0, 30)
            for title, name in cases:
                q, r, ms = exchange(agent.dns_port, name)
                parts += [f"## {title}: `{name}` ({ms:.2f} ms)", "", "**Truy vấn** (máy trẻ → 127.0.0.1:"
                          f"{agent.dns_port}, {len(q)} byte)", "", "```", hexdump(q), "", *describe(q), "```", "",
                          f"**Phản hồi** (DNS proxy → máy trẻ, {len(r)} byte)", "", "```", hexdump(r), "",
                          *describe(r), "```", ""]
        finally:
            agent.kill()
            server.kill()
    text = "\n".join([
        "# M1 — Bản ghi gói DNS qua proxy của Agent (bằng chứng phụ)", "",
        f"> Sinh bởi `agent/tools/dns_dump.py` lúc {datetime.now():%Y-%m-%d %H:%M} trên máy Windows 11 của nhóm, DNS gốc "
        f"`{upstream}`. Byte được ghi tại socket của công cụ (tầng ứng dụng), **không thay ảnh Wireshark** của M1.", "",
        *parts])
    a.out.write_text(text, encoding="utf-8")
    print(text)


if __name__ == "__main__":
    main()
