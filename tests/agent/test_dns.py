"""LO2/F2 — Codec DNS (RFC 1035) và DNS proxy chạy thật trên socket (cổng ngẫu nhiên, không cần admin)."""
import socket
import struct
import threading

import pytest

from agent.service import dnswire as dw
from agent.service.dns_proxy import DnsProxy, parse_hostport
from agent.service.domains import DomainFilter

SAFE_IP = "216.239.38.120"      # địa chỉ công khai của forcesafesearch.google.com
NORMAL_IP = "93.184.215.14"


# ───────────────────────── codec ─────────────────────────
def test_name_encoding_roundtrip():
    raw = dw.encode_name("www.google.com")
    assert raw == b"\x03www\x06google\x03com\x00"
    assert dw.decode_name(raw, 0) == ("www.google.com", len(raw))


def test_query_roundtrip():
    q = dw.parse(dw.build_query("vnexpress.net", dw.TYPE_AAAA, qid=0x1234))
    assert q.id == 0x1234 and not q.is_response
    assert (q.questions[0].name, q.questions[0].qtype) == ("vnexpress.net", dw.TYPE_AAAA)


def test_parse_response_with_compression_pointers():
    """Phản hồi thật thường nén tên bằng con trỏ 0xC0xx; CNAME trỏ vào giữa tên khác."""
    header = struct.pack("!HHHHHH", 7, 0x8180, 1, 2, 0, 0)
    question = dw.encode_name("www.google.com") + struct.pack("!HH", 1, 1)
    # CNAME: www.google.com -> forcesafesearch.<ptr tới 'google.com' ở offset 16>
    cname_rdata = b"\x0fforcesafesearch\xc0\x10"
    ans1 = b"\xc0\x0c" + struct.pack("!HHIH", 5, 1, 300, len(cname_rdata)) + cname_rdata
    ptr_target = 12 + len(question) + 12           # vị trí rdata của CNAME
    ans2 = struct.pack("!H", 0xC000 | ptr_target) + struct.pack("!HHIH", 1, 1, 300, 4) + bytes([216, 239, 38, 120])
    msg = dw.parse(header + question + ans1 + ans2)
    assert msg.answers[0].target == "forcesafesearch.google.com"
    assert msg.answers[1].name == "forcesafesearch.google.com" and msg.answers[1].address == SAFE_IP


def test_malicious_pointer_loop_rejected():
    pkt = struct.pack("!HHHHHH", 1, 0, 1, 0, 0, 0) + b"\xc0\x0c" + b"\x00\x01\x00\x01"
    with pytest.raises(dw.DNSError):
        dw.parse(pkt)
    with pytest.raises(dw.DNSError):
        dw.parse(b"\x00\x01")


def test_hostport_parsing():
    assert parse_hostport("1.1.1.1") == ("1.1.1.1", 53)
    assert parse_hostport("127.0.0.1:5353") == ("127.0.0.1", 5353)
    assert parse_hostport("[::1]:5353") == ("::1", 5353)
    assert parse_hostport("2001:db8::1") == ("2001:db8::1", 53)


# ───────────────────────── proxy thật ─────────────────────────
class FakeUpstream:
    """DNS 'upstream' giả: trả NORMAL_IP cho mọi tên, SAFE_IP cho forcesafesearch.google.com.
    spoof=True -> trả sai ID (mô phỏng kẻ giả mạo phản hồi)."""

    def __init__(self, spoof=False):
        self.spoof = spoof
        self.queries: list[str] = []
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.udp.getsockname()[1]
        self.tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.tcp.bind(("127.0.0.1", self.port))
        self.tcp.listen(4)
        threading.Thread(target=self._udp_loop, daemon=True).start()
        threading.Thread(target=self._tcp_loop, daemon=True).start()

    def answer(self, data: bytes) -> bytes:
        q = dw.parse(data)
        name = q.questions[0].name
        self.queries.append(name)
        ip = SAFE_IP if name == "forcesafesearch.google.com" else NORMAL_IP
        answers = [dw.a_record(name, ip, 120)] if q.questions[0].qtype == dw.TYPE_A else []
        resp = dw.build_response(q, dw.RCODE_NOERROR, answers)
        if self.spoof:
            resp = struct.pack("!H", (q.id + 1) & 0xFFFF) + resp[2:]
        return resp

    def _udp_loop(self):
        while True:
            try:
                data, addr = self.udp.recvfrom(4096)
                self.udp.sendto(self.answer(data), addr)
            except OSError:
                return

    def _tcp_loop(self):
        while True:
            try:
                c, _ = self.tcp.accept()
            except OSError:
                return
            with c:
                n = struct.unpack("!H", c.recv(2))[0]
                resp = self.answer(c.recv(n))
                c.sendall(struct.pack("!H", len(resp)) + resp)

    def close(self):
        self.udp.close()
        self.tcp.close()


@pytest.fixture
def proxy_env(classifier):
    up = FakeUpstream()
    decisions = []
    f = DomainFilter(classifier, {"blacklist": ["restricted-sim-01.example"], "whitelist": [],
                                  "blocked_categories": ["social_network"], "enforce_safesearch": True})
    proxy = DnsProxy(lambda: f, lambda: [f"127.0.0.1:{up.port}"], lambda n, d, t: decisions.append((n, d.action)),
                     listen=[("127.0.0.1", 0)], timeout=1.0)
    proxy.start()
    yield proxy, up, decisions
    proxy.stop()
    up.close()


def ask(port: int, name: str, qtype=dw.TYPE_A, tcp=False) -> dw.Message:
    q = dw.build_query(name, qtype, qid=0x4242)
    if tcp:
        with socket.create_connection(("127.0.0.1", port), timeout=3) as s:
            s.sendall(struct.pack("!H", len(q)) + q)
            n = struct.unpack("!H", s.recv(2))[0]
            return dw.parse(s.recv(n))
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.settimeout(3)
        s.sendto(q, ("127.0.0.1", port))
        return dw.parse(s.recv(4096))


def test_proxy_forwards_allowed(proxy_env):
    proxy, up, decisions = proxy_env
    r = ask(proxy.bound[0][1], "khanacademy.org")
    assert r.id == 0x4242 and r.rcode == 0 and r.answers[0].address == NORMAL_IP
    assert up.queries == ["khanacademy.org"] and decisions == [("khanacademy.org", "allow")]


def test_proxy_blocks_with_zero_address_and_never_asks_upstream(proxy_env):
    """M1: miền bị chặn KHÔNG rời khỏi máy (upstream không thấy truy vấn) — trả 0.0.0.0 / ::."""
    proxy, up, _ = proxy_env
    port = proxy.bound[0][1]
    a = ask(port, "www.restricted-sim-01.example")
    aaaa = ask(port, "facebook.com", dw.TYPE_AAAA)
    assert a.answers[0].address == "0.0.0.0" and a.answers[0].ttl == 10
    assert aaaa.answers[0].address == "::"
    assert up.queries == []


def test_proxy_doh_nxdomain(proxy_env):
    proxy, up, _ = proxy_env
    r = ask(proxy.bound[0][1], "dns.google")
    assert r.rcode == dw.RCODE_NXDOMAIN and r.answers == [] and up.queries == []


def test_proxy_safesearch_cname_plus_address(proxy_env):
    """Kiểm chứng giống nslookup www.google.com 127.0.0.1 -> CNAME forcesafesearch + IP SafeSearch."""
    proxy, up, _ = proxy_env
    r = ask(proxy.bound[0][1], "www.google.com")
    assert r.answers[0].rtype == dw.TYPE_CNAME and r.answers[0].target == "forcesafesearch.google.com"
    assert r.answers[1].address == SAFE_IP
    assert up.queries == ["forcesafesearch.google.com"]


def test_proxy_over_tcp(proxy_env):
    proxy, _, _ = proxy_env
    assert ask(proxy.bound[0][1], "vnexpress.net", tcp=True).answers[0].address == NORMAL_IP
    assert ask(proxy.bound[0][1], "tiktok.com", tcp=True).answers[0].address == "0.0.0.0"


def test_proxy_rejects_spoofed_upstream_reply_and_servfails_when_down(classifier):
    spoof = FakeUpstream(spoof=True)
    f = DomainFilter(classifier, {"blocked_categories": []})
    proxy = DnsProxy(lambda: f, lambda: [f"127.0.0.1:{spoof.port}"], listen=[("127.0.0.1", 0)], timeout=0.5)
    proxy.start()
    try:
        assert ask(proxy.bound[0][1], "example.com").rcode == dw.RCODE_SERVFAIL   # sai ID -> không tin
        spoof.close()
        assert ask(proxy.bound[0][1], "example.com").rcode == dw.RCODE_SERVFAIL   # upstream chết
    finally:
        proxy.stop()


def test_proxy_never_forwards_to_itself(classifier):
    f = DomainFilter(classifier, {})
    proxy = DnsProxy(lambda: f, lambda: ["127.0.0.1", "::1", "1.1.1.1"])
    assert proxy.upstreams() == [("1.1.1.1", 53)]
