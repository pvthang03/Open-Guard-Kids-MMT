"""DNS proxy cục bộ tại 127.0.0.1:53 (và [::1]:53) — tầng lọc website chính (F2, LO2).

Luồng một truy vấn (chi tiết + ảnh Wireshark: docs/BaoCaoKyThuatMang.pdf, mục M1):

  Trình duyệt ─► stub resolver Windows (DNS Client) ─► 127.0.0.1:53 (proxy này)
      ─► DomainFilter.decide(tên)
           ├─ CHẶN      -> trả A 0.0.0.0 / AAAA ::  (TTL 10 s) + báo Tray lý do (NT4)
           ├─ NXDOMAIN  -> điểm cuối DoH / canary
           ├─ SAFESEARCH-> hỏi upstream địa chỉ của forcesafesearch.google.com,
           │               trả CNAME www.google.com -> forcesafesearch.google.com + các bản ghi A
           └─ CHO QUA   -> chuyển nguyên gói tới DNS upstream, trả nguyên phản hồi về

Vì sao trả 0.0.0.0 thay vì NXDOMAIN khi chặn: NXDOMAIN trông như "trang không tồn tại / lỗi mạng"
(NT4 cấm giả vờ lỗi mạng), còn 0.0.0.0 là dấu hiệu chặn rõ ràng khi kiểm bằng nslookup, và lý do thật
được Tray UI hiện cho trẻ. TTL ngắn để khi phụ huynh bỏ chặn thì có hiệu lực ngay.

An toàn: mỗi lần chuyển tiếp dùng một socket mới với cổng nguồn ngẫu nhiên do HĐH cấp, và chỉ nhận phản
hồi có cùng ID + cùng câu hỏi (chống giả mạo phản hồi DNS).
"""
from __future__ import annotations

import ipaddress
import logging
import socket
import struct
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor

from . import dnswire as dw
from .domains import BLOCK, NXDOMAIN, SAFESEARCH, DomainDecision, DomainFilter

log = logging.getLogger("ogk.dns")

BLOCK_TTL = 10
SAFESEARCH_TTL = 300
MAX_UDP = 4096


def parse_hostport(addr: str, default_port: int = 53) -> tuple[str, int]:
    """'1.1.1.1' | '1.1.1.1:5353' | '[2001:db8::1]:53' | '2001:db8::1' -> (host, port)."""
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        return host, int(rest[1:]) if rest.startswith(":") else default_port
    if addr.count(":") == 1:
        host, port = addr.split(":")
        return host, int(port)
    return addr, default_port


def _family(host: str) -> int:
    return socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET


def _is_loopback(host: str) -> bool:
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("đóng kết nối giữa chừng")
        buf += chunk
    return buf


class DnsProxy:
    def __init__(self, get_filter: Callable[[], DomainFilter], get_upstreams: Callable[[], list[str]],
                 on_decision: Callable[[str, DomainDecision, int], None] | None = None,
                 listen: list[tuple[str, int]] | None = None, timeout: float = 2.0):
        self.get_filter = get_filter
        self.get_upstreams = get_upstreams
        self.on_decision = on_decision
        self.listen = listen or [("127.0.0.1", 53)]
        self.timeout = timeout
        self._stop = threading.Event()
        self._socks: list[socket.socket] = []
        self._threads: list[threading.Thread] = []
        self._pool = ThreadPoolExecutor(max_workers=32, thread_name_prefix="dns")
        self.bound: list[tuple[str, int]] = []        # địa chỉ thực đã bind (cổng 0 -> cổng thật, cho test)

    # ───────────────────────── vòng đời ─────────────────────────
    def start(self) -> None:
        for i, (host, port) in enumerate(self.listen):
            try:
                udp = socket.socket(_family(host), socket.SOCK_DGRAM)
                udp.bind((host, port))
                port = udp.getsockname()[1]
                tcp = socket.socket(_family(host), socket.SOCK_STREAM)
                tcp.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp.bind((host, port))
                tcp.listen(32)
            except OSError as e:
                if i == 0:
                    raise                 # địa chỉ chính (127.0.0.1) không bind được -> báo lỗi rõ
                log.warning("Không lắng nghe được DNS trên %s:%s (%s) — bỏ qua", host, port, e)
                continue
            udp.settimeout(1.0)
            tcp.settimeout(1.0)
            self._socks += [udp, tcp]
            self.bound.append((host, port))
            for target, sock in ((self._serve_udp, udp), (self._serve_tcp, tcp)):
                t = threading.Thread(target=target, args=(sock,), daemon=True, name=f"dns-{host}")
                t.start()
                self._threads.append(t)
        log.info("DNS proxy đang lắng nghe: %s", self.bound)

    def stop(self) -> None:
        self._stop.set()
        for s in self._socks:
            try:
                s.close()
            except OSError:
                pass
        self._pool.shutdown(wait=False, cancel_futures=True)

    def _serve_udp(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(MAX_UDP)
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            self._pool.submit(self._answer_udp, sock, data, addr)

    def _answer_udp(self, sock: socket.socket, data: bytes, addr) -> None:
        try:
            resp = self.handle(data, tcp=False)
            if resp:
                sock.sendto(resp, addr)
        except Exception:
            log.exception("Lỗi xử lý truy vấn DNS UDP")

    def _serve_tcp(self, sock: socket.socket) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    return
                continue
            self._pool.submit(self._answer_tcp, conn)

    def _answer_tcp(self, conn: socket.socket) -> None:
        """DNS qua TCP: mỗi thông điệp có 2 byte độ dài phía trước (RFC 1035 §4.2.2).
        Client chuyển sang TCP khi phản hồi UDP bị cắt (cờ TC)."""
        with conn:
            conn.settimeout(10)
            try:
                while True:
                    (length,) = struct.unpack("!H", _recv_exact(conn, 2))
                    resp = self.handle(_recv_exact(conn, length), tcp=True)
                    if not resp:
                        return
                    conn.sendall(struct.pack("!H", len(resp)) + resp)
            except (ConnectionError, socket.timeout, OSError, struct.error):
                return

    # ───────────────────────── xử lý một truy vấn ─────────────────────────
    def handle(self, data: bytes, tcp: bool = False) -> bytes | None:
        try:
            msg = dw.parse(data)
        except dw.DNSError:
            if len(data) >= 12:   # header đọc được -> báo FORMERR thay vì im lặng
                return struct.pack("!HHHHHH", struct.unpack("!H", data[:2])[0],
                                   dw.FLAG_QR | dw.RCODE_FORMERR, 0, 0, 0, 0)
            return None
        if msg.is_response or len(msg.questions) != 1:
            return None
        q = msg.questions[0]
        decision = self.get_filter().decide(q.name)
        if self.on_decision:
            try:
                self.on_decision(q.name, decision, q.qtype)
            except Exception:
                log.exception("on_decision lỗi")

        if decision.action == NXDOMAIN:
            return dw.build_response(msg, dw.RCODE_NXDOMAIN)
        if decision.action == BLOCK:
            answers = []
            if q.qtype == dw.TYPE_A:
                answers = [dw.a_record(q.name, "0.0.0.0", BLOCK_TTL)]
            elif q.qtype == dw.TYPE_AAAA:
                answers = [dw.a_record(q.name, "::", BLOCK_TTL)]
            return dw.build_response(msg, dw.RCODE_NOERROR, answers)
        if decision.action == SAFESEARCH and decision.target:
            return self._safesearch(msg, q, decision.target, tcp)
        resp = self.forward(data, tcp=tcp)
        return resp if resp is not None else dw.build_response(msg, dw.RCODE_SERVFAIL)

    def _safesearch(self, msg: dw.Message, q: dw.Question, target: str, tcp: bool) -> bytes:
        """Trả CNAME tên gốc -> tên SafeSearch, kèm địa chỉ của tên SafeSearch hỏi từ upstream."""
        answers = [dw.cname_record(q.name, target, SAFESEARCH_TTL)]
        if q.qtype in (dw.TYPE_A, dw.TYPE_AAAA):
            raw = self.forward(dw.build_query(target, q.qtype, qid=msg.id), tcp=tcp)
            if raw is None:
                return dw.build_response(msg, dw.RCODE_SERVFAIL)
            try:
                up = dw.parse(raw)
            except dw.DNSError:
                return dw.build_response(msg, dw.RCODE_SERVFAIL)
            answers += [dw.Record(target, r.rtype, r.rclass, min(r.ttl, SAFESEARCH_TTL), r.rdata)
                        for r in up.answers if r.rtype == q.qtype]
        return dw.build_response(msg, dw.RCODE_NOERROR, answers)

    # ───────────────────────── chuyển tiếp ─────────────────────────
    def upstreams(self) -> list[tuple[str, int]]:
        out = []
        for a in self.get_upstreams():
            try:
                host, port = parse_hostport(a)
                if _is_loopback(host) and port == 53:
                    continue           # chống vòng lặp: không bao giờ chuyển tiếp cho chính mình
                ipaddress.ip_address(host)
                out.append((host, port))
            except ValueError:
                log.warning("Upstream DNS không hợp lệ: %s", a)
        return out

    def forward(self, query: bytes, tcp: bool = False) -> bytes | None:
        try:
            sent = dw.parse(query)
        except dw.DNSError:
            return None
        for host, port in self.upstreams():
            try:
                resp = self._forward_tcp(query, host, port) if tcp else self._forward_udp(query, host, port)
            except OSError as e:
                log.debug("Upstream %s:%s lỗi: %s", host, port, e)
                continue
            if resp is not None and self._matches(sent, resp):
                return resp
        return None

    @staticmethod
    def _matches(sent: dw.Message, raw: bytes) -> bool:
        try:
            got = dw.parse(raw)
        except dw.DNSError:
            return False
        return (got.id == sent.id and got.is_response and len(got.questions) == len(sent.questions)
                and all(a.name.lower() == b.name.lower() and a.qtype == b.qtype
                        for a, b in zip(got.questions, sent.questions)))

    def _forward_udp(self, query: bytes, host: str, port: int) -> bytes | None:
        with socket.socket(_family(host), socket.SOCK_DGRAM) as s:
            s.settimeout(self.timeout)
            s.connect((host, port))          # connect() -> HĐH bỏ gói đến từ địa chỉ khác
            s.send(query)
            return s.recv(MAX_UDP)

    def _forward_tcp(self, query: bytes, host: str, port: int) -> bytes | None:
        with socket.create_connection((host, port), timeout=self.timeout) as s:
            s.sendall(struct.pack("!H", len(query)) + query)
            (length,) = struct.unpack("!H", _recv_exact(s, 2))
            return _recv_exact(s, length)
