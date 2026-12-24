"""Mã hóa / giải mã gói tin DNS theo RFC 1035 — viết tay, không dùng thư viện ngoài, để giải thích được
từng byte khi vấn đáp (M1) và để Agent không phụ thuộc gói bên thứ ba ở đường xử lý nóng.

Cấu trúc một gói DNS:
  +--------------------+  12 byte header: ID(2) FLAGS(2) QDCOUNT(2) ANCOUNT(2) NSCOUNT(2) ARCOUNT(2)
  | Header             |  FLAGS: QR(1) OPCODE(4) AA TC RD | RA Z(3) RCODE(4)
  +--------------------+
  | Question           |  QNAME (chuỗi nhãn: 3www6google3com0) QTYPE(2) QCLASS(2)
  +--------------------+
  | Answer / Authority |  mỗi bản ghi: NAME TYPE(2) CLASS(2) TTL(4) RDLENGTH(2) RDATA
  | / Additional       |  NAME có thể là con trỏ nén 0xC0xx trỏ về vị trí đã xuất hiện trước
  +--------------------+
"""
from __future__ import annotations

import ipaddress
import struct
from dataclasses import dataclass, field

TYPE_A, TYPE_NS, TYPE_CNAME, TYPE_SOA, TYPE_PTR, TYPE_AAAA, TYPE_OPT, TYPE_HTTPS = 1, 2, 5, 6, 12, 28, 41, 65
CLASS_IN = 1
RCODE_NOERROR, RCODE_FORMERR, RCODE_SERVFAIL, RCODE_NXDOMAIN, RCODE_REFUSED = 0, 1, 2, 3, 5
FLAG_QR, FLAG_AA, FLAG_TC, FLAG_RD, FLAG_RA = 0x8000, 0x0400, 0x0200, 0x0100, 0x0080
MAX_POINTER_JUMPS = 32      # chặn gói tin độc có con trỏ nén vòng lặp


class DNSError(ValueError):
    """Gói tin hỏng / không hợp lệ."""


@dataclass
class Question:
    name: str
    qtype: int
    qclass: int = CLASS_IN


@dataclass
class Record:
    name: str
    rtype: int
    rclass: int
    ttl: int
    rdata: bytes            # A/AAAA: byte thô; CNAME/NS/PTR: đã giải nén thành tên rồi mã hóa lại (không con trỏ)

    @property
    def target(self) -> str | None:
        """Tên đích nếu là CNAME/NS/PTR."""
        if self.rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):
            return decode_name(self.rdata, 0)[0]
        return None

    @property
    def address(self) -> str | None:
        if self.rtype == TYPE_A and len(self.rdata) == 4:
            return str(ipaddress.IPv4Address(self.rdata))
        if self.rtype == TYPE_AAAA and len(self.rdata) == 16:
            return str(ipaddress.IPv6Address(self.rdata))
        return None


@dataclass
class Message:
    id: int
    flags: int
    questions: list[Question] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authority_count: int = 0
    additional_count: int = 0

    @property
    def rcode(self) -> int:
        return self.flags & 0x000F

    @property
    def is_response(self) -> bool:
        return bool(self.flags & FLAG_QR)


# ───────────────────────── tên miền ─────────────────────────
def encode_name(name: str) -> bytes:
    """'www.google.com' -> b'\\x03www\\x06google\\x03com\\x00'."""
    name = name.rstrip(".")
    out = bytearray()
    if name:
        for label in name.split("."):
            raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
            if not 0 < len(raw) <= 63:
                raise DNSError(f"Nhãn không hợp lệ: {label!r}")
            out.append(len(raw))
            out += raw
    out.append(0)
    if len(out) > 255:
        raise DNSError("Tên miền dài quá 255 byte")
    return bytes(out)


def decode_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Đọc tên tại `offset`, xử lý con trỏ nén. Trả (tên, vị trí NGAY SAU tên trong luồng gốc)."""
    labels: list[str] = []
    end = None           # vị trí kết thúc trong luồng gốc (trước khi nhảy theo con trỏ)
    jumps = 0
    while True:
        if offset >= len(buf):
            raise DNSError("Tên bị cắt cụt")
        length = buf[offset]
        if length & 0xC0 == 0xC0:                       # con trỏ nén 14 bit
            if offset + 1 >= len(buf):
                raise DNSError("Con trỏ bị cắt cụt")
            ptr = ((length & 0x3F) << 8) | buf[offset + 1]
            if end is None:
                end = offset + 2
            jumps += 1
            if jumps > MAX_POINTER_JUMPS or ptr >= len(buf):
                raise DNSError("Con trỏ nén không hợp lệ (vòng lặp?)")
            offset = ptr
            continue
        if length & 0xC0:
            raise DNSError("Kiểu nhãn không hỗ trợ")
        offset += 1
        if length == 0:
            break
        if offset + length > len(buf):
            raise DNSError("Nhãn bị cắt cụt")
        labels.append(buf[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    name = ".".join(labels)
    if len(name) > 253:
        raise DNSError("Tên miền quá dài")
    return name, (end if end is not None else offset)


# ───────────────────────── phân tích ─────────────────────────
def parse(buf: bytes) -> Message:
    if len(buf) < 12:
        raise DNSError("Gói ngắn hơn header")
    mid, flags, qd, an, ns, ar = struct.unpack("!HHHHHH", buf[:12])
    if qd > 4 or an > 256:
        raise DNSError("Số bản ghi bất thường")
    msg = Message(id=mid, flags=flags, authority_count=ns, additional_count=ar)
    off = 12
    for _ in range(qd):
        name, off = decode_name(buf, off)
        if off + 4 > len(buf):
            raise DNSError("Question bị cắt cụt")
        qtype, qclass = struct.unpack("!HH", buf[off:off + 4])
        off += 4
        msg.questions.append(Question(name, qtype, qclass))
    for _ in range(an):
        name, off = decode_name(buf, off)
        if off + 10 > len(buf):
            raise DNSError("Bản ghi bị cắt cụt")
        rtype, rclass, ttl, rdlen = struct.unpack("!HHIH", buf[off:off + 10])
        off += 10
        if off + rdlen > len(buf):
            raise DNSError("RDATA bị cắt cụt")
        rdata = buf[off:off + rdlen]
        if rtype in (TYPE_CNAME, TYPE_NS, TYPE_PTR):    # RDATA có thể chứa con trỏ -> giải nén
            rdata = encode_name(decode_name(buf, off)[0])
        off += rdlen
        msg.answers.append(Record(name, rtype, rclass, ttl, rdata))
    return msg


# ───────────────────────── dựng gói ─────────────────────────
def build_query(name: str, qtype: int = TYPE_A, qid: int = 0, rd: bool = True) -> bytes:
    header = struct.pack("!HHHHHH", qid, FLAG_RD if rd else 0, 1, 0, 0, 0)
    return header + encode_name(name) + struct.pack("!HH", qtype, CLASS_IN)


def a_record(name: str, ip: str, ttl: int) -> Record:
    addr = ipaddress.ip_address(ip)
    return Record(name, TYPE_A if addr.version == 4 else TYPE_AAAA, CLASS_IN, ttl, addr.packed)


def cname_record(name: str, target: str, ttl: int) -> Record:
    return Record(name, TYPE_CNAME, CLASS_IN, ttl, encode_name(target))


def build_response(query: Message, rcode: int = RCODE_NOERROR, answers: list[Record] | None = None) -> bytes:
    """Dựng phản hồi cho `query`: giữ ID + câu hỏi, bật QR và RA, sao chép RD.

    Tên bản ghi trùng câu hỏi được nén bằng con trỏ 0xC00C (vị trí 12 = ngay sau header)."""
    answers = answers or []
    q = query.questions[0] if query.questions else None
    flags = FLAG_QR | FLAG_RA | (query.flags & (FLAG_RD | 0x7800)) | (rcode & 0xF)
    out = bytearray(struct.pack("!HHHHHH", query.id, flags, 1 if q else 0, len(answers), 0, 0))
    if q:
        out += encode_name(q.name) + struct.pack("!HH", q.qtype, q.qclass)
    for r in answers:
        out += b"\xc0\x0c" if q and r.name == q.name else encode_name(r.name)
        out += struct.pack("!HHIH", r.rtype, r.rclass, r.ttl, len(r.rdata)) + r.rdata
    return bytes(out)
