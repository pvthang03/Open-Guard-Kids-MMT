# M1 — Bản ghi gói DNS qua proxy của Agent (bằng chứng phụ)

> Sinh bởi `agent/tools/dns_dump.py` lúc 2026-11-21 18:15 trên máy Windows 11 của nhóm, DNS gốc `192.168.88.1`. Byte được ghi tại socket của công cụ (tầng ứng dụng), **không thay ảnh Wireshark** của M1.

## Miền bị chặn (blacklist): `www.restricted-sim-01.example` (0.43 ms)

**Truy vấn** (máy trẻ → 127.0.0.1:53817, 47 byte)

```
0000  d6 8b 01 00 00 01 00 00 00 00 00 00 03 77 77 77  .............www
0010  11 72 65 73 74 72 69 63 74 65 64 2d 73 69 6d 2d  .restricted-sim-
0020  30 31 07 65 78 61 6d 70 6c 65 00 00 01 00 01     01.example.....

ID=0xd68b  QR=truy vấn  RD=1  RA=0  RCODE=NOERROR  QDCOUNT=1  ANCOUNT=0
  Question: www.restricted-sim-01.example  type=A
```

**Phản hồi** (DNS proxy → máy trẻ, 63 byte)

```
0000  d6 8b 81 80 00 01 00 01 00 00 00 00 03 77 77 77  .............www
0010  11 72 65 73 74 72 69 63 74 65 64 2d 73 69 6d 2d  .restricted-sim-
0020  30 31 07 65 78 61 6d 70 6c 65 00 00 01 00 01 c0  01.example......
0030  0c 00 01 00 01 00 00 00 0a 00 04 00 00 00 00     ...............

ID=0xd68b  QR=phản hồi  RD=1  RA=1  RCODE=NOERROR  QDCOUNT=1  ANCOUNT=1
  Question: www.restricted-sim-01.example  type=A
  Answer:   www.restricted-sim-01.example  type=A  TTL=10  → 0.0.0.0
```

## Miền được phép (giáo dục): `vi.wikipedia.org` (115.90 ms)

**Truy vấn** (máy trẻ → 127.0.0.1:53817, 34 byte)

```
0000  60 60 01 00 00 01 00 00 00 00 00 00 02 76 69 09  ``...........vi.
0010  77 69 6b 69 70 65 64 69 61 03 6f 72 67 00 00 01  wikipedia.org...
0020  00 01                                            ..

ID=0x6060  QR=truy vấn  RD=1  RA=0  RCODE=NOERROR  QDCOUNT=1  ANCOUNT=0
  Question: vi.wikipedia.org  type=A
```

**Phản hồi** (DNS proxy → máy trẻ, 79 byte)

```
0000  60 60 81 80 00 01 00 02 00 00 00 00 02 76 69 09  ``...........vi.
0010  77 69 6b 69 70 65 64 69 61 03 6f 72 67 00 00 01  wikipedia.org...
0020  00 01 c0 0c 00 05 00 01 00 01 4f 26 00 11 04 64  ..........O&...d
0030  79 6e 61 09 77 69 6b 69 6d 65 64 69 61 c0 19 c0  yna.wikimedia...
0040  2e 00 01 00 01 00 00 00 9e 00 04 67 66 a6 e0     ...........gf..

ID=0x6060  QR=phản hồi  RD=1  RA=1  RCODE=NOERROR  QDCOUNT=1  ANCOUNT=2
  Question: vi.wikipedia.org  type=A
  Answer:   vi.wikipedia.org  type=CNAME  TTL=85798  → dyna.wikimedia.org
  Answer:   dyna.wikimedia.org  type=A  TTL=158  → 103.102.166.224
```

## Máy tìm kiếm → SafeSearch: `www.google.com` (108.13 ms)

**Truy vấn** (máy trẻ → 127.0.0.1:53817, 32 byte)

```
0000  b8 90 01 00 00 01 00 00 00 00 00 00 03 77 77 77  .............www
0010  06 67 6f 6f 67 6c 65 03 63 6f 6d 00 00 01 00 01  .google.com.....

ID=0xb890  QR=truy vấn  RD=1  RA=0  RCODE=NOERROR  QDCOUNT=1  ANCOUNT=0
  Question: www.google.com  type=A
```

**Phản hồi** (DNS proxy → máy trẻ, 114 byte)

```
0000  b8 90 81 80 00 01 00 02 00 00 00 00 03 77 77 77  .............www
0010  06 67 6f 6f 67 6c 65 03 63 6f 6d 00 00 01 00 01  .google.com.....
0020  c0 0c 00 05 00 01 00 00 01 2c 00 1c 0f 66 6f 72  .........,...for
0030  63 65 73 61 66 65 73 65 61 72 63 68 06 67 6f 6f  cesafesearch.goo
0040  67 6c 65 03 63 6f 6d 00 0f 66 6f 72 63 65 73 61  gle.com..forcesa
0050  66 65 73 65 61 72 63 68 06 67 6f 6f 67 6c 65 03  fesearch.google.
0060  63 6f 6d 00 00 01 00 01 00 00 01 2c 00 04 d8 ef  com........,....
0070  26 78                                            &x

ID=0xb890  QR=phản hồi  RD=1  RA=1  RCODE=NOERROR  QDCOUNT=1  ANCOUNT=2
  Question: www.google.com  type=A
  Answer:   www.google.com  type=CNAME  TTL=300  → forcesafesearch.google.com
  Answer:   forcesafesearch.google.com  type=A  TTL=300  → 216.239.38.120
```
