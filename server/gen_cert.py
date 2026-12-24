"""Tạo chứng chỉ TLS tự ký cho buổi nghiệm thu trong lab + in mã ghim SHA-256 cho Agent.

Windows không có sẵn `openssl`, nên script dùng thư viện `cryptography` (đã có trong requirements của server).

  cd server
  python gen_cert.py                          # tự lấy IP LAN của máy này
  python gen_cert.py --ip 192.168.1.10 --dns ogk-server
  uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem --workers 1

Sau đó trên máy trẻ (PowerShell Admin), dán đúng lệnh script in ra:
  python -m agent.service config --server https://<IP>:8443 --pin <sha256>

key.pem là bí mật: không chia sẻ, không đưa vào bài nộp; xóa sau buổi nghiệm thu.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import ipaddress
import socket
import sys
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def lan_ip() -> str:
    """IP của card mạng đi ra ngoài (không gửi gói nào: UDP connect chỉ chọn tuyến)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))      # TEST-NET-1, không định tuyến thật
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def build(ips: list[str], names: list[str], days: int) -> tuple[bytes, bytes]:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, names[0]),
                         x509.NameAttribute(NameOID.ORGANIZATION_NAME, "OpenGuard Kids (lab)")])
    now = dt.datetime.now(dt.timezone.utc)
    san = [x509.DNSName(n) for n in names] + [x509.IPAddress(ipaddress.ip_address(i)) for i in ips]
    cert = (x509.CertificateBuilder()
            .subject_name(subject).issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=days))
            .add_extension(x509.SubjectAlternativeName(san), critical=False)
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .sign(key, hashes.SHA256()))
    key_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                serialization.NoEncryption())
    return cert.public_bytes(serialization.Encoding.PEM), key_pem


def main() -> None:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--ip", action="append", help="IP của server trong LAN (lặp lại được). Mặc định: tự tìm")
    ap.add_argument("--dns", action="append", help="tên máy (lặp lại được). Mặc định: ogk-server, localhost")
    ap.add_argument("--days", type=int, default=90)
    ap.add_argument("--out", type=Path, default=Path(__file__).resolve().parent)
    ap.add_argument("--force", action="store_true", help="ghi đè cert.pem / key.pem đã có")
    a = ap.parse_args()

    ips = a.ip or [lan_ip()]
    if "127.0.0.1" not in ips:
        ips.append("127.0.0.1")
    names = a.dns or ["ogk-server", "localhost"]
    cert_path, key_path = a.out / "cert.pem", a.out / "key.pem"
    if (cert_path.exists() or key_path.exists()) and not a.force:
        sys.exit(f"{cert_path} hoặc {key_path} đã tồn tại. Thêm --force để tạo lại (Agent phải ghim lại mã mới).")
    cert_pem, key_pem = build(ips, names, a.days)
    cert_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    der = x509.load_pem_x509_certificate(cert_pem).public_bytes(serialization.Encoding.DER)
    pin = hashlib.sha256(der).hexdigest()

    print(f"Đã tạo {cert_path.name} + {key_path.name} (ECDSA P-256, hạn {a.days} ngày)")
    print(f"  SAN: {', '.join(names + ips)}")
    print(f"  SHA-256 (mã ghim): {pin}")
    print("\n1) Chạy server (TLS 1.2+):")
    print("   uvicorn main:app --host 0.0.0.0 --port 8443 --ssl-keyfile key.pem --ssl-certfile cert.pem --workers 1")
    print("\n2) Trên máy trẻ, PowerShell Admin, tại thư mục gốc dự án:")
    print(f"   python -m agent.service config --server https://{ips[0]}:8443 --pin {pin}")
    print("\n3) Mở cổng 8443 trên tường lửa máy server (PowerShell Admin):")
    print('   New-NetFirewallRule -DisplayName "OGK Server 8443" -Direction Inbound -Protocol TCP -LocalPort 8443 '
          '-Action Allow -Profile Private')


if __name__ == "__main__":
    main()
