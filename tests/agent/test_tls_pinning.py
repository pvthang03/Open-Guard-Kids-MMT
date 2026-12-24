"""F5 — Kênh truyền TLS 1.2+ với ghim chứng chỉ: khớp thì nói chuyện, không khớp thì từ chối TRƯỚC khi gửi token."""
import datetime
import socket
import ssl
import threading

import pytest

crypto = pytest.importorskip("cryptography")
from cryptography import x509                                        # noqa: E402
from cryptography.hazmat.primitives import hashes, serialization     # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec             # noqa: E402
from cryptography.x509.oid import NameOID                            # noqa: E402

from agent.service.api import PinMismatch, ServerClient, cert_fingerprint, fetch_fingerprint   # noqa: E402
from agent.service.config import AgentConfig                         # noqa: E402
from agent.service.store import LocalStore                           # noqa: E402


def self_signed(tmp_path):
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "ogk-server-lab")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(x509.random_serial_number()).not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=1)).sign(key, hashes.SHA256()))
    (tmp_path / "cert.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "key.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM,
                                                         serialization.PrivateFormat.PKCS8,
                                                         serialization.NoEncryption()))
    return cert_fingerprint(cert.public_bytes(serialization.Encoding.DER))


@pytest.fixture
def tls_server(tmp_path):
    fp = self_signed(tmp_path)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.load_cert_chain(tmp_path / "cert.pem", tmp_path / "key.pem")
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(5)
    received: list[bytes] = []

    def serve():
        while True:
            try:
                raw, _ = sock.accept()
            except OSError:
                return
            try:
                with ctx.wrap_socket(raw, server_side=True) as c:
                    c.settimeout(2)
                    try:
                        data = c.recv(65536)
                    except (socket.timeout, ssl.SSLError, OSError):
                        data = b""
                    received.append(data)
                    if data:
                        body = b'{"status":"ok"}'
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                                  + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)
            except (ssl.SSLError, OSError):
                received.append(b"")

    threading.Thread(target=serve, daemon=True).start()
    yield f"https://127.0.0.1:{sock.getsockname()[1]}", fp, received
    sock.close()


def client_for(url, pin, tmp_path):
    cfg = AgentConfig(data_dir=tmp_path, server_url=url, server_cert_sha256=pin)
    return ServerClient(cfg, LocalStore(tmp_path / "a.db"))


def test_pinned_certificate_accepted(tls_server, tmp_path):
    url, fp, received = tls_server
    assert client_for(url, fp, tmp_path).request("GET", "/health", auth=False) == {"status": "ok"}
    assert received[-1].startswith(b"GET /health")
    assert fetch_fingerprint(url) == fp                  # lệnh `fingerprint` lấy đúng mã để ghim


def test_wrong_pin_refused_before_any_request_byte(tls_server, tmp_path):
    """Server giả (chứng chỉ khác) không nhận được dù chỉ một byte HTTP — token không bao giờ bị lộ."""
    url, _, received = tls_server
    with pytest.raises(PinMismatch):
        client_for(url, "0" * 64, tmp_path).request("GET", "/health", auth=False)
    assert all(not r for r in received)


def test_https_without_pin_still_requires_valid_ca(tls_server, tmp_path):
    """Không cấu hình ghim -> kiểm CA như trình duyệt -> chứng chỉ tự ký bị từ chối."""
    url, _, _ = tls_server
    from agent.service.api import NetworkError
    with pytest.raises(NetworkError):
        client_for(url, None, tmp_path).request("GET", "/health", auth=False)


def test_plain_http_refused_unless_dev_flag(tmp_path):
    with pytest.raises(ValueError):
        ServerClient(AgentConfig(data_dir=tmp_path, server_url="http://10.0.0.5:8000"), LocalStore(tmp_path / "a.db"))
