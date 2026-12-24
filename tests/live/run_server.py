"""OGK-Server thật cho nghiệm thu có service: TLS 127.0.0.1:8443, DB + khóa cố định trong thư mục này."""
import base64
import json
import os
import secrets
import subprocess
import tempfile
import sys
from pathlib import Path

HERE = Path(os.environ.get("OGK_LIVE_STATE") or Path(tempfile.gettempdir()) / "ogk-live")
HERE.mkdir(parents=True, exist_ok=True)
ROOT = Path(__file__).resolve().parents[2]
envf = HERE / "env.json"
if not envf.exists():
    envf.write_text(json.dumps({
        "OGK_JWT_SECRET": secrets.token_urlsafe(48), "OGK_POLICY_HMAC_KEY": secrets.token_urlsafe(48),
        "OGK_AES_KEY": base64.urlsafe_b64encode(secrets.token_bytes(32)).decode()}), encoding="utf-8")
if not (HERE / "cert.pem").exists():
    subprocess.run([sys.executable, str(ROOT / "server" / "gen_cert.py"), "--ip", "127.0.0.1", "--dns", "localhost",
                    "--out", str(HERE)], check=True)
env = {**os.environ, **json.loads(envf.read_text(encoding="utf-8")), "OGK_ENV": "prod",
       "OGK_DATABASE_URL": f"sqlite:///{(HERE / 'server.db').as_posix()}", "OGK_RATE_LIMIT_LOGIN": "1000",
       "PYTHONUTF8": "1"}
os.chdir(ROOT / "server")
r = subprocess.run([sys.executable, "-B", "-m", "uvicorn", "main:app", "--host", "127.0.0.1", "--port", "8443",
                    "--ssl-keyfile", str(HERE / "key.pem"), "--ssl-certfile", str(HERE / "cert.pem"),
                    "--workers", "1", "--log-level", "info"], env=env)
sys.exit(r.returncode)
