"""Sinh file .env với khóa ngẫu nhiên an toàn (giúp cài đặt < 15 phút trên máy sạch).

    python gen_env.py          # tạo .env nếu chưa có
    python gen_env.py --force  # ghi đè (MỌI token/bí mật thiết bị cũ sẽ mất hiệu lực!)

Khóa sinh bằng `secrets`/`os.urandom` (CSPRNG). File .env chứa khóa bí mật: không chia sẻ, không đưa vào bài nộp.
"""
import base64
import os
import secrets
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main() -> int:
    env, example = HERE / ".env", HERE / ".env.example"
    if env.exists() and "--force" not in sys.argv:
        print(".env đã tồn tại — giữ nguyên (dùng --force để tạo lại).")
        return 0
    values = {
        "OGK_JWT_SECRET": secrets.token_urlsafe(48),
        "OGK_POLICY_HMAC_KEY": secrets.token_urlsafe(48),
        "OGK_AES_KEY": base64.urlsafe_b64encode(os.urandom(32)).decode(),
    }
    lines = []
    for line in example.read_text(encoding="utf-8").splitlines():
        key = line.split("=", 1)[0].strip()
        lines.append(f"{key}={values[key]}" if key in values and not line.lstrip().startswith("#") else line)
    env.write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"Đã tạo {env.name} với 3 khóa ngẫu nhiên (JWT, HMAC policy, AES-256-GCM).")
    return 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
