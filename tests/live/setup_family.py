"""Tạo gia đình nghiệm thu: phụ huynh, con "Bé Na", luật an toàn cho máy thật (quota lớn, lịch cả ngày), mã ghép đôi."""
import hashlib
import re
import sys

from lib import HERE, api, save_fam

EMAIL, PASSWORD = "nghiem-thu@example.com", "Mat-khau-nghiem-thu-2026"
BLACKLIST = ["restricted-sim-01.example", "restricted-sim-02.example", "restricted-sim-03.example",
             "restricted-sim-04.example", "restricted-sim-05.example", "restricted-sim-06.example"]
NOTEPAD = r"C:\Windows\System32\notepad.exe"


def policy(**over):
    cfg = {"daily_quota": {"weekday_minutes": 1440, "weekend_minutes": 1440},
           "weekly_schedule": [[1] * 48 for _ in range(7)],
           "apps": {"mode": "blacklist", "blacklist": [
               {"name": "notepad.exe", "sha256": hashlib.sha256(open(NOTEPAD, "rb").read()).hexdigest()}]},
           "domains": {"blacklist": BLACKLIST, "blocked_categories": ["age_inappropriate", "social_network"],
                       "enforce_safesearch": True},
           "warn_before_minutes": [10, 5, 1], "grace_seconds": 60, "eye_break_minutes": 0}
    cfg.update(over)
    return cfg


if __name__ == "__main__":
    tag = sys.argv[1] if len(sys.argv) > 1 else ""
    email = EMAIL.replace("@", f"{tag}@")
    try:
        api("POST", "/auth/parent/register", {"email": email, "password": PASSWORD})
    except RuntimeError as e:
        print("register:", e)
    token = api("POST", "/auth/parent/login", {"email": email, "password": PASSWORD})["access_token"]
    kids = api("GET", "/children", token=token)
    child = kids[0]["id"] if kids else api("POST", "/children", {"name": "Bé Na"}, token)["id"]
    api("PUT", "/policies", {"child_id": child, "config": policy()}, token)
    code = api("POST", "/devices/enrollment-codes", {"child_id": child}, token)["enrollment_code"]
    pin = re.search(r"SHA-256 \(mã ghim\): ([0-9a-f]{64})", open(HERE / "server.log", encoding="utf-8").read())
    d = {"email": email, "password": PASSWORD, "token": token, "child": child, "code": code,
         "pin": pin.group(1) if pin else None}
    save_fam(d)
    print(d)
