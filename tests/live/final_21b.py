"""Ca 21 lặp lại sau bản sửa: một lần nhập sai = đúng một dòng device.uninstall_failed; rồi gỡ hợp pháp."""
import json
import subprocess
import sys
import time
from pathlib import Path

from lib import OUT, api, fam, ipc, status

for _ in range(120):
    try:
        status()
        break
    except Exception:
        time.sleep(0.5)
subprocess.run([sys.executable, str(Path(__file__).resolve().parent / "setup_family.py"), "4"], check=True, capture_output=True)
F = fam()
res = {"enroll": ipc("POST", "/v1/enroll", {"code": F["code"]}, timeout=40)}
time.sleep(8)
res["sai_mat_khau"] = ipc("POST", "/v1/uninstall", {"parent_password": "sai-mat-khau"}, timeout=30)
tok = api("POST", "/auth/parent/login", {"email": F["email"], "password": F["password"]})["access_token"]
res["so_dong_uninstall_failed_sau_1_lan_sai"] = [a["action"] for a in api("GET", "/audit?limit=50", token=tok)].count(
    "device.uninstall_failed")
res["dung_mat_khau"] = ipc("POST", "/v1/uninstall", {"parent_password": F["password"]}, timeout=30)
time.sleep(6)
res["audit"] = [a["action"] for a in api("GET", "/audit?limit=50", token=tok) if "uninstall" in a["action"]]
print(json.dumps(res, ensure_ascii=False))
(OUT / "21b_go_hop_phap_sau_sua.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
