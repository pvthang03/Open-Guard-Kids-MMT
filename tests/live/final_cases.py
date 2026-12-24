"""Ca 26 (xóa tài khoản -> Agent tự bỏ ghép đôi, trả mạng), ghép đôi lại, ca 21 (gỡ hợp pháp: sai rồi đúng mật khẩu)."""
import json
import subprocess
import time
from pathlib import Path

from lib import OUT, Log, api, fam, ipc, run, status, wait

log = Log("final_cases")
RES = {}


def dns_wifi():
    r = run(["powershell", "-NoProfile", "-Command",
             "(Get-DnsClientServerAddress -InterfaceAlias Wi-Fi -AddressFamily IPv4).ServerAddresses -join ','"])
    return r.stdout.strip()


def fw_count():
    r = run(["powershell", "-NoProfile", "-Command", "(Get-NetFirewallRule -DisplayName 'OGK-*' -ErrorAction SilentlyContinue | Measure-Object).Count"])
    return r.stdout.strip()


F = fam()
# ── ca 26 ──
tok = api("POST", "/auth/parent/login", {"email": F["email"], "password": F["password"]})["access_token"]
before = {"enrolled": status()["enrolled"], "dns": dns_wifi(), "fw": fw_count()}
t0 = time.perf_counter()
r = api("POST", "/auth/account/delete", {"password": F["password"], "confirm": "XOA TAI KHOAN"}, tok)
un = wait(lambda: not status()["enrolled"], 120, 0.05)
t_un = time.perf_counter() - t0
restored = wait(lambda: dns_wifi() != "127.0.0.1", 120, 0.5)
t_dns = time.perf_counter() - t0
try:
    api("POST", "/auth/parent/login", {"email": F["email"], "password": F["password"]})
    relogin = "VẪN ĐĂNG NHẬP ĐƯỢC"
except RuntimeError as e:
    relogin = str(e)[:80]
RES["26_xoa_tai_khoan"] = {"truoc": before, "server_xoa": r, "agent_bo_ghep_doi_sau_sec": round(t_un, 2) if un else None,
                           "dns_tra_lai_sau_sec": round(t_dns, 1) if restored else None,
                           "sau": {"enrolled": status()["enrolled"], "dns": dns_wifi(), "fw": fw_count()},
                           "dang_nhap_lai": relogin}
log(json.dumps(RES["26_xoa_tai_khoan"], ensure_ascii=False))

# ── ghép đôi lại với gia đình mới ──
subprocess.run([__import__("sys").executable, str(Path(__file__).resolve().parent / "setup_family.py"), "2"], check=True, capture_output=True)
F = fam()
t0 = time.perf_counter()
e = ipc("POST", "/v1/enroll", {"code": F["code"]}, timeout=40)
guard = wait(lambda: dns_wifi() == "127.0.0.1", 120, 0.5)
RES["ghep_doi_lai"] = {"enroll": e, "dns_127_sau_sec": round(time.perf_counter() - t0, 1) if guard else None,
                       "fw": fw_count()}
log(json.dumps(RES["ghep_doi_lai"], ensure_ascii=False))
time.sleep(5)

# ── ca 21: gỡ hợp pháp ──
wrong = ipc("POST", "/v1/uninstall", {"parent_password": "sai-mat-khau"}, timeout=30)
time.sleep(1)
tok = api("POST", "/auth/parent/login", {"email": F["email"], "password": F["password"]})["access_token"]
audit = [a["action"] for a in api("GET", "/audit?limit=20", token=tok)]
still = status()["enrolled"]
t0 = time.perf_counter()
ok = ipc("POST", "/v1/uninstall", {"parent_password": F["password"]}, timeout=30)
restored = wait(lambda: dns_wifi() != "127.0.0.1", 60, 0.5)
t_dns = time.perf_counter() - t0
time.sleep(5)
svc = run(["sc.exe", "query", "OGKAgent"]).stdout
audit2 = [a["action"] for a in api("GET", "/audit?limit=20", token=tok)]
RES["21_go_hop_phap"] = {"sai_mat_khau": wrong, "van_ghep_doi_sau_khi_sai": still,
                         "audit_sau_khi_sai": [a for a in audit if "uninstall" in a],
                         "dung_mat_khau": ok, "dns_tra_lai_sau_sec": round(t_dns, 1) if restored else None,
                         "dns_sau": dns_wifi(), "fw_sau": fw_count(),
                         "service": " ".join(x.strip() for x in svc.splitlines() if "STATE" in x),
                         "audit_sau_khi_dung": [a for a in audit2 if "uninstall" in a]}
log(json.dumps(RES["21_go_hop_phap"], ensure_ascii=False))
(OUT / "final_cases.json").write_text(json.dumps(RES, indent=2, ensure_ascii=False), encoding="utf-8")
