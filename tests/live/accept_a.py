"""Nghiệm thu đợt A với service THẬT: các ca không khóa phiên, không cần quyền admin."""
import ctypes
import hashlib
import json
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil

from lib import OUT, ROOT, Log, api, fam, nslookup, run, status, wait

sys.path.insert(0, str(ROOT / "agent" / "tools"))
from measure_dns import query  # noqa: E402

from agent.tray.controller import TrayController  # noqa: E402
from setup_family import policy  # noqa: E402

log = Log("accept_a")
F = fam()
RES: dict = {}
tok = api("POST", "/auth/parent/login", {"email": F["email"], "password": F["password"]})["access_token"]
DEV = status()["device_id"]
child = TrayController()


def put_policy(**over):
    v = api("PUT", "/policies", {"child_id": F["child"], "config": policy(**over)}, tok)
    want = v.get("version")
    t0 = time.perf_counter()
    ok = wait(lambda: status()["policy_version"] >= want, 90, 0.05)
    return want, (time.perf_counter() - t0) if ok else None


def cmd(kind):
    return api("POST", f"/devices/{DEV}/commands", {"type": kind}, tok)


def a_record(name):
    _, msg = query("127.0.0.1", name)
    if msg is None:
        return "TIMEOUT"
    if msg.rcode == 3:
        return "NXDOMAIN"
    return ",".join(a.address or f"type{a.rtype}" for a in msg.answers) or f"rcode={msg.rcode}"


class Jiggle:
    """Giữ phiên ở trạng thái 'đang dùng' bằng SendInput chuột dịch 0 px (con trỏ không di chuyển)."""

    def __init__(self):
        self.stop = threading.Event()
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        class MI(ctypes.Structure):
            _fields_ = [("dx", ctypes.c_long), ("dy", ctypes.c_long), ("mouseData", ctypes.c_ulong),
                        ("dwFlags", ctypes.c_ulong), ("time", ctypes.c_ulong), ("dwExtraInfo", ctypes.c_void_p)]

        class INPUT(ctypes.Structure):
            _fields_ = [("type", ctypes.c_ulong), ("mi", MI)]       # 40 byte trên x64 (MOUSEINPUT là thành viên lớn nhất)
        arr = (INPUT * 2)(INPUT(0, MI(1, 0, 0, 0x0001, 0, None)), INPUT(0, MI(-1, 0, 0, 0x0001, 0, None)))
        while not self.stop.is_set():       # +1 px rồi -1 px: Windows tính là thao tác, con trỏ đứng yên
            ctypes.windll.user32.SendInput(2, arr, ctypes.sizeof(INPUT))
            self.stop.wait(2)


def case(name):
    def deco(fn):
        import functools

        @functools.wraps(fn)
        def wrapper():
            log(f"===== {name} =====")
            try:
                RES[name] = fn()
            except Exception as e:
                RES[name] = {"error": repr(e)}
            log(name, "->", json.dumps(RES[name], ensure_ascii=False))
            (OUT / "accept_a.json").write_text(json.dumps(RES, indent=2, ensure_ascii=False), encoding="utf-8")
        return wrapper
    return deco


@case("01_NT1_tray")
def c01():
    procs = []
    for p in psutil.process_iter(["pid", "name", "cmdline", "username"]):
        c = " ".join(p.info["cmdline"] or [])
        if "agent.tray" in c or "agent.service.probe" in c or (p.info["name"] or "").lower() == "pythonservice.exe":
            procs.append({"pid": p.info["pid"], "name": p.info["name"], "user": p.info["username"] or "SYSTEM",
                          "session": _sess(p.info["pid"]), "cmd": c[-40:]})
    return {"processes": procs, "status": status()}


def _sess(pid):
    s = ctypes.c_ulong()
    ctypes.windll.kernel32.ProcessIdToSessionId(pid, ctypes.byref(s))
    return s.value


@case("09_F2_dns_accuracy_he_thong")
def c09():
    r = run([sys.executable, str(ROOT / "agent" / "tools" / "measure_dns.py"), "accuracy", "--server", "127.0.0.1"], 300)
    (OUT / "09_accuracy.txt").write_text(r.stdout + r.stderr, encoding="utf-8")
    return {"tail": (r.stdout + r.stderr).strip().splitlines()[-6:]}


@case("10_F2_chan_mien_qua_DNS_he_thong")
def c10():
    out = {n: nslookup(n) for n in
           ["restricted-sim-01.example", "www.restricted-sim-02.example", "a.b.restricted-sim-06.example",
            "www.facebook.com", "hcmus.edu.vn"]}
    v, dt = put_policy(domains={"blacklist": ["wikipedia.org", "restricted-sim-01.example"],
                                "blocked_categories": ["age_inappropriate", "social_network"],
                                "enforce_safesearch": True})
    out["policy_wikipedia_apply_sec"] = round(dt, 3) if dt else None
    out["vi.wikipedia.org_sau_khi_chan"] = a_record("vi.wikipedia.org")
    put_policy()
    out["vi.wikipedia.org_sau_khi_bo"] = a_record("vi.wikipedia.org")
    return out


@case("11_F2_safesearch")
def c11():
    return {n: nslookup(n, "127.0.0.1") for n in ["www.google.com", "www.youtube.com", "www.bing.com"]}


@case("12_13_M3_DoH_DoT_DNS_ngoai")
def c12():
    out = {"canary use-application-dns.net": a_record("use-application-dns.net"),
           "dns.google": a_record("dns.google"), "cloudflare-dns.com": a_record("cloudflare-dns.com"),
           "chrome_policy": run(["reg", "query", r"HKLM\SOFTWARE\Policies\Google\Chrome", "/v", "DnsOverHttpsMode"]).stdout.strip().splitlines()[-1:],
           "edge_policy": run(["reg", "query", r"HKLM\SOFTWARE\Policies\Microsoft\Edge", "/v", "DnsOverHttpsMode"]).stdout.strip().splitlines()[-1:]}
    for srv in ["8.8.8.8", "1.1.1.1"]:     # M3 #1: chương trình tự hỏi thẳng DNS ngoài (UDP 53)
        t, m = query(srv, "restricted-sim-01.example", timeout=3)
        out[f"UDP53 tới {srv}"] = "TIMEOUT (tường lửa chặn)" if m is None else f"trả lời sau {t:.1f} ms"
    for url in ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://cloudflare-dns.com/dns-query"]:
        r = run(["curl.exe", "-s", "-m", "8", "-o", "NUL", "-w", "%{http_code}", "--doh-url", url,
                 "http://restricted-sim-01.example/"], 20)
        out[f"curl --doh-url {url}"] = f"exit={r.returncode} http={r.stdout.strip()} {r.stderr.strip()[:80]}"
    r = run(["powershell", "-NoProfile", "-Command",
             "(Test-NetConnection 1.1.1.1 -Port 853 -WarningAction SilentlyContinue).TcpTestSucceeded"], 60)
    out["DoT TCP 853 tới 1.1.1.1"] = r.stdout.strip()
    return out


@case("14_NT3_xin_them_gio")
def c14():
    before = status()["remaining_sec"]
    r = child.request("more_time", message="Con xin thêm 15 phút để làm xong bài")
    t0 = time.perf_counter()
    api("POST", f"/requests/{r.request['id']}/decision", {"approve": True, "reply": "Ừ, làm xong thì nghỉ nhé"}, tok)
    ok = wait(lambda: status()["remaining_sec"] >= before + 800, 30, 0.02)
    return {"remaining_truoc": before, "remaining_sau": status()["remaining_sec"],
            "tu_luc_dong_y_den_khi_may_cong_gio_sec": round(time.perf_counter() - t0, 3) if ok else None}


@case("15_NT3_bao_chan_nham")
def c15():
    before = a_record("restricted-sim-03.example")
    r = child.request("unblock", subject="restricted-sim-03.example", message="Trang này của cô giáo")
    t0 = time.perf_counter()
    api("POST", f"/requests/{r.request['id']}/decision", {"approve": True, "reply": "Bố mở rồi", "add_to_whitelist": True}, tok)
    ok = wait(lambda: a_record("restricted-sim-03.example") != "0.0.0.0", 60, 0.05)
    out = {"truoc": before, "sau": a_record("restricted-sim-03.example"),
           "mo_chan_sau_sec": round(time.perf_counter() - t0, 3) if ok else None}
    audit = api("GET", "/audit?limit=20", token=tok)
    out["audit_unblock"] = [a["action"] + " " + json.dumps(a.get("new_value"), ensure_ascii=False)[:160]
                            for a in audit if "unblock" in json.dumps(a, ensure_ascii=False)][:2]
    put_policy()
    return out


@case("17_NT5_minh_bach")
def c17():
    d = child.transparency()
    txt = json.dumps(d, ensure_ascii=False)
    import re
    return {"keys": sorted(d.keys()), "co_IP_trong_du_lieu_cua_tre": bool(re.search(r"\b\d{1,3}(\.\d{1,3}){3}\b", txt)),
            "so_ban_ghi_audit": len(d.get("audit", []) if isinstance(d.get("audit"), list) else [])}


@case("22_F4_tam_nghi")
def c22():
    t0 = time.perf_counter()
    cmd("PAUSE_2H")
    wait(lambda: status()["paused_until"], 15, 0.02)
    t_pause = time.perf_counter() - t0
    used0 = status()["used_sec"]
    dns_paused = a_record("restricted-sim-01.example")
    time.sleep(20)
    used1 = status()["used_sec"]
    t0 = time.perf_counter()
    cmd("RESUME_CONTROL")
    wait(lambda: not status()["paused_until"], 15, 0.02)
    t_resume = time.perf_counter() - t0
    return {"pause_hieu_luc_sec": round(t_pause, 3), "dns_khi_tam_nghi": dns_paused, "used_tang_trong_20s": used1 - used0,
            "resume_hieu_luc_sec": round(t_resume, 3), "dns_sau_resume": a_record("restricted-sim-01.example")}


@case("24_F1_thuong_gio")
def c24():
    task = api("POST", "/tasks", {"child_id": F["child"], "title": "Đọc sách 20 trang", "reward_minutes": 30}, tok)
    child.claim_task(task["id"])
    before = status()["remaining_sec"]
    t0 = time.perf_counter()
    api("POST", f"/tasks/{task['id']}/reward", None, tok)
    ok = wait(lambda: status()["remaining_sec"] >= before + 1700, 30, 0.02)
    return {"remaining_truoc": before, "remaining_sau": status()["remaining_sec"],
            "cong_gio_sau_sec": round(time.perf_counter() - t0, 3) if ok else None}


@case("08_F2_SHA256_doi_ten")
def c08():
    d = Path(r"C:\Users\Public\ogk_test")
    d.mkdir(exist_ok=True)
    # notepad.exe của Win11 chỉ là trình chuyển sang bản Store, exe hệ thống chép ra ngoài thiếu .mui nên tự thoát
    # -> dùng sleep.exe của Git (chạy độc lập, kèm DLL msys) làm "trò chơi"
    src = Path(r"C:\Program Files\Git\usr\bin\sleep.exe")
    for dll in ("msys-2.0.dll", "msys-intl-8.dll", "msys-iconv-2.dll"):
        if not (d / dll).exists():
            shutil.copy2(src.parent / dll, d / dll)
    sha = hashlib.sha256(src.read_bytes()).hexdigest()
    game = d / "game.exe"
    shutil.copy2(src, game)
    p = subprocess.Popen([str(game), "600"])
    time.sleep(8)
    out = {"truoc_khi_co_luat_game_exe_con_chay_sau_8s": p.poll() is None}
    t0 = time.perf_counter()
    put_policy(apps={"mode": "blacklist", "blacklist": [{"name": "sleep.exe", "sha256": sha}]})
    gone = wait(lambda: p.poll() is not None, 60, 0.01)
    out["luat"] = f"chặn sleep.exe kèm sha256={sha[:16]}… (tên trong luật KHÁC tên tiến trình game.exe)"
    out["tien_trinh_dang_chay_bi_ket_thuc_sau_luat_sec"] = round(time.perf_counter() - t0, 3) if gone else None
    if not gone:
        p.kill()
    for i in range(1, 4):
        g = d / f"game{i}.exe"
        shutil.copy2(src, g)
        t0 = time.perf_counter()
        p = subprocess.Popen([str(g), "600"])
        gone = wait(lambda: p.poll() is not None, 30, 0.005)
        out[f"mo_moi_lan_{i}"] = {"file": g.name, "exit_code": p.returncode,
                                  "bi_ket_thuc_sau_sec": round(time.perf_counter() - t0, 3) if gone else None}
        if not gone:
            p.kill()
        time.sleep(3)
    time.sleep(2)
    ev = api("GET", f"/devices/{DEV}/events?limit=200", token=tok)
    out["su_kien_server"] = sorted({(e["type"], e["subject"]) for e in ev if "game" in (e["subject"] or "")})
    put_policy()
    return out


@case("23_F3_nghi_mat")
def c23():
    put_policy(eye_break_minutes=1)
    j = Jiggle()
    t0 = time.perf_counter()
    used0 = status()["used_sec"]
    seen = []
    # thông báo đi tới Tray qua IPC (long-poll); đọc cùng hộp thư mà Tray đọc
    from agent.service.ipc import IpcClient
    c = IpcClient.from_info("tray", timeout=40)
    after = c.call("GET", "/v1/notifications?after=0&wait=0")[1]["last"]
    end = time.monotonic() + 150
    while time.monotonic() < end and not seen:
        data = c.call("GET", f"/v1/notifications?after={after}&wait=25")[1]
        after = data["last"]
        seen += [n for n in data["items"] if n.get("kind") == "eye_break"]
    wall = time.perf_counter() - t0
    used = status()["used_sec"] - used0
    j.stop.set()
    put_policy()
    return {"thong_bao": seen[:2], "sau_sec": round(wall, 1), "co_thao_tac_used_tang": used}


@case("20a_F5_kill_tray")
def c20a():
    tray = [p for p in psutil.process_iter(["cmdline"]) if "agent.tray" in " ".join(p.info["cmdline"] or [])]
    old = [p.pid for p in tray]
    t0 = time.perf_counter()
    for p in tray:
        p.kill()

    def new():
        n = [p.pid for p in psutil.process_iter(["cmdline"]) if "agent.tray" in " ".join(p.info["cmdline"] or [])
             and p.pid not in old]
        return n
    got = wait(new, 240, 0.5)
    return {"tray_cu": old, "tray_moi": got, "mo_lai_sau_sec": round(time.perf_counter() - t0, 1) if got else None}


@case("18_F3_xoa_du_lieu")
def c18():
    before = status()["queued_events"]
    r = api("DELETE", f"/children/{F['child']}/events", token=tok)
    time.sleep(2)
    return {"xoa": r, "queued_events_truoc": before, "queued_events_sau": status()["queued_events"]}


if __name__ == "__main__":
    only = sys.argv[1:]
    for fn in [c01, c09, c10, c11, c12, c14, c15, c17, c22, c24, c08, c23, c20a, c18]:
        if not only or any(o in fn.__name__ for o in only):
            fn()
    log("XONG")
