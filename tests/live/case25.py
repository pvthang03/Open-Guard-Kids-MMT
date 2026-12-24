"""Ca 25: dashboard qua HTTPS thật (server TLS 127.0.0.1:8443) — cookie phiên + đăng nhập 2 bước."""
import json
import sys
import time
from datetime import datetime, timezone

from playwright.sync_api import expect, sync_playwright

from lib import BASE, OUT, ROOT, api

sys.path.insert(0, str(ROOT / "server" / "core"))
import totp  # noqa: E402

EMAIL, PW = "nghiem-thu-2fa@example.com", "Mat-khau-2fa-2026!"
try:
    api("POST", "/auth/parent/register", {"email": EMAIL, "password": PW})
except RuntimeError:
    pass
res = {}
with sync_playwright() as p:
    from pathlib import Path
    exe = next(x for x in [chr(67) + r":/Program Files/Google/Chrome/Application/chrome.exe", chr(67) + r":/Program Files (x86)/Microsoft/Edge/Application/msedge.exe"] if Path(x).exists())
    b = p.chromium.launch(executable_path=exe)
    ctx = b.new_context(ignore_https_errors=True, viewport={"width": 1366, "height": 860}, locale="vi-VN")
    page = ctx.new_page()
    page.goto(BASE + "/")
    page.locator('[name="email"]').fill(EMAIL)
    page.locator('[name="password"]').fill(PW)
    page.locator("#auth-form button").click()
    expect(page.locator("#workspace")).to_be_visible()
    c = next(c for c in ctx.cookies() if c["name"] == "ogk_session")
    res["cookie_ogk_session"] = {"httpOnly": c["httpOnly"], "secure": c["secure"], "sameSite": c["sameSite"],
                                 "het_han_sau_gio": round((c["expires"] - time.time()) / 3600, 2), "path": c["path"]}
    res["js_doc_duoc_cookie"] = "ogk_session" in page.evaluate("document.cookie")
    res["token_trong_storage"] = page.evaluate("sessionStorage.length + localStorage.length")
    res["POST_thieu_CSRF"] = page.request.post(BASE + "/children", data={"name": "x"}).status
    res["giao_thuc"] = page.evaluate("location.protocol")
    # bật 2 bước trên trang Quyền riêng tư
    page.locator('[data-page="privacy"]').click()
    page.locator('[data-action="totp-setup"]').click()
    secret = page.locator("#totp-secret").inner_text().strip()
    page.locator('#totp-enable-form [name="code"]').fill(totp.totp(secret))
    page.locator("#totp-enable-form button").click()
    expect(page.locator("#toast")).to_contain_text("Đã bật xác thực 2 bước")
    page.screenshot(path=str(OUT / "25_https_totp_bat.png"))
    page.locator("#logout").click()
    expect(page.locator("#login")).to_be_visible()
    res["sau_dang_xuat_con_cookie"] = any(c["name"] == "ogk_session" for c in ctx.cookies())
    page.locator('[name="email"]').fill(EMAIL)
    page.locator('[name="password"]').fill(PW)
    page.locator("#auth-form button").click()
    expect(page.locator("#otp-label")).to_be_visible()
    res["dang_nhap_lai_doi_ma_6_so"] = True
    page.screenshot(path=str(OUT / "25_https_doi_ma_2_buoc.png"))
    page.locator('[name="otp"]').fill(totp.totp(secret, time.time() + 30))
    page.locator("#auth-form button").click()
    expect(page.locator("#workspace")).to_be_visible()
    res["nhap_ma_dung_vao_duoc"] = True
    b.close()
res["thoi_diem"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
print(json.dumps(res, indent=1, ensure_ascii=False))
(OUT / "25_https_cookie_totp.json").write_text(json.dumps(res, indent=2, ensure_ascii=False), encoding="utf-8")
