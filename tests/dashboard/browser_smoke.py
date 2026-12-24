"""Kiểm thử trình duyệt với dữ liệu seed trên DB thử riêng, không chạy trên dữ liệu thật.

python tests/dashboard/browser_smoke.py --screenshots tests/results    (tại thư mục gốc dự án)
Cần: pip install -r tests/requirements.txt; python -m playwright install chromium (hoặc --browser-executable <chrome.exe>)
"""
import argparse
import base64
from contextlib import contextmanager
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from playwright.sync_api import expect, sync_playwright


@contextmanager
def demo_server(url):
    """Mặc định tạo DB riêng rồi dọn tiến trình/DB; --url dành cho server demo đã chuẩn bị."""
    if url:
        yield url
        return
    # ignore_cleanup_errors: trên Windows tiến trình server con (qua launcher của venv) có thể nhả file demo.db
    # chậm hơn lúc dọn thư mục tạm -> PermissionError WinError 32 dù mọi kịch bản đã PASS.
    with tempfile.TemporaryDirectory(prefix="ogk-browser-", ignore_cleanup_errors=True) as directory:
        with socket.socket() as listener:
            listener.bind(("127.0.0.1",0))
            port = listener.getsockname()[1]
        env = {**os.environ, "OGK_ENV":"dev", "OGK_DATABASE_URL":f"sqlite:///{directory}/demo.db",
               "OGK_JWT_SECRET":secrets.token_urlsafe(48), "OGK_POLICY_HMAC_KEY":secrets.token_urlsafe(48),
               "OGK_AES_KEY":base64.urlsafe_b64encode(secrets.token_bytes(32)).decode(),
               "OGK_ARGON2_MEMORY_KIB":"8192", "OGK_DISABLE_RETENTION":"1"}
        command = f"from seed import seed; seed(); import uvicorn; uvicorn.run('main:app', host='127.0.0.1', port={port}, log_level='error')"
        with open(Path(directory)/"server.log","w+") as log:
            process = subprocess.Popen([sys.executable,"-B","-c",command],cwd=Path(__file__).resolve().parents[2]/"server",env=env,stdout=log,stderr=log)
            base = f"http://127.0.0.1:{port}"
            try:
                for _ in range(100):
                    try:
                        with urllib.request.urlopen(base+"/health", timeout=1) as response:
                            if response.status == 200:
                                break
                    except OSError:
                        if process.poll() is not None:
                            log.seek(0)
                            raise RuntimeError("Không khởi động được server thử: " + log.read())
                        time.sleep(.1)
                else:
                    raise RuntimeError("Server thử chưa sẵn sàng sau 10 giây")
                yield base
            finally:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()


def main():
    # Console Windows mặc định cp1258: in tiếng Việt / ký tự "·" sẽ lỗi nếu không ép UTF-8
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError):
            pass
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", help="Chỉ định server demo riêng; bỏ trống để tự tạo server/DB tạm")
    parser.add_argument("--screenshots", type=Path)
    parser.add_argument("--browser-executable", help="Đường dẫn Chromium có sẵn (tùy chọn)")
    args = parser.parse_args()
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=True)
    checks, errors = [], []
    with demo_server(args.url) as base, sync_playwright() as playwright:
        browser = playwright.chromium.launch(executable_path=args.browser_executable)
        page = browser.new_page(viewport={"width":1440,"height":1000}, locale="vi-VN")
        page.on("pageerror", lambda error: errors.append(str(error)))
        response = page.goto(base)
        assert response.status == 200
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / 'dashboard_login.png'),full_page=True)
        page.locator('[name="email"]').fill("demo@example.com")
        page.locator('[name="password"]').fill("DemoPass#2026")
        page.locator('#auth-form button').click()
        expect(page.locator('#workspace')).to_be_visible()
        expect(page.locator('.chart')).to_have_count(2)
        checks.append("Đăng nhập + báo cáo ngày/tuần từ API thật")
        session = next(c for c in page.context.cookies() if c['name'] == 'ogk_session')
        assert session['httpOnly'] and session['sameSite'] == 'Lax'
        assert 'ogk_session' not in page.evaluate('document.cookie'), 'JS không được đọc cookie phiên'
        assert page.evaluate('sessionStorage.length + localStorage.length') == 0, 'Không lưu token trong storage'
        assert page.request.post(base+'/children', data={'name':'CSRF'}).status == 403   # thiếu X-CSRF-Token
        page.reload()
        expect(page.locator('#workspace')).to_be_visible()
        checks.append("Phiên cookie HttpOnly + SameSite=Lax, chặn CSRF, tải lại trang vẫn đăng nhập")
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / 'dashboard_desktop.png'),full_page=True)
        with page.expect_download() as download:
            page.locator('#export').click()
        assert download.value.suggested_filename.endswith('.csv')
        checks.append("Xuất CSV bằng phiên cookie")

        page.locator('[data-page="policy"]').click()
        expect(page.locator('[data-slot]')).to_have_count(336)
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / 'dashboard_policy.png'),full_page=True)
        page.locator('[name="weekday"]').fill('92')
        page.locator('[data-slot="0,0"]').click()
        assert page.locator('[data-slot="0,0"]').get_attribute('aria-pressed') == 'true'
        page.locator('[data-page="audit"]').click()
        expect(page.locator('#confirm-dialog')).to_be_visible()
        page.locator('#confirm-dialog button[value="cancel"]').click()
        expect(page.locator('[name="weekday"]')).to_have_value('92')
        page.locator('#policy-form button[type="submit"]').click()
        expect(page.locator('#toast')).to_contain_text('Đã lưu luật')
        expect(page.locator('[name="weekday"]')).to_have_value('92')
        checks.append("Sửa và lưu quota + lưới lịch 7×48")
        page.locator('[data-page="requests"]').click()
        expect(page.locator('[data-decision]')).to_have_count(1)
        page.locator('[data-decision] input').fill('Con làm xong bài rồi nghỉ nhé.')
        page.locator('[data-decision] button[value="yes"]').click()
        expect(page.locator('.request-row .pill')).to_contain_text('Đã đồng ý')
        checks.append("Duyệt lời nhắn và tạo lệnh thêm giờ")
        page.locator('#task-form [name="title"]').fill('Đọc sách 20 trang')
        page.locator('#task-form select').select_option('30')
        page.locator('#task-form button').click()
        expect(page.locator('#toast')).to_contain_text('Đã giao nhiệm vụ')
        page.locator('[data-task-reward]').first.click()
        expect(page.locator('#toast')).to_contain_text('30 phút')
        expect(page.locator('.request-row .pill', has_text='Đã thưởng')).to_have_count(1)
        checks.append("Giao nhiệm vụ và thưởng giờ")

        page.locator('[data-page="devices"]').click()
        page.locator('#enroll-form input').fill('Máy kiểm thử giao diện')
        page.locator('#enroll-form button').click()
        expect(page.locator('#enroll-code')).to_be_visible()
        expect(page.locator('#enroll-code strong')).to_have_text(__import__('re').compile(r'^[A-Z0-9]{8}$'))
        expect(page.locator('#code-countdown')).to_contain_text('Còn')
        page.locator('[data-command="LOCK_NOW"]').first.click()
        expect(page.locator('#toast')).to_contain_text('Đã lưu lệnh')
        page.locator('[data-command="PAUSE_2H"]').first.click()
        expect(page.locator('#confirm-dialog')).to_be_visible()
        page.locator('#confirm-dialog button[value="confirm"]').click()
        expect(page.locator('#toast')).to_contain_text('Đã lưu lệnh')
        checks.append("Tạo mã ghép đôi + đếm ngược + lệnh khẩn ngoại tuyến + tạm nghỉ 2 giờ có xác nhận")
        page.locator('#child-form input').fill('<img src=x onerror=alert(1)>')
        page.locator('#child-form button').click()
        expect(page.locator('#child-select option:checked')).to_have_text('<img src=x onerror=alert(1)>')
        assert page.locator('#main img').count() == 0
        checks.append("Thêm hồ sơ và hiển thị tên không thực thi HTML")
        page.locator('#child-select').select_option(index=0)
        page.locator('[data-page="child"]').click()
        expect(page.get_by_role('heading', name='Bố mẹ đã thay đổi gì?')).to_be_visible()
        checks.append("Màn hình trẻ: báo cáo + luật + nhật ký")
        page.locator('[data-page="audit"]').click()
        expect(page.locator('.audit-row').first).to_be_visible()
        page.locator('[data-page="privacy"]').click()
        expect(page.get_by_role('heading', name='Ứng dụng biết những gì?')).to_be_visible()
        checks.append("Nhật ký và quyền riêng tư")

        page.set_viewport_size({"width":390,"height":844})
        page.locator('[data-page="overview"]').click()
        expect(page.locator('#export')).to_be_visible()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Tràn ngang trên điện thoại'
        expect(page.locator('#toast')).to_be_hidden(timeout=10000)
        if args.screenshots:
            page.screenshot(path=str(args.screenshots / 'dashboard_mobile.png'),full_page=True)
        checks.append("Responsive 390px không tràn ngang")
        page.locator('[data-page="policy"]').click()
        expect(page.locator('[data-slot]')).to_have_count(336)
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth'), 'Lưới lịch làm tràn trang điện thoại'
        old = next(c['value'] for c in page.context.cookies() if c['name'] == 'ogk_session')
        page.locator('#logout').click()
        expect(page.locator('#login')).to_be_visible()
        assert not any(c['name'] == 'ogk_session' for c in page.context.cookies())
        replay = playwright.request.new_context(extra_http_headers={'Cookie': f'ogk_session={old}'})
        assert replay.get(base+'/children').status == 401
        replay.dispose()
        checks.append("Đăng xuất xóa cookie và vô hiệu phiên phía máy chủ")

        # TOTP 2 bước (F5 điểm cộng): bật trên trang Quyền riêng tư, đăng nhập lại phải nhập mã
        sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "server" / "core"))
        import totp                                                               # thuật toán RFC 6238 của server
        page.locator('[name="email"]').fill("demo@example.com")
        page.locator('[name="password"]').fill("DemoPass#2026")
        page.locator('#auth-form button').click()
        expect(page.locator('#workspace')).to_be_visible()
        page.locator('[data-page="privacy"]').click()
        page.locator('[data-action="totp-setup"]').click()
        secret = page.locator('#totp-secret').inner_text().strip()
        page.locator('#totp-enable-form [name="code"]').fill(totp.totp(secret))
        page.locator('#totp-enable-form button').click()
        expect(page.locator('#toast')).to_contain_text('Đã bật xác thực 2 bước')
        page.locator('#logout').click()
        expect(page.locator('#login')).to_be_visible()
        page.locator('[name="email"]').fill("demo@example.com")
        page.locator('[name="password"]').fill("DemoPass#2026")
        page.locator('#auth-form button').click()
        expect(page.locator('#otp-label')).to_be_visible()
        login_step = totp.current_step(time.time() + 30)
        page.locator('[name="otp"]').fill(totp.totp(secret, time.time() + 30))   # bước kế tiếp: mã vừa dùng bị chặn phát lại
        page.locator('#auth-form button').click()
        expect(page.locator('#workspace')).to_be_visible()
        checks.append("Bật TOTP 2 bước, đăng nhập lại bắt buộc nhập mã")

        # Xóa tài khoản (quyền được xóa): cần mật khẩu + mã 2 bước + câu xác nhận
        page.locator('[data-page="privacy"]').click()
        form = page.locator('#account-delete-form')
        form.locator('[name="password"]').fill("DemoPass#2026")
        while totp.current_step() < login_step:          # mã mới phải thuộc bước sau bước vừa đăng nhập (chống phát lại)
            time.sleep(0.5)
        form.locator('[name="otp"]').fill(totp.totp(secret, time.time() + 30))
        form.locator('[name="confirm"]').fill("XOA TAI KHOAN")
        form.locator('button').click()
        page.locator('#confirm-dialog button[value="confirm"]').click()
        expect(page.locator('#login')).to_be_visible()
        expect(page.locator('#toast')).to_contain_text('Đã xóa tài khoản')
        page.locator('[name="email"]').fill("demo@example.com")
        page.locator('[name="password"]').fill("DemoPass#2026")
        page.locator('#auth-form button').click()
        expect(page.locator('#auth-error')).to_contain_text('không đúng')
        checks.append("Xóa tài khoản vĩnh viễn, đăng nhập lại bị từ chối")
        assert not errors, errors
        browser.close()
    print('\n'.join('PASS · '+check for check in checks))
    print(f'{len(checks)} browser scenarios passed; no JavaScript errors.')


if __name__ == '__main__':
    main()
