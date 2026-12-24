"""Chạy CẢ 4 bộ kiểm thử của OpenGuard Kids và lưu bằng chứng vào tests/results/ (đề bài mục 8).

    python tests/run_all.py                    # tại thư mục gốc dự án
    python tests/run_all.py --no-browser       # bỏ bộ kiểm thử trình duyệt (khi chưa cài Playwright)
    python tests/run_all.py --browser-executable "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"

Mỗi bộ chạy trong một tiến trình riêng (server và agent đều nạp cấu hình server lúc import, tách tiến
trình để kết quả không phụ thuộc thứ tự). PYTHONUTF8=1 được bật sẵn để in tiếng Việt trên console
Windows (cp1258) không bị UnicodeEncodeError.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RESULTS = ROOT / "tests" / "results"

# Trình duyệt có sẵn trên Windows, dùng khi chưa tải Chromium của Playwright
_WIN_BROWSERS = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
)


def _summary(name: str, out: str, code: int) -> str:
    """Rút dòng tổng kết ngắn từ output của pytest / node / browser_smoke."""
    if m := re.findall(r"=+ (.*(?:passed|failed|error).*?) in [\d.]+s", out):
        return m[-1]
    if name == "dashboard-unit":
        p = re.search(r"ℹ pass (\d+)", out)
        f = re.search(r"ℹ fail (\d+)", out)
        if p and f:
            return f"{p.group(1)} passed, {f.group(1)} failed"
    if m := re.search(r"(\d+) browser scenarios passed", out):
        return m.group(0)
    return "xem log" if code == 0 else f"LỖI (exit {code}), xem log"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-browser", action="store_true", help="bỏ qua tests/dashboard/browser_smoke.py")
    ap.add_argument("--browser-executable", help="đường dẫn chrome.exe / msedge.exe cho Playwright")
    ap.add_argument("--results-dir", type=Path, default=RESULTS, help="nơi lưu log + ảnh (mặc định tests/results)")
    args = ap.parse_args()

    results = args.results_dir.resolve()
    results.mkdir(parents=True, exist_ok=True)
    env = {**os.environ, "PYTHONUTF8": "1"}
    py = sys.executable
    suites: list[tuple[str, list[str], str]] = [
        ("server", [py, "-m", "pytest", "tests/server", "-v", "-p", "no:cacheprovider"], "server_pytest.txt"),
        ("agent", [py, "-m", "pytest", "tests/agent", "-v", "-p", "no:cacheprovider"], "agent_pytest.txt"),
    ]
    node = shutil.which("node")
    if node:
        tests = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "tests" / "dashboard").glob("*.test.mjs"))
        suites.append(("dashboard-unit", [node, "--test", *tests], "dashboard_unit.txt"))
    if not args.no_browser:
        browser = args.browser_executable or next((b for b in _WIN_BROWSERS if Path(b).exists()), None)
        cmd = [py, "tests/dashboard/browser_smoke.py", "--screenshots", str(results)]
        if browser:
            cmd += ["--browser-executable", browser]
        suites.append(("dashboard-browser", cmd, "dashboard_browser.txt"))

    rows, worst = [], 0
    for name, cmd, logname in suites:
        print(f"▶ {name} ...", flush=True)
        proc = subprocess.run(cmd, cwd=ROOT, env=env, capture_output=True, text=True, encoding="utf-8",
                              errors="replace")
        out = proc.stdout + proc.stderr
        (results / logname).write_text(out, encoding="utf-8")
        rows.append((name, "PASS" if proc.returncode == 0 else "FAIL", _summary(name, out, proc.returncode), logname))
        worst = worst or proc.returncode
    if not node:
        rows.append(("dashboard-unit", "SKIP", "không tìm thấy Node.js 20+", "-"))

    print("\n| Bộ test | Kết quả | Tổng kết | Log |\n|---|---|---|---|")
    for r in rows:
        print("| " + " | ".join(r) + " |")
    print(f"\nLog đầy đủ: {results}")
    return 1 if worst else 0


if __name__ == "__main__":
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    raise SystemExit(main())
