"""F2 — App Controller (SHA-256, kết thúc tiến trình an toàn) và thời gian tiền cảnh của ứng dụng (F3)."""
import hashlib

import pytest

from agent.service.apps import AppController, AppUsage, ProcInfo

USER_SESSION = 1


@pytest.fixture
def exe_files(tmp_path):
    notepad = tmp_path / "Windows" / "System32" / "notepad.exe"
    notepad.parent.mkdir(parents=True)
    notepad.write_bytes(b"MZ-fake-notepad-binary" * 100)
    renamed = tmp_path / "Users" / "be" / "Desktop" / "game.exe"         # trẻ chép + đổi tên
    renamed.parent.mkdir(parents=True)
    renamed.write_bytes(notepad.read_bytes())
    other = tmp_path / "Users" / "be" / "Desktop" / "paint-tool.exe"
    other.write_bytes(b"MZ-something-else")
    minecraft = tmp_path / "Games" / "minecraft.exe"
    minecraft.parent.mkdir(parents=True)
    minecraft.write_bytes(b"MZ-minecraft")
    return {"notepad": notepad, "game": renamed, "other": other, "minecraft": minecraft,
            "sha": hashlib.sha256(notepad.read_bytes()).hexdigest(), "root": tmp_path / "Windows"}


def controller(classifier, procs, killed, sessions=None, root=None):
    return AppController(classifier, list_processes=lambda: procs,
                         kill=lambda p: killed.append(p.name) or True,
                         session_of=lambda pid: (sessions or {}).get(pid, USER_SESSION),
                         system_root=str(root) if root else "")


def test_renamed_executable_detected_by_sha256(classifier, exe_files):
    """Tiêu chí F2: 'Đổi tên notepad.exe thành game.exe vẫn bị nhận diện đúng'."""
    procs = [ProcInfo(100, "game.exe", str(exe_files["game"]), 1.0),
             ProcInfo(101, "paint-tool.exe", str(exe_files["other"]), 1.0)]
    killed = []
    c = controller(classifier, procs, killed)
    rules = {"mode": "blacklist", "blacklist": [{"name": "notepad.exe", "sha256": exe_files["sha"]}]}
    blocks = c.scan(USER_SESSION, rules)
    assert killed == ["game.exe"]
    assert blocks[0].by_hash and blocks[0].rule == "notepad.exe" and blocks[0].reason == "blacklist"


def test_blacklist_by_name_case_insensitive(classifier, exe_files):
    killed = []
    c = controller(classifier, [ProcInfo(5, "Game-Demo.EXE", str(exe_files["other"]), 1.0)], killed)
    c.scan(USER_SESSION, {"mode": "blacklist", "blacklist": [{"name": "game-demo.exe"}]})
    assert killed == ["Game-Demo.EXE"]


def test_never_kills_critical_other_session_or_protected(classifier, exe_files):
    """An toàn: không đụng tiến trình lõi Windows, tiến trình ở phiên 0 (dịch vụ), hay chính Agent."""
    procs = [ProcInfo(1, "explorer.exe", "C:/Windows/explorer.exe", 1.0),
             ProcInfo(2, "game.exe", str(exe_files["game"]), 1.0),     # cùng hash nhưng ở phiên 0
             ProcInfo(3, "game.exe", str(exe_files["game"]), 2.0)]     # PID được bảo vệ
    killed = []
    c = controller(classifier, procs, killed, sessions={2: 0})
    rules = {"mode": "blacklist", "blacklist": [{"name": "explorer.exe"}, {"name": "x", "sha256": exe_files["sha"]}]}
    assert c.scan(USER_SESSION, rules, protected_pids=frozenset({3})) == []
    assert killed == []


def test_whitelist_mode_requires_hash_and_spares_system_dir(classifier, exe_files):
    procs = [ProcInfo(10, "notepad.exe", str(exe_files["notepad"]), 1.0),        # thư mục Windows -> bỏ qua
             ProcInfo(11, "allowed.exe", str(exe_files["other"]), 1.0),          # TÊN được phép, hash sai
             ProcInfo(12, "game.exe", str(exe_files["game"]), 1.0)]              # hash khớp mục whitelist
    killed = []
    c = controller(classifier, procs, killed, root=exe_files["root"])
    rules = {"mode": "whitelist", "whitelist": [{"name": "allowed.exe", "sha256": "0" * 64},
                                                {"name": "editor.exe", "sha256": exe_files["sha"]}]}
    blocks = c.scan(USER_SESSION, rules)
    assert killed == ["allowed.exe"] and blocks[0].reason == "whitelist"


def test_category_budget_exhausted_blocks_game_apps(classifier, exe_files):
    killed = []
    procs = [ProcInfo(20, "minecraft.exe", str(exe_files["minecraft"]), 1.0),
             ProcInfo(21, "winword.exe", str(exe_files["other"]), 1.0)]
    c = controller(classifier, procs, killed)
    blocks = c.scan(USER_SESSION, {"mode": "blacklist", "blacklist": []}, exhausted=frozenset({"games"}))
    assert killed == ["minecraft.exe"] and blocks[0].reason == "budget" and blocks[0].rule == "games"


def test_hash_cache_and_missing_file(classifier, exe_files):
    c = controller(classifier, [], [])
    assert c.sha256_of(str(exe_files["notepad"])) == exe_files["sha"]
    assert c.sha256_of(str(exe_files["notepad"])) == exe_files["sha"]          # lần 2 lấy từ cache
    assert c.sha256_of("/khong/ton/tai.exe") is None and c.sha256_of(None) is None


# ───────────────────────── thời gian tiền cảnh ─────────────────────────
def test_app_usage_start_stop_and_no_double_count():
    events = []
    t = [0.0]
    u = AppUsage(lambda *a: events.append(a), flush_interval=600, clock=lambda: t[0])
    chrome, word = ProcInfo(1, "chrome.exe", None, 1.0), ProcInfo(2, "WINWORD.EXE", None, 1.0)
    for _ in range(30):
        u.account(1, chrome)                     # 30 s chrome tiền cảnh
    for _ in range(20):
        u.account(1, word)                       # 20 s word tiền cảnh (chrome vẫn chạy nền: không cộng)
    u.account(-10, word)                         # trừ ngược quãng rảnh
    u.reap({word.key})                           # chrome đã thoát
    u.flush_all()
    assert events == [("app_start", "chrome.exe"), ("app_start", "winword.exe"),
                      ("app_stop", "chrome.exe", 30.0), ("app_stop", "winword.exe", 10.0)]


def test_app_usage_periodic_flush_for_long_sessions():
    events, t = [], [0.0]
    u = AppUsage(lambda *a: events.append(a), flush_interval=600, clock=lambda: t[0])
    game = ProcInfo(3, "roblox.exe", None, 1.0)
    for _ in range(700):
        u.account(1, game)
    t[0] = 700
    u.periodic_flush()
    assert events[-1] == ("app_stop", "roblox.exe", 700.0)
    assert u.sessions[game.key]["fg"] == 0      # phiên vẫn mở, không phát app_start lần nữa
