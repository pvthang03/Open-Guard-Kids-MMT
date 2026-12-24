"""F2 — Quyết định chặn tên miền, SafeSearch, DoH, bảng phân loại và bộ dữ liệu kiểm thử."""
import csv
import json

from agent.service.config import DATA_FILES
from agent.service.domains import (ALLOW, BLOCK, NXDOMAIN, SAFESEARCH, DomainFilter, in_zone,
                                   registrable_domain)
from tests.agent.conftest import DATA

DEFAULT_6_11 = json.loads((DATA_FILES / "categories.json").read_text(encoding="utf-8"))["default_policy_6_11"]


def rules(**kw) -> dict:
    base = {"blacklist": [], "whitelist": [], "blocked_categories": [], "enforce_safesearch": True}
    return {**base, **kw}


def test_blocks_domain_and_all_subdomains_but_not_lookalikes(classifier):
    f = DomainFilter(classifier, rules(blacklist=["roblox.com"]))
    assert f.decide("roblox.com").action == BLOCK
    assert f.decide("www.roblox.com.").action == BLOCK          # dấu chấm cuối (FQDN) + tên miền con
    assert f.decide("A.B.Roblox.COM").action == BLOCK           # không phân biệt hoa thường
    assert f.decide("notroblox.com").action == ALLOW            # so theo NHÃN, không theo chuỗi con
    assert not in_zone("evilroblox.com", "roblox.com")


def test_nt6_never_blocked_even_if_blacklisted(classifier):
    """NT6: Tổng đài 111 và cổng GD&ĐT không bao giờ bị chặn, kể cả khi bộ đệm policy bị sửa."""
    f = DomainFilter(classifier, rules(blacklist=["tongdai111.vn", "moet.gov.vn"],
                                       blocked_categories=["education"]), offline="fail_closed")
    for d in ("tongdai111.vn", "www.tongdai111.vn", "csdl.moet.gov.vn", "thpt-abc.hcm.edu.vn"):
        assert f.decide(d).action == ALLOW, d


def test_whitelist_beats_blacklist_and_categories(classifier):
    """Thứ tự ưu tiên DOCUMENT §5.2: whitelist > blacklist > blocked_categories."""
    f = DomainFilter(classifier, rules(whitelist=["edu.facebook.com"], blacklist=["facebook.com"],
                                       blocked_categories=["social_network"]))
    assert f.decide("edu.facebook.com").action == ALLOW
    assert f.decide("www.facebook.com").reason == "blacklist"
    assert f.decide("tiktok.com").reason == "category"


def test_doh_endpoints_and_canary_get_nxdomain(classifier):
    """F2 NÊN CÓ: chặn điểm cuối DoH phổ biến, NXDOMAIN cho tên miền canary của Firefox."""
    f = DomainFilter(classifier, rules())
    for d in ("dns.google", "cloudflare-dns.com", "mozilla.cloudflare-dns.com", "dns.quad9.net"):
        assert f.decide(d).action == NXDOMAIN, d
    canary = f.decide("use-application-dns.net")
    assert canary.action == NXDOMAIN and canary.reason == "canary"


def test_safesearch_mapping(classifier):
    """F2: cưỡng chế SafeSearch bằng bản ghi DNS (CNAME tới forcesafesearch...)."""
    f = DomainFilter(classifier, rules())
    cases = {"www.google.com": "forcesafesearch.google.com", "google.com.vn": "forcesafesearch.google.com",
             "www.youtube.com": "restrict.youtube.com", "m.youtube.com": "restrict.youtube.com",
             "www.bing.com": "strict.bing.com", "duckduckgo.com": "safe.duckduckgo.com"}
    for name, target in cases.items():
        d = f.decide(name)
        assert d.action == SAFESEARCH and d.target == target, name
    assert f.decide("forcesafesearch.google.com").action == ALLOW     # không tự ánh xạ vòng
    assert f.decide("maps.google.com").action == ALLOW
    off = DomainFilter(classifier, rules(enforce_safesearch=False))
    assert off.decide("www.google.com").action == ALLOW


def test_budget_exhausted_and_offline_modes(classifier):
    f = DomainFilter(classifier, rules(blacklist=["restricted-sim-01.example"]),
                     exhausted_categories=frozenset({"games"}))
    assert f.decide("www.roblox.com").reason == "budget"
    closed = DomainFilter(classifier, rules(), offline="fail_closed")
    assert closed.decide("khanacademy.org").action == ALLOW
    assert closed.decide("vnexpress.net").reason == "offline"
    opened = DomainFilter(classifier, rules(blacklist=["restricted-sim-01.example"],
                                            blocked_categories=["social_network"]), offline="fail_open")
    assert opened.decide("facebook.com").action == ALLOW               # bỏ lọc theo nhóm
    assert opened.decide("restricted-sim-01.example").action == BLOCK  # vẫn giữ blacklist tường minh


def test_registrable_domain_is_second_level():
    """NT2: subject của sự kiện là tên miền cấp hai, không phải tên đầy đủ/URL."""
    assert registrable_domain("a.b.vnexpress.net") == "vnexpress.net"
    assert registrable_domain("www.hcmus.edu.vn") == "hcmus.edu.vn"
    assert registrable_domain("news.bbc.co.uk.") == "bbc.co.uk"
    assert registrable_domain("dns.google") == "dns.google"


def test_classification_table_has_200_entries_in_6_groups(classifier):
    """F2: 'Bảng phân loại nộp kèm, tối thiểu 200 mục', đúng 6 nhóm của đề."""
    assert len(classifier) >= 200
    assert set(classifier.data["categories"]) == {"education", "entertainment", "social_network", "games",
                                                   "age_inappropriate", "uncategorized"}
    assert classifier.category("education.minecraft.net") == "education"     # mục cụ thể nhất thắng
    assert classifier.category("www.minecraft.net") == "games"
    assert classifier.category("khong-co-trong-bang.vn") == "uncategorized"


def test_simulated_blocked_domains_are_neutral(classifier):
    """Quy định dữ liệu kiểm thử: nhóm 'không phù hợp' chỉ chứa miền mô phỏng .example/.test."""
    for d in classifier.data["categories"]["age_inappropriate"]:
        assert d.endswith((".example", ".test")), d


def _load_testset():
    with open(DATA / "test_domains.csv", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def test_testset_acceptance_default_policy_6_11(classifier):
    """Tiêu chí F2: 'Chặn ≥ 95% trong bộ 50 tên miền kiểm thử; 0 dương tính giả trên 20 tên miền giáo dục'."""
    rows = _load_testset()
    assert len(rows) == 60 and sum(r["group"] == "education" for r in rows) == 20
    f = DomainFilter(classifier, rules(**DEFAULT_6_11["domains"]))
    expected = {"allow": {ALLOW, SAFESEARCH}, "allow_budget": {ALLOW}, "block": {BLOCK}, "nxdomain": {NXDOMAIN}}
    correct = [f.decide(r["domain"]).action in expected[r["expected"]] for r in rows]
    accuracy = sum(correct) / len(rows)
    should_block = [r for r in rows if r["expected"] in ("block", "nxdomain")]
    blocked = sum(f.decide(r["domain"]).action in (BLOCK, NXDOMAIN) for r in should_block)
    false_pos = [r["domain"] for r in rows if r["group"] == "education" and f.decide(r["domain"]).action == BLOCK]
    assert blocked / len(should_block) >= 0.95
    assert accuracy >= 0.95
    assert false_pos == []


def test_testset_games_blocked_when_budget_used_up(classifier):
    rows = [r for r in _load_testset() if r["group"] == "games"]
    f = DomainFilter(classifier, rules(**DEFAULT_6_11["domains"]), exhausted_categories=frozenset({"games"}))
    assert all(f.decide(r["domain"]).action == BLOCK for r in rows)
