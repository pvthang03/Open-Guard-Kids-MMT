"""Quyết định cho một tên miền: cho qua, chặn, ép SafeSearch hay trả NXDOMAIN (F2).

Thứ tự ưu tiên (DOCUMENT §5.2 + NT6), dừng ở luật ĐẦU TIÊN khớp:
  1. canary DoH (use-application-dns.net)      -> NXDOMAIN  (Firefox thấy NXDOMAIN thì tự tắt DoH)
  2. NT6 miễn chặn vĩnh viễn (111, cổng GD&ĐT)  -> CHO QUA   (không luật nào ghi đè được)
  3. whitelist của phụ huynh                    -> CHO QUA
  4. blacklist của phụ huynh                    -> CHẶN
  5. điểm cuối DNS-over-HTTPS                   -> NXDOMAIN  (trình duyệt quay về dùng DNS hệ thống = Agent)
  6. nhóm bị chặn / nhóm đã hết ngân sách giờ   -> CHẶN
  7. ngoại tuyến quá hạn + fail_closed          -> chỉ còn nhóm giáo dục
  8. còn lại                                    -> CHO QUA
Mọi quyết định CHO QUA đi qua bước cuối: nếu là máy tìm kiếm thì đổi sang bản SafeSearch.

"Khớp" luôn tính cả tên miền con: luật `roblox.com` chặn cả `www.roblox.com`, `api.roblox.com`.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

from .config import DATA_FILES

# Giống server/core/constants.py::_BASE_ALWAYS_ALLOW. Server đã chèn sẵn vào whitelist mọi policy,
# Agent giữ thêm một bản cứng để vẫn đúng NT6 cả khi chưa từng nhận được policy.
ALWAYS_ALLOW: tuple[str, ...] = ("tongdai111.vn", "moet.gov.vn", "hcm.edu.vn", "vnedu.vn")

# Hậu tố hai cấp phổ biến: tên miền "cấp hai" của a.b.hcmus.edu.vn là hcmus.edu.vn, không phải edu.vn
MULTI_LABEL_SUFFIXES = frozenset({
    "com.vn", "net.vn", "org.vn", "edu.vn", "gov.vn", "ac.vn", "info.vn", "biz.vn", "name.vn",
    "pro.vn", "health.vn", "int.vn", "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au",
    "org.au", "edu.au", "co.jp", "co.kr", "com.sg", "edu.sg", "com.cn", "com.tw", "co.nz",
    "com.br", "co.in",
})

_GOOGLE_RE = re.compile(r"^(www\.)?google\.(com|[a-z]{2,3}|com?\.[a-z]{2})$")
_SAFESEARCH_HOSTS = {
    "youtube": {"youtube.com", "www.youtube.com", "m.youtube.com", "youtubei.googleapis.com",
                "youtube.googleapis.com", "www.youtube-nocookie.com"},
    "bing": {"bing.com", "www.bing.com"},
    "duckduckgo": {"duckduckgo.com", "www.duckduckgo.com", "start.duckduckgo.com", "html.duckduckgo.com"},
}

ALLOW, BLOCK, NXDOMAIN, SAFESEARCH = "allow", "block", "nxdomain", "safesearch"


def normalize(name: str) -> str:
    return name.strip().lower().rstrip(".")


def in_zone(name: str, zone: str) -> bool:
    """name thuộc zone = trùng hẳn hoặc là tên miền con (so theo nhãn, nên 'notroblox.com' KHÔNG khớp 'roblox.com')."""
    return name == zone or name.endswith("." + zone)


def suffixes(name: str):
    """a.b.c.vn -> a.b.c.vn, b.c.vn, c.vn, vn — để tra bảng theo mục cụ thể nhất trước."""
    labels = name.split(".")
    for i in range(len(labels)):
        yield ".".join(labels[i:])


def registrable_domain(name: str) -> str:
    """Tên miền cấp hai dùng làm `subject` của sự kiện (NT2: không gửi tên đầy đủ, không gửi URL)."""
    labels = normalize(name).split(".")
    if len(labels) <= 2:
        return ".".join(labels)
    if ".".join(labels[-2:]) in MULTI_LABEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


class Classifier:
    """Bảng phân loại 6 nhóm (data/categories.json)."""

    def __init__(self, data: dict):
        self.data = data
        self._domain_cat: dict[str, str] = {}
        for cat, domains in data["categories"].items():
            for d in domains:
                self._domain_cat[normalize(d)] = cat
        self._apps = {k.lower(): v for k, v in data.get("apps", {}).items() if not k.startswith("_")}
        self.doh = frozenset(normalize(d) for d in data.get("doh_endpoints", []))
        self.canary = frozenset(normalize(d) for d in data.get("doh_canary", []))
        self.doh_ips: tuple[str, ...] = tuple(data.get("doh_ips", []))
        self.ignore = frozenset(normalize(d) for d in data.get("ignore_for_reports", []))
        self.safesearch_targets: dict[str, str] = {k: v for k, v in data.get("safesearch", {}).items()
                                                   if not k.startswith("_")}

    @classmethod
    def load(cls, path: Path | None = None) -> "Classifier":
        path = path or DATA_FILES / "categories.json"
        return cls(json.loads(path.read_text(encoding="utf-8")))

    def __len__(self) -> int:
        return len(self._domain_cat)

    def category(self, name: str) -> str:
        for s in suffixes(normalize(name)):
            cat = self._domain_cat.get(s)
            if cat:
                return cat
        return "uncategorized"

    def app_category(self, exe_name: str) -> str:
        return self._apps.get(exe_name.lower(), "uncategorized")

    def _zone_hit(self, name: str, zones: frozenset[str]) -> bool:
        return any(s in zones for s in suffixes(name))

    def is_doh(self, name: str) -> bool:
        return self._zone_hit(name, self.doh)

    def is_canary(self, name: str) -> bool:
        return self._zone_hit(name, self.canary)

    def ignored_for_reports(self, name: str) -> bool:
        return self._zone_hit(name, self.ignore) or "." not in name

    def safesearch_target(self, name: str) -> str | None:
        if _GOOGLE_RE.match(name):
            return self.safesearch_targets.get("google")
        for engine, hosts in _SAFESEARCH_HOSTS.items():
            if name in hosts:
                return self.safesearch_targets.get(engine)
        return None


@lru_cache(maxsize=1)
def default_classifier() -> Classifier:
    return Classifier.load()


@dataclass(frozen=True)
class DomainDecision:
    action: str                 # allow | block | nxdomain | safesearch
    reason: str = ""            # nt6 | whitelist | blacklist | doh | canary | category | budget | offline
    category: str = "uncategorized"
    rule: str | None = None     # luật nào khớp (để giải thích cho trẻ — NT4)
    target: str | None = None   # tên miền SafeSearch thay thế


class DomainFilter:
    """Ảnh chụp bất biến của luật tên miền. Luồng DNS dùng; Agent thay mới khi policy/ngân sách đổi."""

    def __init__(self, classifier: Classifier, domain_rules: dict, *,
                 exhausted_categories: frozenset[str] = frozenset(), offline: str | None = None):
        self.c = classifier
        self.whitelist = tuple(normalize(d) for d in domain_rules.get("whitelist", []))
        self.blacklist = tuple(normalize(d) for d in domain_rules.get("blacklist", []))
        self.blocked_categories = frozenset(domain_rules.get("blocked_categories", []))
        self.safesearch = bool(domain_rules.get("enforce_safesearch", True))
        self.exhausted = exhausted_categories
        self.offline = offline

    @staticmethod
    def _match(name: str, zones: tuple[str, ...]) -> str | None:
        for z in zones:
            if in_zone(name, z):
                return z
        return None

    def _allow(self, name: str, reason: str, category: str, rule: str | None = None) -> DomainDecision:
        if self.safesearch:
            target = self.c.safesearch_target(name)
            if target:
                return DomainDecision(SAFESEARCH, "safesearch", category, rule, target)
        return DomainDecision(ALLOW, reason, category, rule)

    def decide(self, qname: str) -> DomainDecision:
        name = normalize(qname)
        if not name or "." not in name or name.endswith((".local", ".arpa", ".localhost")):
            return DomainDecision(ALLOW, "local")
        category = self.c.category(name)

        if self.c.is_canary(name):
            return DomainDecision(NXDOMAIN, "canary", category, name)
        if rule := self._match(name, ALWAYS_ALLOW):
            return self._allow(name, "nt6", category, rule)
        if rule := self._match(name, self.whitelist):
            return self._allow(name, "whitelist", category, rule)
        if rule := self._match(name, self.blacklist):
            return DomainDecision(BLOCK, "blacklist", category, rule)
        if self.c.is_doh(name):
            return DomainDecision(NXDOMAIN, "doh", category, name)
        if self.offline != "fail_open" and category in self.blocked_categories:
            return DomainDecision(BLOCK, "category", category, category)
        if category in self.exhausted:
            return DomainDecision(BLOCK, "budget", category, category)
        if self.offline == "fail_closed" and category != "education":
            return DomainDecision(BLOCK, "offline", category)
        return self._allow(name, "default", category)
