"""Merge normalized public advisory records into a defensively scoped bulletin."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field, fields
from datetime import UTC, datetime
from typing import Any
from urllib.parse import quote

from . import assessment, risk
from .evidence import url

SOURCES = ("nvd", "cve", "kev", "epss", "osv")
EVIDENCE_SOURCES = (*SOURCES, "redhat")
URGENT_SCORE = 85
CRITICAL_CVSS = 9.0
_MAX_CVSS = 10
_MAX_LABEL = 150
_MAX_VALUES = 32
_ADVISORIES = ("cve", "nvd", "osv")
# Only normalized product/package names and package-version ranges enter QQ messages.
_LABEL = re.compile(r"[\w@.+/():,*~<>=| -]+")
_CWE = re.compile(r"CWE-[1-9][0-9]{0,4}")
_VECTOR = re.compile(
    r"(?:CVSS:[234]\.\d/)?(?:Au|[A-Z]+):[A-Z0-9.]+(?:/(?:Au|[A-Z]+):[A-Z0-9.]+)+"
)
_OSV_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,159}")
_CVE_ID = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}")

# Chinese labels describe the upstream weakness class, not a reproduction method.
WEAKNESS_NAMES = {
    "CWE-20": "输入验证不当",
    "CWE-22": "路径遍历",
    "CWE-78": "操作系统命令注入",
    "CWE-79": "跨站脚本",
    "CWE-89": "SQL 注入",
    "CWE-94": "代码注入",
    "CWE-119": "内存边界检查不当",
    "CWE-120": "缓冲区溢出",
    "CWE-125": "越界读取",
    "CWE-190": "整数溢出",
    "CWE-200": "敏感信息泄露",
    "CWE-269": "权限管理不当",
    "CWE-276": "默认权限不当",
    "CWE-284": "访问控制不当",
    "CWE-285": "授权不当",
    "CWE-287": "身份认证不当",
    "CWE-306": "关键功能缺少身份认证",
    "CWE-352": "跨站请求伪造",
    "CWE-362": "竞态条件",
    "CWE-400": "资源消耗失控",
    "CWE-415": "重复释放内存",
    "CWE-416": "释放后使用内存",
    "CWE-434": "文件上传限制不当",
    "CWE-476": "空指针解引用",
    "CWE-502": "不安全的反序列化",
    "CWE-611": "XML 外部实体处理不当",
    "CWE-787": "越界写入",
    "CWE-798": "硬编码凭据",
    "CWE-862": "缺少授权",
    "CWE-863": "授权检查不当",
    "CWE-918": "服务端请求伪造",
}

type Evidence = tuple[str, str, dict[str, Any]]


@dataclass
class Fact:
    ident: str
    key: str
    data: dict[str, Any]


@dataclass
class Page:
    facts: list[Fact]
    cursor: dict[str, Any]
    complete: bool = False


@dataclass(frozen=True, slots=True)
class Listing:
    """The persisted projection needed by a result list, without source evidence."""

    ident: str
    title: str
    score: int


@dataclass
class Bulletin:
    ident: str
    published: str = ""
    modified: str = ""
    # KEV additions are independently dated; an EPSS refresh is not an advisory event.
    kev_date: str = ""
    latest_event: str = ""
    title: str = ""
    score: int = 0
    vendors: list[str] = field(default_factory=list)
    products: list[str] = field(default_factory=list)
    versions: list[str] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)
    weaknesses: list[str] = field(default_factory=list)
    cvss_ratings: dict[str, float] = field(default_factory=dict)
    cvss: float | None = None
    vector: str = ""
    epss: float | None = None
    action: str = ""
    kev: bool = False
    exploited: bool = False
    withdrawn: bool = False
    # Reference tags map each fact/value to source records, including separate OSV IDs.
    references: dict[str, str] = field(default_factory=dict)
    citations: dict[str, list[str]] = field(default_factory=dict)
    fingerprint: str = ""
    aliases: list[str] = field(default_factory=list)
    related: list[str] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    technical: dict[str, list[dict[str, str]]] = field(default_factory=dict)
    affected_components: list[str] = field(default_factory=list)
    remediations: list[dict[str, Any]] = field(default_factory=list)
    ratings: list[dict[str, Any]] = field(default_factory=list)
    conflicts: list[str] = field(default_factory=list)
    evidence_hashes: dict[str, str] = field(default_factory=dict)
    disputed: bool = False
    generic_score: int | None = None
    score_range: tuple[int, int] = (0, 100)
    risk_missing: list[str] = field(default_factory=list)
    local_score: int | None = None
    local_level: str = "待研判"
    level: str = "待研判"
    urgent: bool = False
    urgent_reason: str = ""
    policy: str = ""
    asset_findings: list[dict[str, Any]] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""
    lifecycle: str = "observed"
    change_kind: str = ""
    source_checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    advisory_scopes: list[dict[str, Any]] = field(default_factory=list)


def _instant(value: object) -> str:
    if not isinstance(value, str):
        return ""
    try:
        instant = datetime.fromisoformat(value)
    except ValueError:
        return ""
    if instant.tzinfo is None:
        instant = instant.replace(tzinfo=UTC)
    return instant.astimezone(UTC).isoformat(timespec="microseconds")


def _number(value: object, upper: float) -> float | None:
    if (
        isinstance(value, (int, float))
        and not isinstance(value, bool)
        and 0 <= value <= upper
    ):
        return float(value)
    return None


def _values(data: dict[str, Any], key: str) -> list[str]:
    raw = data.get(key)
    if not isinstance(raw, list):
        return []
    valid = _CWE if key == "weaknesses" else _LABEL
    return sorted(
        {
            item.strip()
            for item in raw
            if isinstance(item, str)
            and 0 < len(item.strip()) <= _MAX_LABEL
            and "://" not in item
            and valid.fullmatch(item.strip())
        },
        key=lambda item: (item.casefold(), item),
    )[:_MAX_VALUES]


def _reference(source: str, key: str, ident: str) -> tuple[str, str]:
    links = {
        "nvd": f"https://nvd.nist.gov/vuln/detail/{ident}",
        "cve": f"https://www.cve.org/CVERecord?id={ident}",
        "kev": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={ident}",
        "epss": f"https://api.first.org/data/v1/epss?cve={ident}",
        "redhat": f"https://access.redhat.com/security/cve/{ident}",
    }
    if source == "osv":
        return f"OSV/{key}", "https://osv.dev/vulnerability/" + quote(key, safe="")
    return source.upper(), links[source]


def _cite(bulletin: Bulletin, name: str, ref: str) -> None:
    refs = bulletin.citations.setdefault(name, [])
    if ref not in refs:
        refs.append(ref)


def _collect_values(bulletin: Bulletin, row: Evidence, ref: str) -> None:
    source, _, data = row
    names = ("vendors", "products")
    if source in _ADVISORIES:
        names += ("versions", "fixes")
    if source in (*_ADVISORIES, "kev"):
        names += ("weaknesses",)
    for name in names:
        if data.get("identity_conflict") and name in {"versions", "fixes"}:
            continue
        values: list[str] = getattr(bulletin, name)
        for value in _values(data, name):
            if value not in values:
                if len(values) >= _MAX_VALUES:
                    continue
                values.append(value)
            _cite(bulletin, f"{name}/{value}", ref)


def _collect_metrics(bulletin: Bulletin, row: Evidence, ref: str) -> None:
    source, _, data = row
    if source == "epss":
        bulletin.epss = _number(data.get("epss"), 1)
        if bulletin.epss is not None:
            _cite(bulletin, "epss", ref)
    elif source == "kev" and data.get("kev") is True:
        bulletin.kev = True
        bulletin.exploited = True
        _cite(bulletin, "exploited", ref)
        bulletin.kev_date = max(bulletin.kev_date, _instant(data.get("kev_date")))
        _cite(bulletin, "kev", ref)
        if data.get("action") == "vendor_mitigations_or_discontinue":
            bulletin.action = "按维护方说明实施缓解措施，缺乏可用缓解措施时停用产品。"
            _cite(bulletin, "action", ref)
    elif source in (*_ADVISORIES, "redhat") and not data.get("identity_conflict"):
        vector = data.get("vector")
        vector = vector if isinstance(vector, str) and _VECTOR.fullmatch(vector) else ""
        rating = _number(data.get("cvss"), _MAX_CVSS)
        if rating is not None:
            bulletin.cvss_ratings[ref] = rating
        if rating is not None and (bulletin.cvss is None or rating > bulletin.cvss):
            bulletin.cvss = rating
            bulletin.vector = vector
            bulletin.citations["vector"] = [ref] if vector else []
            bulletin.citations["cvss"] = [ref]
        elif not bulletin.vector and vector:
            bulletin.vector = vector
            bulletin.citations["vector"] = [ref]
        if data.get("exploited") is True:
            bulletin.exploited = True
            _cite(bulletin, "exploited", ref)


def _relations(bulletin: Bulletin, data: dict[str, Any], ref: str, source: str) -> None:
    for name in ("aliases", "related", "upstream"):
        target = bulletin.aliases if name == "aliases" else bulletin.related
        for value in data.get(name, []):
            if (
                isinstance(value, str)
                and _OSV_KEY.fullmatch(value)
                and value not in target
            ):
                target.append(value)
    if source == "osv" and ref.removeprefix("OSV/") not in bulletin.aliases:
        bulletin.aliases.append(ref.removeprefix("OSV/"))
    if data.get("disputed"):
        bulletin.disputed = True
        _cite(bulletin, "disputed", ref)
    bulletin.timeline.append(
        {
            "source": ref,
            "published": _instant(data.get("published")),
            "modified": _instant(data.get("modified")),
            "kind": "disclosure"
            if source == "cve"
            else "vendor_advisory"
            if source in {"redhat", "osv"}
            else "database",
        }
    )


def _structured(
    bulletin: Bulletin, data: dict[str, Any], ref: str, source: str
) -> None:
    _relations(bulletin, data, ref, source)
    _shared_scope(bulletin, data, ref)
    for entry in data.get("remediations", []):
        if isinstance(entry, dict):
            bulletin.remediations.append(
                {**entry, "source": ref, "scope": data.get("identity_conflict", "")}
            )
    for entry in data.get("ratings", []):
        if isinstance(entry, dict):
            bulletin.ratings.append({**entry, "source": ref})
    if data.get("severity"):
        bulletin.ratings.append(
            {
                "issuer": data.get("issuer", ref),
                "severity": data["severity"],
                "source": ref,
                "scope": "公告级评级，当前CVE适用性待核查"
                if data.get("identity_conflict")
                else "",
            }
        )
    if data.get("record_hash"):
        bulletin.evidence_hashes[ref] = data["record_hash"]
    if data.get("identity_conflict"):
        bulletin.conflicts.append(data["identity_conflict"])
    for index, link in enumerate(data.get("links", [])):
        if isinstance(link, dict) and (value := url(link.get("url"))):
            bulletin.references[f"{ref}/link{index + 1}"] = value
    assessment.collect(bulletin, data, ref)


def _shared_scope(bulletin: Bulletin, data: dict[str, Any], ref: str) -> None:
    if isinstance(data.get("advisory_scope"), dict):
        bulletin.advisory_scopes.append({**data["advisory_scope"], "source": ref})


def _collect(bulletin: Bulletin, row: Evidence) -> None:
    source, key, data = row
    ref, url = _reference(source, key, bulletin.ident)
    if source == "osv" and data.get("withdrawn") is True:
        if key == bulletin.ident and not _CVE_ID.fullmatch(key):
            bulletin.withdrawn = True
            bulletin.references[ref] = url
            _cite(bulletin, "withdrawn", ref)
        return
    bulletin.references[ref] = url
    _structured(bulletin, data, ref, source)
    if source in ("cve", "nvd") and data.get("withdrawn") is True:
        bulletin.withdrawn = True
        _cite(bulletin, "withdrawn", ref)
    if source in (*_ADVISORIES, "redhat"):
        published = _instant(data.get("published"))
        # Database intake and product notices cannot establish first disclosure.
        if published and not bulletin.published and source == "cve":
            bulletin.published = published
            _cite(bulletin, "published", ref)
        bulletin.modified = max(bulletin.modified, _instant(data.get("modified")))
    if source != "epss":
        _collect_values(bulletin, row, ref)
    _collect_metrics(bulletin, row, ref)


def aggregate(ident: str, evidence: list[Evidence]) -> Bulletin:
    """Create a stable snapshot. The risk score is a local triage policy, not CVSS."""
    if not (_CVE_ID.fullmatch(ident) or _OSV_KEY.fullmatch(ident)):
        msg = "Invalid advisory ID"
        raise ValueError(msg)
    priority = ("cve", "nvd", "osv", "redhat", "kev", "epss")
    active = [
        row
        for row in evidence
        if row[0] in EVIDENCE_SOURCES
        and not row[2].get("removed")
        and (row[0] != "osv" or _OSV_KEY.fullmatch(row[1]))
    ]
    result = Bulletin(ident)
    for row in sorted(active, key=lambda row: (priority.index(row[0]), row[1])):
        _collect(result, row)
    result.latest_event = max(
        result.published,
        result.modified,
        result.kev_date,
        *[event["published"] for event in result.timeline if event["source"] != "EPSS"],
    )
    category = next(
        (WEAKNESS_NAMES[c] for c in result.weaknesses if c in WEAKNESS_NAMES), ""
    )
    result.title = " ".join([*result.products[:1], category or "漏洞记录"])
    if result.affected_components:
        result.title = "、".join(result.affected_components[:3])
    rating_versions: dict[str, set[float]] = {}
    for rating in result.ratings:
        if rating.get("scope"):
            continue
        value = _number(rating.get("score"), _MAX_CVSS)
        if value is not None:
            rating_versions.setdefault(str(rating.get("version", "")), set()).add(value)
    if len(set(result.cvss_ratings.values())) > 1 or any(
        len(values) > 1 for values in rating_versions.values()
    ):
        result.conflicts.append(
            "不同来源CVSS评级存在差异，最高值仅用于通用危险度下界；产品风险须按厂商适用范围核查。"
        )
    if result.disputed:
        result.conflicts.append("来源标记为有争议；不得仅凭基础评分宣布紧急事件。")
    risk.assess(result)
    payload = json.dumps(
        {item.name: getattr(result, item.name) for item in fields(result)},
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
    )
    result.fingerprint = hashlib.sha256(payload.encode()).hexdigest()
    return result
