"""Translate official structured fields into patch-inventory facts."""

from __future__ import annotations

import re
from contextlib import suppress
from datetime import UTC, datetime
from itertools import chain
from typing import TYPE_CHECKING
from urllib.parse import quote

from cvss import CVSS2, CVSS3, CVSS4
from cvss.exceptions import CVSSError

from .evidence import material, text, url
from .models import Fact

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator

CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,}", re.IGNORECASE)
OSV_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:+-]{0,159}")
_PRODUCT = re.compile(r"[\w@][\w @./:+()_-]{0,119}")
_VERSION = re.compile(r"[\w*][\w*.+~:!_-]{0,90}")
_CWE = re.compile(r"CWE-\d+", re.IGNORECASE)
_VECTOR = re.compile(
    r"(?:CVSS:[234]\.\d/)?(?:[A-Z]{1,4}|Au):[A-Z0-9]+(?:/(?:[A-Z]{1,4}|Au):[A-Z0-9]+)+"
)
_UNKNOWN = {"n/a", "unspecified", "unknown", "*", "none", "not applicable"}


def iso(value: str) -> str:
    dt = datetime.fromisoformat(value)
    if dt.tzinfo is None:  # NVD emits UTC times without offsets.
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).isoformat(timespec="microseconds")


def product(value: object) -> str:
    if not isinstance(value, str):
        return ""
    value = " ".join(value.split())
    if value.lower() in _UNKNOWN or "://" in value or not _PRODUCT.fullmatch(value):
        return ""
    return value


def version(value: object) -> str:
    if (
        isinstance(value, str)
        and _VERSION.fullmatch(value)
        and value.lower() not in _UNKNOWN
    ):
        return value
    return ""


def cve_id(value: str) -> str:
    if not CVE.fullmatch(value):
        raise ValueError("Invalid CVE record identifier")  # noqa: TRY003
    return value.upper()


def _unique(values: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(x for x in values if x))


def _weaknesses(values: Iterable[str]) -> list[str]:
    return _unique(
        v.upper() for v in values if isinstance(v, str) and _CWE.fullmatch(v)
    )


def _dates(data: dict, published: str | None, modified: str | None) -> None:
    for key, value in (("published", published), ("modified", modified)):
        if isinstance(value, str) and value:
            with suppress(ValueError, OverflowError):
                data[key] = iso(value)


def _metrics(data: dict, metrics: Iterable[dict]) -> None:
    # Prefer newer CVSS versions, then the first metric (NVD Primary is sorted first).
    candidates = [
        m
        for m in metrics
        if isinstance(m, dict)
        and isinstance(m.get("baseScore"), (int, float))
        and 0 <= m["baseScore"] <= 10  # noqa: PLR2004
    ]
    if candidates:
        data.setdefault("ratings", []).extend(
            {
                "issuer": m.get("issuer", data.get("issuer", "source")),
                "score": float(m["baseScore"]),
                "version": m.get("version", ""),
                "vector": m.get("vectorString", ""),
                "status": m.get("status", ""),
            }
            for m in candidates
        )
        best = max(candidates, key=lambda item: str(item.get("version", "")))
        data["cvss"] = float(best["baseScore"])
        vec = best.get("vectorString", "")
        if _VECTOR.fullmatch(vec):
            data["vector"] = vec


def _label(data: dict, vendors: Iterable[str], products: Iterable[str]) -> None:
    data["vendors"] = _unique(product(name) for name in vendors)
    data["products"] = _unique(product(name) for name in products)
    if data["products"]:
        data["title"] = data["products"][0]


def _cpe_entries(
    nodes: Iterable[dict], *, conditional: bool = False
) -> Iterator[tuple[dict, bool]]:
    for node in nodes:
        if not node.get("negate"):
            constrained = conditional or node.get("operator") == "AND"
            yield from (
                (m, constrained)
                for m in node.get("cpeMatch", [])
                if m.get("vulnerable") is True
            )
            yield from _cpe_entries(node.get("nodes", []), conditional=constrained)


def nvd_fact(row: dict) -> Fact:
    ident = cve_id(row["id"])
    data = {
        "url": f"https://nvd.nist.gov/vuln/detail/{ident}",
        "withdrawn": row.get("vulnStatus") == "Rejected",
        "issuer": "NVD",
    }
    data.update(
        material(
            row,
            [
                d.get("value", "")
                for d in row.get("descriptions", [])
                if d.get("lang") == "en"
            ],
            row.get("references", []),
        )
    )
    _dates(data, row.get("published"), row.get("lastModified"))
    metrics = chain.from_iterable(row.get("metrics", {}).values())
    cvss = sorted(
        (m for m in metrics if isinstance(m, dict)),
        key=lambda m: m.get("type") != "Primary",
    )
    _metrics(
        data,
        (
            {**m["cvssData"], "issuer": m.get("source", "NVD")}
            for m in cvss
            if "cvssData" in m
        ),
    )
    data["weaknesses"] = _weaknesses(
        d.get("value", "")
        for w in row.get("weaknesses", [])
        for d in w.get("description", [])
    )
    vendors, products, versions = [], [], []
    for entry, conditional in _cpe_entries(row.get("configurations", [])):
        components = re.split(r"(?<!\\):", entry.get("criteria", ""))
        if len(components) < 6:  # noqa: PLR2004
            continue
        vendor, name, ver = components[3:6]
        vendors.append(vendor)
        name = product(name)
        if name:
            products.append(name)
            if conditional or any(part != "*" for part in components[6:]):
                continue
            if any(not version(v) for k, v in entry.items() if k.startswith("version")):
                continue
            lower = _bounds(
                entry, [("versionStartIncluding", ">="), ("versionStartExcluding", ">")]
            )
            upper = _bounds(
                entry, [("versionEndIncluding", "<="), ("versionEndExcluding", "<")]
            )
            interval = ", ".join(filter(None, [lower, upper])) or version(ver)
            if interval:
                versions.append(f"{name} {interval}")
    _label(data, vendors, products)
    data["versions"] = _unique(versions)
    return Fact(ident, ident, data)


def _bounds(row: dict, choices: list[tuple[str, str]]) -> str:
    for field, operator in choices:
        if bound := version(row.get(field)):
            return operator + bound
    return ""


def _affected_versions(name: str, row: dict) -> tuple[list[str], list[str]]:
    # Status changes split an interval. Only an explicit switch to "unaffected"
    # identifies a fixed release; an exclusive endpoint alone does not.
    if not name:
        return [], []
    start = version(row.get("version"))
    end = _bounds(row, [("lessThan", "<"), ("lessThanOrEqual", "<=")])
    if not start and row.get("version") != "*":
        return [], []
    if any(
        not version(row[k]) and row[k] != "*"
        for k in ("lessThan", "lessThanOrEqual")
        if k in row
    ):
        return [], []
    affected = row.get("status") == "affected"
    versions, fixes = [], []
    for change in row.get("changes", []):
        at = version(change.get("at"))
        if not at:
            return [], []
        if affected:
            versions.append(
                f"{name} "
                + ", ".join(x for x in (f">={start}" if start else "", f"<{at}") if x)
            )
            if change.get("status") == "unaffected":
                fixes.append(f"{name} {at}")
        start, affected = at, change.get("status") == "affected"
    if affected:
        has_range = (
            "lessThan" in row or "lessThanOrEqual" in row or bool(row.get("changes"))
        )
        lower = f">={start}" if start and has_range else start
        if interval := ", ".join(filter(None, [lower, end])):
            versions.append(f"{name} {interval}")
    return versions, fixes


def _active_exploitation(adp: dict, ident: str) -> bool:
    if (
        adp.get("providerMetadata", {}).get("orgId")
        != "134c704f-9b21-4f2e-91b3-4a467353bcc0"
    ):
        return False
    for metric in adp.get("metrics", []):
        other = metric.get("other", {})
        content = other.get("content", {})
        if (
            other.get("type") == "ssvc"
            and isinstance(content, dict)
            and content.get("id") == ident
            and content.get("role") == "CISA Coordinator"
            and {"Exploitation": "active"} in content.get("options", [])
        ):
            return True
    return False


def cve_fact(row: dict) -> Fact:
    meta = row["cveMetadata"]
    ident = cve_id(meta["cveId"])
    data = {
        "url": f"https://www.cve.org/CVERecord?id={ident}",
        "withdrawn": meta.get("state") == "REJECTED",
    }
    _dates(data, meta.get("datePublished"), meta.get("dateUpdated"))
    containers = row.get("containers", {})
    enrichments = containers.get("adp", [])
    if any(_active_exploitation(adp, ident) for adp in enrichments):
        data["exploited"] = True
    sections = [containers.get("cna", {}), *enrichments]
    cna = sections[0]
    data["issuer"] = cna.get("providerMetadata", {}).get("shortName", "CNA")
    data["disputed"] = "disputed" in cna.get("tags", [])
    descriptions = [
        d.get("value", "")
        for c in sections
        for d in c.get("descriptions", [])
        if d.get("lang") in {"en", "eng"}
    ]
    # Detailed metric scenarios are prose evidence, separate from the vector.
    descriptions.extend(
        s.get("value", "")
        for c in sections
        for m in c.get("metrics", [])
        for s in m.get("scenarios", [])
        if s.get("lang") == "en"
    )
    data.update(
        material(
            row, descriptions, [r for c in sections for r in c.get("references", [])]
        )
    )
    _guidance(data, sections)
    items = [a for c in sections for a in c.get("affected", [])]
    _label(
        data,
        (a.get("vendor", "") for a in items),
        (a.get("product") or a.get("packageName", "") for a in items),
    )
    versions, fixes = [], []
    data["remediations"] = []
    component_requirements = []
    for item in items:
        name = product(item.get("product")) or product(item.get("packageName"))
        qualifiers = {
            k: item[k]
            for k in ("platforms", "modules", "programFiles", "programRoutines")
            if item.get(k)
        }
        if qualifiers:
            component_requirements.append({"product": name, **qualifiers})
        for record in item.get("versions", []):
            if record.get("versionType") == "git":
                continue
            listed, fixed = _affected_versions(name, record)
            versions.extend(listed)
            fixes.extend(fixed)
            for value in fixed:
                data["remediations"].append(
                    {
                        "kind": "upstream_release",
                        "product": name,
                        "version": value.removeprefix(name + " "),
                        "status": "fixed",
                        "qualifiers": qualifiers,
                    }
                )
            # Linux CNA explicitly marks fixed stable branches unaffected. Do not
            # interpret an arbitrary exclusive affected endpoint as a fixed release.
            start = version(record.get("version"))
            branch = version(record.get("lessThanOrEqual"))
            if (
                record.get("status") == "unaffected"
                and start
                and start != "0"
                and (branch or record.get("versionType") == "original_commit_for_fix")
            ):
                data["remediations"].append(
                    {
                        "kind": "upstream_release",
                        "product": name,
                        "version": start,
                        "branch": branch,
                        "status": "fixed",
                        "qualifiers": qualifiers,
                    }
                )
                fixes.append(
                    f"{name} {start}" + (f" (branch {branch})" if branch else "")
                )
    for link in data["links"]:
        value = link["url"]
        if re.fullmatch(
            r"https://git\.kernel\.org/stable/c/[a-f0-9]{40}", value
        ) or "patch" in link.get("tags", []):
            data["remediations"].append(
                {"kind": "upstream_commit", "url": value, "status": "reference_only"}
            )
    data["versions"], data["fixes"] = _unique(versions), _unique(fixes)
    data["component_requirements"] = component_requirements[:32]
    data["weaknesses"] = _weaknesses(
        d.get("cweId", "")
        for c in sections
        for p in c.get("problemTypes", [])
        for d in p.get("descriptions", [])
    )
    _metrics(
        data,
        (
            {**v, "issuer": c.get("providerMetadata", {}).get("shortName", "CNA")}
            for c in sections
            for m in c.get("metrics", [])
            for k, v in m.items()
            if k.startswith("cvss")
        ),
    )
    return Fact(ident, ident, data)


def _prose(entries: list[dict]) -> str:
    values = []
    for entry in entries:
        value = text(entry.get("value"))
        if not value:
            media = entry.get("supportingMedia", [])
            value = next(
                (
                    text(m.get("value"))
                    for m in media
                    if m.get("type") in {"text/markdown", "text/plain"}
                    and m.get("base64", False) is False
                ),
                "",
            )
        if value and value not in values:
            values.append(value)
    return text("\n".join(values))


def _guidance(data: dict, sections: list[dict]) -> None:
    for source, target in (
        ("workarounds", "mitigation"),
        ("solutions", "official_solutions"),
        ("configurations", "deployment_conditions"),
    ):
        value = _prose(
            [
                entry
                for section in sections
                for entry in section.get(source, [])
                if isinstance(entry, dict)
            ]
        )
        if value:
            data[target] = value


def kev_fact(row: dict) -> Fact:
    ident = cve_id(row["cveID"])
    date = iso(row["dateAdded"])[:10]
    data = {
        "kev": True,
        "exploited": True,
        "kev_date": date,
        "url": f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search={ident}",
        "weaknesses": _weaknesses(row.get("cwes", [])),
    }
    action = row.get("requiredAction", "").lower()
    if (
        action.startswith("apply mitigations per vendor instructions")
        and "discontinue use" in action
    ):
        data["action"] = "vendor_mitigations_or_discontinue"
    _label(data, [row.get("vendorProject", "")], [row.get("product", "")])
    return Fact(ident, ident, data)


def _osv_intervals(name: str, entry: dict) -> tuple[list[str], list[str]]:
    versions = [
        f"{name} {v}" for raw in entry.get("versions", []) if (v := version(raw))
    ]
    fixes = []
    for rng in entry.get("ranges", []):
        if rng.get("type") not in {"ECOSYSTEM", "SEMVER"}:
            continue
        events = rng.get("events", [])
        fixes.extend(f"{name} {v}" for ev in events if (v := version(ev.get("fixed"))))
        # Ecosystem-specific ordering is not defined globally. Only flatten an
        # unambiguous single interval; retain exact versions and identified fixes
        # in complex ranges instead of applying lexical ordering to releases.
        starts = [ev["introduced"] for ev in events if "introduced" in ev]
        ends = [
            ev
            for ev in events
            if any(k in ev for k in ("fixed", "last_affected", "limit"))
        ]
        if len(starts) != 1 or len(ends) > 1:
            continue
        start = "" if starts[0] == "0" else version(starts[0])
        end = (
            _bounds(ends[0], [("fixed", "<"), ("last_affected", "<="), ("limit", "<")])
            if ends
            else ""
        )
        if (starts[0] != "0" and not start) or (ends and not end):
            continue
        if bounds := ", ".join(filter(None, [f">={start}" if start else "", end])):
            versions.append(f"{name} {bounds}")
    return versions, fixes


def _osv_scores(metrics: Iterable[dict]) -> Iterator[dict]:
    calculators = {"CVSS_V2": CVSS2, "CVSS_V3": CVSS3, "CVSS_V4": CVSS4}
    for item in metrics:
        kind = item.get("type", "")
        vector = item.get("score")
        if (
            not isinstance(vector, str)
            or kind not in calculators
            or not _VECTOR.fullmatch(vector)
        ):
            continue
        with suppress(CVSSError):
            score = calculators[kind](vector.removeprefix("CVSS:2.0/")).scores()[0]
            yield {"version": kind[-1], "baseScore": score, "vectorString": vector}


def osv_facts(row: dict) -> list[Fact]:
    key = row["id"]
    if not OSV_ID.fullmatch(key):
        raise ValueError("Invalid OSV advisory ID")  # noqa: TRY003
    links = {
        kind: _unique(
            x.upper() if CVE.fullmatch(x) else x
            for x in row.get(kind, [])
            if isinstance(x, str) and OSV_ID.fullmatch(x)
        )
        for kind in ("aliases", "related", "upstream")
    }
    aliases = _unique(
        cve_id(x)
        for x in [key, *links["aliases"], *links["upstream"], *links["related"]]
        if CVE.fullmatch(x)
    )
    data = {
        "url": "https://osv.dev/vulnerability/" + quote(key, safe=""),
        "withdrawn": bool(row.get("withdrawn")),
        **links,
    }
    data.update(
        material(
            row,
            [row.get("details", ""), row.get("summary", "")],
            row.get("references", []),
        )
    )
    _dates(data, row.get("published"), row.get("modified"))
    affected = row.get("affected", [])
    _label(data, [], (a.get("package", {}).get("name", "") for a in affected))
    versions, fixes = [], []
    data["remediations"] = []
    for entry in affected:
        if name := product(entry.get("package", {}).get("name")):
            ecosystem = entry["package"].get("ecosystem", "")
            if ":" in ecosystem:
                qualifier = product(ecosystem)
                if not qualifier:
                    continue
                name = f"{name} ({qualifier})"
            listed, fixed = _osv_intervals(name, entry)
            versions.extend(listed)
            fixes.extend(fixed)
            for rng in entry.get("ranges", []):
                kind = (
                    "upstream_commit"
                    if rng.get("type") == "GIT"
                    else "distribution_package"
                    if ecosystem.split(":")[0]
                    in {
                        "Debian",
                        "Ubuntu",
                        "Red Hat",
                        "AlmaLinux",
                        "Rocky Linux",
                        "Alpine",
                        "SUSE",
                        "Amazon Linux",
                    }
                    else "upstream_release"
                )
                for ev in rng.get("events", []):
                    if fixed_version := version(ev.get("fixed")):
                        data["remediations"].append(
                            {
                                "kind": kind,
                                "product": name,
                                "ecosystem": ecosystem,
                                "version": fixed_version,
                                "repo": url(rng.get("repo")),
                                "status": "fixed",
                            }
                        )
    data["versions"], data["fixes"] = _unique(versions), _unique(fixes)
    database = row.get("database_specific", {})
    data["weaknesses"] = _weaknesses(database.get("cwe_ids", []) or [])
    data["severity"] = text(database.get("severity"), 64)
    _metrics(data, _osv_scores(row.get("severity", [])))
    data["_aliases"] = aliases or [key]
    return [Fact(ident, key, data) for ident in data["_aliases"]]


def redhat_fact(row: dict) -> Fact:
    """Red Hat's public security database is authoritative for its package states."""
    ident = cve_id(row["name"])
    data = {
        "issuer": "Red Hat",
        "severity": text(row.get("threat_severity"), 64),
        "statement": text(row.get("statement")),
        "mitigation": text(row.get("mitigation")),
        "remediations": [],
    }
    references = [
        {"url": v} for group in row.get("references", []) for v in group.split()
    ]
    data.update(material(row, row.get("details", []), references))
    _dates(data, row.get("public_date"), row.get("last_modified_date"))
    metric = row.get("cvss3", {})
    with suppress(ValueError, TypeError):
        _metrics(
            data,
            [
                {
                    "baseScore": float(metric.get("cvss3_base_score")),
                    "version": "3.1",
                    "vectorString": metric.get("cvss3_scoring_vector", ""),
                    "status": metric.get("status", ""),
                }
            ],
        )
    data["weaknesses"] = _weaknesses(re.findall(r"CWE-\d+", row.get("cwe", "")))
    for entry in row.get("affected_release", []):
        package = text(entry.get("package"), 200)
        kind = (
            "container_image"
            if "/" in package or "openshift/" in entry.get("product_name", "").lower()
            else "distribution_package"
        )
        data["remediations"].append(
            {
                "kind": kind,
                "product": text(entry.get("product_name"), 200),
                "package": package,
                "advisory": text(entry.get("advisory"), 120),
                "released": text(entry.get("release_date"), 64),
                "cpe": text(entry.get("cpe"), 300),
                "status": "fixed" if package else "advisory_available",
            }
        )
    for entry in row.get("package_state", []):
        package = text(entry.get("package_name"), 200)
        data["remediations"].append(
            {
                "kind": "container_image" if "/" in package else "distribution_package",
                "product": text(entry.get("product_name"), 200),
                "package": package,
                "cpe": text(entry.get("cpe"), 300),
                "status": text(entry.get("fix_state"), 64) or "unknown",
            }
        )
    return Fact(ident, ident, data)
