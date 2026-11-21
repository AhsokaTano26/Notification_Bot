"""Evidence scope, typed versions and required report sections remain inspectable."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from src.plugins.cve_intel.assets import load_assets
from src.plugins.cve_intel.feed_records import osv_facts, redhat_fact
from src.plugins.cve_intel.models import aggregate
from src.plugins.cve_intel.reports import _evidence, _render

if TYPE_CHECKING:
    from pathlib import Path

CVE = "CVE-2099-99999"


def test_distribution_backport_and_image_do_not_become_upstream_releases() -> None:
    fact = redhat_fact(
        {
            "name": CVE,
            "affected_release": [
                {
                    "product_name": "Enterprise Linux 9",
                    "package": "kernel-5.14.0-700.el9",
                    "advisory": "RHSA-2099:1234",
                }
            ],
            "package_state": [
                {
                    "package_name": "openshift/ose-image",
                    "product_name": "OpenShift",
                    "fix_state": "Affected",
                }
            ],
        }
    )
    item = aggregate(CVE, [("redhat", fact.key, fact.data)])
    assert not item.fixes
    assert {r["kind"] for r in item.remediations} == {
        "distribution_package",
        "container_image",
    }
    assert "kernel-5.14.0-700.el9" in str(item.remediations)
    assert "Affected" in str(item.remediations)


def test_required_sections_exist_even_when_every_source_is_unknown() -> None:
    item = aggregate(CVE, [])
    report = _render(item, _evidence(item))
    for field in (
        "原始编号",
        "关联公告",
        "漏洞原理",
        "触发条件",
        "攻击入口",
        "权限要求",
        "实际影响",
        "必需服务或组件",
        "受影响范围",
        "上游修复版本",
        "上游修复提交",
        "发行版修复软件包",
        "容器镜像修复状态",
        "来源评级",
        "证据可信度",
    ):
        assert field in report
    assert "未知" in report
    assert "本地资产风险 待研判" in report


def test_multicve_advisory_does_not_supply_unscoped_risk_or_versions() -> None:
    data = osv_facts(
        {
            "id": "MULTI",
            "aliases": [CVE, "CVE-2099-88888"],
            "affected": [
                {
                    "package": {"name": "demo"},
                    "ranges": [
                        {
                            "type": "SEMVER",
                            "events": [{"introduced": "0"}, {"fixed": "2.0"}],
                        }
                    ],
                }
            ],
        }
    )[0].data
    data["identity_conflict"] = "multiple CVEs require per-product review"
    data["cvss"] = 10
    item = aggregate(CVE, [("osv", "MULTI", data)])
    assert item.cvss is None and not item.versions and not item.fixes
    assert item.conflicts
    assert all(r["scope"] for r in item.remediations)


def test_asset_file_rejects_truthy_strings(tmp_path: Path) -> None:
    path = tmp_path / "assets.json"
    path.write_text('[{"id":"host","critical":"false"}]')
    with pytest.raises(ValueError):
        load_assets(path)
