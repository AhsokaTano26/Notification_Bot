"""Conservative content-based technical assessment with source-level provenance."""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from .evidence import text

if TYPE_CHECKING:
    from .models import Bulletin

FIELDS = {
    "mechanism": "漏洞原理",
    "trigger": "触发条件",
    "entry": "攻击入口",
    "privileges": "权限要求",
    "impact": "实际影响",
    "components": "必需服务或组件",
    "mitigation": "缓解措施",
    "solution": "官方修复说明",
}
_EXPLICIT = {
    "trigger": re.compile(
        r"\b(requires?|only (?:if|when)|prerequisite|must|attack vector is|"
        r"attackers? (?:with|owning|controlling|having)|"
        r"by sending|specially crafted)\b",
        re.IGNORECASE,
    ),
    "privileges": re.compile(
        r"\b((?:un)?authenticated|authentication|credentials?|privileges?|"
        r"administrator|logged[- ]in|account|root user)\b",
        re.IGNORECASE,
    ),
    "entry": re.compile(
        r"\b(handler|endpoint|route|RPC|API|HTTP|interface)\b",
        re.IGNORECASE,
    ),
    "impact": re.compile(
        r"\b(impact is|denial of service|information disclosure|"
        r"(?:allows?|can|could|may)\b.*\b(?:access|copy|delete|execute|crash|disclose))\b",
        re.IGNORECASE,
    ),
}


def _add(item: Bulletin, field: str, value: str, ref: str, *, inferred: bool) -> None:
    entries = item.technical.setdefault(field, [])
    entry = {
        "text": value,
        "source": ref,
        "confidence": "medium" if inferred else "high",
        "basis": "描述推断，需结合部署核实" if inferred else "来源原文",
    }
    if entry not in entries:
        entries.append(entry)


def collect(item: Bulletin, data: dict, ref: str) -> None:
    if data.get("identity_conflict"):
        return
    descriptions = [text(t) for t in data.get("descriptions", []) if text(t)]
    body = "\n".join(descriptions)
    lower = body.lower()
    if descriptions:
        _add(item, "mechanism", descriptions[0][:1200], ref, inferred=False)
    statement = text(data.get("statement"))
    if statement:
        _add(item, "components", statement, ref, inferred=False)
    _kernel(item, lower, statement, ref)
    _explicit(item, data, body, ref)


def _kernel(item: Bulletin, lower: str, statement: str, ref: str) -> None:
    # Signatures identify component semantics, never CVE identifiers or CVSS vectors.
    if all(s in lower for s in ("nfsd", "client_has_openowners", "cl_lock")):
        label = "Linux 内核 NFSv4 服务端（nfsd）"
        if label not in item.affected_components:
            item.affected_components.append(label)
        values = {
            "mechanism": (
                "nfsd 遍历 open-owner 状态时缺少 cl_lock，与释放并发造成释放后使用。"
            ),
            "trigger": (
                "并发 EXCHANGE_ID 使用不匹配的凭据，与 open-owner 释放操作竞争。"
            ),
            "entry": "NFSv4 服务端 RPC / EXCHANGE_ID 状态处理入口。",
            "components": (
                "需启用并可访问内核 NFSv4 服务端 nfsd；仅作为 NFS 客户端不经过此路径。"
            ),
            "impact": "已描述释放后使用及内核崩溃风险；更高影响需核查来源及产品差异。",
        }
        if "auth_sys" in lower or "unauthenticated" in statement.lower():
            values["privileges"] = (
                "来源说明可使用 AUTH_SYS 或未认证请求；"
                "仍须能到达 NFSv4 服务端及相应操作路径。"
            )
        for field, value in values.items():
            _add(item, field, value, ref, inferred=True)
    if all(
        s in lower for s in ("ceph_update_snap_trace", "num_prior_parent_snaps", "mds")
    ):
        label = "Linux 内核 CephFS 客户端"
        if label not in item.affected_components:
            item.affected_components.append(label)
        for field, value in {
            "mechanism": (
                "CephFS 快照轨迹数组长度求和发生整数回绕，绕过边界检查后越界读取。"
            ),
            "trigger": "恶意或被控制的 MDS 在已建立的元数据通信路径发送特制快照轨迹。",
            "entry": "CephFS 内核客户端接收 MDS 快照消息、回复或 cap import。",
            "privileges": (
                "攻击者需控制、攻陷或在信任边界内冒充 MDS；"
                "不能仅凭网络可达推断任意互联网主机可利用。"
            ),
            "components": (
                "需挂载 CephFS 并与恶意或受损 MDS 通信；"
                "仅安装内核不代表经过此代码路径。"
            ),
            "impact": "越界读取、内核故障或文件系统拒绝服务；其他影响按来源并列核查。",
        }.items():
            _add(item, field, value, ref, inferred=True)


def _explicit(item: Bulletin, data: dict, body: str, ref: str) -> None:
    # Keep explicit prerequisites/impact for arbitrary products without inventing them.
    for sentence in re.split(r"(?<=[.!?])\s+|\n\n", body):
        for field, pattern in _EXPLICIT.items():
            if pattern.search(sentence):
                _add(item, field, sentence[:1000], ref, inferred=False)
    if value := text(data.get("mitigation")):
        _add(item, "mitigation", value, ref, inferred=False)
    if value := text(data.get("official_solutions")):
        _add(item, "solution", value, ref, inferred=False)
    if value := text(data.get("deployment_conditions")):
        _add(item, "trigger", value, ref, inferred=False)
    if data.get("component_requirements"):
        value = "公告限定组件或平台，部署状态待核查：" + json.dumps(
            data["component_requirements"], ensure_ascii=False
        )
        _add(item, "components", value[:1200], ref, inferred=False)
    if "stack guard" in body.lower() and "stack buffer overflow" in body.lower():
        _add(
            item,
            "trigger",
            "需要另一个可利用的栈缓冲区溢出；此记录描述 stack guard 防护绕过。",
            ref,
            inferred=True,
        )
