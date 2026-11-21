"""Group-scoped management and read-only inventory queries."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from typing import TYPE_CHECKING

from .models import SOURCES

if TYPE_CHECKING:
    from collections.abc import Sequence

    from .models import Bulletin, Listing
    from .service import Service

HELP = """漏洞情报
/cve CVE-年份-编号　查看有来源的防御报告
/cve today　今日发布
/cve search 关键词　搜索编号、产品或厂商
/cve stats　来源进度和收录量
/cve history 编号　最近变更
仅机器人超级管理员可在目标群使用以下订阅命令。
/cve sub on 或 off 或 show
/cve sub threshold 50　最低优先级（0-100）
/cve sub keyword 关键词1,关键词2
/cve sub vendor 厂商1,厂商2
/cve sub time 18:00　日报时间
/cve state 编号 monitoring 原因　设置事件状态
/cve suppress 编号 24 原因　抑制紧急推送24小时（0取消）
状态支持 observed/triaged/monitoring/mitigated/resolved/withdrawn。
用 - 清空过滤条件。"""


def _listing(items: Sequence[Bulletin | Listing], heading: str) -> str:
    if not items:
        return f"{heading}：本地已同步记录中暂无匹配项。"
    lines = [f"{heading}（最多 10 条）"]
    lines.extend(f"{b.ident} · {b.score} 分 · {b.title}" for b in items)
    return "\n".join(lines)


async def _subscription(
    service: Service, value: str, bot: str, group: str, *, admin: bool
) -> str:
    if not group:
        return "订阅管理请在目标群聊中使用。"
    if not admin:
        return "仅机器人超级管理员可管理本群订阅。"
    options = value.split(maxsplit=1)
    op = options[0].lower() if options else "show"
    try:
        return await service.queue.configure(
            bot, group, op, options[1] if len(options) > 1 else ""
        )
    except ValueError as exc:
        return str(exc)


async def _stats(service: Service) -> str:
    stats = await service.store.stats()
    errors = await service.feed_errors()
    progress = "已完成" if stats["ready"] else "进行中"
    lines = [f"本地收录 {stats['total']} 条，首次全量同步{progress}"]
    for name in SOURCES:
        info = stats["sources"][name]
        state = "已就绪" if info["ready"] else "首次同步"
        error = f"，等待重试（{errors[name]}）" if name in errors else ""
        updated = info["updated"]
        stamp = (
            datetime.fromisoformat(updated).astimezone(service.queue.zone)
            if updated
            else None
        )
        checked = f"，最近入库 {stamp:%m-%d %H:%M}" if stamp else ""
        lines.append(f"{name.upper()} · {info['count']} 条 · {state}{checked}{error}")
    return "\n".join(lines)


async def _history(service: Service, value: str) -> str:
    rows = await service.store.history(value)
    if not rows:
        return "暂无历史记录。"
    lines = [f"{value[:160]} 最近变更"]
    for row in rows:
        lines.append(f"{row['at']} · {row['source']} · {row['action']}")
        if detail := row.get("detail"):
            lines.append(str(detail)[:256])
    return "\n".join(lines)


MAX_QUERY = 128
IDENTIFIER = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:+-]{2,159}")
CONTROL_ARGUMENTS = 3


async def _control(service: Service, cmd: str, value: str, *, admin: bool) -> str:
    if not admin:
        return "仅机器人超级管理员可管理漏洞事件。"
    args = value.split(maxsplit=2)
    if len(args) != CONTROL_ARGUMENTS or not IDENTIFIER.fullmatch(args[0]):
        return HELP
    try:
        if cmd == "suppress":
            await service.store.transition(
                args[0], "monitoring", args[2], suppress_hours=int(args[1])
            )
        else:
            await service.store.transition(args[0], args[1], args[2])
    except ValueError as exc:
        return str(exc)
    return "已更新漏洞事件，变更原因已记录。"


async def command(  # noqa: PLR0911 -- independent user commands
    service: Service, arguments: str, bot: str, group: str, *, admin: bool
) -> str:
    parts = arguments.strip().split(maxsplit=1)
    cmd = parts[0].lower() if parts else ""
    value = parts[1].strip() if len(parts) > 1 else ""
    match cmd:
        case "state" | "suppress":
            return await _control(service, cmd, value, admin=admin)
        case "sub":
            return await _subscription(service, value, bot, group, admin=admin)
        case "stats":
            return await _stats(service)
        case "today":
            midnight = datetime.now(service.queue.zone).replace(
                hour=0, minute=0, second=0, microsecond=0
            )
            items = await service.store.today(midnight.astimezone(UTC).isoformat())
            return _listing(items, "今日发布")
        case "search" if 0 < len(value) <= MAX_QUERY:
            return _listing(await service.store.search(value), "查询结果")
        case "history" if IDENTIFIER.fullmatch(value):
            return await _history(service, value)
        case "" | "help" | "search" | "history":
            return HELP
    if not value and IDENTIFIER.fullmatch(parts[0]):
        bulletin = await service.store.lookup(parts[0])
        if bulletin:
            return await service.reporter.report(bulletin)
        return "本地暂未收录该编号。可用 /cve stats 查看同步进度。"
    return HELP
