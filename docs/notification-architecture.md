# Notification_Bot 状态机与数据流图解

本文对应 **2026-11-21 已完成的本地重构实现**，不是生产环境当前运行的旧提交。普通通知接入公共投递核心；CVE 保持独立插件、独立消息外观和独立投递。

六张图均使用 **宋体（SimSun）**。文中嵌入宽度 2400 像素的 PNG，点击每图下方的 SVG 链接可无损放大。发布版 SVG 的文字已转为轮廓，不依赖查看设备安装字体；`source/` 下另保留可编辑文字版。Markdown 正文字体由阅读器控制。

| 阅读目标 | 对应图 |
| --- | --- |
| 看清普通通知与 CVE 的边界 | [图 1：全局架构](#1-全局架构与插件边界) |
| 理解 webhook 到 QQ 的完整过程 | [图 2：请求与投递时序](#2-普通通知的请求与投递时序) |
| 排查重试、取消、到期和结果不明 | [图 3：普通通知状态机](#3-普通通知的分页状态机) |
| 理解多群、分页、去重与密钥更换 | [图 4：持久化实体](#4-回执授权投递流与分页) |
| 理解 CVE 采集、查询与订阅 | [图 5：CVE 数据流](#5-cve-独立数据流) |
| 排查 CVE 重试与索引恢复 | [图 6：CVE 自有状态](#6-cve-自有状态与后台恢复) |

## 1. 全局架构与插件边界

![全局架构：普通通知与 CVE 的两条独立链路](diagrams/notification-architecture/01-system-boundaries.png)

[查看矢量图](diagrams/notification-architecture/01-system-boundaries.svg) · [可编辑文字版](diagrams/notification-architecture/source/01-system-boundaries.svg)

蓝色链路处理 **Uptime Kuma、Alertmanager、Cloudflare 和通用 JSON webhook**：入口插件保留各自的协议与路由，将数据规范化后交给 `notification_core`。公共核心负责冻结 Kuma 风格的 Markdown／纯文本分页、持久化入队、调度与确认。

绿色链路属于 **CVE 独立插件**。它使用自己的情报库、采集器、订阅调度、报告器与 `deliveries` 队列，保持原有消息外观。两条链路可以运行在同一个 NoneBot 进程中，共用 QQ Adapter，但没有互相导入对方插件，也没有共用任务表或调度锁。

| 边界 | 普通通知 | CVE |
| --- | --- | --- |
| 默认数据库 | `data/notifications/queue.sqlite3` | `data/cve_intel/intel.sqlite3` |
| 发送进程选举 | 普通队列旁的 `.sender.lock` | CVE 数据目录下的 `scheduler.lock` |
| 消息外观 | 统一 Kuma 模板，冻结 Markdown／纯文本两份 | CVE 原有报告与摘要格式 |
| 工作单位 | 某个目标群的一页 | 某个群的一条预警或摘要 |
| 管理入口 | `/通知队列 …` | `/cve …`、`/cve sub …` |

机器 Kuma Push 心跳、QQ 命令回复和消息撤回不经过普通通知队列。

## 2. 普通通知的请求与投递时序

![普通通知从 webhook 到 QQ 的数据流与返回时机](diagrams/notification-architecture/02-webhook-sequence.png)

[查看矢量图](diagrams/notification-architecture/02-webhook-sequence.svg) · [可编辑文字版](diagrams/notification-architecture/source/02-webhook-sequence.svg)

图中展示等待窗口内完成投递的路径。**入队后的 HTTP 等待和后台发送并行进行**；如果后台尚未完成，HTTP 可以在 QQ 调用或确认之前返回 `202`，后台继续处理，不会再给这次已经结束的 HTTP 请求补发一次响应。

1. **接收与校验。** 入口检查请求大小、来源结构、凭据和目标，形成统一的通知对象。显式 `Idempotency-Key` 可选；Cloudflare 在具备稳定事件字段时，还生成自然事件标识。
2. **冻结并原子入队。** 渲染器先生成两种格式的完整分页。SQLite 一个写事务接受回执、目标授权映射及全部必要任务，或者全部回滚。不会出现只接受一半群的情况。
3. **唤醒与领取。** 本机文件锁选出发送器；它按来源公平领取到期任务，默认最多同时发送两页。积压保存在 SQLite 中，不会为每条积压通知创建一个长期 asyncio 任务。
4. **跨过发送边界。** 每次调用前重新核对授权与 Bot 连接；在取得 SQLite 写锁后检查租约和 TTL，再持久化 `sending`、增加尝试次数，随后调用 QQ。
5. **记录与推进。** 根据 QQ 结果保存本页状态。只有确认成功，才激活同一投递流的下一页。等待窗口内反复读取聚合回执，决定 HTTP 返回。

| HTTP 状态 | 含义 | 已提交持久任务？ |
| --- | --- | --- |
| `200` | 全部目标、全部分页已获 QQ 有效确认 | 是 |
| `202` | 持久化成功，返回时仍有工作在处理，附回执 ID | 是 |
| `502` | 已有回执，但当前没有自动推进中的页面，且至少一项未确认，例如 `unknown`、失败、取消或到期 | 是 |
| `400 / 401` | 内容无效、超过输入限制或鉴权失败 | 否 |
| `409` | 同一路由的显式幂等键对应了不同内容或目标 | 本次不新增；原回执保留 |
| `503` | Bot／目标未配置、队列未就绪、存储错误或超过容量 | 本次不成功入队 |

默认 HTTP 等待窗口是 2 秒，可配置。超过等待人数限制时可以更早返回当前回执状态；它不是 QQ 请求超时。单次 QQ 请求超时默认 15 秒。

## 3. 普通通知的分页状态机

![普通通知的分页投递状态机](diagrams/notification-architecture/03-notification-states.png)

[查看矢量图](diagrams/notification-architecture/03-notification-states.svg) · [可编辑文字版](diagrams/notification-architecture/source/03-notification-states.svg)

**状态记录在 `jobs` 的单个分页上。** `down`、`up`、`resolved` 等是来源告警的业务状态，不是这张投递状态机的状态。入队时，每个投递流的第一页为 `pending`，后续页为 `waiting`。

| 当前状态 | 触发条件 | 后续状态或动作 |
| --- | --- | --- |
| `waiting` | 同一投递流的前页确认成功 | 下一页进入 `pending` |
| `pending` | 到达 `due`、未过期、群无其他正在准备／发送的任务，且有并发空位 | 原子领取，写入随机 `owner` 和租约，进入 `preparing` |
| `preparing` | 路由授权有效、Bot 在线、写锁内检查租约和 TTL 通过 | 进入 `sending`，然后调用 QQ |
| `preparing` | Bot 离线 | 延后回到 `pending`；发送器排空在途调用后让出选举锁 |
| `preparing` | 当前授权撤销 | 记录此回执的撤销快照；有其他映射时切换授权继续，否则取消相关待发页 |
| `sending` | 返回 QQ 预期响应模型，且消息 ID 是非空字符串 | 本页进入 `sent`，推进下一页 |
| `sending` | 明确 `429`，未达到尝试上限 | 持久化退避与有效 `Retry-After`，回到 `pending` |
| `sending` | 已知、明确的 Markdown 格式／权限拒绝，未达到尝试上限 | 将格式改为已冻结的纯文本，回到 `pending` |
| `sending` | 明确永久拒绝，或重试／格式回退次数耗尽 | 本页进入 `failed`，尚在等待的后续页取消 |
| `sending` | 超时、网络异常、含义不明的服务端错误，或成功响应缺少有效消息 ID | 进入 `unknown`；不自动重试或切换格式 |
| `preparing / sending` | 租约到期，维护任务回收 | 前者回到 `pending`；后者进入 `unknown` |
| `pending / waiting / preparing` | 管理员取消 | 进入 `cancelled`，记录人工取消原因 |
| `pending / waiting / preparing` | 投递流超过 TTL | 进入 `expired`，不再发起 QQ 调用 |
| `unknown` | 管理员显式重试，且仍在 TTL 内 | 回到 `pending`，重置尝试计数；可能重复送达 |
| 因撤权而 `cancelled` 的页面 | 有效新授权对同一事件重新准入，且满足容量和恢复规则 | 仅恢复可证实因撤权取消、确定未发的页面 |

`owner + lease` 保护状态写入：旧持有者不能覆盖新持有者的结果。发送开始后的 TTL 到期或人工取消不会中断已发出的 QQ 请求。`unknown` 的送达证据也不会被到期直接改写为“确定未发送”。

`unknown` 暂停的是**同一条逻辑通知、同一群的后续页**。它不占用该群的正在发送锁，因此同群其他独立事件可以继续投递。管理员重试前应先核对群消息。

回执会聚合所有目标页面：存在 `pending / preparing / sending` 时先显示处理中；否则依次检查 `unknown`、`failed`、`expired`、`cancelled`，没有这些状态才为 `sent`。因此一个群成功、另一个群失败，不会把整份回执判定为成功。

## 4. 回执、授权、投递流与分页

![回执、授权映射、目标投递流和分页任务的关联](diagrams/notification-architecture/04-persistence-and-authority.png)

[查看矢量图](diagrams/notification-architecture/04-persistence-and-authority.svg) · [可编辑文字版](diagrams/notification-architecture/source/04-persistence-and-authority.svg)

| 实体 | 作用 | 核心数据 |
| --- | --- | --- |
| `receipts` | 对外的一次逻辑提交回执 | 回执 ID、幂等身份摘要、内容／目标指纹 |
| `membership` | 回执与目标投递流之间的关联 | 路由授权引用、撤销起始页、当时尝试次数与格式快照 |
| `streams` | 一条逻辑通知发往某机器人、某群的分页链 | 来源、路由、Bot、群、TTL、优先级、完成时间 |
| `jobs` | 真正运行投递状态机的一页 | 状态、`due`、租约、`owner`、次数、冻结的双格式正文、取消原因 |
| `fair` | 多来源轮流领取的游标 | 各来源的调度轮次 |

图中 A 发往群 1 和群 2，B 发往群 1。对于稳定标识相同的 Cloudflare 事件，两个回执可以关联到同一个群 1 投递流 S1，避免重复发送已经确认的页面。群 2 有自己的 S2，结果互不覆盖。其他没有稳定事件身份的请求独立处理；相同 Alertmanager 告警的周期提醒不会因永久内容指纹被吞掉。

授权不等于正文：回执 A 被撤权，A 的历史结果保留；有效 B 仅为允许恢复的未发部分提供授权。系统持久化区分 `revoked`、`admin` 和 `prior_failure` 等取消原因，**不会因更换密钥而恢复管理员已经取消的页**。旧版队列迁移也只使用当前路由可证实的撤权记录，不能证明的取消保持不动。

队列只保存授权引用，不保存原始请求的鉴权头或 Cloudflare 密钥。未完成分页默认最多 10,000 页、双格式正文合计最多 64 MiB；同时独立限制全库保留的回执数与映射数，避免重复事件的幂等别名绕过容量限制。终态记录按默认 7 天保留期批量清理。

管理员使用 `/通知队列 stats` 查看总体状态，`show 回执` 查看聚合结果，`parts 回执 页码` 查看分页元数据。`retry` 只处理未过期的 `unknown`，`cancel` 只取消尚未跨过发送边界的页。存在但已完全撤权的回执返回零个可操作任务，而不是误报回执不存在。

## 5. CVE 独立数据流

![CVE 从五类来源到投影、查询、订阅和独立投递的数据流](diagrams/notification-architecture/05-cve-data-flow.png)

[查看矢量图](diagrams/notification-architecture/05-cve-data-flow.svg) · [可编辑文字版](diagrams/notification-architecture/source/05-cve-data-flow.svg)

五个来源分别下载、解析并生成 `Page(facts, cursor, complete)`。`Store.ingest` 在**同一写事务**内更新来源证据、去重公告投影、历史／风险事件、来源游标和计数变化。事务失败就一起回滚，避免游标越过未成功保存的数据。

归档恢复时，OSV、CVE.org、EPSS 已提交的历史前缀仍按源记录数计数，但跳过重复事实构造与归一化；压缩流继续读取并校验。非法 OSV 公告 ID 记录警告并计入位置；其他损坏数据继续报错重试。原 `offset=2340000` 的故障属于前一类。

公告投影有两条消费路径：

- **用户查询。** `search / today` 直接读取保存好的编号、标题和分数；详情继续加载全部来源证据。详情报告可经过 `Reporter`：先看持久缓存与配额，再决定是否调用 AI；未启用、失败或超额时使用本地证据报告。
- **订阅投递。** 所有来源首次就绪后，调度器按每群订阅消费风险事件游标，计划首次近 7 天摘要、每日摘要和重大预警。计划投递与推进订阅事件游标同事务完成。重大预警按需调用 `Reporter`，摘要直接生成；两者都走 CVE 自己的 `deliveries` 队列和 QQ 发送函数。

后台优化与普通通知无依赖：旧库精确总数在 WAL 读快照中计算基数，并在短写事务里合并期间的增删；FTS 按批次写入检查点，完整提交后才用于搜索。短词、含 NUL 的查询、索引未完成和本机不支持 trigram 时保留原查询路径。近期重大公告另有选择性辅助索引。

## 6. CVE 自有状态与后台恢复

![CVE 独立投递状态、采集重试阶段和 FTS 检查点](diagrams/notification-architecture/06-cve-independent-states.png)

[查看矢量图](diagrams/notification-architecture/06-cve-independent-states.svg) · [可编辑文字版](diagrams/notification-architecture/source/06-cve-independent-states.svg)

CVE 同样存在投递状态，但它们属于原插件的独立实现，不能套用普通通知的回执、分页、TTL 或管理命令。

| CVE 环节 | 实际行为 |
| --- | --- |
| 领取任务 | `pending → preparing`，在领取时增加次数；根据公告／摘要成员构造正文 |
| 调用 QQ | 正文有效、群订阅仍匹配后写入 `sending`；调用正常返回记为 `sent` |
| 明确 `429` | 按独立退避规则回到 `pending`；达到 6 次后记为 `failed` |
| 其他错误 | 明确拒绝记为 `failed`；超时、异常或 `5xx` 记为 `unknown` |
| 内容／订阅变化 | 正文为空、公告不再满足条件等情况下记为 `cancelled`；关闭订阅时也会删除尚未处理的 `pending` 任务 |
| 再次计划同一 token | 原状态为 `cancelled` 时，`_enqueue` 可将其重新置为 `pending`，重置次数和可用时间；它不会这样重置 `unknown` 或 `failed` |
| 调度器重启 | 获得 CVE 自己的文件锁后，将 `preparing` 恢复为 `pending`，`sending` 改为 `unknown` |
| 人工核对 | `/cve sub show` 可看未处理／待核对数量；没有普通通知队列的 `retry 回执` 接口 |

采集图中的“读取游标、解析、提交、等待”是**逻辑处理阶段**，不是额外新增的一组数据库状态枚举。持久化内容是每来源的 `cursor` 与 `feed_status` 中的 `due / failures / error`。异常日志另外记录消息、堆栈及最后提交的游标；单来源退避上限为 3600 秒，不会停止其他来源。

FTS 的持久状态如下：

| 检查点 | 含义与查询行为 |
| --- | --- |
| 不存在 | 尚未提交首批回填；搜索继续原扫描 |
| 整数 rowid | 已提交到该位置；下次从此处继续，搜索仍走原扫描 |
| `ready` | 回填完整提交；支持 trigram 的本机查询可以使用索引候选，仍保留原字面过滤与排序 |
| `rebuild` | 不兼容采集器接管时已停用共享索引触发器；查询回退，支持环境恢复后重新准备与回填 |

普通查询 worker 只探测自己的 SQLite 能力，不会在启动时撤销另一个 worker 的索引。只有 CVE 当选采集器的后台优化或实际 `Store.ingest` 写入，才在写事务内处理索引能力切换。后台索引任务异常会记录堆栈，不会把采集与独立投递一起取消。外部脚本使用不兼容的 SQLite 直接写表前，应先协调停止采集器。

## 7. 对照实现与图片文件

图形通过字体覆盖检查、SVG 结构／字号／连线检查，以及渲染后的人工视觉核对。图片在 `diagrams/notification-architecture/`，同名 `.png` 为正文插图、`.svg` 为不依赖字体的矢量版，`source/*.svg` 为宋体文字源图。[图形检查记录](diagrams/notification-architecture/qa.json) 包含六图的字号、几何与字体覆盖结果；未使用中文 OCR。

| 代码位置 | 对照内容 |
| --- | --- |
| [`notification_core/__init__.py`](../src/plugins/notification_core/__init__.py) | 生命周期、HTTP 入队与返回状态 |
| [`notification_core/render.py`](../src/plugins/notification_core/render.py) | Kuma 模板、双格式冻结与分页 |
| [`notification_core/store.py`](../src/plugins/notification_core/store.py) | 实体、原子入队、领取、状态、授权、到期与清理 |
| [`notification_core/service.py`](../src/plugins/notification_core/service.py) | 本机选举、并发控制、发送前检查与后台恢复 |
| [`notification_core/transport.py`](../src/plugins/notification_core/transport.py) | QQ 有效确认、限流、格式拒绝与结果不明分类 |
| [`cve_intel/feeds.py`](../src/plugins/cve_intel/feeds.py) | 来源分页、归档恢复与 OSV 非法 ID |
| [`cve_intel/store.py`](../src/plugins/cve_intel/store.py) | 证据事务、投影、游标、精确总数与查询 |
| [`cve_intel/search_index.py`](../src/plugins/cve_intel/search_index.py) | FTS 能力、触发器、检查点与回填 |
| [`cve_intel/delivery.py`](../src/plugins/cve_intel/delivery.py) | 独立订阅、事件消费和投递状态 |
| [`cve_intel/service.py`](../src/plugins/cve_intel/service.py) | CVE 调度锁、采集、优化与独立 QQ 发送 |

运行参数和 HTTP 兼容说明见 [普通通知说明](notifications.md)；CVE 使用说明见 [漏洞情报](cve-intel.md)；优化前后测量见 [性能报告](performance-baseline-20261121.md)。
