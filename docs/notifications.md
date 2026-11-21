# 普通通知的投递与回执

Uptime Kuma、Alertmanager、Cloudflare 和通用 JSON webhook 共用持久队列。QQ 群消息沿用 Kuma 的样式。标题显示图标、名称和业务状态，可用的短 HTTP(S) 链接显示在标题下方；字段和正文位于代码块中。长标题或链接移入正文，已接收的内容可分页，每页 Markdown 和纯文本都不超过 1900 个字符。CVE 情报、机器心跳、QQ 命令回复和撤回操作由原插件独立处理。

## 请求与响应

原有 URL、鉴权和 JSON 格式继续使用。以下请求以通用 webhook 为例。

```http
POST /webhook/general HTTP/1.1
Content-Type: application/json
Idempotency-Key: deploy-42-finished

{"title":"构建","level":"success","message":"发布完成"}
```

| HTTP | 响应含义 |
| --- | --- |
| 200 | QQ 已确认全部目标的全部分页。Kuma 和通用接口返回 `{"status":"forwarded"}`。Alertmanager 和 Cloudflare 另有字符串字段 `messages`，按逻辑通知数 × 目标群数计算。 |
| 202 | 已持久化，等待窗口内仍有工作未完成。例如 `{"status":"pending","receipt":"a5fb…"}`。保留回执即可，无需因断线重新提交。 |
| 400 / 401 | 请求超过限制、数据无效，或 Cloudflare 凭据无效。Cloudflare 优先验证凭据。 |
| 409 | 在同一路由重用显式幂等键时，规范化内容、目标机器人或目标群集合已变化。 |
| 502 | 至少一项未获 QQ 确认且当前没有自动投递中的分页。响应含 `detail`、`status` 和 `receipt`，管理员可查看每个群的结果。 |
| 503 | 目标群或 QQ 应用未配置、队列不可用，或入队容量不足。一次请求的所有目标和分页在同一事务中接收。 |

已配置 QQ 应用并有有效目标群时，断线期间仍可接受请求。支持可选的 `Idempotency-Key`，上限 256 字符。键按来源和路由隔离；Cloudflare 每次重新创建密钥都会生成新的路由标识。请求成功并完成清理后，重放窗口随相应记录结束。

Cloudflare 同时提供账户、策略、秒级时间戳、告警类型和事件类型时，队列结合通知内容区分同一秒的事件，按机器人、目标群识别重复投递。其他缺少稳定标识的请求独立处理，例如相同 Alertmanager 告警的周期提醒。网络超时后的 QQ 接收状态可能无法判定。

## 管理员操作

只有数据库中的超级管理员可以在群或私聊执行以下命令。HTTP 接口只返回本次提交的回执标识。

| QQ 命令 | 用途 |
| --- | --- |
| `/通知队列 stats` | 查看各状态分页数、未完成正文占用字节及最老任务年龄（秒）。 |
| `/通知队列 show 回执` | 查看聚合结果及每个群的分页状态计数。 |
| `/通知队列 parts 回执 页码` | 从 1 开始翻页，每次最多列出 10 条任务，显示源、机器人、群、分页序号、格式和尝试次数。 |
| `/通知队列 retry 回执` | 人工重试该回执尚在有效期内的 `unknown` 分页。先在目标群核实，QQ 若已接收，重试会再发一次。 |
| `/通知队列 cancel 回执` | 取消尚未开始 QQ 调用的分页。正在投递的请求可能完成。 |

`waiting` 表示该群在等待同一条通知的前一页。`pending`、`preparing` 和 `sending` 分别表示待处理、已领取和已开始 QQ 调用。`sent` 表示 QQ 已确认；`failed` 表示明确拒绝或已达到重试上限；`cancelled`、`expired` 分别表示取消、过期。`unknown` 表示可能已经送达，该条通知在该群的后续页暂停，同群其他独立通知仍可推进。检查命令不显示正文和凭据。

## 运行与恢复

队列默认位于挂载的数据目录 `data/notifications/queue.sqlite3`。本机多个进程通过同目录下的文件锁选举发送进程，共用同一 SQLite 文件与锁文件。队列轮流领取各来源工作，并限制同时发送数。QQ 明确限流时，队列保存指数退避时间，并遵守有效的 `Retry-After` 秒数或 HTTP 日期。如果等待期超过任务有效期，任务会过期。QQ 明确拒绝 Markdown 格式或返回 Markdown 权限码 `40034090` 时，队列才会改发已保存的纯文本。[腾讯 SDK 的 Markdown 权限说明](https://github.com/tencent-connect/qqbot-nodejs/blob/main/USAGE.md#L182-L183)

超时、网络异常、审核结果不明及含义不明的服务端错误进入 `unknown`。关闭时等待在途调用完成，异常退出后回收过期租约：发送前的任务重新排队，已经开始调用的任务进入 `unknown`。

发送前再次核对数据库中的目标和密钥授权。撤销后，尚未发出的目标会在检查时取消；已经开始的 QQ 调用仍可能完成。分页内容在接收时冻结。同一份回执中其他目标的成功记录会保留。

这些环境变量在启动时读取，时长以秒计。

| 变量 | 默认值 | 含义 |
| --- | ---: | --- |
| `NOTIFICATION_DB` | `data/notifications/queue.sqlite3` | 普通通知专用数据库路径 |
| `NOTIFICATION_CONCURRENCY` | 2 | 同时 QQ 调用数，范围 1–16 |
| `NOTIFICATION_WAIT` | 2 | HTTP 同步等待秒数，范围 0–10 |
| `NOTIFICATION_TIMEOUT` | 15 | 单次 QQ 调用超时秒数，范围 0.05–120 |
| `NOTIFICATION_ATTEMPTS` | 6 | 每页自动尝试次数，范围 1–12 |
| `NOTIFICATION_TTL` | 86400 | 任务有效期，范围 1–604800 秒 |
| `NOTIFICATION_MAX_JOBS` | 10000 | 未完成分页数上限，范围 1–100000 |
| `NOTIFICATION_MAX_BYTES` | 67108864 | 未完成分页的 Markdown 与纯文本 UTF-8 字节总上限，最大 512 MiB |
| `NOTIFICATION_MAX_RECEIPTS` | 100000 | 全库保留回执数上限（含幂等别名），范围 1–1000000 |
| `NOTIFICATION_MAX_MEMBERSHIPS` | 250000 | 全库回执关联目标的行数上限，范围 1–2000000 |
| `NOTIFICATION_RETENTION` | 604800 | 终态记录保留秒数，范围 1–2592000；有效期结束后清理未解决的未知任务 |

单个原始请求最多 1 MiB，每次至多 64 条逻辑通知和 128 个群。每条通知最多 64 页，单次请求发往一个目标的两种格式总计最多 1 MiB。通用 webhook 还保留原有跨字段 1900 字符输入约束。到期的回执和分页按批次清理，SQLite 可以复用释放的文件页。

回执及目标关联在保留期清理时释放配额，包含已完成的回执。容量已满时仍可重放相同幂等键并读取已有结果。Cloudflare 更换授权后，目标群已经确认的页与结果未知的页仍受去重保护，新授权可投递尚未发送的后续页；旧回执保留其撤销结果。
