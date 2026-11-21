# Cloudflare 通知接入

接口：`POST /webhook/cloudflare`。

## 配置

1. 超级管理员通过 QQ 执行：

   ```text
   /配置 cloudflare add tano replace-with-a-long-random-secret 群一OpenID,群二OpenID
   ```

   名称使用 1-64 个英文字母、数字、下划线或连字符。密钥由你手动创建，要求
   16-256 个非空格可打印 ASCII 字符；使用足够长的随机值并自行保管原文。
   目标群可以有多个，用英文逗号分隔、自动去重；群内也可填 `当前群`。
   建议私聊填写密钥，避免群内原始命令被其他成员看到。
2. 在 Cloudflare Notifications 中新增 Generic webhook，URL 填写
   `https://你的域名/webhook/cloudflare`，Secret 填同一密钥原文。
3. 测试 webhook 并绑定所需告警策略。Bot 必须已加入目标 QQ 群并具备发消息权限。

可以重复添加不同名称、不同密钥，各自指定目标群。数据库只保存密钥的 SHA-256
摘要，查看命令不会返回原文，也不能将同一密钥重复绑定为多个名称。

```text
/配置 cloudflare list
/配置 cloudflare remove tano
```

删除后立即停止接受该密钥的新请求。发送进程会再次核对授权并取消尚未发出的页，已经开始的 QQ 调用可能完成。
修改目标群或轮换密钥时，删除对应名称后重新添加。

## 请求及消息

按照 [Cloudflare 官方 schema](https://developers.cloudflare.com/notifications/reference/webhook-payload-schema/)，
请求头必须包括 `cf-webhook-auth: 你的密钥`。不接受查询参数密钥或 Bearer 令牌。
JSON 示例：

```json
{
  "name": "Origin health check",
  "text": "The origin has become unhealthy.",
  "data": {
    "zone_name": "example.com",
    "new_status": "unhealthy"
  },
  "ts": 1793188800,
  "account_id": "example-account",
  "policy_id": "example-policy",
  "policy_name": "Origin health check",
  "alert_type": "health_check_status_notification",
  "alert_event": "ALERT_STATE_EVENT_START"
}
```

`text` 必须为非空字符串。`data` 若出现必须为 JSON 对象，其内部支持不同告警类型
的嵌套数据。`ts` 若出现必须为能转换为日期的整数 Unix 秒时间戳。
其他已知文本字段出现时必须为字符串；允许省略 Cloudflare 可选字段，以及新增
未知字段。标题优先取 `name`，其次取 `policy_name`，缺失时使用默认标题。

QQ 收到策略名、告警类型、告警状态、UTC+8 时间、正文及详情。开始事件显示
“告警中”，结束事件显示“已恢复”，未知事件保留事件名称。每个目标群收到 Kuma 样式的通知。长正文和详情按页完整投递，每页最多 1900 字符。

## HTTP 响应

| 状态 | 含义 |
| --- | --- |
| 200 | 已发送至全部目标群，响应 `{"status":"forwarded","messages":"2"}` 中的数量为成功投递数 |
| 202 | 已入队，返回 `{"status":"pending","receipt":"a5fb…"}` |
| 400 | 密钥有效，但 JSON 格式、字段类型或大小无效 |
| 401 | 未携带 `cf-webhook-auth`、密钥错误、已撤销或尚未配置任何密钥 |
| 409 | 显式幂等键的内容或目标发生变化 |
| 502 | QQ 未确认全部投递，响应含状态与回执，可查询各群结果 |
| 503 | QQ 应用未配置或队列无法接收整批任务 |

同时有账户、策略、时间戳、告警类型和事件类型时，使用这些字段和内容区分事件并按群去重。数据库中的授权即时生效。回执、保留期及人工处理见[普通通知投递说明](notifications.md)。

部署后验证：先用 Cloudflare 控制台发送测试，确认目标群收到消息；删除对应
密钥后再次测试应返回 401；重新添加密钥后应恢复。所有管理命令及帮助仅超级
管理员可用，普通 QQ 群管理员身份不足以管理 Bot。
