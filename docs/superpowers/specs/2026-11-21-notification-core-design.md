# Notification core and independent CVE optimization

User approved implementation on 2026-11-21 after reviewing the in-chat design.

## Binding scope

Ordinary notifications (Uptime Kuma, Alertmanager, Cloudflare, generic webhook) use one persistent SQLite delivery core and the existing Uptime Kuma visual template. CVE is entirely excluded from that core and renderer: its existing visual output, subscription semantics, database, independent dispatch queue and plugin lifecycle remain independent. CVE performance improvements are implemented separately. Machine Kuma Push heartbeats, administrative replies and message-recall actions remain their current protocols.

No live messages, production modifications, deployment, push or merge are included. Preserve local OSV fixes and pre-existing .DS_Store files. Do not copy production credentials. Python floor is 3.12; project Ruff and Pyright rules remain enforced.

## Ordinary notification design

Source adapters retain authentication, current URLs, supported input payloads and routing. They normalize title, icon, business status, ordered label/value fields, text and optional HTTP(S) links. They submit to a shared core rather than calling QQ directly. No ordinary module imports the CVE plugin, and CVE never imports notification_core.

The shared renderer uses the current Kuma layout: bold `icon title · status`, optional action links, blank line then a fenced text block containing fields, blank line, body. Render plain fallback from the same data. Limit each final Markdown and plain part to 1900 characters including escaping, links, fences and page labels. Sanitize all Markdown structural characters. Split long content into complete pages, preserving accepted content; do not silently truncate information. Bound input sizes and number of pages. Freeze rendered parts at admission so retries do not change them. Business statuses (down, recovered, maintenance) remain source-owned, separate from delivery states.

Use a separate database under data/notifications; never reuse the 6.46 GiB CVE database. Store normalized required content, bot/group targets and routing references, not auth headers or secrets. Atomic admission creates an envelope and all destination/part jobs or nothing. Route and key revocation are rechecked before unsent work. Bound outstanding job count and bytes; completed task data has bounded retention.

State model: pending -> preparing -> sending -> sent. Proven retryable rejections return to pending with next_due and maximum attempts. Permanent rejection is failed. Cancellation/expiry applies to unsent tasks. Ambiguous request outcomes become unknown and are never blindly retried or downgraded. A definite Markdown rejection can switch to persisted plain format. Claim and state updates must be transactional and fenced by an ownership token/lease. Restart requeues preparing work after ownership has ended; sending work becomes unknown. Only one elected dispatcher sends across local workers.

Each target/part has its own outcome. Confirmed destinations/parts must never replay. Unknown freezes remaining parts of its logical notification but must release the destination for future independent events. Preserve per-notification part order; source-aware ordering and fair bounded scheduling prevent a source from monopolizing sends. No task per queued notification; SQLite holds backlog and dispatch uses small bounded batches, wakeups and due timers.

Deduplication uses source occurrence identity + target, and explicit Idempotency-Key when supplied. Cloudflare account/policy/event timestamp and event kind may provide a stable occurrence identity. Identical Alertmanager reminders are not permanently deduplicated by incident fingerprint/start time. Missing stable identity means independent events; no claim of exactly-once delivery after ambiguous transport results. Persist a payload fingerprint so reuse of an explicit idempotency key with different normalized content/targets is rejected rather than silently dropping a different notification.

HTTP: preserve existing authentication/validation errors. Return 200 with existing success body shape when all logical destinations have QQ confirmation. If durable accepted work is still pending after a bounded synchronous wait, return 202 with receipt ID; bot disconnection can therefore persist valid accepted tasks. Invalid/unconfigured destination returns 503 and admission failure never reports acceptance. Define receipt statuses, terminal failures and per-target counts. Never report pending or unknown work as confirmed delivery. Clearly document added 202 behavior.

Provide administrator-only queue statistics and task inspection; unknown retry requires an explicit administrative action. Avoid public unprotected receipt bodies. Support bounded configurable concurrency, limits, timeouts, expiry and retention. Suggested initial defaults: two active sends, a 2-second synchronous wait, 15-second send timeout, six attempts, 24-hour task TTL, 10,000 outstanding parts, 64 MiB outstanding content, seven-day completed body retention. Choose consistent bounded limits and test them; exact internals and file layout are builder decisions.

## Independent CVE performance design

Retain its existing template, queue state model, risk scoring, report citations, AI quotas, cursor atomicity, source history and SQL data semantics. Preserve already implemented OSV malformed-ID recovery and diagnostics.

1. Avoid parsing/normalizing the already committed prefix when resuming streaming OSV/CVE/EPSS archives. Still verify archive transport/decompression and keep offsets counting source records, including explicitly rejected OSV members.
2. Replace repeated full-table bulletin counts with an exact transactional metadata count, initialized once for old databases and maintained on actual bulletin insertion/deletion. Rollbacks and multi-source associations remain correct.
3. Listing queries use their stored id/title/score projection rather than reloading and aggregating all evidence for the 10 displayed rows. Detailed lookup keeps full aggregation and existing public output.
4. Remove unnecessary deep copies in aggregate fingerprint serialization, retaining byte-identical fingerprints and normalized values. Optimize repeated string normalization only with equality tests and measured benefit.
5. Add indexed substring search using SQLite FTS5 trigram with the original literal substring predicate as a residual filter, preserving current order and wildcard-literal behavior. Short/unsupported queries fall back safely. Existing databases backfill incrementally, querying the old path until index completeness is durable. Concurrent ingestion/updates/deletions must keep index membership correct. Keep an index feature fallback for SQLite builds lacking FTS5/trigram.
6. Add a selective index for recent urgent non-withdrawn bootstrap candidates. Large one-time index work runs in background; normal ordinary notifications never wait for it.
7. Connection/SDK process changes are not automatic speculative changes: measured configuration connection overhead is only about 0.1 ms; AI subprocess isolation adds approximately 2.6 s cold start. Bound concurrency/cleanup first and only adopt further changes with evidence and preserved functionality.

## Acceptance

Offline tests cover authentication/routing, template snapshots and hostile/long data, page accounting, multi-target partial success, duplicate identity and conflicts, restart during preparation/sending, lease fencing, 429 retry, permanent vs ambiguous errors, safe format fallback, bot reconnect, revocation, expiry, overload atomicity, retention, administrator permissions, graceful shutdown and CVE independence. CVE tests cover exact counter rollback/migration/deletion, resume skipping committed normalization, fingerprint equality, thin lists, FTS backfill and concurrent mutations, literal/Unicode/short searches, output equality and existing queue semantics.

Run full pytest, Ruff check, Ruff format check, Pyright and git diff --check. Re-run reproducible synthetic performance comparisons and report what was actually measured. Do not claim production memory savings without deployment measurements.
