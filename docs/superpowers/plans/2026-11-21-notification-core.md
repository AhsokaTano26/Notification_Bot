# Ordinary Notification Core Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give ordinary notifications a shared Kuma-styled renderer and durable bounded delivery state machine, with CVE fully independent.

**Architecture:** Source plugins normalize their existing input and submit to notification_core. A dedicated SQLite store persists frozen render parts and conditional state transitions; one elected dispatcher performs bounded QQ sends and publishes receipts. Runtime settings remain the authority for routing and revocation.

**Tech Stack:** Python 3.12+, NoneBot 2 QQ adapter, sqlite3, asyncio, filelock, pytest.

**Spec:** `docs/superpowers/specs/2026-11-21-notification-core-design.md`

## Global Constraints

- CVE is entirely excluded from notification_core and its renderer.
- Preserve authentication, existing webhook URLs and accepted input semantics; document the added 202 receipt.
- Every final Markdown/plain part is at most 1900 characters; preserve accepted content across bounded parts.
- No production changes, live messages, deployment, push or merge.
- Preserve existing OSV changes and .DS_Store files.
- All new public functions have type annotations and pass repository Ruff/Pyright settings.

## Review Focus

- Ambiguous timeout after QQ acceptance must not trigger duplicate format fallback or automatic retry (Task 2).
- Explicit idempotency-key reuse with different data must reject a conflict (Task 2).
- Revoked routes/keys must cancel unsent durable tasks (Task 3).
- Restart and stale owners must never send or complete the same job twice (Task 2).
- Long Unicode fields/URLs and fences must preserve content while obeying final part length (Task 1).

## Task 1: Models and Kuma renderer

**Files:** create `src/plugins/notification_core/{__init__,models,render,config}.py`; tests `tests/test_notification_render.py`.

**Interfaces:** produce an immutable serializable Notification (source/title/status/icon/fields/body/links/priority), RenderedPart(markdown/plain) and `render(notification) -> list[RenderedPart]`. Public source integration must not require CVE types. Builder chooses exact names consistently across this plan.

- [ ] Write tests for current Kuma layout, status mappings, optional links, plain parity, escaping, long fields/URLs, Unicode and bounded complete pages.
- [ ] Run tests and observe expected failures, then create the plugin with `nb plugin create notification_core -o src/plugins` and implement the minimal renderer/config/model.
- [ ] Verify renderer tests and lint/type checks for the new module.

## Task 2: Durable store and dispatcher

**Files:** create `src/plugins/notification_core/{store,service,transport}.py`; tests `tests/test_notification_store.py`, `tests/test_notification_service.py`.

**Interfaces:** consume Task 1 types; produce `submit(...)` returning a durable receipt, `receipt(id)` and `stats()`, a lifecycle-managed dispatcher, and explicit admin retry/cancel operations. Store uses a dedicated database, conditional claims/leases and persisted per-target/per-part outcomes.

- [ ] Write failing tests for atomic admission/limits, partial confirmation, stable dedupe and conflicts, conditional transitions, restart preparation/sending, stale owners, order, unknown isolation, expiry, retention, bot reconnect and graceful shutdown.
- [ ] Implement SQLite transactions, indexed pending queries, scheduler ownership, bounded active sends and wakeups. Classify confirmed/known-retryable/permanent/unknown transport outcomes; fallback only for definite format rejection.
- [ ] Run store/service tests and task-level static checks; retain real SQLite and mock only QQ transport.

## Task 3: Migrate ordinary sources and status controls

**Files:** modify ordinary webhook plugins, their tests, `tests/conftest.py`, runtime routing access helpers if needed; create notification admin command module and `docs/notifications.md`; update README and webhook docs.

**Interfaces:** adapters use Task 2 submission/receipts; preserve endpoint paths and authentication-first Cloudflare behavior. Support live route/key eligibility without storing raw credentials. 200 preserves source success shape, 202 includes receipt, rejected admission has no partially accepted fanout.

- [ ] Write failing integration tests proving real source -> render -> durable store -> fake QQ transport flow, source-specific fields, live routing, key revocation, no direct duplicate sending, 202 pending receipt and admin-only inspection.
- [ ] Port Kuma, Alertmanager, Cloudflare and generic webhook one by one; retain ordinary business statuses. Keep health Push, commands, recalls and CVE out of notification queue.
- [ ] Update affected legacy assertions for the requested new visual format, preserving their original validation/routing/security coverage.
- [ ] Run all ordinary tests, then full pytest and static checks. Document request examples, response changes, settings, recovery and retention.

## Task 4: Integrate and verify

- [ ] Run full `.venv/bin/pytest -q`, Ruff check/format, Pyright and git diff --check.
- [ ] Verify import/lifecycle independence with CVE disabled and with ordinary core disabled/unavailable.
- [ ] Run controlled bursts and multi-destination failures with offline transport; report bounded active concurrency, persisted backlog and memory observations.
- [ ] Obtain independent read-only review, fix actionable issues with regression tests, and leave the completed local work reviewable without deploying.

## Execution rulings

User has approved execution of the presented design; routine execution-method choice is delegated. Work happens in the managed detached worktree; do not create commits/branches/push in this externally managed detached checkout. Keep a task ledger under `/tmp/notification-core-progress.md`. The independent CVE plan is executed concurrently by the primary agent, on disjoint CVE files.
