# Beta 安全与提醒完善 Implementation Plan

> **For Claude:** REQUIRED SUB-SKILL: Use superpowers:executing-plans to implement this plan task-by-task.

**Goal:** On `beta`, fix GO-2026-6859 (Go 1.26.11), harden account reminder delivery, align lifecycle boundaries, make lifecycle filter hide site cards, sync docs.

**Architecture:** Keep reminder dedupe keyed by `(account_id, expires_at, reminder_days, chat_id)`. Reserve a delivery row before Telegram send; delete on failure; add failure cooldown. Align `accountLifecycleState` with deliver using `!Before`. Frontend reuses `/api/account-reminders?status=` site IDs when filtering cards.

**Tech Stack:** Go 1.26.11, existing SQLite tables, vanilla JS sites page, existing JS syntax tests.

## File map

- `go.mod`, `Dockerfile`, `.github/workflows/release.yml`, docs → toolchain
- `cmd/meridian/account_reminders.go`, `site_accounts.go` → reserve/cooldown + lifecycle
- `cmd/meridian/*_test.go` → regressions
- `web/static/js/pages/sites.js`, `tests/*.test.js` → filter
- `CHANGELOG.md`, `docs/USAGE.md`, version docs → messaging

## Tasks

1. Bump Go 1.26.11 everywhere; verify govulncheck
2. TDD reminder reserve + cooldown
3. TDD lifecycle boundary alignment
4. Lifecycle filter site cards + JS test
5. Docs / CHANGELOG
6. Full targeted test run
