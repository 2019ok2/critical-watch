# Critical Watch v2 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans.

**Goal:** Add official Oracle MySQL evidence and a durable review workflow to the existing collector.
**Architecture:** Retain per-source adapters and immutable run output. Store human review state separately, replay unprocessed run evidence idempotently, and derive the queue from retained source records. Isolate Oracle and Windows changes from core changes.
**Tech Stack:** PowerShell 5.1-compatible scripts, JSON state, UTF-8 BOM CSV, no third-party modules.
**Spec:** APPROVED-SCOPE.md

## Global Constraints

- Threshold: any published CVSS >= 9.0 OR an explicit Critical severity.
- No inferred RDS impact, host scans, notifications, or external task registration.
- All scripts remain compatible with Windows PowerShell 5.1 syntax.
- Failures must not masquerade as successful zero matches or advance that source checkpoint.
- Human review status and notes must survive collection and retries.

## Review Focus

1. Mixed product CSAF score attribution: a high Java score must not make MySQL Critical (Task 1 fixture).
2. Collector crash or repeated history replay must not reopen completed work (Task 2 idempotency fixture).
3. Existing v1 runs must import without resetting checkpoints (Task 2 migration fixture).
4. Conflicting source ratings and advisory-level Critical must preserve source/scope (Task 2 merged-evidence fixture).
5. A scheduled task with an interactive-only account must not be reported as unattended-ready (Task 3 pure-task assessment fixture).

## Task 1: Oracle MySQL adapter

Files: src/Oracle.ps1, tests/Test-Oracle.ps1.
Interface: Get-OracleMySqlCandidates -Since [DateTimeOffset] -Until [DateTimeOffset] -FetchText [scriptblock] -FetchJson [scriptblock]. Returns {Source='OracleMySQL';Mode='Delta';Items;Warnings}. Same candidate schema as src/Nvd.ps1, with ContentFingerprintData for score-product mappings and remediations.

- [x] Write failing fixtures for mixed products, 9.0 boundary, explicit Critical below 9, no title-based Critical, updated older CVE, malformed feed/document and duplicate references.
- [x] Run tests; verify expected failures.
- [x] Implement official Oracle CSAF RSS discovery and MySQL-scoped JSON parsing; bound URLs to Oracle HTTPS. Keep a stable document/CVE record ID to avoid overwriting distinct scores.
- [x] Run tests and retrieve real source data where reachable; report limitations precisely.

## Task 2: Durable review and change classification

Files: src/Review.ps1, src/Core.ps1, src/Nvd.ps1, Set-CriticalReview.ps1, tests/Test-Review.ps1, tests/Test-Core.ps1, Collect-Critical.ps1.
Interfaces: Get-CWChangeAssessment -Previous -Current -> {Kind;Reasons;NeedsReview}. New event fields: ChangeKind, ChangeReasons, NeedsReview. Read-CWReviewState -Directory; Import-CWReviewRuns -Directory -State; Write-CWReviewViews -Directory -State; Set-CWReview -Directory -Id -Status -Note -ExpectedRevision.

- [x] Write failing integration fixtures: merge same CVE across sources, preserve notes/status on no-op and timestamp-only updates, substantive update retains completed status but sets NeedsReview, unknown changes remain pending, no-CVE advisory, v1 migration, replay idempotency, queue retention through absence/failure, stale review revision rejection.
- [x] Run tests and observe expected missing-feature failure.
- [x] Add source record snapshots in v2 checkpoint state and migrate schema v1 without discarding original runs.
- [x] Store review-state.json atomically under the existing collector lock; import immutable run payloads once; preserve all evidence and human decisions.
- [x] Include NVD configurations/version bounds, references and score vectors as change context; unknown context changes reopen review.
- [x] Add review-queue.csv/json for pending work and review-all.csv/json for all decisions; safe CSV cells.
- [x] Run core/review tests; retain previous collector guarantees.

## Task 3: Windows operational readiness

Files: Test-CriticalEnvironment.ps1, src/Environment.ps1, tests/Test-Environment.ps1, Register-CriticalTask.ps1.
Interfaces: existing default registration retained; opt-in unattended mode may accept PSCredential on the user's Windows. Preflight emits a JSON report, checks output writability/source reachability and task trigger/account/runtime, and exits nonzero if operational prerequisites are not met.

- [x] Add failing fixtures for non-Windows, missing task, wrong interval, Interactive versus Password login, disabled task and incorrect script/output path.
- [x] Run tests and implement fact-based preflight and explicit scheduler options.
- [x] Never store plaintext credentials, bypass execution policy, overwrite tasks, or claim real Windows verification.
- [x] Verify pure logic and platform guards; document the remaining local check.

## Task 4: Integration and delivery

Files: README-JA.md, VALIDATION.md, SHA256SUMS.txt, examples.

- [x] Independently review implemented changes and resolve material findings.
- [x] Run the full offline suite in the available PowerShell runtime.
- [x] Run practical live/replayed official-data integration and inspect generated review output.
- [x] Validate UTF-8 BOM, ZIP contents/CRC and hashes, persist the ZIP, and deliver with short Windows commands and exact validation limits.

## Delivery status

All implementation and available-environment verification tasks are complete. Source connectivity limitations and native Windows validation remain explicitly recorded in VALIDATION.md; no Windows task was registered from this workspace.
