> **ARCHIVED (2026-12-08).** This repository is frozen and read-only. SteerMe continues as a thin runner in
> [`steerme-core`](../steerme-core/README.md); the rules worth keeping are in `steerme-core/RULES.md`.

# steerme

Implementation repository for the **SteerMe** — an autonomous software-engineering platform that takes a
task from intake to a reviewed, mergeable change while a human keeps authority over goals, risk, money and
irreversible actions.

**Status: E0.1–E0.5 built (2026-12-06) and hardened; E1.1 — the workspace — built (2026-12-07); E1.6 — report and accept — built (2026-12-08).** The platform refuses to start on a broken configuration, a mismatched
schema, a tampered event chain or a failed **policy self-test**; it takes a plain-language request through a
**mechanically deterministic intake** (`READY` / `READY-BY-TRIAGE` / `ASK` / `REFUSE(code)` with the 11 coded
refusals), writes the task and its events in one transaction, guards every state transition, exports one task's audit
packet re-verified on read, decides action **A1 (intake), A3 (claim) and every `policy check`** through **one
fail-closed decision point** whose ceilings are the autonomy matrix as data, records **one approval row per gate —
bound to the evidence and the policy version, with no expiry** — and has run the **crash drill**: kill -9 mid-step,
restart, reconcile, resume at a step boundary, and a stale fence that commits nothing. **E1.1** adds the workspace: a
mirror clone per repository (`config/projects.yaml`), a **pinned worktree per task** at its base commit, **V0**
provenance (base present, tree clean, declared toolchain resolvable) refusing `RQ-07`/`RQ-10`, the **split
`source.diff`/`test.diff`** as content-addressed artifacts, the platform's **commit** with a machine identity and
`Task-Id`/`Run-Id`/`Risk-Tier` trailers, and a `release` that touches only `wt/<task>`. **E1.2** adds the adapter: the I-1 contract and its `fake` conformance harness, the Claude Code adapter (probe from the installed binary + EXP-001's provisional cells, `--settings`, `stream-json`), and **one attempt under its budget** — the wall clock, `max_turns` and the cumulative-token stop enforced by the platform, a console break then a **process-tree kill**, an `AttemptRecord` artifact, and one `lane.turn` ledger row per model response. **The first real change has run** against Arrow (2026-12-07, `docs/e1-first-live-change.md`): three attempts, the source and test change verified by hand (20 passed; the three new tests fail at the base commit), ~$0.40 list-cost, metered $0.00. **E1.5** adds the verification ladder (V0/V1/V4/V5/V6/D-064/V8, worst-of, `not_run` with a reason; `T-000025` composes PASS). **E1.6** adds the report stage: a **blind REV1 review** with AM-003 §5's provenance rule (a live pass on `T-000025`: $0.0905 list-cost, three advisory findings, verdict approve), the **owner-view packet** that fits one screen with the **acceptance script generated from the AC bindings**, the resumable `T-09 → T-10 → (REV1) → packet → T-21` walk, accept/reject/request-change with the worktree rollback, and AM-002's `view`/`review_ref` with the block-override refusal. **E1 continues (E1.3, E1.4 and the real changes remain); E2 and later are locked.**

- Planning workspace (local, not this repo): `C:\Python Projects\AI Coding\SteerMe`
- Reference architecture and decisions live there (`DECISIONS.md`, `design/`, `docs/`, `research/notes/`).
- What is in this repository, and why: `docs/e0.1-startup.md` (startup), `docs/e0.2-intake-and-record.md` (intake,
  the transition guard, the audit export), `docs/e0.4-policy-approval-and-drill.md` (the policy point, the acceptance
  record, the drill, and every implementation reading), `docs/e1.1-workspace.md` (the mirror, the pinned worktree, V0,
  the split diff, the platform commit and release — with the recorded demo), `docs/e1.2-adapter.md` (the harness contract, one attempt's stops and record, the
  ledger row, the Claude Code adapter), `docs/e1-closing-row.md` (T-29: an accepted change closes completed, no
  delivery), `docs/e1-first-live-change.md` (the first real model run: four defects, the red-before-fix evidence,
  the spend), `docs/e1.6-report-and-accept.md` (the review record, the packet, the generated acceptance script, the
  three decisions, the carries, and the gate's live run).

## Run it

Python 3.14 + `uv`; PostgreSQL 16 in the dedicated container `steerme-postgres` (loopback only).

```bash
docker compose -f infra/postgres/docker-compose.yml up -d   # one dedicated store, volume steerme-pgdata
uv sync                                                    # the venv and the `steerme` entry point
uv run steerme migrate                                   # apply the schema (once; idempotent)
uv run steerme start --boot-only                         # the start contract: versions, policy self-test, chain
uv run steerme start                                     # run the platform; Ctrl+C or the next command stops it
uv run steerme stop
uv run steerme intake file --file tests/fixtures/intake-requests.json   # the fixture table: 4 states, 11 codes
uv run steerme task list                                # query
uv run steerme task park T-000001 --reason approval --note "waiting for the change gate"
uv run steerme task cancel T-000001 --note "owner cancelled"
uv run steerme task accept T-000001 --approval P-000001-01 --reason "accepted"   # T-29 (D-076): closes completed, no delivery
uv run steerme audit export T-000001                    # one task's packet, re-verified on read
uv run steerme policy check --action A6b --effect-tier RSK3   # one fail-closed decision (deny -> exit 3)
uv run steerme policy selftest                          # the five startup checks
uv run steerme approval request T-000001 --gate change  # one row, bound to evidence + policy_version
uv run steerme approval check P-000001-01               # valid? (age is never a factor)
uv run steerme drill run                                # kill -9 mid-step, restart, reconcile, fence
uv run steerme workspace prepare T-000001               # mirror + pinned worktree at the task's base commit
uv run steerme workspace verify T-000001                # V0: base present, tree clean, declared toolchain resolvable
uv run steerme workspace diff T-000001 --verify         # split source.diff / test.diff, re-read and re-hash
uv run steerme workspace commit T-000001 --message "…"  # the platform's commit: machine identity + three trailers
uv run steerme workspace release T-000001               # after the task closes: delete wt/<task> and its branch
uv run steerme attempt probe                              # the capability profile (version + hash now, cells from EXP-001)
uv run steerme attempt run T-000001 --driver fake --wall-s 30 --max-tokens 50000   # one attempt, no model
uv run steerme task repair-state T-000001                # E1.4: the derived numbers (attempts, substantive repairs, cycles)
uv run steerme task repair T-000001 --note "V4 failed"   # T-11/T-22: repair, spend a funded cycle, or park ESC-02
uv run steerme task request-change T-000001 --approval P-000001-01 --reason "…"   # T-13; after ESC-02 it funds one cycle
uv run steerme packet refresh T-000001 --reason "page defect"   # AM-004 §5: re-render, withdraw, re-open — same evidence
uv run steerme plan check T-000001 --file plan.json      # E1.3: validate the typed plan against the ACs (records nothing)
uv run steerme plan record T-000001 --file plan.json     # record it; an RSK3+ plan holds the `plan` checkpoint
uv run steerme plan resume T-000001                      # T-08: continue once the plan checkpoint approved
uv run pytest                                              # 435 tests, behaviour against the real store
```

A good start prints the versions it loaded:

```text
platform     steerme 0.2.0 (python 3.14.5)
postgres     16.16 (steerme_app@steerme, port 5433)
config       policy_version 6fea21572ff0072b (files_hash 6fea21572ff0072b..., autonomy.yaml 799604453910f4e9, policy.yaml c1cfc816ea5e6736, projects.yaml e4adf717a481f50b)
policy       selftest ok (5 checks; deny is the only fail-closed answer)
schema       version 7 (7 of 7 migration(s) applied)
chain        tip seq 203, 100 link(s) verified before start
reconcile    11 open task(s)
status       boot check passed (no run lock taken; the platform is not running)
```

A bad one refuses with a named failure and exit code 3, for example:

```text
REFUSED [CONFIG_KEY_UNKNOWN]: policy.yaml: unknown key 'max_concurent_tasks'
  detail: allowed keys: max_concurrent_tasks, schema_version
REFUSED [policy_denied]: policy denied A6b@RSK3=L0 (ceiling L0, launch L0)
  detail: business code RQ-05: L0: the agent may advise only; the human performs this action, ...
```

## The store

- One container, `steerme-postgres` (image `postgres:16-alpine`), bound to `127.0.0.1:5433`, volume
  `steerme-pgdata`, independent of RouteMe's lifecycle (D-041).
- Two roles: `steerme` (schema owner, migrations only) and `steerme_app` (the platform), which **cannot**
  `UPDATE`, `DELETE` or `TRUNCATE` the event log — a trigger refuses it as well.
- **No credential exists in this repository.** The listener is loopback-only and the local posture is `trust`
  (`infra/postgres/docker-compose.yml`). E7 revisits this; changing it is a decision, not a config edit.
- The platform never writes inside the repository: runtime files live under `%USERPROFILE%\aut\`
  (`STEERME_HOME`), content-addressed artifacts under `aut\artifacts`, mirrors under `aut\repos` and pinned
  worktrees under `aut\wt\<task>`.

## Layout

```text
src/steerme/      cli, config loader, migration runner, event log, startup contract, artifacts,
                    taxonomy, AC grammar, intake decision, task service, transition guard, audit export,
                    policy decision point, approval record, drill worker, secret scan, workspace manager
                    (mirror, pinned worktree, V0, split diff, platform commit, release), the harness contract
                    and the fake conformance adapter, the attempt runner (stops, tree kill, record, ledger),
                    the Claude Code adapter
migrations/         numbered forward-only SQL (0001 the seven tables + log + permissions, immutable;
                    0002 the task id sequence and lookup index; 0003 the chain's position from the chain;
                    0004 run.harness gains the honest value 'none'; 0005 a decided approval is immutable;
                    0006 approval DELETE/TRUNCATE + invalidation finality, multi-segment event types, review store;
                    0007 run.harness gains the conformance adapter's value 'fake')
config/             git-tracked configuration; `policy_version` is its hash. autonomy.yaml holds the
                    autonomy matrix §5 ceilings, the §5.2 launch setting and the approval tiers as data;
                    projects.yaml holds one repository record per repo_id (mirror, remote, visibility,
                    delivery target, test-path globs, known-failing list)
infra/postgres/     the dedicated store's compose file and one-time bootstrap
tests/              behaviour tests (real database) + the intake fixture table
tests/fixtures/     intake-requests.json — the demo table: four readiness states, every refusal code
docs/               implementation pointers (canonical design stays in the planning workspace)
```

## Ground rules for this repository

- No secrets, credentials, customer data or private repository contents. Ever.
- No production merge/deploy automation until the human gates are approved.
- Small changes, trunk-based flow, pull requests, required checks.
- **Visibility:** this repository is **public** (owner decision, 2026-11-29), so GitHub Free branch protection and
  rulesets are available at zero cost. Do not commit secrets, customer data, private repository contents or
  credentials: assume every commit is world-readable.
- **Protection:** `main` is protected by the `protect-main` ruleset (pull request required, force-push and deletion
  blocked, no bypass). Required status checks are added when the first CI workflow exists — a required check that
  no workflow produces would block every merge.
