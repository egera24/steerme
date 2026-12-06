# autonomus-system

Implementation repository for the **Autonomus System** — an autonomous software-engineering platform that takes a
task from intake to a reviewed, mergeable change while a human keeps authority over goals, risk, money and
irreversible actions.

**Status: E0.1–E0.3 built (2026-12-06).** The platform refuses to start on a broken configuration, a mismatched
schema or a tampered event chain; it takes a plain-language request through a **mechanically deterministic intake**
(`READY` / `READY-BY-TRIAGE` / `ASK` / `REFUSE(code)` with the 11 coded refusals), writes the task and its events in
one transaction, guards every state transition, and exports one task's audit packet, re-verified on read. It does
**not** yet have `decide()` and the approval record (E0.4) or the crash drill (E0.5). E1 and later are locked.

- Planning workspace (local, not this repo): `C:\Python Projects\AI Coding\Autonomus System`
- Reference architecture and decisions live there (`DECISIONS.md`, `design/`, `docs/`, `research/notes/`).
- What is in this repository, and why: `docs/e0.1-startup.md` (startup), `docs/e0.2-intake-and-record.md` (intake,
  the transition guard, the audit export).

## Run it

Python 3.14 + `uv`; PostgreSQL 16 in the dedicated container `autonomus-postgres` (loopback only).

```bash
docker compose -f infra/postgres/docker-compose.yml up -d   # one dedicated store, volume autonomus-pgdata
uv sync                                                    # the venv and the `autonomus` entry point
uv run autonomus migrate                                   # apply the schema (once; idempotent)
uv run autonomus start --boot-only                         # run the start contract, print the versions, exit
uv run autonomus start                                     # run the platform; Ctrl+C or the next command stops it
uv run autonomus stop
uv run autonomus intake file --file tests/fixtures/intake-requests.json   # the fixture table: 4 states, 11 codes
uv run autonomus task list                                # query
uv run autonomus task park T-000001 --reason approval --note "waiting for the change gate"
uv run autonomus task cancel T-000001 --note "owner cancelled"
uv run autonomus audit export T-000001                    # one task's packet, re-verified on read
uv run pytest                                              # 168 tests, behaviour against the real store
```

A good start prints the versions it loaded:

```text
platform     autonomus 0.2.0 (python 3.14.5)
postgres     16.16 (autonomus_app@autonomus, port 5433)
config       policy_version 112d021156d6ae04 (files_hash 112d021156d6ae04..., policy.yaml c1cfc816ea5e6736)
schema       version 3 (3 of 3 migration(s) applied)
chain        tip seq 2, 1 link(s) verified before start
reconcile    0 open task(s)
status       started (pid 12345); Ctrl+C or 'autonomus stop' stops it
```

A bad one refuses with a named failure and exit code 3, for example:

```text
REFUSED [CONFIG_KEY_UNKNOWN]: policy.yaml: unknown key 'max_concurent_tasks'
  detail: allowed keys: max_concurrent_tasks, schema_version
```

## The store

- One container, `autonomus-postgres` (image `postgres:16-alpine`), bound to `127.0.0.1:5433`, volume
  `autonomus-pgdata`, independent of RouteMe's lifecycle (D-041).
- Two roles: `autonomus` (schema owner, migrations only) and `autonomus_app` (the platform), which **cannot**
  `UPDATE`, `DELETE` or `TRUNCATE` the event log — a trigger refuses it as well.
- **No credential exists in this repository.** The listener is loopback-only and the local posture is `trust`
  (`infra/postgres/docker-compose.yml`). E7 revisits this; changing it is a decision, not a config edit.
- The platform never writes inside the repository: runtime files live under `%USERPROFILE%\aut\`
  (`AUTONOMUS_HOME`), content-addressed artifacts under `aut\artifacts`.

## Layout

```text
src/autonomus/      cli, config loader, migration runner, event log, startup contract, artifacts,
                    taxonomy, AC grammar, intake decision, task service, transition guard, audit export
migrations/         numbered forward-only SQL (0001 the seven tables + log + permissions, immutable;
                    0002 the task id sequence and lookup index; 0003 the chain's position from the chain)
config/             git-tracked configuration; `policy_version` is its hash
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
