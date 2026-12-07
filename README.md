# steerme

Implementation repository for the **SteerMe** — an autonomous software-engineering platform that takes a
task from intake to a reviewed, mergeable change while a human keeps authority over goals, risk, money and
irreversible actions.

**Status: E0.1–E0.5 built (2026-12-06), reviewed and hardened.** The platform refuses to start on a broken configuration, a mismatched
schema, a tampered event chain or a failed **policy self-test**; it takes a plain-language request through a
**mechanically deterministic intake** (`READY` / `READY-BY-TRIAGE` / `ASK` / `REFUSE(code)` with the 11 coded
refusals), writes the task and its events in one transaction, guards every state transition, exports one task's audit
packet re-verified on read, decides action **A1 (intake), A3 (claim) and every `policy check`** through **one
fail-closed decision point** whose ceilings are the autonomy matrix as data, records **one approval row per gate —
bound to the evidence and the policy version, with no expiry** — and has run the **crash drill**: kill -9 mid-step,
restart, reconcile, resume at a step boundary, and a stale fence that commits nothing. **E1 is unlocked (D-071) and not
started; E2 and later are locked.**

- Planning workspace (local, not this repo): `C:\Python Projects\AI Coding\SteerMe`
- Reference architecture and decisions live there (`DECISIONS.md`, `design/`, `docs/`, `research/notes/`).
- What is in this repository, and why: `docs/e0.1-startup.md` (startup), `docs/e0.2-intake-and-record.md` (intake,
  the transition guard, the audit export), `docs/e0.4-policy-approval-and-drill.md` (the policy point, the acceptance
  record, the drill, and every implementation reading).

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
uv run steerme audit export T-000001                    # one task's packet, re-verified on read
uv run steerme policy check --action A6b --effect-tier RSK3   # one fail-closed decision (deny -> exit 3)
uv run steerme policy selftest                          # the five startup checks
uv run steerme approval request T-000001 --gate change  # one row, bound to evidence + policy_version
uv run steerme approval check P-000001-01               # valid? (age is never a factor)
uv run steerme drill run                                # kill -9 mid-step, restart, reconcile, fence
uv run pytest                                              # 278 tests, behaviour against the real store
```

A good start prints the versions it loaded:

```text
platform     steerme 0.2.0 (python 3.14.5)
postgres     16.16 (steerme_app@steerme, port 5433)
config       policy_version 1241f2f6d66c1d9a (files_hash 1241f2f6d66c1d9a..., autonomy.yaml 799604453910f4e9, policy.yaml c1cfc816ea5e6736)
policy       selftest ok (5 checks; deny is the only fail-closed answer)
schema       version 6 (6 of 6 migration(s) applied)
chain        tip seq 34, 32 link(s) verified before start
reconcile    2 open task(s)
status       started (pid 12345); Ctrl+C or 'steerme stop' stops it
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
  (`STEERME_HOME`), content-addressed artifacts under `aut\artifacts`.

## Layout

```text
src/steerme/      cli, config loader, migration runner, event log, startup contract, artifacts,
                    taxonomy, AC grammar, intake decision, task service, transition guard, audit export,
                    policy decision point, approval record, drill worker, secret scan
migrations/         numbered forward-only SQL (0001 the seven tables + log + permissions, immutable;
                    0002 the task id sequence and lookup index; 0003 the chain's position from the chain;
                    0004 run.harness gains the honest value 'none'; 0005 a decided approval is immutable;
                    0006 approval DELETE/TRUNCATE + invalidation finality, multi-segment event types, review store)
config/             git-tracked configuration; `policy_version` is its hash. autonomy.yaml holds the
                    autonomy matrix §5 ceilings, the §5.2 launch setting and the approval tiers as data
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
