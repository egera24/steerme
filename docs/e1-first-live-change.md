# The first live change — the Arrow mock classifier, attempted 2026-12-07

The platform's **first real model calls**: one small bug fix in `C:\Python Projects\Arrow` (base `4430ee9`), driven
end to end by `steerme attempt run` under the owner's approved cap (D-075: USD 3.00 / 20 min / 20 min). The task is
`T-000025`; the worktree is `wt/T-000025`.

## What happened, in order

| Attempt | Instruction | Stop | Wall | Turns | Cost (list) | Outcome |
|---|---|---|---|---|---|---|
| `A-000025-01` | implement | `stopped_at_cap (cumulative_tokens)` at 220,518 tokens | 27.5 s | 8 | **unmeasured** (a cut-off attempt never gets the result line) | the source was edited; the test file was not written |
| `A-000025-02` | repair: finish the cut-off edit, add the three tests | recorded `failed` — **wrongly** (the harness was terminated at the instant the stream ended, so it exited 1) | 24.9 s | 12 | **$0.2423** reported by the harness, **not captured** (the cost-capture defect) | **the work was done**: `import re`, the new test file, the full suite green |
| `A-000025-03` | review pass: confirm the four ACs, change nothing | `finished`, exit 0 | 17.4 s | 6 | **$0.1597 (list_cost)** — captured | nothing changed; the criteria hold |

**Spend, honestly:** ≥ **$0.40** list-cost equivalent (0.2423 + 0.1597), plus a cut-off attempt whose cost the harness
never reported (unmeasured, not `$0`). Metered spend is **$0.00** (subscription lane, D-067). The $3.00 cap was never
approached on money; the *token* cap stopped the first attempt, which is a budget-tuning lesson, not a failure.

## The change (verified by hand, not by a gate)

- `app/providers/mock_provider.py` — a `_has_any(text, words)` helper using `\b` word boundaries, applied to all four
  heuristics; the sentiment checks the negative words before the positive ones and includes `unhappy`; `import re`.
- `tests/test_mock_provider_matching.py` — three async tests, one per criterion.

**Red-before-fix (D-064's evidence):** against the base commit's source the three new tests **fail**
(`test_unhappy_is_negative`, `test_download_is_not_critical`, `test_rapid_is_not_technical`); with the change the full
suite is **20 passed** (the 17 that existed plus 3).

The platform captured and split the change into content-addressed artifacts that re-read and re-hash:
`source.diff F-000025-189` (1 file, +17/−10) and `test.diff F-000025-190` (1 file).

## The four defects the live run found (all fixed in the same session)

1. **The prompt was swallowed by `--add-dir`.** The flag takes multiple values, so a prompt placed after it was read as
   another directory and the harness exited 1 with "Input must be provided …". The first launch (`T-000024`) failed in
   10 s at **$0.00** and no work. Fixed: the prompt goes **before** `--add-dir`; a test asserts the order.
2. **A non-zero exit counted as "finished".** The runner trusted the absence of an error event. Fixed: `finished` means
   exit 0; anything else is `failed` with the taxonomy's class.
3. **stderr was never read, and the raw stream was never kept.** The failure above was undiagnosable. Fixed: stderr is
   drained on its own thread, the raw stream and stderr are registered as a bounded `raw_stream` artifact, and the
   record carries `exit_code`, `raw_stream_ref` and a `stderr_tail`.
4. **The harness was terminated at the instant its stream ended**, turning a successful session into exit 1 — which is
   why `A-000025-02` is recorded as failed although it did the work. Fixed: a graceful close waits for the process
   first. **Also fixed:** the harness's `total_cost_usd` (reported once, in the result line) is now captured into the
   attempt record and the run row — `A-000025-03` proves it ($0.1597, `list_cost`).

**A fifth, quieter defect:** `budget.max_turns` was dead — the turn counter only counted `turn_started`, and Claude
Code's stream only says `turn_ended`. Fixed; `A-000025-03` reports 6 turns.

## What this does not do

- **No gate has run.** V1/V4/V5/V6/D-064/V8 are E1.5, so the change is verified by hand in this record, not by the
  platform's verification ladder. The red-before-fix run is evidence, not a gate record.
- **No review, no packet, no acceptance.** E1.6. `T-000025` stays `working` with its step done; the transitions that
  follow (T-09 → T-10 → T-21, then the owner's `change` gate and T-29) belong to the orchestrator that E1.5/E1.6 build.
- **The budget is not enforced in dollars mid-flight.** The harness reports cost only at the end, so the enforceable
  stops are the wall clock and tokens; the $3 ceiling is checked after the fact. A price table (AM-003 §4) is what
  turns tokens into a mid-flight dollar estimate — E1.5/E4.
- **`A-000025-02`'s record under-reports its cost by $0.2423.** It is left as recorded (an attempt's record is not
  rewritten); this note and `STATUS-LOG` carry the true number.

## The lesson worth keeping

A live harness run is not a unit test: **the launch line, the exit code, the stderr and the cost line are all part of the
contract**, and each of them failed once before the pipeline was honest. Four cheap, real defects in one afternoon is
exactly what the slice exists to find — and all four are now covered by tests in `tests/test_runtime.py`.
