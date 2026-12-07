# The closing row — T-29: an accepted change closes completed, with no delivery (D-076)

Owner-enacted **2026-12-07** (`DECISIONS.md` D-076, verbatim: *"1B"*). The normative text is
`design/state-machine.md` §4's T-29 row and its dated correction; this note is the implementation pointer.

## Why it exists

E1 stops at the owner's acceptance and **delivers nothing** (D-071: no push, no PR, no merge). The design reached
`closed(completed)` only through **T-14** (`delivering → closed(completed)`), whose guard is "all required effects
confirmed" — and with no delivery there are no effects. Three ways out were recorded; the owner chose the one that
**names the E1 reality in one row** rather than closing through a `delivering` state in which nothing was delivered.

## The row and its guard

```text
T-29  parked(approval) -> closed(completed)
      guard: a valid `change` approval (same evidence_hash + policy_version, decided approve);
             the task's delivery_target is local_only; no effect in flight
      records: task.transitioned (the row), human.steering (the acceptance: approval id, gate,
               decision, evidence hash, policy version, the owner's one line)
```

The guard is split the way T-06's is: the **structural** half (the task is `parked` with `park_reason = 'approval'`,
and a recorded `change` approve exists) lives in `lifecycle.perform`; the **validity** half (`approvals.check()`,
`delivery_target`) lives in `src/steerme/accept.py`, the caller that knows the task. That keeps the generic transition
function deterministic and free of policy imports.

## Console

```text
steerme task accept T-000023 --approval P-000023-01 --reason "accepted: behaviour is what I asked for"
```

## The recorded demo (2026-12-07, dev store)

```text
$ steerme approval request T-000023 --gate change
approval      P-000023-01  task T-000023  gate change  tier batch
packet        F-000023-172
evidence_hash bd2dc154845675deeab645a7e7c3c9fe0d62277d3a11d33642fa45599cb2c021
policy        6fea21572ff0072b

$ steerme approval decide P-000023-01 --decision approve --reason "demo: I accept this change" …
approval      P-000023-01  approve by human:owner
event         seq 207 (approval.decided)

$ steerme task accept T-000023 --approval P-000023-01 --reason "accepted: behaviour is what I asked for"
task          T-000023  parked -> closed (completed)
transition    T-29  approval P-000023-01
evidence      bd2dc154845675de…  policy 6fea21572ff0072b
event         seq 209 (human.steering)
delivery      nothing was delivered: E1 closes at the owner's acceptance (E3 owns delivery)
```

The task's events afterwards: `task.transitioned` (park), `approval.requested`, `approval.decided`,
`task.transitioned` (T-29), `human.steering`. Nine tests in `tests/test_accept.py` hold the guard: a valid approval
closes the task; a **stale policy version** is refused (`approval_unavailable`); an approval for another gate or another
task is refused; a task with a delivery target is refused; `perform("T-29")` refuses a task parked for another reason
or with no recorded approve; an acceptance without a one-line reason is refused.

## What is not here

- **AM-002 §5's review-block guard** needs the review record and `approval.review_ref`, which E1.6 builds; until then an
  acceptance is the owner's act alone, and AC-E1-20 names the gap. The guard is refused-by-design when the review store
  lands.
- **Delivery** is E3's: T-14 keeps its meaning, and a `github_public_ruleset` task is refused T-29 by name.
- The **packet** the owner reads before this command is E1.6's (REV1, one screen, the generated acceptance script). This
  row is the last step, not the whole loop.
