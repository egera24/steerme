"""E1.2 — the harness contract, the attempt runner, and the Claude Code adapter (no model call).

Every test here runs against the real store and real child processes; the ``fake`` adapter is the
contract's conformance adapter (``design/interfaces.md`` §2.3), so interrupt, the tree kill and the
orphan check are exercised on the operating system. The Claude Code adapter's live run needs a valid
sign-in (owner: renewed 2026-12-09); its argv, env, stream parser and process plumbing are tested
without a model.
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

from steerme import artifacts, attempt, claude_code, drill, runtime
from steerme.refusal import PROTOCOL, Refusal
from conftest import seed_task

WORKSPACE = "wt/T-000101"


def budget(wall_s: float = 30.0, **overrides) -> runtime.Budget:
    payload = {"wall_s": wall_s, "max_cumulative_tokens": 50_000}
    payload.update(overrides)
    return runtime.Budget(**payload)


def start_request(**overrides) -> runtime.StartRequest:
    payload = {
        "workspace_path_ref": WORKSPACE,
        "branch": "task/T-000101",
        "base_commit": "a" * 40,
        "instruction_ref": "F-000101-001",
        "role": "implementer",
        "model_alias": "claude-opus-5-5",
        "lane_id": "lane-claude",
        "budget": budget(),
    }
    payload.update(overrides)
    return runtime.StartRequest(**payload)


def claim_and_run(
    conn,
    *,
    behaviour: runtime.FakeBehaviour,
    tmp_path: Path,
    budget_obj: runtime.Budget | None = None,
    request: runtime.StartRequest | None = None,
) -> attempt.AttemptOutcome:
    seed_task(conn, task_id="T-000101", base_commit="a" * 40)
    conn.commit()
    the_claim = drill.claim_task(
        conn,
        worker_id="test-worker",
        lease_seconds=60,
        task_id="T-000101",
        harness="claude-code",
        harness_version="2.1.328",
        harness_sha256="0" * 64,
        lane_id="lane-claude",
        model_alias="claude-opus-5-5",
        isolation_label="T0 test",
        workspace_ref=WORKSPACE,
        step_label="implement: one adapter attempt",
    )
    assert the_claim is not None
    conn.commit()
    the_runtime = runtime.FakeRuntime(behaviour, marker_dir=tmp_path / "markers")
    outcome = attempt.run_attempt(
        conn,
        the_claim,
        runtime=the_runtime,
        request=request or start_request(budget=budget_obj or budget()),
        worker_id="test-worker",
    )
    conn.commit()
    return outcome


# ---------------------------------------------------------------------------
# AC-E1-08: a launch with no cumulative-token stop is refused, and no process starts
# ---------------------------------------------------------------------------


def test_budget_without_max_cumulative_tokens_refuses_the_launch():
    with pytest.raises(Refusal) as caught:
        runtime.Budget(wall_s=10.0, max_cumulative_tokens=None)
    assert caught.value.code == PROTOCOL
    assert "max_cumulative_tokens" in caught.value.message


def test_budget_wall_clock_is_mandatory_and_positive():
    for bad in (0, -1, None):
        with pytest.raises(Refusal):
            runtime.Budget(wall_s=bad, max_cumulative_tokens=10)


def test_budget_carries_am_003_candidate_defaults():
    carried = runtime.Budget(wall_s=10.0, max_cumulative_tokens=10)
    assert carried.max_turns == 40
    assert carried.no_progress_turns == 10
    assert carried.max_resident_tokens is None
    assert carried.as_payload()["max_cumulative_tokens"] == 10


def test_a_harness_without_a_measured_stop_is_ineligible_for_rsk2():
    capabilities = runtime.FakeRuntime().probe()
    assert capabilities.eligible_for("RSK1")[0] is True
    unmeasured = runtime.Capabilities(
        **{**capabilities.__dict__, "stop_latency_ms": None}
    )
    eligible, why = unmeasured.eligible_for("RSK2")
    assert eligible is False
    assert "stop_latency_ms" in why
    assert capabilities.eligible_for("RSK3")[0] is False


# ---------------------------------------------------------------------------
# AC-E1-07 / AC-E1-09: the attempt, its stops, its record and its ledger rows
# ---------------------------------------------------------------------------


def test_a_finished_attempt_is_closed_in_the_store_with_its_record(app_conn, tmp_path):
    usage = {"input_uncached": 1200, "cache_read": 400, "cache_write": 100, "output": 300, "reasoning_out": 0}
    behaviour = runtime.FakeBehaviour(
        events=(
            runtime.RuntimeEvent(kind="session_started"),
            runtime.RuntimeEvent(kind="turn_started"),
            runtime.RuntimeEvent(kind="usage", usage=usage),
            runtime.RuntimeEvent(kind="tool_call", text="Read"),
        ),
        finishes=True,
    )

    outcome = claim_and_run(app_conn, behaviour=behaviour, tmp_path=tmp_path)

    assert outcome.stop_reason == attempt.FINISHED
    assert outcome.killed_at_cap is False
    assert outcome.turns == 1
    assert outcome.cumulative_tokens == sum(usage.values())
    assert outcome.exit_code == 0
    assert outcome.ledger_rows == 1
    assert outcome.cost_coverage == "unmeasured"  # the fake reports no cost: never $0
    # The attempt row is closed with the record as its log_ref.
    row = app_conn.execute("SELECT * FROM attempt WHERE id = %s", (outcome.attempt_id,)).fetchone()
    assert row["ended_at"] is not None
    assert row["log_ref"] == outcome.record_ref
    assert row["error_class"] is None
    record = json.loads(artifacts.read(app_conn, outcome.record_ref))
    assert record["attempt"] == outcome.attempt_id
    assert record["reason_stopped"] == attempt.FINISHED
    assert record["wall_cap_s"] == "30.000"
    assert record["error_signature"]
    assert record["capabilities"]["provisional"] is True
    # The step is done, and the session events are in the chain.
    step = app_conn.execute("SELECT * FROM step WHERE id = %s", (outcome.step_id,)).fetchone()
    assert step["state"] == "done" and step["lease_seq"] == 1
    types = [
        item["type"]
        for item in app_conn.execute(
            "SELECT type FROM event WHERE task_id = 'T-000101' ORDER BY seq"
        ).fetchall()
    ]
    assert types.count("agent.session.started") == 1
    assert types.count("agent.session.ended") == 1
    assert types.count("lane.turn") == 1


def test_a_harness_that_reports_a_cost_writes_a_list_cost_row(app_conn, tmp_path):
    behaviour = runtime.FakeBehaviour(
        events=(
            runtime.RuntimeEvent(kind="turn_started"),
            runtime.RuntimeEvent(
                kind="usage",
                usage={"input_uncached": 10, "output": 5},
                cost_usd="0.760500",
                cost_source="claude-code:total_cost_usd",
            ),
        )
    )

    outcome = claim_and_run(app_conn, behaviour=behaviour, tmp_path=tmp_path)

    assert outcome.cost_coverage == "list_cost"
    assert outcome.cost_usd_total == "0.7605"
    row = app_conn.execute(
        "SELECT payload FROM event WHERE task_id = 'T-000101' AND type = 'lane.turn'"
    ).fetchone()
    payload = row["payload"]
    assert payload["cost_coverage"] == "list_cost"
    assert payload["cost_usd"] == "0.760500"
    assert payload["tokens"]["output"] == 5
    assert payload["attempt"] == 1


def test_the_wall_cap_interrupts_then_kills_the_process_tree(app_conn, tmp_path):
    behaviour = runtime.FakeBehaviour(
        finishes=False,
        stops_on_interrupt=False,  # a harness that ignores the signal
        process="hang",  # a real child that spawns a grandchild
    )

    started = time.monotonic()
    outcome = claim_and_run(app_conn, behaviour=behaviour, tmp_path=tmp_path, budget_obj=budget(wall_s=1.0, max_turns=10_000))
    elapsed = time.monotonic() - started

    assert outcome.stop_reason == attempt.STOPPED_AT_CAP
    assert outcome.stopped_by == "wall"
    assert outcome.killed_at_cap is True
    assert outcome.error_class == "timeout"
    assert outcome.wall_used_s >= 1.0
    assert elapsed < 30.0
    # The tree is really gone: the grandchild the child wrote into its marker file too.
    marker = tmp_path / "markers" / "fake-1.pids"
    assert marker.is_file()
    child_pid, grandchild_pid = (int(value) for value in marker.read_text().split())
    assert not runtime.pid_alive(child_pid)
    assert not runtime.pid_alive(grandchild_pid)
    record = json.loads(artifacts.read(app_conn, outcome.record_ref))
    assert record["killed_at_cap"] is True
    assert record["stopped_by"] == "wall"
    step = app_conn.execute("SELECT state FROM step WHERE id = %s", (outcome.step_id,)).fetchone()
    assert step["state"] == "failed"


def test_a_harness_that_stops_on_the_interrupt_is_not_killed(app_conn, tmp_path):
    behaviour = runtime.FakeBehaviour(finishes=False, stops_on_interrupt=True)

    outcome = claim_and_run(app_conn, behaviour=behaviour, tmp_path=tmp_path, budget_obj=budget(wall_s=1.0, max_turns=10_000))

    assert outcome.stop_reason == attempt.STOPPED_AT_CAP
    assert outcome.stopped_by == "wall"
    assert outcome.killed_at_cap is False
    assert outcome.orphans == ()


def test_the_turn_cap_stops_the_attempt(app_conn, tmp_path):
    behaviour = runtime.FakeBehaviour(finishes=False, stops_on_interrupt=True)

    outcome = claim_and_run(
        app_conn,
        behaviour=behaviour,
        tmp_path=tmp_path,
        budget_obj=budget(wall_s=60.0, max_turns=3),
    )

    assert outcome.stop_reason == attempt.STOPPED_AT_CAP
    assert outcome.stopped_by == "turns"
    assert outcome.turns == 3


def test_the_cumulative_token_cap_stops_the_attempt(app_conn, tmp_path):
    behaviour = runtime.FakeBehaviour(
        events=(
            runtime.RuntimeEvent(kind="turn_started"),
            runtime.RuntimeEvent(kind="usage", usage={"input_uncached": 40_000, "output": 15_000}),
        )
    )

    outcome = claim_and_run(
        app_conn, behaviour=behaviour, tmp_path=tmp_path, budget_obj=budget(max_cumulative_tokens=50_000)
    )

    assert outcome.stop_reason == attempt.STOPPED_AT_CAP
    assert outcome.stopped_by == "cumulative_tokens"
    assert outcome.cumulative_tokens == 55_000


def test_an_error_event_marks_the_attempt_failed_with_the_right_retryability(app_conn, tmp_path):
    behaviour = runtime.FakeBehaviour(events=(runtime.RuntimeEvent(kind="turn_started"),), error="auth")

    outcome = claim_and_run(app_conn, behaviour=behaviour, tmp_path=tmp_path)

    assert outcome.stop_reason == attempt.FAILED
    assert outcome.error_class == "auth"
    row = app_conn.execute("SELECT error_class FROM attempt WHERE id = %s", (outcome.attempt_id,)).fetchone()
    assert row["error_class"] == "auth"


@pytest.mark.parametrize(
    ("error_class", "expected"),
    (("quota", True), ("model", True), ("tool", True), ("auth", False), ("unknown", False)),
)
def test_retryability_follows_the_error_class(app_conn, tmp_path, error_class, expected):
    """state-machine.md §6.1: transient classes may be retried; auth, protocol and unknown never."""
    outcome = claim_and_run(
        app_conn,
        behaviour=runtime.FakeBehaviour(
            events=(runtime.RuntimeEvent(kind="turn_started"),), error=error_class
        ),
        tmp_path=tmp_path,
    )

    row = app_conn.execute(
        "SELECT retryable FROM attempt WHERE id = %s", (outcome.attempt_id,)
    ).fetchone()
    assert row["retryable"] is expected, f"{error_class}: expected retryable={expected}"


def test_a_cap_stop_is_never_retryable(app_conn, tmp_path):
    outcome = claim_and_run(
        app_conn,
        behaviour=runtime.FakeBehaviour(finishes=False, stops_on_interrupt=True, process="hang"),
        tmp_path=tmp_path,
        budget_obj=budget(wall_s=1.0, max_turns=10_000),
    )

    row = app_conn.execute(
        "SELECT retryable, error_class FROM attempt WHERE id = %s", (outcome.attempt_id,)
    ).fetchone()
    assert row["retryable"] is False
    assert row["error_class"] == "timeout"


def test_the_harness_error_text_is_classified_into_the_taxonomy():
    cases = {
        "429 Too Many Requests": "quota",
        "rate limit exceeded, retrying": "quota",
        "401 Unauthorized": "auth",
        "Invalid API key provided": "auth",
        "404 model not found": "model",
        "500 Internal Server Error": "model",
        "529 overloaded": "model",
        "400 invalid request": "protocol",
        "request timed out": "timeout",
        "something odd happened": "unknown",
    }
    for text, expected in cases.items():
        assert claude_code.classify_error(text) == expected, f"{text!r}: got {claude_code.classify_error(text)}"


def test_a_rate_limited_result_line_becomes_a_quota_error():
    events = claude_code.parse_stream_line(
        json.dumps(
            {"type": "result", "is_error": True, "subtype": "error_max_turns",
             "result": "429 Too Many Requests"}
        ),
        session_id="s",
    )
    assert events[0].kind == "error"
    assert events[0].error_class == "quota"


def test_the_error_signature_is_deterministic_and_order_insensitive():
    one = attempt.error_signature(
        failing_checks=["b", "a"], error_class="tool", source_diff_sha="f" * 64
    )
    two = attempt.error_signature(
        failing_checks=["a", "b"], error_class="tool", source_diff_sha="f" * 64
    )
    other = attempt.error_signature(
        failing_checks=["a", "b"], error_class="model", source_diff_sha="f" * 64
    )
    assert one == two
    assert one != other


def test_a_stale_fence_writes_nothing(app_conn, tmp_path):
    """state-machine.md §7.4: a worker whose fence moved cannot commit its result."""
    seed_task(app_conn, task_id="T-000101", base_commit="a" * 40)
    app_conn.commit()
    the_claim = drill.claim_task(
        app_conn,
        worker_id="test-worker",
        lease_seconds=60,
        task_id="T-000101",
        harness="claude-code",
        harness_version="2.1.328",
        harness_sha256="0" * 64,
        lane_id="lane-claude",
        model_alias="claude-opus-5-5",
        workspace_ref=WORKSPACE,
    )
    assert the_claim is not None
    app_conn.commit()
    # Another worker takes the step first.
    app_conn.execute("UPDATE step SET lease_seq = lease_seq + 1 WHERE id = %s", (the_claim.step_id,))
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        attempt.run_attempt(
            app_conn,
            the_claim,
            runtime=runtime.FakeRuntime(runtime.FakeBehaviour()),
            request=start_request(),
            worker_id="test-worker",
        )
    assert caught.value.code == "conflict"
    assert "fence" in caught.value.message


# ---------------------------------------------------------------------------
# The Claude Code adapter: argv, environment and the stream (no model call)
# ---------------------------------------------------------------------------


def _settings(tmp_path: Path) -> Path:
    path = tmp_path / "settings.json"
    claude_code.ClaudeSettings(allow_tools=("Read", "Edit")).write(path)
    return path


def test_the_launch_line_carries_the_settings_stream_and_no_max_turns(tmp_path):
    argv = claude_code.build_argv(
        request=start_request(),
        settings_path=_settings(tmp_path),
        session_id="8b1c2d3e-4f50-4a6b-8c9d-0e1f2a3b4c5d",
    )

    assert argv[0] == "claude"
    assert "--print" in argv
    assert argv[argv.index("--output-format") + 1] == "stream-json"
    assert argv[argv.index("--settings") + 1].endswith("settings.json")
    assert argv[argv.index("--permission-mode") + 1] == "manual"  # the platform's `deny` default
    assert argv[argv.index("--session-id") + 1] == "8b1c2d3e-4f50-4a6b-8c9d-0e1f2a3b4c5d"
    assert argv[argv.index("--model") + 1] == "claude-opus-5-5"
    assert "--max-turns" not in argv  # 2.1.328 has no such flag; the platform owns the turn stop
    assert argv[argv.index("--add-dir") + 1] == WORKSPACE


def test_a_launch_without_settings_is_refused():
    with pytest.raises(Refusal) as caught:
        claude_code.build_argv(request=start_request(), settings_path=None, session_id="x")
    assert caught.value.code == PROTOCOL
    assert "settings" in caught.value.message


def test_a_resume_inside_e1_2_is_refused():
    with pytest.raises(Refusal) as caught:
        claude_code.build_argv(
            request=start_request(resume_from_ref="F-000101-001"),
            settings_path=Path("settings.json"),
            session_id="x",
        )
    assert caught.value.code == PROTOCOL
    assert "resume" in caught.value.message


def test_an_unknown_permission_mode_is_refused():
    with pytest.raises(Refusal):
        claude_code.build_argv(
            request=start_request(permission_mode="yolo"),
            settings_path=Path("settings.json"),
            session_id="x",
        )


def test_the_harness_environment_drops_the_platforms_variables():
    env = claude_code.build_env(
        base_env={"PATH": "C:/bin", "ANTHROPIC_API_KEY": "sk-secret", "STEERME_HOME": "C:/aut", "KEEP": "1"},
    )
    assert "ANTHROPIC_API_KEY" not in env
    assert "STEERME_HOME" not in env
    assert env["KEEP"] == "1" and env["PATH"] == "C:/bin"


def test_the_stream_parser_normalises_usage_tools_and_cost():
    assistant = json.dumps(
        {
            "type": "assistant",
            "message": {
                "content": [{"type": "text", "text": "hi"}, {"type": "tool_use", "name": "Read"}],
                "usage": {
                    "input_tokens": 100,
                    "cache_read_input_tokens": 900,
                    "cache_creation_input_tokens": 50,
                    "output_tokens": 25,
                },
            },
        }
    )
    events = claude_code.parse_stream_line(assistant, session_id="s")
    kinds = [event.kind for event in events]
    assert "usage" in kinds and "tool_call" in kinds and "turn_ended" in kinds
    usage = next(event.usage for event in events if event.kind == "usage")
    assert usage["cache_read"] == 900

    result = claude_code.parse_stream_line(
        json.dumps({"type": "result", "total_cost_usd": 0.125, "is_error": False}), session_id="s"
    )
    assert result[-1].kind == "session_ended"
    assert result[-1].cost_usd == "0.125000"
    assert result[-1].cost_source == "claude-code:total_cost_usd"

    error = claude_code.parse_stream_line(
        json.dumps({"type": "result", "is_error": True, "subtype": "error_during_execution"}),
        session_id="s",
    )
    assert error[0].kind == "error"

    assert claude_code.parse_stream_line("not json", session_id="s")[0].kind == "text_delta"


def test_the_adapter_streams_a_scripted_harness_process(tmp_path):
    """The process plumbing (spawn → line pump → stream → close) against a scripted binary."""
    script = tmp_path / "harness.py"
    script.write_text(
        "import json, sys\n"
        "print(json.dumps({'type': 'system', 'subtype': 'init'}), flush=True)\n"
        "print(json.dumps({'type': 'assistant', 'message': {'content': [], 'usage': "
        "{'input_tokens': 7, 'output_tokens': 3}}}), flush=True)\n"
        "print(json.dumps({'type': 'result', 'total_cost_usd': 0.01, 'is_error': False}), flush=True)\n",
        encoding="utf-8",
    )
    adapter = claude_code.ClaudeCodeRuntime(
        settings_path=_settings(tmp_path),
        executable=sys.executable,
        prefix_argv=(str(script),),
        idle_timeout_s=10.0,
    )
    session = adapter.start(start_request(workspace_path_ref=str(tmp_path)))
    events = list(adapter.stream(session))
    close = adapter.close(session, "graceful")

    kinds = [event.kind for event in events]
    assert "session_started" in kinds
    assert "usage" in kinds
    assert kinds[-1] == "session_ended"
    usage = next(event.usage for event in events if event.kind == "usage")
    assert usage["input_uncached"] == 7 and usage["output"] == 3
    assert close.exit_code == 0
    assert close.killed is False and close.orphans == ()


def test_the_prompt_goes_before_add_dir(tmp_path):
    """`--add-dir` takes multiple values: a prompt after it is swallowed (the first live failure)."""
    argv = claude_code.build_argv(
        request=start_request(),
        settings_path=_settings(tmp_path),
        session_id="8b1c2d3e-4f50-4a6b-8c9d-0e1f2a3b4c5d",
        prompt="fix the classifier",
    )
    assert argv.index("fix the classifier") < argv.index("--add-dir")
    assert argv[argv.index("--add-dir") + 1] == WORKSPACE
    assert argv[-1] == WORKSPACE  # nothing after --add-dir can be read as a prompt


def test_a_nonzero_exit_without_an_error_event_is_a_failure(app_conn, tmp_path):
    """A harness that exits 1 silently has failed; 'finished' means it ended well."""
    behaviour = runtime.FakeBehaviour(events=(), finishes=True, exit_code=1)

    outcome = claim_and_run(app_conn, behaviour=behaviour, tmp_path=tmp_path)

    assert outcome.stop_reason == attempt.FAILED
    assert outcome.error_class == "unknown"
    assert app_conn.execute(
        "SELECT retryable FROM attempt WHERE id = %s", (outcome.attempt_id,)
    ).fetchone()["retryable"] is False


def test_the_raw_stream_and_stderr_are_recorded(tmp_path):
    """An unread stderr is an undiagnosable failure (the first live attempt's lesson)."""
    script = tmp_path / "harness.py"
    script.write_text(
        "import json, sys\n"
        "print(json.dumps({'type': 'system'}), flush=True)\n"
        "print('boom: no such model', file=sys.stderr, flush=True)\n"
        "sys.exit(2)\n",
        encoding="utf-8",
    )
    adapter = claude_code.ClaudeCodeRuntime(
        settings_path=_settings(tmp_path),
        executable=sys.executable,
        prefix_argv=(str(script),),
        idle_timeout_s=10.0,
    )
    session = adapter.start(start_request(workspace_path_ref=str(tmp_path)))
    events = list(adapter.stream(session))
    close = adapter.close(session, "graceful")
    raw_stdout, raw_stderr = adapter.drain_raw(session)

    assert [event.kind for event in events] == ["session_started"]
    assert close.exit_code == 2
    assert '"type": "system"' in raw_stdout
    assert "boom: no such model" in raw_stderr


def test_the_probe_reads_the_version_and_hashes_the_binary(monkeypatch):
    fake = Path(sys.executable)
    monkeypatch.setattr(claude_code.shutil, "which", lambda name: str(fake))
    capabilities = claude_code.ClaudeCodeRuntime(settings_path=None).probe()

    assert capabilities.harness == "claude-code"
    assert capabilities.version.startswith("Python")  # sys.executable answers --version
    assert len(capabilities.exe_sha256) == 64
    assert capabilities.provisional is True
    assert "EXP-001" in capabilities.probe_source
    assert capabilities.stop_latency_ms == 118
    assert capabilities.eligible_for("RSK2")[0] is True
