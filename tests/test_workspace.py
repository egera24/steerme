"""The workspace manager: mirror, pinned worktree, V0, the diff split and the platform commit.

Every test drives the real thing: a real git repository on disk, the real ``steerme`` code and the
real store (``design/data-model.md`` §2.1). SQLite or a stubbed git would prove nothing here (D-012).

The upstream fixture is two commits in a throwaway repository, so a pinned base is a fact, not a
guess; the task rows are written by ``conftest.seed_task`` with an ``intake.as_artifact``-shaped
request so the declared verification command is real.
"""

from __future__ import annotations

import hashlib
import subprocess
import sys
from pathlib import Path

import pytest

from steerme import artifacts, cli, config, paths, tasks, workspace
from steerme.refusal import CONFLICT, PROTOCOL, Refusal
from conftest import make_config_repo, seed_task

GOOD = "schema_version: 1\nmax_concurrent_tasks: 1\n"

PROJECTS = """
schema_version: 1
projects:
  demo:
    mirror: demo.git
    remote: "{remote}"
    visibility: local
    delivery_target: local_only
    test_paths:
      - "tests/**"
      - "test_*.py"
    known_failing: []
"""


def git(*args: str, cwd: Path) -> str:
    completed = subprocess.run(
        ["git", *args], cwd=str(cwd), capture_output=True, text=True, encoding="utf-8", check=False
    )
    assert completed.returncode == 0, completed.stderr
    return completed.stdout


@pytest.fixture()
def upstream(tmp_path: Path) -> tuple[Path, str]:
    """A real repository: one commit with a source file, a test file and a README."""
    repo = tmp_path / "upstream"
    (repo / "app").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "app" / "classifier.py").write_text("def classify(text):\n    return 'other'\n", encoding="utf-8")
    (repo / "tests" / "test_classifier.py").write_text(
        "from app.classifier import classify\n\n\ndef test_classify():\n    assert classify('x') == 'other'\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".venv/\n", encoding="utf-8")
    git("init", "-q", cwd=repo)
    git("checkout", "-q", "-b", "main", cwd=repo)
    git("add", "-A", cwd=repo)
    git("-c", "user.name=Owner", "-c", "user.email=owner@example.invalid", "commit", "-q", "-m", "base", cwd=repo)
    base = git("rev-parse", "HEAD", cwd=repo).strip()
    return repo, base


@pytest.fixture()
def platform(tmp_path: Path, upstream: tuple[Path, str]) -> tuple[config.Config, str, Path, Path]:
    repo, base = upstream
    config_repo = make_config_repo(
        tmp_path / "cfg", GOOD, projects_text=PROJECTS.format(remote=repo.as_posix())
    )
    loaded = config.load(config_repo / "config", repo_root=config_repo)
    return loaded, base, repo, config_repo


def seed(
    conn,
    task_id: str,
    base_commit: str,
    *,
    repo_id: str = "demo",
    command: str = "git --version",
    state: str = "queued",
) -> None:
    seed_task(
        conn,
        task_id=task_id,
        state=state,
        repo_id=repo_id,
        base_commit=base_commit,
        request_payload={
            "request": {
                "task_key": f"key-{task_id}",
                "verification": {"commands": [{"command": command, "env": "local", "timeout_s": 300}]},
            },
            "untrusted": {},
        },
    )
    conn.commit()


def events(conn, task_id: str, event_type: str) -> list[dict]:
    return conn.execute(
        "SELECT seq, payload FROM event WHERE task_id = %s AND type = %s ORDER BY seq",
        (task_id, event_type),
    ).fetchall()


# ---------------------------------------------------------------------------
# AC-E1-01 / AC-E1-02: prepare, idempotency, isolation per task
# ---------------------------------------------------------------------------


def test_prepare_creates_a_mirror_and_a_pinned_worktree(app_conn, platform):
    loaded, base, repo, _cfg = platform
    seed(app_conn, "T-000101", base)

    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert result.action == "prepared"
    assert result.workspace.workspace_ref == "wt/T-000101"
    assert result.workspace.path == paths.workspace_path("T-000101")
    assert result.workspace.path.is_dir()
    assert result.workspace.branch == "task/T-000101"
    # The mirror is a real mirror of the upstream, under aut/repos/.
    mirror = paths.repos_dir() / "demo.git"
    assert mirror.is_dir()
    assert git("rev-parse", "HEAD", cwd=mirror).strip() == base
    # The worktree is at the pinned base, on its own branch, clean.
    assert git("rev-parse", "HEAD", cwd=result.workspace.path).strip() == base
    assert git("rev-parse", "--abbrev-ref", "HEAD", cwd=result.workspace.path).strip() == "task/T-000101"
    assert git("status", "--porcelain", cwd=result.workspace.path).strip() == ""
    # One workspace.ready with the catalogue's minimum payload.
    ready = events(app_conn, "T-000101", "workspace.ready")
    assert len(ready) == 1
    payload = ready[0]["payload"]
    assert payload["workspace_ref"] == "wt/T-000101"
    assert payload["branch"] == "task/T-000101"
    assert payload["base_commit"] == base
    assert payload["isolation_tier"] == workspace.ISOLATION_TIER
    assert payload["label"]
    # The owner's repository is untouched: no worktree, no branch, clean.
    assert git("status", "--porcelain", cwd=repo).strip() == ""
    assert "T-000101" not in git("worktree", "list", cwd=repo)
    assert "task/T-000101" not in git("branch", "--list", cwd=repo)


def test_prepare_is_idempotent_and_writes_no_second_workspace_ready(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)

    first = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    second = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert second.action == "existing"
    assert second.workspace.path == first.workspace.path
    assert second.event_seq is None
    assert len(events(app_conn, "T-000101", "workspace.ready")) == 1
    assert git("rev-parse", "HEAD", cwd=second.workspace.path).strip() == base


def test_prepare_again_after_a_commit_returns_the_same_workspace(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    first = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    (first.workspace.path / "README.md").write_text("# demo\n\ncommitted\n", encoding="utf-8")
    committed = workspace.commit(app_conn, "T-000101", message="demo: commit")
    app_conn.commit()

    again = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert again.action == "existing"
    assert again.workspace.path == first.workspace.path
    assert again.provenance.head_commit == committed.sha
    assert again.provenance.clean
    assert len(events(app_conn, "T-000101", "workspace.ready")) == 1


def test_a_second_task_gets_its_own_worktree(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    seed(app_conn, "T-000102", base)

    one = workspace.prepare(app_conn, "T-000101", config=loaded)
    two = workspace.prepare(app_conn, "T-000102", config=loaded)
    app_conn.commit()

    assert one.workspace.path != two.workspace.path
    assert one.workspace.branch != two.workspace.branch
    assert git("rev-parse", "HEAD", cwd=one.workspace.path).strip() == base
    assert git("rev-parse", "HEAD", cwd=two.workspace.path).strip() == base
    listing = git("worktree", "list", cwd=paths.repos_dir() / "demo.git")
    assert "T-000101" in listing and "T-000102" in listing


def test_a_foreign_directory_is_never_overwritten(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    occupied = paths.workspace_path("T-000101")
    occupied.mkdir(parents=True)
    (occupied / "keep.txt").write_text("someone else's file\n", encoding="utf-8")

    with pytest.raises(Refusal) as caught:
        workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.rollback()

    assert caught.value.code == CONFLICT
    assert (occupied / "keep.txt").is_file()
    assert not events(app_conn, "T-000101", "workspace.ready")


def test_a_repo_without_a_project_record_is_refused_rq_07(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000103", base, repo_id="unconfigured")

    with pytest.raises(Refusal) as caught:
        workspace.prepare(app_conn, "T-000103", config=loaded)
    app_conn.rollback()

    assert caught.value.code == workspace.RQ_REPOSITORY_NOT_READY
    assert "unconfigured" in caught.value.message


# ---------------------------------------------------------------------------
# AC-E1-05: V0 refuses with a code, records it, and leaves nothing behind
# ---------------------------------------------------------------------------


def test_v0_refuses_a_missing_base_commit_and_leaves_nothing(app_conn, platform):
    loaded, _base, _repo, _cfg = platform
    missing = "0" * 39 + "1"
    seed(app_conn, "T-000104", missing)

    with pytest.raises(Refusal) as caught:
        workspace.prepare(app_conn, "T-000104", config=loaded)
    app_conn.commit()

    assert caught.value.code == workspace.RQ_REPOSITORY_NOT_READY
    assert missing in caught.value.message
    assert not paths.workspace_path("T-000104").exists()
    refused = events(app_conn, "T-000104", "intake.refused")
    assert len(refused) == 1
    assert refused[0]["payload"]["code"] == workspace.RQ_REPOSITORY_NOT_READY
    assert refused[0]["payload"]["evidence_ref"]
    assert not events(app_conn, "T-000104", "workspace.ready")


def test_v0_refuses_a_dirty_tree(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    (result.workspace.path / "app" / "classifier.py").write_text(
        "def classify(text):\n    return 'changed'\n", encoding="utf-8"
    )

    with pytest.raises(Refusal) as caught:
        workspace.verify(app_conn, "T-000101")
    app_conn.commit()

    assert caught.value.code == workspace.RQ_REPOSITORY_NOT_READY
    assert "dirty" in caught.value.message
    assert "app/classifier.py" in caught.value.message
    assert events(app_conn, "T-000101", "intake.refused")[-1]["payload"]["code"] == (
        workspace.RQ_REPOSITORY_NOT_READY
    )


def test_v0_refuses_a_missing_toolchain_rq_10(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000105", base, command="no-such-tool-anywhere --version")

    with pytest.raises(Refusal) as caught:
        workspace.prepare(app_conn, "T-000105", config=loaded)
    app_conn.commit()

    assert caught.value.code == workspace.RQ_VERIFICATION_UNAVAILABLE
    assert "no-such-tool-anywhere" in caught.value.message
    assert not paths.workspace_path("T-000105").exists()
    assert events(app_conn, "T-000105", "intake.refused")[0]["payload"]["code"] == (
        workspace.RQ_VERIFICATION_UNAVAILABLE
    )


def test_a_quoted_interpreter_path_with_spaces_resolves(app_conn, platform, tmp_path):
    """V0 must not refuse a usable command just because its path contains a space."""
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base, command=f'"{sys.executable}" -m pytest -q')
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert result.provenance.missing_toolchain == ()
    assert result.provenance.toolchain == (sys.executable,)


def test_v0_accepts_a_clean_tree_and_a_present_toolchain(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    result = workspace.verify(app_conn, "T-000101")

    assert result.clean
    assert result.head_commit == base
    assert result.toolchain == ("git",)
    assert result.missing_toolchain == ()


def test_a_deleted_worktree_is_rebuilt_from_its_branch(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    first = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    import shutil

    shutil.rmtree(first.workspace.path)

    again = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert again.action == "rebuilt"
    assert again.workspace.path.is_dir()
    assert git("rev-parse", "HEAD", cwd=again.workspace.path).strip() == base
    ready = events(app_conn, "T-000101", "workspace.ready")
    assert len(ready) == 2 and ready[-1]["payload"].get("rebuilt") is True


# ---------------------------------------------------------------------------
# AC-E1-03: the platform commit — machine identity and the three trailers
# ---------------------------------------------------------------------------


def test_commit_carries_the_machine_identity_and_the_three_trailers(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    (result.workspace.path / "README.md").write_text("# demo\n\none line\n", encoding="utf-8")

    committed = workspace.commit(app_conn, "T-000101", message="demo: add a line to the README")
    app_conn.commit()

    assert committed.author == f"{workspace.MACHINE_NAME} <{workspace.MACHINE_EMAIL}>"
    assert committed.trailers == {
        "Task-Id": "T-000101",
        "Run-Id": workspace.NO_RUN_ID,
        "Risk-Tier": "RSK1",
    }
    body = git("log", "-1", "--format=%B", cwd=result.workspace.path)
    for line in ("Task-Id: T-000101", "Run-Id: none", "Risk-Tier: RSK1", "demo: add a line to the README"):
        assert line in body
    author = git("log", "-1", "--format=%an <%ae>", cwd=result.workspace.path).strip()
    assert author == f"{workspace.MACHINE_NAME} <{workspace.MACHINE_EMAIL}>"
    # The commit message is recorded as an artifact, and it re-verifies.
    assert committed.message_ref is not None
    assert artifacts.read(app_conn, committed.message_ref).decode("utf-8") == "demo: add a line to the README"
    # The commit moved the worktree off its base — V0's clean check now needs a commit, not a revert.
    assert git("status", "--porcelain", cwd=result.workspace.path).strip() == ""
    assert git("rev-parse", "HEAD", cwd=result.workspace.path).strip() == committed.sha
    assert workspace.verify(app_conn, "T-000101").clean


def test_commit_refuses_an_empty_workspace(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        workspace.commit(app_conn, "T-000101", message="nothing changed")
    app_conn.rollback()

    assert caught.value.code == CONFLICT
    assert "nothing to commit" in caught.value.message


def test_commit_takes_exactly_one_message_source(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        workspace.commit(app_conn, "T-000101", message="a", message_ref="F-000101-001")
    assert caught.value.code == PROTOCOL


# ---------------------------------------------------------------------------
# AC-E1-04: the split diff, as artifacts that re-verify
# ---------------------------------------------------------------------------


def test_diff_splits_by_test_glob_and_both_artifacts_re_verify(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    work = result.workspace.path
    (work / "app" / "classifier.py").write_text(
        "def classify(text):\n    return 'other' if text else 'unknown'\n", encoding="utf-8"
    )
    (work / "tests" / "test_matching.py").write_text(
        "from app.classifier import classify\n\n\ndef test_empty():\n    assert classify('') == 'unknown'\n",
        encoding="utf-8",
    )

    diff = workspace.capture_diff(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    source = artifacts.read(app_conn, diff.source_ref).decode("utf-8")
    test = artifacts.read(app_conn, diff.test_ref).decode("utf-8")
    assert "app/classifier.py" in source
    assert "tests/test_matching.py" not in source
    assert "tests/test_matching.py" in test
    assert "app/classifier.py" not in test
    # The registrations are content-addressed: the hash on the row is the hash of the bytes.
    assert hashlib.sha256(source.encode("utf-8")).hexdigest() == diff.source_sha256
    assert hashlib.sha256(test.encode("utf-8")).hexdigest() == diff.test_sha256
    assert diff.test_files == ("tests/test_matching.py",)
    assert set(diff.files_changed) == {"app/classifier.py", "tests/test_matching.py"}
    assert diff.insertions > 0 and diff.deletions > 0
    # An untracked test file is captured before anyone commits it.
    assert git("status", "--porcelain", cwd=work).strip()


def test_diff_of_an_untouched_workspace_is_two_empty_artifacts(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    diff = workspace.capture_diff(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert artifacts.read(app_conn, diff.source_ref) == b""
    assert artifacts.read(app_conn, diff.test_ref) == b""
    assert diff.files_changed == ()


def test_a_binary_file_is_listed_and_not_counted(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    (result.workspace.path / "data.bin").write_bytes(b"\x00\x01\x02binary")

    diff = workspace.capture_diff(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert diff.binary_files == ("data.bin",)
    assert diff.insertions == 0 and diff.deletions == 0


def test_artifact_read_refuses_bytes_that_do_not_hash(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    (result.workspace.path / "README.md").write_text("# demo\n\nedited\n", encoding="utf-8")
    diff = workspace.capture_diff(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    row = app_conn.execute("SELECT uri FROM artifact WHERE id = %s", (diff.source_ref,)).fetchone()
    path = paths.artifacts_dir().parent / row["uri"]
    path.write_bytes(b"tampered")

    with pytest.raises(Refusal) as caught:
        artifacts.read(app_conn, diff.source_ref)

    assert caught.value.code == "ARTIFACT_INVALID"
    assert "hash" in caught.value.message


# ---------------------------------------------------------------------------
# AC-E1-06: only wt/<task>, and release after the close
# ---------------------------------------------------------------------------


def test_release_refuses_a_live_task(app_conn, platform):
    loaded, base, _repo, _cfg = platform
    seed(app_conn, "T-000101", base)
    workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    with pytest.raises(Refusal) as caught:
        workspace.release(app_conn, "T-000101", config=loaded)
    app_conn.rollback()

    assert caught.value.code == CONFLICT
    assert "after the task closes" in caught.value.message
    assert paths.workspace_path("T-000101").is_dir()


def test_release_removes_the_worktree_and_nothing_else(app_conn, platform):
    loaded, base, repo, _cfg = platform
    source_head = git("rev-parse", "HEAD", cwd=repo).strip()
    source_status = git("status", "--porcelain", cwd=repo).strip()
    seed(app_conn, "T-000101", base)
    result = workspace.prepare(app_conn, "T-000101", config=loaded)
    app_conn.commit()
    (result.workspace.path / "README.md").write_text("# demo\n\nedited\n", encoding="utf-8")
    workspace.commit(app_conn, "T-000101", message="demo: edit")
    app_conn.commit()
    # The close records the worktree action (T-18's `worktree` field); only then is a release allowed.
    tasks.park(app_conn, "T-000101", reason="approval", note="demo: closing the task")
    tasks.cancel(app_conn, "T-000101", note="demo: remove the worktree", worktree=workspace.WORKTREE_REMOVED)
    app_conn.commit()

    report = workspace.release(app_conn, "T-000101", config=loaded)
    app_conn.commit()

    assert report.removed
    assert report.branch_deleted
    assert not paths.workspace_path("T-000101").exists()
    assert report.other_worktrees == ()
    assert report.source_clean is True
    # The owner's repository is exactly as it was: same HEAD, same status, no worktree, no branch.
    assert git("rev-parse", "HEAD", cwd=repo).strip() == source_head
    assert git("status", "--porcelain", cwd=repo).strip() == source_status
    assert "T-000101" not in git("worktree", "list", cwd=repo)
    assert "task/T-000101" not in git("branch", "--list", cwd=repo)


def test_workspace_path_is_derived_from_the_task_id_only():
    with pytest.raises(Refusal) as caught:
        paths.workspace_path("../escape")
    assert caught.value.code == PROTOCOL
    assert paths.workspace_path("T-000123") == paths.worktrees_dir() / "T-000123"


# ---------------------------------------------------------------------------
# The console: the same behaviour through `steerme workspace …`, including the recorded refusal
# ---------------------------------------------------------------------------


def _cli(monkeypatch, config_repo: Path) -> None:
    """Point the console at the fixture configuration repository and the test store."""
    from conftest import TEST_APP_DSN

    monkeypatch.setenv("STEERME_DSN", TEST_APP_DSN)
    monkeypatch.setattr(paths, "repo_root", lambda: config_repo)


def test_console_prepare_verify_diff_and_commit(app_conn, platform, monkeypatch, capsys):
    loaded, base, _repo, config_repo = platform
    seed(app_conn, "T-000101", base)
    app_conn.commit()
    _cli(monkeypatch, config_repo)

    assert cli.main(["workspace", "prepare", "T-000101"]) == 0
    prepared = capsys.readouterr().out
    assert "workspace     wt/T-000101" in prepared
    assert "action        prepared" in prepared
    assert "tree          clean" in prepared

    assert cli.main(["workspace", "verify", "T-000101"]) == 0
    assert "V0            ok" in capsys.readouterr().out

    written = paths.workspace_path("T-000101") / "README.md"
    written.write_text("# demo\n\nconsole path\n", encoding="utf-8")
    assert cli.main(["workspace", "diff", "T-000101", "--verify"]) == 0
    diff_output = capsys.readouterr().out
    assert "source.diff" in diff_output and "sha256 ok" in diff_output

    assert cli.main(["workspace", "commit", "T-000101", "--message", "demo: console path"]) == 0
    commit_output = capsys.readouterr().out
    assert "Task-Id       T-000101" in commit_output
    assert "Run-Id        none" in commit_output
    assert "Risk-Tier     RSK1" in commit_output


def test_console_refusal_exits_three_and_keeps_the_record(app_conn, platform, monkeypatch, capsys):
    loaded, _base, _repo, config_repo = platform
    del loaded
    missing = "0" * 39 + "1"
    seed(app_conn, "T-000104", missing)
    app_conn.commit()
    _cli(monkeypatch, config_repo)

    assert cli.main(["workspace", "prepare", "T-000104"]) == 3
    captured = capsys.readouterr()
    assert "REFUSED [RQ-07]" in captured.err
    assert missing in captured.err
    # The console commits on a refusal: the coded record survives even though the exit is 3.
    refused = events(app_conn, "T-000104", "intake.refused")
    assert len(refused) == 1
    assert refused[0]["payload"]["code"] == workspace.RQ_REPOSITORY_NOT_READY
    assert not paths.workspace_path("T-000104").exists()
