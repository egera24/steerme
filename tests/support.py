"""Shared E1 test scaffolding: a real local repository, a real workspace, a real task row.

Not a fixture module (pytest only loads those from ``conftest.py``): these are plain helpers so the
E1.6 tests can build a real change — the same discipline ``test_workspace.py`` follows (a real git
repository, the real code, the real store; a stub would prove nothing, D-012).
"""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

from steerme import config, workspace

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


def make_upstream(root: Path) -> tuple[Path, str]:
    """A repository whose classifier is wrong: 'unhappy' is reported as 'other'."""
    repo = root / "upstream"
    (repo / "app").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "app" / "classifier.py").write_text(
        "def classify(text):\n    return 'other'\n", encoding="utf-8"
    )
    (repo / "tests" / "test_classifier.py").write_text(
        "from app.classifier import classify\n\n\ndef test_classify():\n"
        "    assert classify('x') == 'other'\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text("# demo\n", encoding="utf-8")
    (repo / ".gitignore").write_text(".venv/\n__pycache__/\n.pytest_cache/\n", encoding="utf-8")
    # The suite imports the app package from the repository root, which is also how the owner runs it.
    (repo / "conftest.py").write_text(
        "import pathlib, sys\n\nsys.path.insert(0, str(pathlib.Path(__file__).parent))\n",
        encoding="utf-8",
    )
    git("init", "-q", cwd=repo)
    git("checkout", "-q", "-b", "main", cwd=repo)
    git("add", "-A", cwd=repo)
    git(
        "-c", "user.name=Owner", "-c", "user.email=owner@example.invalid",
        "commit", "-q", "-m", "base", cwd=repo,
    )
    base = git("rev-parse", "HEAD", cwd=repo).strip()
    return repo, base


def make_config(root: Path, upstream: Path) -> Any:
    repo = make_config_repo(root / "cfg", GOOD, projects_text=PROJECTS.format(remote=upstream.as_posix()))
    return config.load(repo / "config", repo_root=repo)


def python_command() -> str:
    import sys

    return f'"{Path(sys.executable)}" -m pytest -q'


def seed_change_task(
    conn,
    task_id: str,
    base_commit: str,
    *,
    state: str = "working",
    risk_tier: str = "RSK1",
    task_class: str = "TC-01",
) -> None:
    """A task with a real request (a pytest command) and two executable ACs."""
    seed_task(
        conn,
        task_id=task_id,
        state=state,
        risk_tier=risk_tier,
        task_class=task_class,
        repo_id="demo",
        base_commit=base_commit,
        request_payload={
            "request": {
                "task_key": f"key-{task_id}",
                "intent": "the classifier reports an unhappy ticket as 'other'",
                "verification": {
                    "commands": [{"command": python_command(), "env": "local", "timeout_s": 300}]
                },
            },
            "untrusted": {},
        },
        acceptance_payload={
            "criteria": [
                {
                    "id": 1,
                    "check": "assertion:tests/test_classifier.py::test_unhappy_is_negative",
                    "binding_kind": "assertion",
                    "given": "the classifier",
                    "when": "it sees an unhappy ticket",
                    "then": "the sentiment",
                    "shall": "be negative",
                },
                {
                    "id": 2,
                    "check": "exec:python -m pytest -q",
                    "binding_kind": "exec",
                    "given": "the repository",
                    "when": "the suite runs",
                    "then": "the exit code",
                    "shall": "be 0",
                },
            ]
        },
    )
    conn.commit()


def make_change(conn, task_id: str, loaded) -> workspace.DiffSet:
    """Prepare the worktree and write the change into it (source + a new test)."""
    prepared = workspace.prepare(conn, task_id, config=loaded)
    path = prepared.workspace.path
    (path / "app" / "classifier.py").write_text(
        "def classify(text):\n"
        "    if 'unhappy' in text:\n"
        "        return 'negative'\n"
        "    return 'other'\n",
        encoding="utf-8",
    )
    (path / "tests" / "test_classifier.py").write_text(
        "from app.classifier import classify\n\n\n"
        "def test_classify():\n    assert classify('x') == 'other'\n\n\n"
        "def test_unhappy_is_negative():\n    assert classify('unhappy') == 'negative'\n",
        encoding="utf-8",
    )
    return workspace.capture_diff(conn, task_id, config=loaded)
