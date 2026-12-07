"""Filesystem locations the platform owns.

Design: ``design/data-model.md`` §2.1 — runtime files live under ``%USERPROFILE%\\aut\\`` so the
platform never writes inside the repository. E0.1 uses ``run/`` for the stop request and
``artifacts/`` for content-addressed bytes. Both are overridable by environment for tests and for a
second checkout: ``STEERME_HOME``, and ``STEERME_ROOT`` for the repository root.

E1.1 adds the two workspace locations of ``design/data-model.md`` §5's ``projects.yaml`` record:
``repos/`` holds one mirror clone per repository id, ``wt/<task>`` one pinned worktree per task
(``design/interfaces.md`` §5.1, I-4 ``prepare``). :func:`workspace_path` is the **only** function
that turns a task id into a path, so a worktree can never be created outside ``wt/``.
"""

from __future__ import annotations

import os
import re
from pathlib import Path

from .refusal import PLATFORM_ROOT_NOT_FOUND, PROTOCOL, RUN_DIR_UNAVAILABLE, Refusal

#: The task id's shape (``design/data-model.md`` §2.2: opaque, short, fixed width, ``T-`` prefix).
TASK_ID_PATTERN = re.compile(r"^T-[0-9]{6}$")


def repo_root() -> Path:
    """The platform repository root (pyproject.toml + migrations/)."""
    override = os.environ.get("STEERME_ROOT")
    if override:
        root = Path(override).resolve()
        if not (root / "migrations").is_dir():
            raise Refusal(
                PLATFORM_ROOT_NOT_FOUND,
                f"STEERME_ROOT is set to {root} but it has no migrations/ directory",
            )
        return root
    for parent in Path(__file__).resolve().parents:
        if (parent / "pyproject.toml").is_file() and (parent / "migrations").is_dir():
            return parent
    raise Refusal(
        PLATFORM_ROOT_NOT_FOUND,
        "cannot find the platform repository root from the installed package",
        detail="expected a parent directory holding pyproject.toml and migrations/",
    )


def aut_home() -> Path:
    """Runtime home of the platform (``%USERPROFILE%\\aut`` by default)."""
    override = os.environ.get("STEERME_HOME")
    return Path(override).expanduser() if override else Path.home() / "aut"


def run_dir() -> Path:
    return aut_home() / "run"


def ensure_run_dir() -> Path:
    """Create the runtime directory, or refuse by name before anything else happens.

    The stop channel is a file in this directory, so a platform that cannot create it cannot be
    stopped cleanly. That has to be a named refusal at the front of `start`, never a traceback
    after the boot report.
    """
    directory = run_dir()
    try:
        directory.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise Refusal(
            RUN_DIR_UNAVAILABLE,
            f"cannot create the runtime directory {directory}: {exc.strerror or exc}",
            detail=(
                "the platform needs it for the stop request; set STEERME_HOME to a writable "
                "directory and try again"
            ),
        ) from exc
    return directory


def stop_request_file() -> Path:
    """The file `steerme stop` creates and a running platform polls for.

    No inbound listener exists (D-042), so a local file is the stop channel; it carries no state
    and is removed by whichever side sees it first.
    """
    return run_dir() / "stop.request"


def artifacts_dir() -> Path:
    return aut_home() / "artifacts"


def repos_dir() -> Path:
    """One mirror clone per repository id (``aut/repos/<mirror>``)."""
    return aut_home() / "repos"


def worktrees_dir() -> Path:
    """The one directory worktrees may live under (``aut/wt``)."""
    return aut_home() / "wt"


def workspace_path(task_id: str) -> Path:
    """The pinned worktree of one task: ``aut/wt/T-000123``, and nothing else.

    A task id that is not ``T-<six digits>`` is refused before any path is formed: the id is the
    only input, so a traversal (``../``), an absolute path or a second segment cannot reach the
    filesystem (AC-E1-06: every path the workspace manager writes is under ``wt/<task>``).
    """
    if not isinstance(task_id, str) or TASK_ID_PATTERN.match(task_id) is None:
        raise Refusal(
            PROTOCOL,
            f"task id {task_id!r} is not of the form T-000000; a worktree path is derived only from a task id",
            detail="the workspace manager writes under aut/wt/<task> and nowhere else",
        )
    return worktrees_dir() / task_id
