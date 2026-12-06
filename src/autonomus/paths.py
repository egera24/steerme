"""Filesystem locations the platform owns.

Design: ``design/data-model.md`` §2.1 — runtime files live under ``%USERPROFILE%\\aut\\`` so the
platform never writes inside the repository. E0.1 uses ``run/`` for the stop request and
``artifacts/`` for content-addressed bytes. Both are overridable by environment for tests and for a
second checkout: ``AUTONOMUS_HOME``, and ``AUTONOMUS_ROOT`` for the repository root.
"""

from __future__ import annotations

import os
from pathlib import Path

from .refusal import PLATFORM_ROOT_NOT_FOUND, RUN_DIR_UNAVAILABLE, Refusal


def repo_root() -> Path:
    """The platform repository root (pyproject.toml + migrations/)."""
    override = os.environ.get("AUTONOMUS_ROOT")
    if override:
        root = Path(override).resolve()
        if not (root / "migrations").is_dir():
            raise Refusal(
                PLATFORM_ROOT_NOT_FOUND,
                f"AUTONOMUS_ROOT is set to {root} but it has no migrations/ directory",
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
    override = os.environ.get("AUTONOMUS_HOME")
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
                "the platform needs it for the stop request; set AUTONOMUS_HOME to a writable "
                "directory and try again"
            ),
        ) from exc
    return directory


def stop_request_file() -> Path:
    """The file `autonomus stop` creates and a running platform polls for.

    No inbound listener exists (D-042), so a local file is the stop channel; it carries no state
    and is removed by whichever side sees it first.
    """
    return run_dir() / "stop.request"


def artifacts_dir() -> Path:
    return aut_home() / "artifacts"
