"""The workspace manager — mirror, pinned worktree, provenance, diff split, commit (E1.1).

Normative sources: ``design/interfaces.md`` §5.1 (I-4 ``Delivery/v1``: ``prepare``, ``capture_diff``,
``commit``, ``release``; at E1 only those four exist — **no push, no PR, no merge**),
``design/data-model.md`` §5 (``projects.yaml``: mirror, remote, visibility, delivery target,
test-path globs, known-failing list), §6 (artifacts and the filesystem), ``design/state-machine.md``
§4 (T-06's environment guard: base SHA present, clean tree, toolchain), §5 (the Environment guard's
failure is ``closed(failed)`` at T-06 preconditions or ``parked(upstream)``), §7.3 (a missing
worktree is rebuilt from the commit when possible), ``design/events.md`` ``workspace.ready``, and
``design/task-taxonomy.md`` §7 (``RQ-07`` repository not ready, ``RQ-10`` verification contract
unavailable).

What this module guarantees:

- **One mirror per repository, one worktree per task, and the path is derived only from the task
  id** (``aut/repos/<mirror>`` and ``aut/wt/<task>``; :func:`steerme.paths.workspace_path` refuses
  anything that is not ``T-000000``). Nothing here writes inside the owner's repository.
- **``prepare`` is idempotent on ``(repo, task_id)``**: a second call returns the same worktree and
  appends no second ``workspace.ready``. It refuses rather than overwrite a directory it did not
  create, and it **rebuilds** a deleted worktree from its branch (recorded as ``rebuilt``), which is
  the design's ``missing_workspace`` verdict taking the "rebuild from the commit" path.
- **V0 provenance before the workspace is used**: the base commit is in the mirror, the worktree is
  checked out at it, the tree is clean, and every command the request declares resolves. A failure
  is a **coded refusal** (``RQ-07`` tree/commit/access, ``RQ-10`` missing tool) written as a refusal
  record + ``intake.refused`` event, with nothing left half-built. **The state change is not made
  here**: the claim path (T-06's guard) and the reconcile/repair loop own T-23/park(upstream), and
  they exist from E1.2/E1.4.
- **The diff splits by the project's test-path globs** into ``source.diff`` and ``test.diff``,
  registered as content-addressed artifacts; the split covers uncommitted and untracked files, so a
  new test file is in ``test.diff`` before anyone commits it.
- **``commit`` is the platform's**: a machine identity and the ``Task-Id``/``Run-Id``/``Risk-Tier``
  trailers (D-025: the harness never commits; ``interfaces.md`` §5.2). The trailers are read back
  from the commit with ``git log --format=%(trailers:…)`` afterwards, never assumed.
- **``release`` touches ``wt/<task>`` only**, and happens **after the task closes**, because the
  close transition is what records the worktree action (``task.transitioned``'s ``worktree``
  field). A release before the close would leave a removal no record names.

Test-path globs use :mod:`fnmatch` semantics, where ``*`` also crosses ``/``; ``tests/**`` therefore
matches ``tests/a/b.py``. That reading is stated here because a glob dialect is a contract.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import shutil
import subprocess
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import psycopg

from . import artifacts, eventlog, paths
from .canonical import canonical_json_bytes
from .refusal import CONFLICT, PROTOCOL, Refusal
from .taxonomy import code_record

#: The platform's commit identity (``design/interfaces.md`` §5.2: a machine identity, never the
#: owner's). A name and an address, not a credential: nothing here is secret.
MACHINE_NAME = "SteerMe"
MACHINE_EMAIL = "steerme@localhost"

#: The trailers every platform commit carries (``interfaces.md`` §5.2). Order is stable because a
#: reader — a human or a test — greps them out of the commit message.
TRAILER_TASK = "Task-Id"
TRAILER_RUN = "Run-Id"
TRAILER_RISK = "Risk-Tier"

#: The run id recorded when the task has no run yet (a workspace may be prepared before a claim):
#: one vocabulary value, the same way E0 records ``run.harness = 'none'``.
NO_RUN_ID = "none"

#: The isolation label of an E1.1 worktree. No harness runs in it yet (E1.2 starts one), and the
#: isolation tiers themselves are E4/E7 (``design/data-model.md`` §2.3); ``T0`` is the honest value.
ISOLATION_TIER = "T0"
ISOLATION_LABEL = "local worktree, no harness: E1.1 prepares it; isolation tiers are E4/E7"

#: The business codes V0 refuses with (``design/task-taxonomy.md`` §7.1). No new code is invented.
RQ_REPOSITORY_NOT_READY = "RQ-07"
RQ_VERIFICATION_UNAVAILABLE = "RQ-10"

#: ``task.transitioned``'s ``worktree`` value a close records when the worktree was removed.
WORKTREE_REMOVED = "removed"


# ---------------------------------------------------------------------------
# The project record (config/projects.yaml)
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProjectRecord:
    """One repository of ``design/data-model.md`` §5, as the workspace manager needs it."""

    repo_id: str
    mirror: str
    remote: str
    visibility: str
    delivery_target: str
    test_paths: tuple[str, ...]
    known_failing: tuple[str, ...]

    @property
    def mirror_path(self) -> Path:
        return paths.repos_dir() / self.mirror


def projects(config: Any) -> dict[str, ProjectRecord]:
    """Every configured repository, keyed by repo id. ``config`` is a ``config.Config``."""
    data = config.key("projects.yaml", "projects")
    return {
        repo_id: ProjectRecord(
            repo_id=repo_id,
            mirror=record["mirror"],
            remote=record["remote"],
            visibility=record["visibility"],
            delivery_target=record["delivery_target"],
            test_paths=tuple(record["test_paths"]),
            known_failing=tuple(record["known_failing"]),
        )
        for repo_id, record in data.items()
    }


def project_record(config: Any, repo_id: str) -> ProjectRecord:
    """The record for one repo id, or an ``RQ-07`` refusal naming the missing record."""
    configured = projects(config)
    record = configured.get(repo_id)
    if record is None:
        raise Refusal(
            RQ_REPOSITORY_NOT_READY,
            f"no project record for repo_id {repo_id!r}",
            detail=(
                "projects.yaml has no entry for this repository, so no mirror or worktree can be "
                f"prepared; configured ids: {', '.join(sorted(configured)) or 'none'}"
            ),
        )
    return record


# ---------------------------------------------------------------------------
# The workspace record
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Workspace:
    """The pinned worktree of one task (``design/interfaces.md`` §5.1's ``Workspace``)."""

    workspace_ref: str  # "wt/T-000123", relative to the platform's runtime home
    path: Path
    branch: str
    base_commit: str
    repo_id: str
    isolation_tier: str = ISOLATION_TIER


@dataclass(frozen=True)
class Provenance:
    """What V0 read: the base and head commits, the tree state and the declared toolchain."""

    base_commit: str
    head_commit: str
    branch: str
    clean: bool
    changed_paths: tuple[str, ...] = ()
    toolchain: tuple[str, ...] = ()
    missing_toolchain: tuple[str, ...] = ()

    def render(self) -> str:
        lines = [
            f"base commit   {self.base_commit}",
            f"head commit   {self.head_commit}"
            + ("" if self.head_commit == self.base_commit else " (moved off the base: a commit was made)"),
            f"branch        {self.branch}",
        ]
        if self.clean:
            lines.append("tree          clean")
        else:
            lines.append(f"tree          DIRTY ({len(self.changed_paths)} path(s))")
            for item in self.changed_paths[:10]:
                lines.append(f"  {item}")
            if len(self.changed_paths) > 10:
                lines.append(f"  … {len(self.changed_paths) - 10} more")
        if self.toolchain:
            lines.append(f"toolchain     {' '.join(self.toolchain)}")
        if self.missing_toolchain:
            lines.append(f"toolchain     MISSING {' '.join(self.missing_toolchain)}")
        return "\n".join(lines)


@dataclass(frozen=True)
class PrepareResult:
    workspace: Workspace
    action: str  # "prepared" | "existing" | "rebuilt"
    event_seq: int | None
    provenance: Provenance

    def render(self) -> str:
        return "\n".join(
            [
                f"workspace     {self.workspace.workspace_ref}  {self.workspace.path}",
                f"branch        {self.workspace.branch}",
                f"base commit   {self.workspace.base_commit}",
                f"action        {self.action}"
                + (f" (workspace.ready seq {self.event_seq})" if self.event_seq else ""),
            ]
        )


@dataclass(frozen=True)
class DiffSet:
    """``design/interfaces.md`` §5.1's ``DiffSet``, as E1.1 produces it."""

    source_ref: str
    test_ref: str
    source_sha256: str
    test_sha256: str
    files_changed: tuple[str, ...]
    test_files: tuple[str, ...]
    insertions: int
    deletions: int
    binary_files: tuple[str, ...] = field(default_factory=tuple)

    def render(self) -> str:
        source_files = [item for item in self.files_changed if item not in self.test_files]
        return "\n".join(
            [
                f"source.diff   {self.source_ref}  {self.source_sha256}  ({len(source_files)} file(s), "
                f"+{self.insertions}/-{self.deletions})",
                f"test.diff     {self.test_ref}  {self.test_sha256}  ({len(self.test_files)} file(s))",
                f"files         {' '.join(self.files_changed) or 'none'}",
                f"binary        {' '.join(self.binary_files) or 'none'}",
            ]
        )


@dataclass(frozen=True)
class CommitRef:
    """``design/interfaces.md`` §5.1's ``CommitRef``, verified by reading the commit back."""

    sha: str
    branch: str
    author: str
    trailers: dict[str, str]
    message_ref: str | None
    files_changed: tuple[str, ...]

    def render(self) -> str:
        lines = [f"commit        {self.sha}  ({self.branch})", f"author        {self.author}"]
        for key, value in self.trailers.items():
            lines.append(f"{key:<14}{value}")
        if self.message_ref:
            lines.append(f"message       {self.message_ref}")
        lines.append(f"files         {' '.join(self.files_changed) or 'none'}")
        return "\n".join(lines)


@dataclass(frozen=True)
class ReleaseReport:
    task_id: str
    path: Path
    branch: str
    removed: bool
    branch_before: bool
    branch_after: bool
    other_worktrees: tuple[str, ...]
    source_clean: bool | None

    @property
    def branch_deleted(self) -> bool:
        return self.branch_before and not self.branch_after

    def render(self) -> str:
        if self.source_clean is None:
            source = "not a local path: not checked"
        else:
            source = "clean" if self.source_clean else "NOT CLEAN (a change outside this workspace)"
        if not self.branch_before:
            branch = "no branch (nothing to delete)"
        elif self.branch_deleted:
            branch = "deleted"
        else:
            branch = "STILL PRESENT (delete it by hand; the task's branch outlived its worktree)"
        return "\n".join(
            [
                f"worktree      {self.path}  {'removed' if self.removed else 'already absent'}",
                f"branch        {self.branch}  {branch}",
                f"worktrees     {', '.join(self.other_worktrees) or 'none (the mirror only)'}",
                f"source repo   {source}",
            ]
        )


# ---------------------------------------------------------------------------
# git plumbing
# ---------------------------------------------------------------------------


def _run_git(
    args: list[str],
    *,
    cwd: Path | None = None,
    what: str,
    code: str = PROTOCOL,
    input_text: str | None = None,
) -> tuple[str, str, int]:
    """Run one git command; return ``(stdout, stderr, returncode)`` without raising on a non-zero.

    stdout is returned **unmodified**: a diff is content, and stripping it would change the last
    line's trailing space and make the artifact differ from the patch git printed.
    """
    argv = ["git", *args]
    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            input=input_text,
            # git must never inherit the caller's stdin: a closed or exhausted pipe makes the
            # local transport's helper process fail with "Could not read from remote repository",
            # and an inherited terminal would let a prompt hang a headless run. `commit -F -` gets
            # a pipe from `input=` above; everything else reads nothing.
            stdin=subprocess.DEVNULL if input_text is None else None,
            capture_output=True,
            check=False,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except OSError as exc:
        raise Refusal(
            code,
            f"git is not available, so the {what} cannot be done ({exc.strerror or exc})",
            detail="install git; the workspace manager has no other way to pin a tree",
        ) from exc
    return completed.stdout, completed.stderr, completed.returncode


def _git(args: list[str], *, cwd: Path | None = None, what: str, code: str = PROTOCOL) -> str:
    """Run git and return its trimmed stdout, or refuse with git's own error line."""
    stdout, stderr, returncode = _run_git(args, cwd=cwd, what=what, code=code)
    if returncode != 0:
        raise Refusal(
            code, f"{what} failed: {_error_line(stderr, returncode)}", detail=_detail(stderr)
        )
    return stdout.strip()


def _error_line(stderr: str, returncode: int) -> str:
    """The line a reader needs: git's ``fatal:``/``error:`` line, else its last line.

    ``git`` writes progress ("Cloning into …") to stderr too, so the **first** line is usually not
    the failure; taking it would hide the reason behind the progress note.
    """
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    fatal = [
        line for line in lines if line.lower().startswith(("fatal:", "error:", "panic:"))
    ]
    if fatal:
        return fatal[-1]
    return lines[-1] if lines else f"exit {returncode}"


def _detail(stderr: str) -> str | None:
    lines = [line.strip() for line in stderr.splitlines() if line.strip()]
    return " / ".join(lines[-3:]) if lines else None


def _has_commit(mirror: Path, commit: str) -> bool:
    _stdout, _stderr, returncode = _run_git(
        ["-C", str(mirror), "cat-file", "-e", f"{commit}^{{commit}}"], what="the base commit check"
    )
    return returncode == 0


# ---------------------------------------------------------------------------
# Refusals: the coded record, then the exception
# ---------------------------------------------------------------------------


def _refusal_code_ok(code: str) -> None:
    try:
        code_record(code)
    except KeyError as exc:  # pragma: no cover - a programming error, not a workspace state
        raise Refusal(PROTOCOL, f"{code!r} is not a coded refusal or escalation") from exc


def _record_refusal(
    conn: psycopg.Connection,
    task: dict[str, Any],
    *,
    code: str,
    field_or_hazard: str,
    what_would_unblock: str,
    detail: dict[str, Any] | None = None,
) -> str:
    """Write the refusal record as an artifact and ``intake.refused``; return the artifact id.

    ``design/task-taxonomy.md`` §7.3: one row per refusal or escalation, append-only and part of the
    audit packet. The existing vocabulary already carries a post-intake coded refusal this way (E0.4
    reading 5, ``reviewer_unavailable``): ``intake.refused`` + the code + an evidence artifact. No
    new event type and no new table.
    """
    _refusal_code_ok(code)
    record = code_record(code)
    payload = {
        "code": code,
        "task_key": task["task_key"],
        "task_id": task["id"],
        "decider_role": record.decider,
        "decider_kind": record.decider_kind,
        "field_or_hazard": field_or_hazard,
        "what_would_unblock": what_would_unblock,
        "detail": detail or {},
        "requested_by": task["owner_id"],
        "data_class": task["data_class"],
        "linked_task": task["id"],
    }
    artifact = artifacts.register(
        conn,
        canonical_json_bytes(payload),
        kind="evidence",
        scope="task",
        data_class=task["data_class"],
        media_type="application/json",
        task_id=task["id"],
    )
    eventlog.append(
        conn,
        type="intake.refused",
        actor="system",
        data_class=task["data_class"],
        task_id=task["id"],
        payload={
            "code": code,
            "decider_role": record.decider,
            "decider_kind": record.decider_kind,
            "field_or_hazard": field_or_hazard,
            "what_would_unblock": what_would_unblock,
            "evidence_ref": artifact.id,
            "retryable": not (record.retry_rule or "").lower().startswith("never"),
            "task_key": task["task_key"],
            "stage": "workspace",
            "detail": detail or None,
        },
    )
    return artifact.id


# ---------------------------------------------------------------------------
# The task's facts
# ---------------------------------------------------------------------------


def _task_row(conn: psycopg.Connection, task_id: str, *, for_update: bool = False) -> dict[str, Any]:
    sql = "SELECT * FROM task WHERE id = %s" + (" FOR UPDATE" if for_update else "")
    row = conn.execute(sql, (task_id,)).fetchone()
    if row is None:
        raise Refusal(CONFLICT, f"task {task_id} does not exist")
    return row


def _workspace_ref(task_id: str) -> str:
    return f"wt/{task_id}"


def _ready_event(conn: psycopg.Connection, task_id: str) -> dict[str, Any] | None:
    return conn.execute(
        "SELECT seq, payload FROM event WHERE task_id = %s AND type = 'workspace.ready' "
        "ORDER BY seq DESC LIMIT 1",
        (task_id,),
    ).fetchone()


def _recorded_workspace(conn: psycopg.Connection, task_id: str) -> dict[str, Any]:
    """The last ``workspace.ready`` payload, or a ``conflict`` naming what is missing."""
    row = _ready_event(conn, task_id)
    if row is None:
        raise Refusal(
            CONFLICT,
            f"task {task_id} has no workspace: run 'steerme workspace prepare {task_id}' first",
        )
    return row["payload"]


def _workspace_from_payload(task_id: str, payload: dict[str, Any]) -> Workspace:
    """Rebuild the workspace record, refusing a record whose ref is not this task's derived path."""
    expected = _workspace_ref(task_id)
    if payload.get("workspace_ref") != expected:
        raise Refusal(
            CONFLICT,
            f"the recorded workspace is {payload.get('workspace_ref')!r}, not {expected!r}",
            detail="a worktree path is derived from the task id only; this record cannot be trusted",
        )
    return Workspace(
        workspace_ref=expected,
        path=paths.workspace_path(task_id),
        branch=str(payload.get("branch") or f"task/{task_id}"),
        base_commit=str(payload.get("base_commit") or ""),
        repo_id=str(payload.get("repo_id") or ""),
        isolation_tier=str(payload.get("isolation_tier") or ISOLATION_TIER),
    )


def _run_id(conn: psycopg.Connection, task_id: str) -> str:
    row = conn.execute(
        "SELECT id FROM run WHERE task_id = %s ORDER BY started_at DESC, id DESC LIMIT 1",
        (task_id,),
    ).fetchone()
    return row["id"] if row is not None else NO_RUN_ID


# ---------------------------------------------------------------------------
# Mirror and worktree
# ---------------------------------------------------------------------------


def _ensure_mirror(record: ProjectRecord, base_commit: str) -> Path:
    """Clone the mirror once; then make sure the base commit is present (fetch once if not)."""
    mirror = record.mirror_path
    if mirror.exists():
        if not (mirror / "HEAD").is_file():
            raise Refusal(
                PROTOCOL,
                f"the mirror path {mirror} exists but is not a git repository",
                detail="move it aside; the platform does not overwrite a directory it did not create",
            )
    else:
        mirror.parent.mkdir(parents=True, exist_ok=True)
        source = Path(record.remote)
        if source.is_dir():
            # A **local** source is mirrored by copying its object database, not by asking git to
            # clone it. `git clone` of a local path uses the local transport, which starts a helper
            # process; on a busy Windows machine that helper intermittently fails to start and git
            # reports the misleading "Could not read from remote repository" (observed in suite runs
            # where the same clone succeeds from a shell). A copy cannot fail that way, and a local
            # repository is the owner's normal case. A remote source still clones.
            _copy_local_mirror(source, mirror)
        else:
            _git(
                ["clone", "--mirror", record.remote, str(mirror)],
                what=f"the mirror clone of {record.repo_id!r} from {record.remote}",
                code=RQ_REPOSITORY_NOT_READY,
            )
    if _has_commit(mirror, base_commit):
        return mirror
    try:
        _git(
            ["-C", str(mirror), "fetch", "--prune", "--tags", "origin"],
            what=f"the mirror fetch of {record.repo_id!r}",
            code=RQ_REPOSITORY_NOT_READY,
        )
    except Refusal:
        # The fetch is the *refresh*; its failure is not more interesting than the fact the base
        # commit is absent, so the refusal below (which names the commit) is the one a reader gets.
        pass
    if not _has_commit(mirror, base_commit):
        raise Refusal(
            RQ_REPOSITORY_NOT_READY,
            f"base commit {base_commit} is not in the mirror of {record.repo_id!r} after a fetch",
            detail=(
                f"the mirror is {mirror} (remote {record.remote}); the task's base_commit must be a "
                "commit that exists in that repository — fix the task or the remote, then prepare again"
            ),
        )
    return mirror


def _copy_local_mirror(source: Path, mirror: Path) -> None:
    """Mirror a local repository by copying its object database (no transport helper).

    The mirror is the same shape ``git clone --mirror`` produces (bare, ``origin`` pointing at the
    source, every ref copied), so ``git worktree add`` and ``git fetch origin`` work on it afterwards.
    """
    git_dir = source / ".git"
    if not git_dir.is_dir():
        raise Refusal(
            RQ_REPOSITORY_NOT_READY,
            f"{source} is not a git checkout (no .git directory)",
            detail=(
                "the configured remote must be a repository or a directory inside one; on Windows a "
                "typo in the path can silently resolve to another folder"
            ),
        )
    try:
        shutil.copytree(git_dir, mirror, symlinks=True)
    except OSError as exc:
        shutil.rmtree(mirror, ignore_errors=True)
        raise Refusal(
            RQ_REPOSITORY_NOT_READY,
            f"cannot copy the mirror of {source} to {mirror}: {exc.strerror or exc}",
        ) from exc
    _git(["-C", str(mirror), "config", "core.bare", "true"], what="the mirror's bare flag")
    _git(
        ["-C", str(mirror), "config", "remote.origin.url", str(source)],
        what="the mirror's origin",
    )
    _git(
        ["-C", str(mirror), "config", "remote.origin.fetch", "+refs/*:refs/*"],
        what="the mirror's fetch refspec",
    )


def _branch_of(mirror: Path, branch: str) -> str | None:
    _stdout, _stderr, returncode = _run_git(
        ["-C", str(mirror), "rev-parse", "--verify", "--quiet", f"refs/heads/{branch}"],
        what="the branch check",
    )
    return branch if returncode == 0 else None


def _ensure_worktree(
    mirror: Path, task_id: str, branch: str, base_commit: str
) -> tuple[Path, bool]:
    """Create the worktree, or rebuild a deleted one from its branch. Returns ``(path, rebuilt)``."""
    path = paths.workspace_path(task_id)
    if path.exists():
        raise Refusal(
            CONFLICT,
            f"the worktree path {path} already exists and the task has no recorded workspace",
            detail=(
                "the platform never overwrites a directory it did not create; move it aside, or "
                f"'steerme workspace prepare {task_id}' for a task that already has a workspace"
            ),
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    if _branch_of(mirror, branch) is None:
        _git(
            ["-C", str(mirror), "worktree", "add", "-b", branch, str(path), base_commit],
            what=f"the worktree creation for {task_id} at {base_commit}",
            code=RQ_REPOSITORY_NOT_READY,
        )
        return path, False
    # The branch survives its worktree (a directory deleted by hand, or a crash): re-attach it
    # rather than reset it — the branch holds the work, and the design's verdict for a missing
    # directory is "rebuild from the commit if possible" (state-machine.md §7.3).
    _git(["-C", str(mirror), "worktree", "prune"], what="the worktree prune")
    _git(
        ["-C", str(mirror), "worktree", "add", str(path), branch],
        what=f"the worktree rebuild for {task_id} on branch {branch}",
        code=RQ_REPOSITORY_NOT_READY,
    )
    return path, True


# ---------------------------------------------------------------------------
# V0 — the provenance check
# ---------------------------------------------------------------------------


def _declared_commands(conn: psycopg.Connection, task: dict[str, Any]) -> list[str]:
    """The verification commands the task's own request declares (the request artifact).

    ``intake.as_artifact`` writes ``{"request": <the submitted request>, "untrusted": {...}}``, so the
    commands live under ``request.verification.commands``. A document without that shape declares no
    command; it is not an error here because the requirement is on intake, not on this reader.
    """
    raw = artifacts.read(conn, task["request_ref"])
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:  # pragma: no cover - intake wrote it
        raise Refusal(PROTOCOL, f"task {task['id']}: the request artifact is not JSON ({exc})") from exc
    request = payload.get("request") if isinstance(payload, dict) else None
    if not isinstance(request, dict):
        request = payload if isinstance(payload, dict) else {}
    verification = request.get("verification") or {}
    declared: list[str] = []
    for item in verification.get("commands") or []:
        command = item.get("command") if isinstance(item, dict) else None
        if isinstance(command, str) and command.strip():
            declared.append(command.strip())
    return declared


def _command_token(command: str) -> str:
    """The executable token of a declared command, honouring quotes.

    A Windows path with spaces is quoted in a request (``"C:\\Python Projects\\Arrow\\.venv\\Scripts\\
    python.exe" -m pytest``), and splitting on whitespace would cut it into ``"C:\\Python`` — a token
    that then resolves to nothing and refuses a perfectly usable command as ``RQ-10``. ``shlex`` with
    ``posix=False`` keeps the quotes and the spaces together; the quotes are stripped afterwards.
    """
    import shlex

    try:
        parts = shlex.split(command, posix=False)
    except ValueError:  # pragma: no cover - an unbalanced quote is a malformed request
        parts = command.split()
    if not parts:
        return ""
    return parts[0].strip("\"'")


def _resolve_tool(token: str, workspace: Path) -> str | None:
    """Resolve the first token of a declared command in the worktree or on ``PATH``."""
    candidate = token.strip("\"'")
    if not candidate:
        return None
    if "/" in candidate or "\\" in candidate:
        normalised = candidate.replace("\\", "/")
        return candidate if (workspace / normalised).exists() else None
    return shutil.which(candidate)


def provenance(
    conn: psycopg.Connection,
    task: dict[str, Any],
    *,
    workspace: Path,
    base_commit: str,
) -> Provenance:
    """V0: base commit present and checked out, tree clean, declared toolchain present.

    A dirty tree is **reported**, not refused, here: the caller decides. At creation and on
    ``workspace verify`` a dirty tree is a refusal; mid-work it is the expected state.
    """
    head = _git(["-C", str(workspace), "rev-parse", "HEAD"], cwd=workspace, what="the worktree HEAD read")
    branch = _git(
        ["-C", str(workspace), "rev-parse", "--abbrev-ref", "HEAD"],
        cwd=workspace,
        what="the worktree branch read",
    )
    status, status_err, status_code = _run_git(
        ["-C", str(workspace), "status", "--porcelain"], cwd=workspace, what="the worktree status read"
    )
    if status_code != 0:  # pragma: no cover - only an unusable worktree gets here
        first = status_err.strip().splitlines()[0] if status_err.strip() else f"exit {status_code}"
        raise Refusal(PROTOCOL, f"the worktree status read failed: {first}", detail=_detail(status_err))
    # Porcelain's first two columns are the status, the third a space; the leading column of the
    # first line is significant (" M path"), so this read is not trimmed (`_git` trims stdout).
    changed = tuple(line[3:] for line in status.splitlines() if line.strip())
    declared = _declared_commands(conn, task)
    toolchain: list[str] = []
    missing: list[str] = []
    for command in declared:
        token = _command_token(command)
        if not token:
            continue
        if _resolve_tool(token, workspace) is None:
            missing.append(token)
        else:
            toolchain.append(token)
    return Provenance(
        base_commit=base_commit,
        head_commit=head,
        branch=branch,
        clean=not changed,
        changed_paths=changed,
        toolchain=tuple(dict.fromkeys(toolchain)),
        missing_toolchain=tuple(dict.fromkeys(missing)),
    )


def _assemble_refusal(
    conn: psycopg.Connection, task: dict[str, Any], refusal: Refusal
) -> Refusal:
    """Record a repository-level refusal, then hand back the refusal to raise.

    ``RQ-07`` (repository not ready) and ``RQ-10`` (verification contract unavailable) are the two
    codes V0 and the mirror/worktree steps refuse with (``design/task-taxonomy.md`` §7.1). Both are
    facts about the task's environment, so both get a coded record; any other code is a programming
    or protocol error and is raised unchanged.
    """
    if refusal.code not in (RQ_REPOSITORY_NOT_READY, RQ_VERIFICATION_UNAVAILABLE):
        return refusal
    what_would_unblock = refusal.detail or "fix the condition named in the message, then prepare again"
    evidence_ref = _record_refusal(
        conn,
        task,
        code=refusal.code,
        field_or_hazard=refusal.message,
        what_would_unblock=what_would_unblock,
    )
    return Refusal(
        refusal.code,
        refusal.message,
        detail=f"{what_would_unblock} (refusal recorded as {evidence_ref})",
    )


def _base_is_ancestor(workspace: Path, base_commit: str) -> bool:
    """Is the task's base commit behind the worktree's HEAD (or equal to it)?"""
    _stdout, _stderr, returncode = _run_git(
        ["-C", str(workspace), "merge-base", "--is-ancestor", base_commit, "HEAD"],
        what="the base ancestry check",
    )
    return returncode == 0


def _assert_v0(task: dict[str, Any], result: Provenance, *, workspace: Path) -> None:
    """Refuse when V0 fails; the caller records the coded refusal (``_assemble_refusal``)."""
    if result.base_commit and not _base_is_ancestor(workspace, result.base_commit):
        # The base must be **behind** HEAD, not equal to it: a workspace with a commit has
        # legitimately moved, while a worktree reset onto another history has lost its provenance.
        raise Refusal(
            RQ_REPOSITORY_NOT_READY,
            f"the task's base commit {result.base_commit} is not an ancestor of the worktree's "
            f"HEAD {result.head_commit}",
            detail="the worktree's history no longer starts at the pinned base; prepare the task again",
        )
    if not result.clean:
        raise Refusal(
            RQ_REPOSITORY_NOT_READY,
            f"the tree is dirty: {len(result.changed_paths)} path(s), "
            f"first {result.changed_paths[0] if result.changed_paths else '-'}",
            detail=(
                "commit the changes ('steerme workspace commit') or discard them; V0's clean-tree "
                "check is what makes a captured diff attributable to the task"
            ),
        )
    if result.missing_toolchain:
        raise Refusal(
            RQ_VERIFICATION_UNAVAILABLE,
            "the declared verification command's executable is not present: "
            + ", ".join(result.missing_toolchain),
            detail=(
                "install the tool, or declare a command that resolves inside the worktree (a "
                "workspace does not inherit ignored directories such as a .venv), then prepare again"
            ),
        )


def _discard_worktree(mirror: Path, task_id: str, branch: str, branch_created: bool) -> None:
    """Remove a worktree that failed V0, and its branch if this call created it."""
    path = paths.workspace_path(task_id)
    if path.exists():
        _stdout, _stderr, returncode = _run_git(
            ["-C", str(mirror), "worktree", "remove", "--force", str(path)],
            what="the worktree cleanup",
        )
        if returncode != 0:  # pragma: no cover - git refuses only on a lock; the fallback is honest
            shutil.rmtree(path, ignore_errors=True)
            _run_git(["-C", str(mirror), "worktree", "prune"], what="the worktree prune")
    if branch_created:
        _run_git(["-C", str(mirror), "branch", "-D", branch], what="the branch cleanup")


# ---------------------------------------------------------------------------
# prepare / verify
# ---------------------------------------------------------------------------


def prepare(
    conn: psycopg.Connection,
    task_id: str,
    *,
    config: Any,
    actor: str = "system",
) -> PrepareResult:
    """Create (or return) the task's pinned worktree; idempotent on ``(repo, task_id)``.

    Runs inside the caller's transaction: the task row is locked and, on a first prepare, the
    ``workspace.ready`` event commits with it. The mirror and the worktree are filesystem effects
    outside the transaction, so a refusal removes what this call created.
    """
    if conn.autocommit:
        raise Refusal(CONFLICT, "prepare must run inside a transaction (data-model.md §10 invariant 1)")
    task = _task_row(conn, task_id, for_update=True)
    if task["state"] == "closed":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is closed ({task['outcome']}); a closed task gets no new workspace",
        )
    base_commit = task["base_commit"]
    record = project_record(config, task["repo_id"])

    existing = _ready_event(conn, task_id)
    if existing is not None:
        workspace = _workspace_from_payload(task_id, existing["payload"])
        if workspace.path.exists():
            if not _base_is_ancestor(workspace.path, workspace.base_commit):
                head = _git(
                    ["-C", str(workspace.path), "rev-parse", "HEAD"],
                    cwd=workspace.path,
                    what="the worktree HEAD read",
                )
                raise Refusal(
                    CONFLICT,
                    f"the recorded workspace {workspace.workspace_ref} no longer descends from its "
                    f"base commit {workspace.base_commit} (HEAD is {head})",
                    detail=(
                        "the worktree's history moved; a reconcile verdict decides what happens next "
                        "(state-machine.md §7.3) — this build does not guess"
                    ),
                )
            result = provenance(conn, task, workspace=workspace.path, base_commit=base_commit)
            return PrepareResult(workspace, "existing", None, result)
        try:
            mirror = _ensure_mirror(record, base_commit)
            _path, rebuilt = _ensure_worktree(mirror, task_id, workspace.branch, base_commit)
        except Refusal as refusal:
            raise _assemble_refusal(conn, task, refusal) from refusal
        assert rebuilt
        result = provenance(conn, task, workspace=workspace.path, base_commit=base_commit)
        seq = _append_ready(conn, task, workspace, actor=actor, rebuilt=True)
        return PrepareResult(workspace, "rebuilt", seq, result)

    mirror: Path | None = None
    branch = f"task/{task_id}"
    branch_existed = False
    created = False
    try:
        mirror = _ensure_mirror(record, base_commit)
        branch_existed = _branch_of(mirror, branch) is not None
        path, rebuilt = _ensure_worktree(mirror, task_id, branch, base_commit)
        created = True
        workspace = Workspace(
            workspace_ref=_workspace_ref(task_id),
            path=path,
            branch=branch,
            base_commit=base_commit,
            repo_id=task["repo_id"],
        )
        result = provenance(conn, task, workspace=path, base_commit=base_commit)
        _assert_v0(task, result, workspace=path)
    except Refusal as refusal:
        # Remove only what this call created: a foreign directory, or a worktree that predates this
        # call, is not the platform's to delete.
        if created and mirror is not None:
            _discard_worktree(mirror, task_id, branch, branch_created=not branch_existed)
        raise _assemble_refusal(conn, task, refusal) from refusal
    seq = _append_ready(conn, task, workspace, actor=actor, rebuilt=rebuilt)
    return PrepareResult(workspace, "prepared", seq, result)


def _append_ready(
    conn: psycopg.Connection,
    task: dict[str, Any],
    workspace: Workspace,
    *,
    actor: str,
    rebuilt: bool,
) -> int:
    """``workspace.ready``: the catalogue's minimum payload, plus the repo id and a rebuild flag."""
    payload: dict[str, Any] = {
        "workspace_ref": workspace.workspace_ref,
        "branch": workspace.branch,
        "base_commit": workspace.base_commit,
        "isolation_tier": workspace.isolation_tier,
        "label": ISOLATION_LABEL,
        "repo_id": workspace.repo_id,
    }
    if rebuilt:
        payload["rebuilt"] = True
    event = eventlog.append(
        conn,
        type="workspace.ready",
        actor=actor,
        data_class=task["data_class"],
        task_id=task["id"],
        payload=payload,
    )
    return event.seq


def recorded(conn: psycopg.Connection, task_id: str) -> Workspace:
    """The task's recorded workspace (from its ``workspace.ready``), or a ``conflict``."""
    return _workspace_from_payload(task_id, _recorded_workspace(conn, task_id))


def verify(conn: psycopg.Connection, task_id: str) -> Provenance:
    """Re-run V0 on the task's workspace. A failure is recorded as a coded refusal."""
    task = _task_row(conn, task_id)
    workspace = _workspace_from_payload(task_id, _recorded_workspace(conn, task_id))
    try:
        if not workspace.path.exists():
            raise Refusal(
                RQ_REPOSITORY_NOT_READY,
                f"the recorded workspace {workspace.workspace_ref} is missing from disk",
                detail=(
                    "run 'steerme workspace prepare' to rebuild it from its branch; the design's "
                    "verdict for a missing directory is 'rebuild from the commit if possible'"
                ),
            )
        result = provenance(conn, task, workspace=workspace.path, base_commit=workspace.base_commit)
        _assert_v0(task, result, workspace=workspace.path)
    except Refusal as refusal:
        raise _assemble_refusal(conn, task, refusal) from refusal
    return result


# ---------------------------------------------------------------------------
# capture_diff
# ---------------------------------------------------------------------------


def is_test_path(path: str, globs: tuple[str, ...]) -> bool:
    """Does this diff path belong to the test side? ``fnmatch`` semantics (``*`` crosses ``/``)."""
    normalised = path.replace("\\", "/")
    return any(fnmatch.fnmatchcase(normalised, glob) for glob in globs)


def _split_patch(patch: str) -> list[tuple[str, str]]:
    """Split a unified diff into ``(path, chunk)`` by its ``diff --git`` headers."""
    chunks: list[tuple[str, str]] = []
    current: list[str] = []
    for line in patch.splitlines(keepends=True):
        if line.startswith("diff --git "):
            if current:
                chunks.append((_chunk_path("".join(current)), "".join(current)))
            current = [line]
        elif current:
            current.append(line)
    if current:
        chunks.append((_chunk_path("".join(current)), "".join(current)))
    return chunks


def _chunk_path(chunk: str) -> str:
    """The post-image path of one diff chunk (the pre-image for a deletion)."""
    new_path: str | None = None
    old_path: str | None = None
    for line in chunk.splitlines():
        if line.startswith("+++ "):
            new_path = _strip_prefix(line[4:], "b/")
        elif line.startswith("--- "):
            old_path = _strip_prefix(line[4:], "a/")
        elif new_path is not None:
            break
    return new_path or old_path or ""


def _strip_prefix(value: str, prefix: str) -> str | None:
    value = value.strip()
    if value == "/dev/null":
        return None
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    if value.startswith(prefix):
        value = value[len(prefix) :]
    return value


def _register_diff(
    conn: psycopg.Connection, content: bytes, *, kind: str, task_id: str, data_class: str
):
    """Register a diff artifact, **reusing** an identical one the task already holds.

    Content addressing is the point: two captures of the same bytes are the same artifact, and
    registering a second row for them would move the task's evidence digest for no reason — which
    would invalidate an open approval every time a packet was re-rendered or a ladder re-run. The
    bytes are compared by their hash, so a real change is still a new artifact.
    """
    digest = hashlib.sha256(content).hexdigest()
    existing = conn.execute(
        "SELECT id, sha256, uri, bytes FROM artifact WHERE task_id = %s AND kind = %s AND sha256 = %s "
        "AND redaction_state <> 'quarantined' ORDER BY created_at, id LIMIT 1",
        (task_id, kind, digest),
    ).fetchone()
    if existing is not None:
        from .artifacts import ArtifactRef

        return ArtifactRef(
            id=existing["id"],
            sha256=existing["sha256"],
            uri=existing["uri"],
            bytes=existing["bytes"],
        )
    return artifacts.register(
        conn,
        content,
        kind=kind,
        scope="task",
        data_class=data_class,
        media_type="text/x-diff",
        task_id=task_id,
    )


def capture_diff(conn: psycopg.Connection, task_id: str, *, config: Any) -> DiffSet:
    """Capture the workspace's diff against its base commit and split it source/test.

    Untracked files are included (``git add -N`` records intent only), so a new test file is in
    ``test.diff`` before anyone commits it. Both diffs are registered as content-addressed artifacts
    (``source_diff`` / ``test_diff``); an empty side is an empty artifact, which is a fact ("the
    change touches no test") rather than an absence.
    """
    task = _task_row(conn, task_id)
    workspace = _workspace_from_payload(task_id, _recorded_workspace(conn, task_id))
    if not workspace.path.exists():
        raise Refusal(
            CONFLICT, f"the recorded workspace {workspace.workspace_ref} is missing; nothing to diff"
        )
    record = project_record(config, task["repo_id"])
    _git(["-C", str(workspace.path), "add", "-A", "-N"], cwd=workspace.path, what="the diff index pass")
    numstat = _git(
        ["-C", str(workspace.path), "diff", "--numstat", "--no-renames", workspace.base_commit],
        cwd=workspace.path,
        what="the diff stat",
    )
    patch, stderr, returncode = _run_git(
        ["-C", str(workspace.path), "diff", "--no-renames", workspace.base_commit],
        cwd=workspace.path,
        what="the diff capture",
    )
    if returncode != 0:
        first = stderr.strip().splitlines()[0] if stderr.strip() else f"exit {returncode}"
        raise Refusal(PROTOCOL, f"the diff capture failed: {first}", detail=_detail(stderr))
    insertions = 0
    deletions = 0
    binary: list[str] = []
    files: list[str] = []
    for line in numstat.splitlines():
        parts = line.split("\t")
        if len(parts) != 3:
            continue
        added, removed, path = parts
        files.append(path)
        if added == "-" or removed == "-":
            binary.append(path)
            continue
        insertions += int(added)
        deletions += int(removed)
    source_chunks: list[str] = []
    test_chunks: list[str] = []
    test_files: list[str] = []
    for path, chunk in _split_patch(patch):
        if is_test_path(path, record.test_paths):
            test_chunks.append(chunk)
            test_files.append(path)
        else:
            source_chunks.append(chunk)
    source = _register_diff(
        conn,
        "".join(source_chunks).encode("utf-8"),
        kind="source_diff",
        task_id=task["id"],
        data_class=task["data_class"],
    )
    test = _register_diff(
        conn,
        "".join(test_chunks).encode("utf-8"),
        kind="test_diff",
        task_id=task["id"],
        data_class=task["data_class"],
    )
    return DiffSet(
        source_ref=source.id,
        test_ref=test.id,
        source_sha256=source.sha256,
        test_sha256=test.sha256,
        files_changed=tuple(dict.fromkeys(files)),
        test_files=tuple(dict.fromkeys(test_files)),
        insertions=insertions,
        deletions=deletions,
        binary_files=tuple(dict.fromkeys(binary)),
    )


# ---------------------------------------------------------------------------
# commit
# ---------------------------------------------------------------------------


def _with_trailers(text: str, trailers: dict[str, str]) -> str:
    """Append the trailer block after a blank line, keeping the message's own text first."""
    body = text.rstrip("\r\n")
    block = "\n".join(f"{key}: {value}" for key, value in trailers.items())
    return f"{body}\n\n{block}\n"


def commit(
    conn: psycopg.Connection,
    task_id: str,
    *,
    message: str | None = None,
    message_ref: str | None = None,
) -> CommitRef:
    """Commit the workspace with the machine identity and the three trailers.

    ``design/interfaces.md`` §5.1's signature is ``commit(workspace_ref, message_ref)``: the message
    is an artifact, so the platform's commit text is recorded like every other input. Passing
    ``message`` registers it as an ``evidence`` artifact first and uses that ref. The result is read
    back from the commit — identity and trailers — never assumed.
    """
    if (message is None) == (message_ref is None):
        raise Refusal(PROTOCOL, "commit takes exactly one of message or message_ref")
    task = _task_row(conn, task_id)
    workspace = _workspace_from_payload(task_id, _recorded_workspace(conn, task_id))
    if not workspace.path.exists():
        raise Refusal(CONFLICT, f"the recorded workspace {workspace.workspace_ref} is missing")
    if message is not None:
        if not message.strip():
            raise Refusal(PROTOCOL, "a commit message cannot be empty")
        artifact = artifacts.register(
            conn,
            message.encode("utf-8"),
            kind="evidence",
            scope="task",
            data_class=task["data_class"],
            media_type="text/plain",
            task_id=task["id"],
        )
        message_ref = artifact.id
    raw = artifacts.read(conn, str(message_ref))
    text = raw.decode("utf-8", "replace")
    trailers = {
        TRAILER_TASK: task["id"],
        TRAILER_RUN: _run_id(conn, task_id),
        TRAILER_RISK: task["risk_tier"],
    }
    full = _with_trailers(text, trailers)
    _git(["-C", str(workspace.path), "add", "-A"], cwd=workspace.path, what="the commit index")
    staged = _git(
        ["-C", str(workspace.path), "diff", "--cached", "--name-only", workspace.base_commit],
        cwd=workspace.path,
        what="the staged change list",
    )
    if not staged.strip():
        raise Refusal(
            CONFLICT,
            f"the workspace of {task_id} has no change against {workspace.base_commit}; nothing to commit",
        )
    stdout, stderr, returncode = _run_git(
        [
            "-c",
            f"user.name={MACHINE_NAME}",
            "-c",
            f"user.email={MACHINE_EMAIL}",
            "-C",
            str(workspace.path),
            "commit",
            "-F",
            "-",
        ],
        what="the platform commit",
        input_text=full,
    )
    if returncode != 0:
        first = stderr.strip().splitlines()[0] if stderr.strip() else f"exit {returncode}"
        raise Refusal(PROTOCOL, f"the platform commit failed: {first}", detail=_detail(stderr))
    sha = _git(["-C", str(workspace.path), "rev-parse", "HEAD"], cwd=workspace.path, what="the commit sha")
    author = _git(
        ["-C", str(workspace.path), "log", "-1", "--format=%an <%ae>"],
        cwd=workspace.path,
        what="the commit author read",
    )
    read_back: dict[str, str] = {}
    for key in trailers:
        value = _git(
            [
                "-C",
                str(workspace.path),
                "log",
                "-1",
                f"--format=%(trailers:key={key},valueonly)",
            ],
            cwd=workspace.path,
            what=f"the {key} trailer read",
        )
        read_back[key] = value.strip()
    missing = [key for key, value in read_back.items() if value != trailers[key]]
    if missing:
        raise Refusal(
            PROTOCOL,
            f"the commit {sha} does not carry {', '.join(missing)} as a trailer",
            detail=f"the message ends with: {full.splitlines()[-1] if full.splitlines() else ''}",
        )
    expected_author = f"{MACHINE_NAME} <{MACHINE_EMAIL}>"
    if author != expected_author:
        raise Refusal(
            PROTOCOL,
            f"the commit {sha} was authored by {author!r}, not by the platform's {expected_author!r}",
            detail="a commit that carries a person's identity is not the platform's commit (D-025)",
        )
    files = _git(
        ["-C", str(workspace.path), "show", "--name-only", "--format=", sha],
        cwd=workspace.path,
        what="the commit file list",
    )
    return CommitRef(
        sha=sha,
        branch=workspace.branch,
        author=author,
        trailers=read_back,
        message_ref=message_ref,
        files_changed=tuple(line for line in files.splitlines() if line.strip()),
    )


# ---------------------------------------------------------------------------
# release
# ---------------------------------------------------------------------------


def release(conn: psycopg.Connection, task_id: str, *, config: Any) -> ReleaseReport:
    """Delete the task's worktree and branch, after the task is closed, and report what is left.

    The **close transition** is what records the worktree action (``task.transitioned``'s
    ``worktree`` field, T-18/T-23/T-24), so a release refuses a live task: a removal no record names
    would be an unrecorded act. Only ``wt/<task>`` and the mirror's task branch are touched; the
    owner's repository is read, never written.
    """
    task = _task_row(conn, task_id, for_update=True)
    workspace = _workspace_from_payload(task_id, _recorded_workspace(conn, task_id))
    if task["state"] != "closed":
        raise Refusal(
            CONFLICT,
            f"task {task_id} is {task['state']}; a workspace is released after the task closes",
            detail=(
                "the close transition records the worktree action (T-18 owner stop, T-23 unrecoverable "
                "failure, T-24 refusal); close first, then release"
            ),
        )
    record = project_record(config, task["repo_id"])
    mirror = record.mirror_path
    branch_before = _branch_of(mirror, workspace.branch) is not None
    removed = False
    if workspace.path.exists():
        _stdout, _stderr, returncode = _run_git(
            ["-C", str(mirror), "worktree", "remove", "--force", str(workspace.path)],
            what="the worktree removal",
        )
        if returncode != 0:  # pragma: no cover - git refuses only on a lock; the fallback is honest
            shutil.rmtree(workspace.path, ignore_errors=True)
            _run_git(["-C", str(mirror), "worktree", "prune"], what="the worktree prune")
        removed = not workspace.path.exists()
    else:
        _run_git(["-C", str(mirror), "worktree", "prune"], what="the worktree prune")
    _stdout, _stderr, _branch_code = _run_git(
        ["-C", str(mirror), "branch", "-D", workspace.branch], what="the branch removal"
    )
    branch_after = _branch_of(mirror, workspace.branch) is not None
    source_clean: bool | None = None
    source = Path(record.remote)
    if source.is_dir():
        status, status_err, status_code = _run_git(
            ["-C", str(source), "status", "--porcelain"], what="the source repository status"
        )
        if status_code == 0:
            source_clean = not status.strip()
    listing = _git(["-C", str(mirror), "worktree", "list", "--porcelain"], what="the worktree list")
    mirror_resolved = mirror.resolve()
    others: list[str] = []
    for line in listing.splitlines():
        if not line.startswith("worktree "):
            continue
        entry = line.removeprefix("worktree ").strip()
        try:
            resolved = Path(entry).resolve()
        except OSError:  # pragma: no cover - a path git itself produced should resolve
            resolved = Path(entry)
        if resolved != mirror_resolved:
            others.append(entry)
    return ReleaseReport(
        task_id=task_id,
        path=workspace.path,
        branch=workspace.branch,
        removed=removed,
        branch_before=branch_before,
        branch_after=branch_after,
        other_worktrees=tuple(others),
        source_clean=source_clean,
    )


__all__ = [
    "CommitRef",
    "DiffSet",
    "ISOLATION_LABEL",
    "ISOLATION_TIER",
    "MACHINE_EMAIL",
    "MACHINE_NAME",
    "NO_RUN_ID",
    "PrepareResult",
    "ProjectRecord",
    "Provenance",
    "ReleaseReport",
    "TRAILER_RISK",
    "TRAILER_RUN",
    "TRAILER_TASK",
    "WORKTREE_REMOVED",
    "Workspace",
    "capture_diff",
    "commit",
    "is_test_path",
    "prepare",
    "project_record",
    "projects",
    "provenance",
    "recorded",
    "release",
    "verify",
]
