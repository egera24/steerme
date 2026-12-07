"""Content-addressed artifacts (``design/data-model.md`` §3.7 and §6).

Bytes live under ``%USERPROFILE%\\aut\\artifacts/<sha256[0:2]>/<sha256>``; the ``artifact`` row is
the registration and the hash is the identity. Artifacts are never edited: a new version is a new
row. E0.1 registers one kind of artifact — the reconcile pass's detail — because the
``reconcile.completed`` event's minimum payload names a ``detail_ref``.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

import psycopg

from . import eventlog, secretscan
from .canonical import canonical_timestamp
from .paths import artifacts_dir
from .refusal import ARTIFACT_INVALID, Refusal

SCOPES = frozenset({"task", "platform", "incident"})
KINDS = frozenset(
    {
        "request",
        "acceptance",
        "plan",
        "source_diff",
        "test_diff",
        "gate_log",
        "evidence",
        "findings",
        "packet",
        "raw_stream",
        "workspace_bundle",
        "incident",
        "audit_export",
        "docs_cache",
    }
)
DATA_CLASSES = frozenset({"public", "internal", "confidential", "restricted"})
REDACTION_STATES = frozenset({"clean", "redacted", "quarantined"})
RETENTION_CLASSES = frozenset({"task", "incident", "workspace", "platform"})


@dataclass(frozen=True)
class ArtifactRef:
    id: str
    sha256: str
    uri: str
    bytes: int


def register(
    conn: psycopg.Connection,
    content: bytes,
    *,
    kind: str,
    scope: str,
    data_class: str,
    media_type: str,
    task_id: str | None = None,
    retention_class: str | None = None,
    redaction_state: str = "clean",
) -> ArtifactRef:
    """Write the bytes if missing and register the artifact row. Returns its reference."""
    if kind not in KINDS:
        raise Refusal(ARTIFACT_INVALID, f"artifact kind {kind!r} is not one of {sorted(KINDS)}")
    if scope not in SCOPES:
        raise Refusal(ARTIFACT_INVALID, f"artifact scope {scope!r} is not one of {sorted(SCOPES)}")
    if data_class not in DATA_CLASSES:
        raise Refusal(ARTIFACT_INVALID, f"artifact data_class {data_class!r} is not valid")
    if redaction_state not in REDACTION_STATES:
        raise Refusal(ARTIFACT_INVALID, f"artifact redaction_state {redaction_state!r} is not valid")
    retention = retention_class or ("task" if task_id else "platform")
    if retention not in RETENTION_CLASSES:
        raise Refusal(ARTIFACT_INVALID, f"artifact retention_class {retention!r} is not valid")

    # Redaction at write (data-model.md §6, invariant 8): scan the bytes before the row exists.
    # A hit does not lose the record — it quarantines it and raises an incident, so the artifact
    # is excluded from context and export instead of being silently trusted.
    findings = secretscan.scan_bytes(content, label="artifact")
    if findings:
        redaction_state = "quarantined"

    digest = hashlib.sha256(content).hexdigest()
    uri = f"artifacts/{digest[:2]}/{digest}"
    path = artifacts_dir() / digest[:2] / digest
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.write_bytes(content)

    sequence = conn.execute("SELECT nextval('artifact_seq') AS value").fetchone()["value"]
    if task_id:
        artifact_id = f"F-{task_id.removeprefix('T-')}-{sequence:03d}"
    else:
        artifact_id = f"F-PLATFORM-{sequence:06d}"

    conn.execute(
        """
        INSERT INTO artifact (
            id, task_id, scope, kind, data_class, uri, sha256, bytes,
            media_type, redaction_state, retention_class
        ) VALUES (%(id)s, %(task_id)s, %(scope)s, %(kind)s, %(data_class)s, %(uri)s,
                  %(sha256)s, %(bytes)s, %(media_type)s, %(redaction_state)s, %(retention_class)s)
        """,
        {
            "id": artifact_id,
            "task_id": task_id,
            "scope": scope,
            "kind": kind,
            "data_class": data_class,
            "uri": uri,
            "sha256": digest,
            "bytes": len(content),
            "media_type": media_type,
            "redaction_state": redaction_state,
            "retention_class": retention,
        },
    )
    if findings:
        eventlog.append(
            conn,
            type="incident.opened",
            actor="system",
            data_class=data_class,
            task_id=task_id,
            payload={
                "severity": "S2",
                "class": "secret",
                "summary_ref": artifact_id,
                "artifact_id": artifact_id,
                "findings": len(findings),
                "patterns": sorted({finding.pattern for finding in findings}),
                "opened_at": canonical_timestamp(datetime.now(UTC)),
            },
        )
    return ArtifactRef(id=artifact_id, sha256=digest, uri=uri, bytes=len(content))


def read(conn: psycopg.Connection, artifact_id: str) -> bytes:
    """Read one artifact's bytes and **re-verify** them against the recorded hash.

    The hash is the artifact's identity (data-model.md §3.7, §6): a byte that no longer hashes to
    the recorded value is not that artifact, and returning it would let a changed diff travel as
    the reviewed one. Every reader therefore goes through this function, never through the path.
    """
    row = conn.execute("SELECT uri, sha256 FROM artifact WHERE id = %s", (artifact_id,)).fetchone()
    if row is None:
        raise Refusal(ARTIFACT_INVALID, f"artifact {artifact_id} is not registered")
    path = artifacts_dir().parent / Path(row["uri"])
    try:
        content = path.read_bytes()
    except OSError as exc:
        raise Refusal(
            ARTIFACT_INVALID,
            f"artifact {artifact_id}: cannot read {path} ({exc.strerror or exc})",
            detail="the content-addressed bytes are missing; the record names a file the store does not hold",
        ) from exc
    digest = hashlib.sha256(content).hexdigest()
    if digest != row["sha256"]:
        raise Refusal(
            ARTIFACT_INVALID,
            f"artifact {artifact_id}: bytes hash to {digest[:16]}… but {row['sha256'][:16]}… is recorded",
            detail="an artifact is never edited: a changed file must be registered as a new artifact",
        )
    return content
