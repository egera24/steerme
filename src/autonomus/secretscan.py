"""The secret-pattern scan for AC-E0-15: no credential in the repository or the artifact directory.

AC-E0-15 is a *scan and a directory review*, not a mechanism, so this module is deliberately small:
one list of patterns, one reader, one finding type. The patterns are assembled from fragments so that
this file does not match its own rules, and the module's own file is skipped for the same reason.

The scan is a screening control, not a proof: it catches the shapes a credential takes in text (a
provider prefix, a private-key block, an assignment of a long quoted value to a name that means
secret, a DSN with an inline password). A secret in an unrecognised shape is caught by review, not
by this file — that limit is stated rather than implied (FR-SEC-01/02, NFR-PRIV-02).
"""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

#: (name, pattern). Assembled, not written literally, so this module never flags itself.
PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private-key-block",
        # RSA/EC/DSA/OPENSSH/PGP all qualify: the first review lane found that the literal
        # "BEGIN PRIVATE KEY" missed every other header.
        re.compile("-----BEGIN " + "[A-Z0-9 ]*PRIVATE KEY" + "-----"),
    ),
    ("aws-access-key-id", re.compile("AK" + "IA[0-9A-Z]{16}")),
    ("github-token", re.compile("gh" + "[pous]_[A-Za-z0-9]{20,}")),
    ("provider-api-key", re.compile("sk" + "-[A-Za-z0-9_-]{20,}")),
    ("slack-token", re.compile("xox" + "[abposr]-[A-Za-z0-9-]{10,}")),
    (
        "assigned-secret",
        re.compile(
            r"(?i)\b(api[_-]?key|apikey|secret|client[_-]?secret|access[_-]?token|auth[_-]?token"
            r"|password|passwd)\b\s*[:=]\s*[\"'][^\"'\s]{12,}[\"']"
        ),
    ),
    ("bearer-token", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._\-]{20,}")),
    ("dsn-with-password", re.compile(r"://[^/\s:@]+:[^/\s@]{6,}@")),
)

#: Files that legitimately contain the pattern text (this scanner, and its test's own fragments).
SKIP_NAMES = frozenset({"secretscan.py"})
#: Directories that are never scanned: repository metadata, caches, virtualenvs.
SKIP_DIRS = frozenset({".git", "__pycache__", ".venv", "node_modules", ".pytest_cache", "pytest-of"})
MAX_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    pattern: str
    excerpt: str
    not_scanned: bool = False

    def render(self) -> str:
        return f"{self.path}:{self.line}: [{self.pattern}] {self.excerpt}"


def _is_text(path: Path) -> bool:
    try:
        if path.stat().st_size > MAX_BYTES:
            return False
        with path.open("rb") as handle:
            head = handle.read(1024)
    except OSError:
        return False
    return b"\0" not in head


def scan_file(path: Path, *, root: Path | None = None) -> list[Finding]:
    """Scan one text file. ``root`` only shortens the reported path.

    A file that cannot be read, is too large or is binary is **not silently clean**: it returns a
    ``not_scanned`` finding, because "we did not look" must never read as "we found nothing".
    """
    if path.name in SKIP_NAMES or not path.is_file():
        return []
    label = str(path.relative_to(root)) if root else str(path)
    if not _is_text(path):
        return [
            Finding(
                path=label,
                line=0,
                pattern="not_scanned",
                excerpt="binary, oversized or unreadable: this file was not scanned",
                not_scanned=True,
            )
        ]
    findings: list[Finding] = []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    for number, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS:
            match = pattern.search(line)
            if match is None:
                continue
            value = match.group(0)
            findings.append(
                Finding(
                    path=label,
                    line=number,
                    pattern=name,
                    excerpt=value[:4] + "… (" + str(len(value)) + " chars)",
                )
            )
    return findings


def iter_files(root: Path) -> list[Path]:
    files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        parts = set(path.relative_to(root).parts[:-1])
        if parts & SKIP_DIRS:
            continue
        files.append(path)
    return files


def tracked_files(root: Path) -> list[Path]:
    """The repository's git-tracked files (the AC-E0-15 scope for the repository)."""
    completed = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=False
    )
    if completed.returncode != 0:
        return iter_files(root)
    names = [item.decode("utf-8", "surrogateescape") for item in completed.stdout.split(b"\0") if item]
    return [root / name for name in names if (root / name).is_file()]


def scan_bytes(content: bytes, *, label: str = "(bytes)") -> list[Finding]:
    """Scan in-memory content (the write-time check in ``artifacts.register``)."""
    findings: list[Finding] = []
    text = content.decode("utf-8", errors="replace")
    for number, line in enumerate(text.splitlines(), start=1):
        for name, pattern in PATTERNS:
            match = pattern.search(line)
            if match is None:
                continue
            value = match.group(0)
            findings.append(
                Finding(
                    path=label,
                    line=number,
                    pattern=name,
                    excerpt=value[:4] + "… (" + str(len(value)) + " chars)",
                )
            )
    return findings


def scan_paths(paths: list[Path], *, root: Path | None = None) -> list[Finding]:
    findings: list[Finding] = []
    for path in paths:
        findings.extend(scan_file(path, root=root))
    return findings


def scan_tree(root: Path) -> list[Finding]:
    return scan_paths(tracked_files(root), root=root)


def scan_directory(directory: Path) -> list[Finding]:
    if not directory.is_dir():
        return [
            Finding(
                path=str(directory),
                line=0,
                pattern="not_scanned",
                excerpt="the directory does not exist: nothing was scanned",
                not_scanned=True,
            )
        ]
    return scan_paths(iter_files(directory), root=directory.parent)


def render(findings: list[Finding], *, label: str = "") -> str:
    if not findings:
        return f"clean        {label or 'no file'} — 0 secret-shaped match(es)"
    lines = [f"FINDINGS     {label}: {len(findings)} match(es)"]
    lines.extend(f"  {finding.render()}" for finding in findings)
    return "\n".join(lines)
