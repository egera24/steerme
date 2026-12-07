"""Configuration loader: git-tracked files, a strict schema, and ``policy_version``.

Normative sources: ``design/data-model.md`` §5 ("all configuration is git-tracked, reviewed like
code, and hashed into ``policy_version = sha256(canonical_json(all files))[:16]``; the worker
refuses to start on an invalid file") and D-048.

What this module guarantees:

- every file under ``config/`` is git-tracked — a missing or untracked file is a named refusal;
- a file, key or value the platform does not know is a named refusal, so a typo cannot silently
  change behaviour (unknown key, missing key, wrong type, out-of-range value);
- ``policy_version`` is the hash of the *parsed, canonical* content of the directory, so reformatting
  or a comment does not change policy, while any semantic change does. The hash is 16 hex characters
  (``data-model.md`` §2.2's ``policy_version`` format).

E0.1 knows one file, ``policy.yaml``, with the keys the startup contract needs. Later milestones
extend `FILE_SCHEMAS`; adding a file or a key is an ordinary code change, and an unlisted file or
key stays a refusal.

E0.4 adds ``autonomy.yaml`` — the autonomy matrix §5 ceilings and §5.2 launch setting as **data**,
plus the risk-tier → approval-tier mapping of ``data-model.md`` §3.6. The table values live in the
file, never in this module: the schema below states only the **shape** and the allowed vocabulary
("L0"…"L4", "none", "forbidden", "out_of_scope"), so a cell cannot be invented in code and every
cell must be present. A mapping field is a recursive `Field` (``kind="mapping"``), so an unknown or
missing key at any depth is still a named refusal.

E1.1 adds ``projects.yaml`` — ``data-model.md`` §5's record per repository: mirror, remote,
visibility, delivery target, test-path globs and known-failing list. Its keys are **repository ids**,
which the schema cannot enumerate, so two shape kinds are added: ``objects`` (a mapping of names to
objects, the name checked against a slug pattern, each object validated recursively like any other
mapping) and ``strings`` (a list of non-empty strings, used for the globs). Both keep the loader's
rule that an unknown key, a missing key and a wrong type are named refusals.
"""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from .canonical import CanonicalError, canonical_json_bytes
from .refusal import (
    CONFIG_FILE_MISSING,
    CONFIG_KEY_MISSING,
    CONFIG_KEY_UNKNOWN,
    CONFIG_NOT_VERSIONED,
    CONFIG_PARSE_ERROR,
    CONFIG_SCHEMA_INVALID,
    CONFIG_UNKNOWN_FILE,
    CONFIG_UNTRACKED_FILE,
    CONFIG_VALUE_INVALID,
    Refusal,
)

YAML_SUFFIXES = frozenset({".yaml", ".yml"})

#: A configured name (a repository id, an object key): lower case, digits and dashes, 1–40 chars.
SLUG_PATTERN = re.compile(r"^[a-z0-9][a-z0-9-]{0,39}$")


@dataclass(frozen=True)
class Field:
    """One allowed key: its kind and, for integers, its permitted range."""

    kind: str  # "int" | "str" | "bool" | "mapping" | "objects" | "strings"
    required: bool = True
    minimum: int | None = None
    maximum: int | None = None
    allowed: tuple[int, ...] | None = None
    allowed_str: tuple[str, ...] | None = None
    fields: dict[str, "Field"] | None = None
    #: For ``objects``: the pattern a free-form key must match. The default is the slug
    #: (repository ids, E1.1); a record set whose ids are not slugs (a profile id like ``VF-code``,
    #: E1.5) states its own.
    key_pattern: str | None = None


#: The autonomy vocabulary (autonomy-gate-matrix.md §3 and §5): the five levels, and the three
#: non-grant cell values — "none" (the action cannot produce that effect), "forbidden" (✖), and
#: "out_of_scope" (A7 in v1). The matrix's cells themselves are data in autonomy.yaml.
AUTONOMY_LEVELS: tuple[str, ...] = ("L0", "L1", "L2", "L3", "L4")
AUTONOMY_CELLS: tuple[str, ...] = AUTONOMY_LEVELS + ("none", "forbidden", "out_of_scope")

ACTION_IDS: tuple[str, ...] = ("A1", "A2", "A3", "A4", "A5", "A6a", "A6b", "A7", "A8", "A9")
#: §5.2's per-task-tier wiring names one A6 column (deliver + merge), not the A6a/A6b split.
LAUNCH_ACTION_IDS: tuple[str, ...] = ("A1", "A2", "A3", "A4", "A5", "A6", "A8")
RISK_TIERS: tuple[str, ...] = ("RSK0", "RSK1", "RSK2", "RSK3", "RSK4")
APPROVAL_TIERS: tuple[str, ...] = ("batch", "packet", "out_of_band")


def _mapping(fields: dict[str, Field]) -> Field:
    return Field("mapping", fields=fields)


def _cells(actions: tuple[str, ...], allowed: tuple[str, ...]) -> dict[str, Field]:
    return {
        action: _mapping({tier: Field("str", allowed_str=allowed) for tier in RISK_TIERS})
        for action in actions
    }


FILE_SCHEMAS: dict[str, dict[str, Field]] = {
    "policy.yaml": {
        "schema_version": Field("int", allowed=(1,)),
        "max_concurrent_tasks": Field("int", minimum=1, maximum=3),
    },
    "autonomy.yaml": {
        "schema_version": Field("int", allowed=(1,)),
        # autonomy-gate-matrix.md §5, cell = the maximum autonomy level permitted in v1.
        "ceilings": _mapping(_cells(ACTION_IDS, AUTONOMY_CELLS)),
        # autonomy-gate-matrix.md §5.2, the launch setting per task tier.
        "launch": _mapping(
            {
                tier: _mapping(
                    {action: Field("str", allowed_str=AUTONOMY_CELLS) for action in LAUNCH_ACTION_IDS}
                )
                for tier in RISK_TIERS
            }
        ),
        # data-model.md §3.6: the presentation tier is derived from the risk tier.
        "approval_tier": _mapping(
            {tier: Field("str", allowed_str=APPROVAL_TIERS) for tier in RISK_TIERS}
        ),
    },
    # data-model.md §5: the repository record. The keys are repository ids, which the file
    # enumerates; the mirror is a name under aut/repos/ (a relative name, so the tracked file holds
    # no absolute runtime path), and the remote is where the mirror clones and fetches from.
    "projects.yaml": {
        "schema_version": Field("int", allowed=(1,)),
        "projects": Field(
            "objects",
            fields={
                "mirror": Field("str"),
                "remote": Field("str"),
                "visibility": Field("str", allowed_str=("public", "private", "local")),
                "delivery_target": Field(
                    "str", allowed_str=("github_public_ruleset", "local_only")
                ),
                "test_paths": Field("strings"),
                "known_failing": Field("strings"),
            },
        ),
    },
    # E1.5: the verification profiles (data-model.md §5). One record per profile id; the gates this
    # build can execute, the ones it declares and cannot, the V1 commands, how the test command is
    # chosen, and whether D-064's red-before-fix applies.
    "verification-profiles.yaml": {
        "schema_version": Field("int", allowed=(1,)),
        "profiles": Field(
            "objects",
            key_pattern=r"[A-Za-z][A-Za-z0-9-]{0,39}",
            fields={
                "gates": Field("strings"),
                "not_run": Field("strings"),
                "v1_commands": Field("strings"),
                "test_command": Field("str"),
                "requires_red_before_fix": Field("bool"),
            },
        ),
    },
}

REQUIRED_FILES = frozenset(FILE_SCHEMAS)


@dataclass(frozen=True)
class ConfigFile:
    path: str  # POSIX path relative to the config directory
    sha256: str  # hash of the canonical parsed content
    data: dict[str, Any]


@dataclass(frozen=True)
class Config:
    files_hash: str  # sha256 over the canonical parsed content of every config file
    files: tuple[ConfigFile, ...]

    @property
    def policy_version(self) -> str:
        """The 16-hex policy version recorded on rows and in every ``ctx`` envelope."""
        return self.files_hash[:16]

    def file(self, name: str) -> ConfigFile:
        for item in self.files:
            if item.path == name:
                return item
        raise KeyError(name)

    def key(self, file_name: str, key: str) -> Any:
        return self.file(file_name).data[key]


class _StrictLoader(yaml.SafeLoader):
    """SafeLoader that never turns ``2026-12-05`` into a date (values must be JSON kinds)."""


_StrictLoader.yaml_implicit_resolvers = {
    first: [(tag, regexp) for tag, regexp in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for first, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def _reject_duplicate_keys(node: yaml.Node | None, where: str) -> None:
    if node is None:
        return
    if isinstance(node, yaml.MappingNode):
        seen: set[str] = set()
        for key_node, value_node in node.value:
            if isinstance(key_node, yaml.ScalarNode):
                if key_node.value in seen:
                    raise Refusal(
                        CONFIG_PARSE_ERROR,
                        f"{where}: duplicate key '{key_node.value}' at line {key_node.start_mark.line + 1}",
                        detail="a duplicate key is usually a typo; remove one of them",
                    )
                seen.add(key_node.value)
            _reject_duplicate_keys(value_node, where)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            _reject_duplicate_keys(item, where)


def _parse_yaml(path: Path, relative: str) -> Any:
    text = path.read_text(encoding="utf-8")
    loader = _StrictLoader(text)
    try:
        node = loader.get_single_node()
        _reject_duplicate_keys(node, relative)
        return loader.construct_document(node) if node is not None else None
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        location = f" at line {mark.line + 1}, column {mark.column + 1}" if mark is not None else ""
        problem = getattr(exc, "problem", None) or "invalid YAML"
        raise Refusal(
            CONFIG_PARSE_ERROR, f"{relative}: cannot parse YAML{location}: {problem}"
        ) from exc
    finally:
        loader.dispose()


def _validate(relative: str, data: Any, *, schema: dict[str, Field] | None = None, path: str = "") -> Any:
    """Validate one mapping (recursively for ``mapping`` fields); return the data unchanged."""
    schema = FILE_SCHEMAS[relative] if schema is None else schema
    where = f"{relative}: {path}." if path else f"{relative}: "
    if not isinstance(data, dict):
        raise Refusal(
            CONFIG_SCHEMA_INVALID,
            f"{where}the document must be a mapping of keys to values, got {type(data).__name__}",
        )
    unknown = sorted(set(data) - set(schema))
    if unknown:
        raise Refusal(
            CONFIG_KEY_UNKNOWN,
            f"{where}unknown key '{unknown[0]}'",
            detail=f"allowed keys: {', '.join(sorted(schema))}",
        )
    for name, field in schema.items():
        if name not in data:
            if field.required:
                raise Refusal(CONFIG_KEY_MISSING, f"{where}missing required key '{name}'")
            continue
        value = data[name]
        if field.kind == "mapping":
            assert field.fields is not None
            _validate(
                relative,
                value,
                schema=field.fields,
                path=f"{path}.{name}" if path else name,
            )
        elif field.kind == "objects":
            # A mapping of free-form names (repository ids) to objects of a fixed shape. The name is
            # data, so it is checked against the slug pattern; every object is validated recursively
            # against `fields`, so an unknown or missing key inside one is still a named refusal.
            assert field.fields is not None
            where_objects = where
            if not isinstance(value, dict):
                raise Refusal(
                    CONFIG_SCHEMA_INVALID,
                    f"{where_objects}key '{name}' must be a mapping of names to objects, "
                    f"got {type(value).__name__}",
                )
            if not value:
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where_objects}key '{name}' lists no entry",
                    detail="every key of this mapping is a record; an empty mapping is a typo, not a configuration",
                )
            for key, item in value.items():
                pattern = field.key_pattern or SLUG_PATTERN.pattern
                if not isinstance(key, str) or re.fullmatch(pattern, key) is None:
                    raise Refusal(
                        CONFIG_VALUE_INVALID,
                        f"{where_objects}key '{name}': {key!r} does not match the required pattern "
                        f"{pattern}",
                    )
                _validate(
                    relative,
                    item,
                    schema=field.fields,
                    path=f"{path}.{name}.{key}" if path else f"{name}.{key}",
                )
        elif field.kind == "strings":
            where_list = f"{where}key '{name}'"
            if not isinstance(value, list):
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where_list} must be a list of strings, got {type(value).__name__}",
                )
            for index, item in enumerate(value):
                if not isinstance(item, str) or not item.strip():
                    raise Refusal(
                        CONFIG_VALUE_INVALID,
                        f"{where_list}[{index}] must be a non-empty string",
                    )
        elif field.kind == "int":
            if type(value) is not int:
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be an integer, got {type(value).__name__}",
                )
            if field.allowed is not None and value not in field.allowed:
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be one of {field.allowed}, got {value}",
                )
            if field.minimum is not None and value < field.minimum:
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be >= {field.minimum}, got {value}",
                )
            if field.maximum is not None and value > field.maximum:
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be <= {field.maximum}, got {value}",
                )
        elif field.kind == "str":
            if not isinstance(value, str):
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be a string, got {type(value).__name__}",
                )
            if field.allowed_str is not None and value not in field.allowed_str:
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be one of {list(field.allowed_str)}, got {value!r}",
                )
        elif field.kind == "bool":
            if not isinstance(value, bool):
                raise Refusal(
                    CONFIG_VALUE_INVALID,
                    f"{where}key '{name}' must be a boolean, got {type(value).__name__}",
                )
        else:  # pragma: no cover - a schema declaration bug, not a config bug
            raise Refusal(CONFIG_SCHEMA_INVALID, f"{where}key '{name}' has an unknown kind")
    return data


def _tracked_files(config_dir: Path, repo_root: Path) -> tuple[set[str], str]:
    """Every git-tracked path under the config directory, relative to the repository root."""
    try:
        relative = config_dir.resolve().relative_to(repo_root.resolve()).as_posix()
    except ValueError:
        raise Refusal(
            CONFIG_NOT_VERSIONED,
            f"config directory {config_dir} is not inside the repository at {repo_root}",
            detail="configuration must be tracked in the platform repository (data-model.md §5)",
        ) from None
    pathspec = relative or "."
    top = subprocess.run(
        ["git", "-C", str(repo_root), "rev-parse", "--show-toplevel"],
        capture_output=True,
        check=False,
    )
    if top.returncode != 0:
        message = top.stderr.decode("utf-8", "replace").strip().splitlines()
        raise Refusal(
            CONFIG_NOT_VERSIONED,
            f"{repo_root} is not a git checkout ({message[0] if message else 'git rev-parse failed'})",
            detail="configuration must be tracked in the platform repository (data-model.md §5)",
        )
    toplevel = Path(top.stdout.decode("utf-8", "surrogateescape").strip()).resolve()
    if toplevel != repo_root.resolve():
        raise Refusal(
            CONFIG_NOT_VERSIONED,
            f"config directory {config_dir} is not inside the platform repository at {repo_root}",
            detail=f"it is inside another repository ({toplevel}); configuration must be tracked there",
        )
    try:
        completed = subprocess.run(
            ["git", "-C", str(repo_root), "ls-files", "-z", "--", pathspec],
            capture_output=True,
            check=False,
        )
    except OSError as exc:
        raise Refusal(
            CONFIG_NOT_VERSIONED,
            "git is not available, so the configuration cannot be proven to be under version control",
        ) from exc
    if completed.returncode != 0:
        message = completed.stderr.decode("utf-8", "replace").strip().splitlines()
        raise Refusal(
            CONFIG_NOT_VERSIONED,
            f"{repo_root} is not a git checkout ({message[0] if message else 'git ls-files failed'})",
            detail="configuration must be tracked in the platform repository (data-model.md §5)",
        )
    tracked = {
        item.decode("utf-8", "surrogateescape")
        for item in completed.stdout.split(b"\0")
        if item
    }
    return tracked, relative


def _discover(config_dir: Path) -> list[Path]:
    files = sorted(
        (path for path in config_dir.rglob("*") if path.is_file()),
        key=lambda path: path.relative_to(config_dir).as_posix(),
    )
    return files


def load(config_dir: Path, *, repo_root: Path | None = None, enforce_tracking: bool = True) -> Config:
    """Load, validate and hash the configuration directory.

    Raises `Refusal` (never returns a partially valid configuration) when the directory is missing,
    empty, untracked, or holds an unknown file, key or value.
    """
    config_dir = Path(config_dir)
    if not config_dir.is_dir():
        raise Refusal(
            CONFIG_FILE_MISSING,
            f"configuration directory {config_dir} does not exist",
            detail=f"expected the tracked configuration; required file(s): {', '.join(sorted(REQUIRED_FILES))}",
        )

    files = _discover(config_dir)

    relative_paths = {path.relative_to(config_dir).as_posix() for path in files}
    for required in sorted(REQUIRED_FILES):
        if required not in relative_paths:
            raise Refusal(
                CONFIG_FILE_MISSING,
                f"{required}: required configuration file is missing",
                detail=f"from {config_dir}; a missing tracked file refuses startup (AC-E0-09)",
            )

    if not files:  # pragma: no cover - REQUIRED_FILES is never empty
        raise Refusal(CONFIG_FILE_MISSING, f"configuration directory {config_dir} is empty")

    for relative in sorted(relative_paths):
        if Path(relative).suffix.lower() not in YAML_SUFFIXES:
            raise Refusal(
                CONFIG_UNKNOWN_FILE,
                f"{relative}: only YAML configuration files are supported",
                detail=f"supported suffixes: {', '.join(sorted(YAML_SUFFIXES))}",
            )
        if relative not in FILE_SCHEMAS:
            raise Refusal(
                CONFIG_UNKNOWN_FILE,
                f"{relative}: no schema is defined for this configuration file",
                detail=f"known files: {', '.join(sorted(FILE_SCHEMAS))}",
            )

    for required in sorted(REQUIRED_FILES):
        if required not in relative_paths:
            raise Refusal(
                CONFIG_FILE_MISSING,
                f"{required}: required configuration file is missing",
                detail="a missing tracked file refuses startup (AC-E0-09)",
            )

    if enforce_tracking:
        root = Path(repo_root) if repo_root is not None else config_dir
        tracked, relative_dir = _tracked_files(config_dir, root)
        prefix = f"{relative_dir}/" if relative_dir else ""
        missing_tracked = sorted(
            path
            for path in tracked
            if Path(path).suffix.lower() in YAML_SUFFIXES
            and (path == relative_dir or path.startswith(prefix))
            and not (root / path).is_file()
        )
        if missing_tracked:
            raise Refusal(
                CONFIG_FILE_MISSING,
                f"{missing_tracked[0]}: tracked configuration file is missing from disk",
            )
        for path in files:
            relative_to_root = path.resolve().relative_to(root.resolve()).as_posix()
            if relative_to_root not in tracked:
                raise Refusal(
                    CONFIG_UNTRACKED_FILE,
                    f"{relative_to_root}: configuration file is not tracked by git",
                )

    loaded: list[ConfigFile] = []
    for path in files:
        relative = path.relative_to(config_dir).as_posix()
        data = _validate(relative, _parse_yaml(path, relative))
        try:
            digest = hashlib.sha256(canonical_json_bytes(data)).hexdigest()
        except CanonicalError as exc:
            raise Refusal(CONFIG_VALUE_INVALID, f"{relative}: {exc}") from exc
        loaded.append(ConfigFile(path=relative, sha256=digest, data=data))

    payload = {"files": {item.path: item.data for item in loaded}}
    try:
        combined = hashlib.sha256(canonical_json_bytes(payload)).hexdigest()
    except CanonicalError as exc:  # pragma: no cover - _validate already rejected these
        raise Refusal(CONFIG_VALUE_INVALID, str(exc)) from exc

    return Config(files_hash=combined, files=tuple(loaded))
