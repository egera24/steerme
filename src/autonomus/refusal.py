"""Named startup failures.

Every refusal the platform makes at startup is a `Refusal` with a stable code. The process prints
``REFUSED [CODE]: message`` and exits non-zero (E0.1: "any failure refuses to start with a named
failure and a non-zero exit"). The code is the name a STATUS entry, a test or the owner can quote;
the message is human language and says what failed and what would unblock it.
"""

from __future__ import annotations

#: Exit status for a refused startup (usage errors use 2, unexpected errors 4, Ctrl+C 130).
EXIT_REFUSED = 3


class Refusal(Exception):
    """A deliberate, named refusal to start or to proceed."""

    def __init__(self, code: str, message: str, *, detail: str | None = None) -> None:
        self.code = code
        self.message = message
        self.detail = detail
        super().__init__(f"{code}: {message}")

    def render(self) -> str:
        line = f"REFUSED [{self.code}]: {self.message}"
        if self.detail:
            line = f"{line}\n  detail: {self.detail}"
        return line


# --- configuration (E0.1) ---------------------------------------------------
CONFIG_NOT_VERSIONED = "CONFIG_NOT_VERSIONED"
CONFIG_UNTRACKED_FILE = "CONFIG_UNTRACKED_FILE"
CONFIG_FILE_MISSING = "CONFIG_FILE_MISSING"
CONFIG_UNKNOWN_FILE = "CONFIG_UNKNOWN_FILE"
CONFIG_PARSE_ERROR = "CONFIG_PARSE_ERROR"
CONFIG_SCHEMA_INVALID = "CONFIG_SCHEMA_INVALID"
CONFIG_KEY_MISSING = "CONFIG_KEY_MISSING"
CONFIG_KEY_UNKNOWN = "CONFIG_KEY_UNKNOWN"
CONFIG_VALUE_INVALID = "CONFIG_VALUE_INVALID"

# --- store and schema (E0.1) ------------------------------------------------
POSTGRES_UNREACHABLE = "POSTGRES_UNREACHABLE"
POSTGRES_VERSION_UNSUPPORTED = "POSTGRES_VERSION_UNSUPPORTED"
DATABASE_ERROR = "DATABASE_ERROR"
MIGRATION_FAILED = "MIGRATION_FAILED"
SCHEMA_VERSION_MISMATCH = "SCHEMA_VERSION_MISMATCH"
SCHEMA_CHECKSUM_MISMATCH = "SCHEMA_CHECKSUM_MISMATCH"

# --- event chain (E0.1) -----------------------------------------------------
CHAIN_BROKEN = "CHAIN_BROKEN"
CHAIN_HASH_MISMATCH = "CHAIN_HASH_MISMATCH"
CHAIN_SEQ_GAP = "CHAIN_SEQ_GAP"
EVENT_INVALID = "EVENT_INVALID"
ARTIFACT_INVALID = "ARTIFACT_INVALID"

# --- shared error taxonomy (interfaces.md §1.2; used from E0.3) --------------
#: A request or call whose shape is wrong (`protocol`) or one that conflicts with the stored state
#: (`conflict`). The taxonomy is the shared error object's closed set; a state transition outside
#: the state machine's table is a `conflict`, never a silent skip.
PROTOCOL = "protocol"
CONFLICT = "conflict"
POLICY_DENIED = "policy_denied"
APPROVAL_UNAVAILABLE = "approval_unavailable"
AMBIGUOUS_EFFECT = "ambiguous_effect"

# --- policy and the acceptance record (E0.4) ---------------------------------
#: The policy self-test failed at start: work is blocked, exactly as a broken config blocks it
#: (interfaces.md §9.1, AC-E0-12).
POLICY_SELFTEST_FAILED = "POLICY_SELFTEST_FAILED"

# --- process lifecycle (E0.1) ----------------------------------------------
PLATFORM_ALREADY_RUNNING = "PLATFORM_ALREADY_RUNNING"
PLATFORM_ROOT_NOT_FOUND = "PLATFORM_ROOT_NOT_FOUND"
RUN_DIR_UNAVAILABLE = "RUN_DIR_UNAVAILABLE"
RECONCILE_FAILED = "RECONCILE_FAILED"
STOP_TIMEOUT = "STOP_TIMEOUT"
