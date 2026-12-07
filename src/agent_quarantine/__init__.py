"""agent-quarantine: Fail-closed quarantine sanitizer for LLM and MCP agents."""

from __future__ import annotations

from typing import Any

from .fs_guard import DuplicateKeyError, QuarantineError
from .sanitizer import (
    FENCE_CLOSE,
    FENCE_OPEN,
    FENCE_TOKEN_RE,
    HARD_MAX_ALLOWLIST_BYTES,
    HARD_MAX_FILES,
    HARD_MAX_INPUT_BYTES,
    HARD_MAX_ITEMS_PER_FILE,
    HARD_MAX_ITEMS_PER_SOURCE,
    HARD_MAX_LINE_LEN,
    HARD_MAX_OUTPUT_BYTES,
    HARD_MAX_TOTAL_INPUT_BYTES,
    TOKEN_CODEFENCE_NEUTRALIZED,
    TOKEN_EMPTY,
    TOKEN_HTML_NEUTRALIZED,
    TOKEN_IMAGE_NEUTRALIZED,
    TOKEN_INJECTION_NEUTRALIZED,
    TOKEN_LINK_NEUTRALIZED,
    TOKEN_SECRET_MASKED,
    TOKEN_TRUNCATED_CONTENT,
    TOKEN_TRUNCATED_DIGEST,
    TOKEN_TRUNCATED_LINE,
    QuarantineConfig,
    build_fence_pair,
    new_counters,
    sanitize_items,
    sanitize_text,
)

__version__ = "0.2.0"

__all__ = [
    "__version__",
    "FENCE_OPEN",
    "FENCE_CLOSE",
    "FENCE_TOKEN_RE",
    "HARD_MAX_ALLOWLIST_BYTES",
    "HARD_MAX_FILES",
    "HARD_MAX_INPUT_BYTES",
    "HARD_MAX_ITEMS_PER_FILE",
    "HARD_MAX_ITEMS_PER_SOURCE",
    "HARD_MAX_LINE_LEN",
    "HARD_MAX_OUTPUT_BYTES",
    "HARD_MAX_TOTAL_INPUT_BYTES",
    "TOKEN_CODEFENCE_NEUTRALIZED",
    "TOKEN_EMPTY",
    "TOKEN_HTML_NEUTRALIZED",
    "TOKEN_IMAGE_NEUTRALIZED",
    "TOKEN_INJECTION_NEUTRALIZED",
    "TOKEN_LINK_NEUTRALIZED",
    "TOKEN_SECRET_MASKED",
    "TOKEN_TRUNCATED_CONTENT",
    "TOKEN_TRUNCATED_DIGEST",
    "TOKEN_TRUNCATED_LINE",
    "DuplicateKeyError",
    "QuarantineConfig",
    "QuarantineError",
    "build_fence_pair",
    "load_allowlist",
    "new_counters",
    "run_quarantine",
    "sanitize_items",
    "sanitize_text",
]


def __getattr__(name: str) -> Any:
    """Lazily resolve CLI runner symbols to avoid runpy warnings on `-m agent_quarantine.cli`."""
    if name in ("load_allowlist", "run_quarantine"):
        from . import cli as _cli

        val = getattr(_cli, name)
        globals()[name] = val
        return val
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(__all__)
