"""Generic multi-source CLI and quarantined pipeline runner for agent-quarantine."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import unicodedata
from typing import Any, Sequence

from .fs_guard import (
    DuplicateKeyError,
    QuarantineError,
    atomic_write_bytes,
    ensure_confined_dir,
    is_reparse_or_symlink,
    is_valid_input_filename,
    is_within_root,
    read_regular_file_bounded,
    strict_json_loads,
    validate_confined_path,
)
from .sanitizer import (
    HARD_MAX_ALLOWLIST_BYTES,
    HARD_MAX_INPUT_BYTES,
    HARD_MAX_ITEMS_PER_SOURCE,
    HARD_MAX_LINE_LEN,
    HARD_MAX_OUTPUT_BYTES,
    UUID_ANYCASE_RE,
    UUID_LOWER_RE,
    QuarantineConfig,
    build_digest_bytes,
    build_fence_pair,
    fold_for_detection,
    has_dangerous_source_name_char,
    is_valid_iso8601,
    new_counters,
    sanitize_file_label,
    sanitize_text,
)

DIGEST_FILENAMES: dict[str, str] = {
    "markdown": "QUARANTINE_DIGEST.md",
    "json": "QUARANTINE_DIGEST.json",
    "text": "QUARANTINE_DIGEST.txt",
}
REPORT_FILENAME = "quarantine_report.json"


def _bump_reason(reasons: dict[str, int], reason: str) -> None:
    reasons[reason] = reasons.get(reason, 0) + 1


def load_allowlist(allowlist_path: str, quarantine_root: str) -> dict[str, Any]:
    """Load and validate an allowlist.json file under strict fail-closed rules."""
    safe_path = validate_confined_path(
        allowlist_path, root=quarantine_root, must_exist=True
    )
    raw, _ = read_regular_file_bounded(safe_path, HARD_MAX_ALLOWLIST_BYTES)
    try:
        text = raw.decode("utf-8", errors="strict")
        data = strict_json_loads(text)
    except Exception as exc:
        raise QuarantineError(f"invalid_allowlist:{type(exc).__name__}") from exc

    if not isinstance(data, dict) or set(data.keys()) != {
        "schema_version",
        "limits",
        "sources",
    }:
        raise QuarantineError("invalid_allowlist_schema")

    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise QuarantineError("invalid_allowlist_version")

    limits = data["limits"]
    required_limits = {
        "max_input_bytes": HARD_MAX_INPUT_BYTES,
        "max_output_bytes": HARD_MAX_OUTPUT_BYTES,
        "max_items_per_source": HARD_MAX_ITEMS_PER_SOURCE,
        "max_line_len": HARD_MAX_LINE_LEN,
    }
    if not isinstance(limits, dict) or set(limits.keys()) != set(required_limits.keys()):
        raise QuarantineError("invalid_allowlist_limits")

    validated_limits: dict[str, int] = {}
    for key, hard_cap in required_limits.items():
        val = limits[key]
        if type(val) is not int or val < 1 or val > hard_cap:
            raise QuarantineError(f"invalid_allowlist_limit:{key}")
        validated_limits[key] = val

    sources = data["sources"]
    if not isinstance(sources, list) or not sources:
        raise QuarantineError("empty_allowlist_sources")

    allowed_map: dict[str, tuple[str, str]] = {}
    for entry in sources:
        if not isinstance(entry, dict) or set(entry.keys()) != {
            "id",
            "name",
            "associated_ids",
        }:
            raise QuarantineError("invalid_allowlist_source_schema")
        src_id = entry["id"]
        src_name = entry["name"]
        assoc = entry["associated_ids"]
        if type(src_id) is not str or not UUID_LOWER_RE.fullmatch(src_id):
            raise QuarantineError("invalid_allowlist_uuid")
        if type(src_name) is not str or not src_name.strip() or len(src_name) > 120:
            raise QuarantineError("invalid_allowlist_name")
        if has_dangerous_source_name_char(src_name):
            raise QuarantineError("invalid_allowlist_name")
        nfkc_name = unicodedata.normalize("NFKC", src_name)
        folded_name = fold_for_detection(src_name)
        for check_str in (src_name, nfkc_name, folded_name):
            if (
                "<<<" in check_str
                or ">>>" in check_str
                or "untrusted_external_data" in check_str.lower()
            ):
                raise QuarantineError("invalid_allowlist_name")
        if not isinstance(assoc, list):
            raise QuarantineError("invalid_allowlist_associated_ids")
        if src_id in allowed_map:
            raise QuarantineError("duplicate_allowlist_uuid")
        allowed_map[src_id] = (src_id, src_name)
        for sub_id in assoc:
            if type(sub_id) is not str or not UUID_LOWER_RE.fullmatch(sub_id):
                raise QuarantineError("invalid_allowlist_sub_uuid")
            if sub_id in allowed_map:
                raise QuarantineError("duplicate_allowlist_uuid")
            allowed_map[sub_id] = (src_id, src_name)

    return {
        "limits": validated_limits,
        "allowed_map": allowed_map,
        "source_count": len(sources),
    }


def run_quarantine(
    input_dir: str,
    output_dir: str,
    allowlist_path: str,
    *,
    quarantine_root: str,
    output_format: str = "markdown",
    config: QuarantineConfig | None = None,
    fence_token: str | None = None,
) -> dict[str, Any]:
    """Run full confined quarantine sanitization and atomically write digest + report."""
    if output_format not in DIGEST_FILENAMES:
        raise QuarantineError(f"unsupported_output_format:{output_format}")
    if not isinstance(quarantine_root, str) or not quarantine_root:
        raise QuarantineError("invalid_quarantine_root")

    tok, fence_open, fence_close = build_fence_pair(fence_token)
    base_cfg = config if config is not None else QuarantineConfig()

    safe_in = validate_confined_path(
        input_dir, root=quarantine_root, must_exist=True
    )
    if not os.path.isdir(safe_in):
        raise QuarantineError("input_dir_not_a_directory")

    safe_out_pre = validate_confined_path(
        output_dir, root=quarantine_root, must_exist=False
    )
    if is_within_root(safe_in, safe_out_pre) or is_within_root(safe_out_pre, safe_in):
        raise QuarantineError("overlapping_input_and_output_dirs")

    allowlist_cfg = load_allowlist(allowlist_path, quarantine_root)
    raw_limits = allowlist_cfg["limits"]
    effective_cfg = QuarantineConfig(
        max_input_bytes=min(raw_limits["max_input_bytes"], base_cfg.max_input_bytes),
        max_output_bytes=min(raw_limits["max_output_bytes"], base_cfg.max_output_bytes),
        max_items_per_source=min(
            raw_limits["max_items_per_source"], base_cfg.max_items_per_source
        ),
        max_line_len=min(raw_limits["max_line_len"], base_cfg.max_line_len),
        max_files=base_cfg.max_files,
        max_total_input_bytes=base_cfg.max_total_input_bytes,
        max_items_per_file=base_cfg.max_items_per_file,
    )
    limits_report = {
        "max_input_bytes": effective_cfg.max_input_bytes,
        "max_output_bytes": effective_cfg.max_output_bytes,
        "max_items_per_source": effective_cfg.max_items_per_source,
        "max_line_len": effective_cfg.max_line_len,
    }
    allowed_map: dict[str, tuple[str, str]] = allowlist_cfg["allowed_map"]

    safe_out = ensure_confined_dir(output_dir, root=quarantine_root)

    counters = new_counters()
    rejection_reasons: dict[str, int] = {}
    input_files_report: list[dict[str, Any]] = []
    input_files_report_truncated = False
    accepted_per_source: dict[str, int] = {}
    sanitized_items: list[dict[str, str]] = []
    total_input_bytes = 0

    entries = sorted(os.listdir(safe_in))
    for file_idx, name in enumerate(entries):
        counters["files_read"] += 1
        if file_idx >= effective_cfg.max_files:
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "file_count_quota_exceeded")
            input_files_report_truncated = True
            continue

        valid_name, name_err = is_valid_input_filename(name)
        safe_label = sanitize_file_label(name, valid_name)
        full_path = os.path.join(safe_in, name)

        try:
            if is_reparse_or_symlink(full_path):
                raise QuarantineError("symlink_or_reparse_detected")
        except (QuarantineError, OSError) as exc:
            reason = str(exc) if isinstance(exc, QuarantineError) else "file_read_error"
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, reason)
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": None,
                    "size_bytes": None,
                    "rejection_reason": reason,
                }
            )
            continue

        if not valid_name:
            reason = name_err or "invalid_filename"
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, reason)
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": None,
                    "size_bytes": None,
                    "rejection_reason": reason,
                }
            )
            continue

        try:
            validated_file = validate_confined_path(
                full_path, root=quarantine_root, must_exist=True
            )
            remaining_budget = effective_cfg.max_total_input_bytes - total_input_bytes
            if remaining_budget <= 0:
                raise QuarantineError("total_input_byte_quota_exceeded")
            effective_max = min(effective_cfg.max_input_bytes, remaining_budget)
            raw_bytes, sha256_hex = read_regular_file_bounded(
                validated_file, effective_max
            )
            if total_input_bytes + len(raw_bytes) > effective_cfg.max_total_input_bytes:
                raise QuarantineError("total_input_byte_quota_exceeded")
            total_input_bytes += len(raw_bytes)
        except QuarantineError as exc:
            reason = str(exc) or "file_security_rejected"
            if (
                reason == "file_size_limit_exceeded"
                and (effective_cfg.max_total_input_bytes - total_input_bytes)
                < effective_cfg.max_input_bytes
            ):
                reason = "total_input_byte_quota_exceeded"
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, reason)
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": None,
                    "size_bytes": None,
                    "rejection_reason": reason,
                }
            )
            continue
        except OSError:
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "file_read_error")
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": None,
                    "size_bytes": None,
                    "rejection_reason": "file_read_error",
                }
            )
            continue

        try:
            decoded = raw_bytes.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "invalid_utf8_encoding")
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": sha256_hex,
                    "size_bytes": len(raw_bytes),
                    "rejection_reason": "invalid_utf8_encoding",
                }
            )
            continue

        try:
            payload = strict_json_loads(decoded)
        except DuplicateKeyError:
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "duplicate_json_keys")
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": sha256_hex,
                    "size_bytes": len(raw_bytes),
                    "rejection_reason": "duplicate_json_keys",
                }
            )
            continue
        except (ValueError, RecursionError):
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "invalid_json")
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": sha256_hex,
                    "size_bytes": len(raw_bytes),
                    "rejection_reason": "invalid_json",
                }
            )
            continue

        if (
            not isinstance(payload, dict)
            or set(payload.keys()) != {"items"}
            or not isinstance(payload["items"], list)
        ):
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "invalid_root_schema")
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": sha256_hex,
                    "size_bytes": len(raw_bytes),
                    "rejection_reason": "invalid_root_schema",
                }
            )
            continue

        if len(payload["items"]) > effective_cfg.max_items_per_file:
            counters["files_rejected"] += 1
            _bump_reason(rejection_reasons, "file_item_quota_exceeded")
            input_files_report.append(
                {
                    "file_label": safe_label,
                    "status": "rejected",
                    "sha256": sha256_hex,
                    "size_bytes": len(raw_bytes),
                    "rejection_reason": "file_item_quota_exceeded",
                }
            )
            continue

        counters["files_accepted"] += 1
        input_files_report.append(
            {
                "file_label": safe_label,
                "status": "accepted",
                "sha256": sha256_hex,
                "size_bytes": len(raw_bytes),
                "rejection_reason": None,
            }
        )

        for item in payload["items"]:
            counters["items_read"] += 1
            if not isinstance(item, dict) or set(item.keys()) != {
                "source_id",
                "title",
                "updated_at",
                "content",
            }:
                counters["items_rejected"] += 1
                _bump_reason(rejection_reasons, "invalid_item_schema")
                continue

            if not all(
                type(item[field]) is str
                for field in ("source_id", "title", "updated_at", "content")
            ):
                counters["items_rejected"] += 1
                _bump_reason(rejection_reasons, "invalid_field_type")
                continue

            raw_source_id = item["source_id"]
            if not UUID_ANYCASE_RE.fullmatch(raw_source_id):
                counters["items_rejected"] += 1
                _bump_reason(rejection_reasons, "invalid_source_id")
                continue

            norm_source_id = raw_source_id.lower()
            if norm_source_id not in allowed_map:
                counters["items_rejected"] += 1
                _bump_reason(rejection_reasons, "source_not_in_allowlist")
                continue

            raw_updated_at = item["updated_at"]
            if not is_valid_iso8601(raw_updated_at):
                counters["items_rejected"] += 1
                _bump_reason(rejection_reasons, "invalid_updated_at")
                continue

            root_source_id, root_source_name = allowed_map[norm_source_id]
            cur_count = accepted_per_source.get(root_source_id, 0)
            if cur_count >= effective_cfg.max_items_per_source:
                counters["items_rejected"] += 1
                _bump_reason(rejection_reasons, "source_item_quota_exceeded")
                continue

            accepted_per_source[root_source_id] = cur_count + 1
            counters["items_accepted"] += 1

            clean_title = sanitize_text(
                item["title"],
                config=effective_cfg,
                single_line=True,
                counters=counters,
            )
            clean_updated = sanitize_text(
                raw_updated_at,
                config=effective_cfg,
                single_line=True,
                counters=counters,
            )
            clean_content = sanitize_text(
                item["content"],
                config=effective_cfg,
                single_line=False,
                counters=counters,
            )

            sanitized_items.append(
                {
                    "source_id": norm_source_id,
                    "source_name": root_source_name,
                    "title": clean_title,
                    "updated_at": clean_updated,
                    "content": clean_content,
                }
            )

    digest_bytes = build_digest_bytes(
        sanitized_items,
        max_output_bytes=effective_cfg.max_output_bytes,
        source_count=allowlist_cfg["source_count"],
        counters=counters,
        output_format=output_format,
        fence_token=tok,
    )
    digest_sha256 = hashlib.sha256(digest_bytes).hexdigest()

    digest_filename = DIGEST_FILENAMES[output_format]
    digest_path = os.path.join(safe_out, digest_filename)
    atomic_write_bytes(digest_path, digest_bytes, safe_out, quarantine_root)

    partial = (
        counters["files_read"] == 0
        or counters["items_written"] == 0
        or counters["files_rejected"] > 0
        or counters["items_rejected"] > 0
        or bool(counters.get("output_truncated"))
    )

    report: dict[str, Any] = {
        "schema_version": 1,
        "status": "partial" if partial else "ok",
        "limits": limits_report,
        "counters": counters,
        "rejection_reasons": dict(sorted(rejection_reasons.items())),
        "input_files": input_files_report,
        "input_files_report_truncated": input_files_report_truncated,
        "output": {
            "digest_file": digest_filename,
            "digest_format": output_format,
            "digest_sha256": digest_sha256,
            "digest_bytes": len(digest_bytes),
            "fence_token": tok,
            "fence_open": fence_open,
            "fence_close": fence_close,
        },
    }
    report_bytes = (
        json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    ).encode("utf-8")
    report_path = os.path.join(safe_out, REPORT_FILENAME)
    atomic_write_bytes(report_path, report_bytes, safe_out, quarantine_root)

    return report


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for `agent-quarantine`."""
    parser = argparse.ArgumentParser(
        prog="agent-quarantine",
        description=(
            "Fail-closed quarantine sanitizer defending LLM and MCP agents "
            "against indirect prompt injection, secret leaks, and path traversal."
        ),
    )
    parser.add_argument(
        "--input-dir",
        required=True,
        help="Input directory containing untrusted JSON payloads (confined within root).",
    )
    parser.add_argument(
        "--output-dir",
        required=True,
        help="Output directory for fenced digest and JSON report (confined within root).",
    )
    parser.add_argument(
        "--allowlist",
        required=True,
        help="Path to allowlist.json defining allowed source UUIDs and hard ceilings.",
    )
    parser.add_argument(
        "--format",
        dest="output_format",
        choices=("json", "markdown", "text"),
        default="markdown",
        help="Digest output format: markdown (default), json, or text.",
    )
    parser.add_argument(
        "--quarantine-root",
        default=None,
        help="Strict confinement root directory (defaults to current working directory).",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)
    root = args.quarantine_root if args.quarantine_root is not None else os.getcwd()

    try:
        report = run_quarantine(
            args.input_dir,
            args.output_dir,
            args.allowlist,
            quarantine_root=root,
            output_format=args.output_format,
        )
    except QuarantineError as exc:
        sys.stderr.write(f"SECURITY_ERROR: {exc}\n")
        return 2
    except Exception as exc:
        sys.stderr.write(f"INTERNAL_ERROR: {type(exc).__name__}\n")
        return 3

    c = report["counters"]
    partial = report["status"] != "ok"
    status_label = "PARTIAL" if partial else "OK"
    sys.stdout.write(
        f"{status_label} format={report['output']['digest_format']} "
        f"fence_token={report['output']['fence_token']} "
        f"files_read={c['files_read']} files_accepted={c['files_accepted']} "
        f"files_rejected={c['files_rejected']} items_written={c['items_written']} "
        f"items_rejected={c['items_rejected']} output_truncated={bool(c.get('output_truncated'))} "
        f"invisible={c['invisible_chars_removed']} injections={c['injections_neutralized']} "
        f"secrets={c['secrets_masked']}\n"
    )
    return 1 if partial else 0


if __name__ == "__main__":
    raise SystemExit(main())
