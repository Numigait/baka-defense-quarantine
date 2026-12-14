# Security Policy & Threat Model

## Purpose

`agent-quarantine` is a deterministic, zero-dependency, fail-closed quarantine
layer designed to sanitize untrusted external text and JSON payloads before they
enter an LLM, coding agent, or MCP tool context.

## What `agent-quarantine` Defends Against

1. **Indirect Prompt Injection (IPI) & Role Spoofing**
   - Single-line and multi-line (2–8 non-empty lines) imperative override phrases (EN/FR),
     chat template role markers (`[INST]`, `<<SYS>>`, `<|im_start|>`, `### System`, `Developer:`),
     XML/HTML control tags (`<system>`, `<tool_call>`, `<function_call>`, `<script>`, `<iframe>`),
     and common agent/MCP tool-call hijacking identifiers.
2. **Delimiter / Fence Escape Attacks**
   - Strictly encapsulates untrusted data (including untrusted `source_id` metadata) between
     per-pass 16-hex CSPRNG nonce fences `<<<UNTRUSTED_EXTERNAL_DATA:<16-hex-nonce>>>>` and
     `<<<END_UNTRUSTED_EXTERNAL_DATA:<16-hex-nonce>>>>`, rejecting static delimiter forms and
     verifying balanced, non-nested fence invariants after neutralizing ASCII, fullwidth,
     zero-width, HTML-entity, homoglyph, and Unicode chevron (`⋘`, `⋙`, `«`, `»`, etc.)
     escape attempts.
   - When `sanitize_items()` is called without an explicit `allowed_sources` allowlist,
     untrusted `source_id` slugs are validated fail-closed against traversal dots (`.`, `..`),
     embedded secret patterns, and prompt-injection variants.
3. **Unicode Smuggling & Confusable Obfuscation**
   - Strips dangerous invisible/control characters (ZWSP/ZWNJ/ZWJ, Bidi overrides, Unicode
     Tags `U+E0000–U+E007F`, variation selectors, interlinear annotations, combining fillers),
     converts Braille Pattern Blank (`U+2800`) and Unicode spaces (`Zs`) to ASCII spaces,
     applies NFKC + pre/post stripping, and folds Cyrillic/Greek homoglyphs and HTML entities
     for detection.
4. **Accidental Secret & Credential Exfiltration**
   - Linear-time redaction of PEM/PGP private key blocks (multi-line, inline, truncated, or
     combining-mark obfuscated) and major API token formats (LLM providers, cloud keys, Git
     tokens, JWT, Bearer/Basic auth, URL credentials, and key-value secret assignments).
5. **Active Markup & Exfiltration Vectors**
   - Bounded O(N) stack parser neutralizing nested/multi-line Markdown links and images
     (including CommonMark `<...>` destinations), reference definitions, autolinks, raw URLs,
     dangerous URI schemes (`javascript:`, `data:`, `file:`, `//...`), active HTML tags, and
     code fences.
6. **Algorithmic Complexity (ReDoS) & Resource Exhaustion**
   - All regular expressions are linear-time; hard byte, line, item, and file ceilings prevent
     memory/context blowups; UTF-8 truncation never splits multi-byte codepoints.
7. **Filesystem Confinement & TOCTOU Attacks**
   - Rejects path traversal (`..`), UNC paths, drive-relative paths, NTFS Alternate Data
     Streams (`:`), Windows reserved device names (`CON`, `NUL`, `COM1..9`, `LPT1..9`),
     POSIX/Windows symlinks and NTFS reparse points/junctions across all ancestors and targets,
     hardlinks (`st_nlink > 1`), and TOCTOU swaps via `(st_dev, st_ino)` + `O_NOFOLLOW`.
   - Rejects duplicate JSON keys and non-standard `NaN`/`Infinity` JSON constants.
   - Uses exclusive temporary files (`O_EXCL`), `fsync`, and atomic `os.replace`.

## What `agent-quarantine` Does NOT Replace

`agent-quarantine` is a **defense-in-depth preprocessing boundary**, not a complete agent
security architecture:

- **Not a semantic intent classifier**: Novel natural-language social engineering phrased
  without known injection patterns, role tags, or markup can still reach the model inside the
  untrusted fence.
- **Not a privilege or sandboxing boundary**: Always pair quarantined inputs with least-privilege
  tool policies, explicit human approval gates for mutating actions, and OS/container isolation.
- **Not a DLP guarantee for arbitrary unstructured secrets**: High-entropy secrets lacking
  recognizable prefixes, PEM framing, or key-value syntax may not match deterministic patterns.
- **Not an execution runtime**: It intentionally performs zero network calls, zero subprocess
  launches, and zero dynamic code evaluation.

## Reporting a Vulnerability

If you discover a bypass, ReDoS vector, or confinement flaw:

1. **Do not** open a public issue with an unpatched exploit payload.
2. Report privately via GitHub Security Advisories on this repository with:
   - Affected component (`sanitizer.py`, `fs_guard.py`, or `cli.py`)
   - Minimal reproducible input and observed vs. expected output
   - Python version and OS
3. We aim to acknowledge reports within 72 hours and coordinate a fix before disclosure.
