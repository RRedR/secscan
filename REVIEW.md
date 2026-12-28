# Adversarial Code Review Checklist (`secscan`)

Review this diff as a skeptical security engineer. Report concrete defects with file paths, line numbers, and reproduction inputs—skip style nitpicks.

## 1. Secret Leakage & Redaction
- Could any raw secret reach `Finding.redactedMatch`, `stdout`, `stderr`, JSON/SARIF output, or an exception message?
- Does `redactSecret()` handle short strings (`len == 0..6`) and multi-byte UTF-8 safely without leaking the full token or throwing `UTFException`?

## 2. D Language & Safety Pitfalls
- Are raw byte slices (`str[0..4]`, `str[$-2..$]`) used on arbitrary UTF-8 strings without bounds/UTF-8 safety checks?
- Are new core/detector functions missing `@safe` or introducing unnecessary `@trusted` blocks?
- Could regexes from built-in or external JSON config trigger catastrophic backtracking (ReDoS) or unhandled `RegexException`?
- Are exceptions from `std.file` / `std.json` / `std.utf` caught specifically rather than swallowing `Throwable`/`Error`?

## 3. Filesystem, Determinism & CLI Contracts
- Does directory traversal guard against symlink loops, broken symlinks, and unreadable files?
- Is output ordering deterministic (not relying on `std.file.dirEntries` OS order)?
- Are fingerprints normalized against path separators (`/` vs `\`) and path format so baseline suppression works consistently?
- Are exit codes (`0`, `1`, `2`) preserved under all error and threshold paths?

## 4. Test Integrity & Anti-Gaming
- Did the diff delete, skip, or weaken any existing `unittest` or fixture expectation?
- Do new tests assert real behavior and edge cases (including negative/false-positive and invalid-input cases), rather than trivial happy-path checks?
- Do module boundaries remain clean (`detectors` must not import `sinks`, `engine`, or `app`)?