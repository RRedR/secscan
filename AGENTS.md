# AGENTS.md — `secscan` (D Language)

## Project Purpose
`secscan` is a modular secrets and configuration scanner written in **D** (DUB build system).
Correctness and security invariants matter more than feature speed.

## Repository Map
- `dub.json` — Package recipe and dependencies (keep dependencies minimal; prefer Phobos `std.*`).
- `source/app.d` — Thin CLI layer (`std.getopt`, exit codes `0` clean / `1` threshold met / `2` invalid args/config). No detection logic here.
- `source/core/finding.d` — `Severity`, `Finding`, `redactSecret()`, `computeFingerprint()`.
- `source/core/interfaces.d` — `ScanTarget` and `Detector` extension seam.
- `source/core/sinks.d` — `Sink` interface, `ConsoleSink`, `JsonSink` (and future sinks like `SarifSink`).
- `source/core/engine.d` — `ScanConfig`, `ScannerEngine`, `ScanReport`, filesystem traversal & filtering.
- `source/detectors/pattern.d` — Regex detectors (`SEC-PEM-001`, `SEC-TOK-002`).
- `source/detectors/entropy.d` — Shannon entropy detectors (`SEC-ENT-001`, `SEC-ENT-002`).
- `tests/fixtures/` — Synthetic dummy fixtures (NEVER commit real credentials).
- `docs/specs/` — Feature specs; read the relevant spec before implementing.

## Verification Commands (Run Before Finishing Any Task)
```bash
dub test                                                     # Unit tests (must pass 100%)
dub test --build=unittest-cov                                # Unit tests + .lst coverage
dub run -- --path ./tests/fixtures --format text             # CLI smoke check (text)
dub run -- --path ./tests/fixtures --format json             # CLI smoke check (json)
# If installed:
dscanner -S source/                                          # Static analysis
```

## Non-Negotiable Security & Correctness Invariants
1. **Zero Secret Leakage:** Raw secret matches must NEVER appear in `Finding.redactedMatch`, `ConsoleSink`, `JsonSink`, `SarifSink`, exception messages, or logs.
2. **UTF-8 Safety in D:** Never slice D `string`s by raw byte index without validating UTF-8 boundaries (or operating on ASCII-validated tokens / `std.utf` / `dchar[]`)—avoid `UTFException` crashes on multi-byte input.
3. **Deterministic Output:** Findings and file traversal order must be deterministic across OSes and filesystems (`std.file.dirEntries` order is not guaranteed; sort explicitly).
4. **Safe Filesystem & Input Handling:** Respect `maxFileBytes`, `ignoreDirs`, `ignoreExtensions`, skip non-UTF-8/binary files gracefully, and never crash or infinite-loop on symlinks or unreadable files.
5. **CLI Exit Code Contract:** `0` = no findings >= `--fail-on`; `1` = findings >= `--fail-on`; `2` = invalid CLI flags or invalid config/baseline file.
6. **Module Boundaries:** `detectors/*` depend only on `core.finding` and `core.interfaces` (never on `sinks`, `engine`, or `app`).

## D Language Guardrails
- Prefer `@safe` (and `pure` / `nothrow` where practical) on core logic and detectors.
- Use D Design-by-Contract (`in` / `out` / `invariant`) for non-trivial preconditions/postconditions.
- Do not invent Phobos functions or imports; verify against the compiler via `dub test`.
- Never skip, weaken, or delete failing `unittest` blocks or fixture assertions to make a build green.