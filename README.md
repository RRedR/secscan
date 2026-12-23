# `secscan` — Modular Security Scanner MVP (D Language)

A lightweight, extensible secrets and configuration scanner written in the **D programming language**. Designed with clean architectural boundaries (`core`, `detectors`, `sinks`, and a thin CLI) so new collectors, rules, and output formats can be added without rewriting the engine.

---

## Architecture Overview

The MVP separates **data contracts**, **detection logic**, **output formatting**, and **orchestration**:

```text
secscan/
├── dub.json
├── source/
│   ├── app.d                  # Thin CLI entry point (std.getopt, exit codes)
│   ├── core/
│   │   ├── finding.d          # Normalized Finding struct, Severity enum, redaction & fingerprinting
│   │   ├── interfaces.d       # ScanTarget and Detector contracts
│   │   ├── sinks.d            # Sink interface + ConsoleSink and JsonSink
│   │   └── engine.d           # Directory walker, ignore rules, and ScannerEngine
│   └── detectors/
│       ├── pattern.d          # Regex-based secret & key header detector
│       └── entropy.d          # Shannon entropy detector with secret-keyword context boosting
└── tests/
    └── fixtures/              # Synthetic dummy test files for local verification
        ├── clean_app.d
        ├── sample.env
        ├── private_key_dummy.pem
        ├── config/
        │   └── settings.json
        └── node_modules/
            └── should_be_ignored.js
```

---

## Core Modules

### 1. `core.finding` (`source/core/finding.d`)
Defines the standardized output schema produced by all detectors and consumed by all sinks:
* **`Severity` enum:** `low` (1), `medium` (2), `high` (3), `critical` (4).
* **`Finding` struct:** `ruleId`, `title`, `severity`, `filePath`, `lineNumber`, `redactedMatch`, and `fingerprint`.
* **`redactSecret()`:** Masks detected values (returns `"****"` for short strings, or `first4...last2` for longer ones) so raw secrets are never printed or logged.
* **`computeFingerprint()`:** Generates a deterministic SHA-256 hex digest from `filePath:lineNumber:ruleId:rawMatch` to support deduplication and future baseline suppression.

### 2. `core.interfaces` (`source/core/interfaces.d`)
Defines the minimal extension seam for adding new analyzers:
* **`ScanTarget` struct:** Holds `filePath` and `content`.
* **`Detector` interface:** Exposes `name()` and `detect(const ref ScanTarget target)`.

### 3. `core.sinks` (`source/core/sinks.d`)
Defines how findings are exported:
* **`Sink` interface:** `emit(const ref Finding)` and `flush()`.
* **`ConsoleSink`:** Prints human-readable lines to `stdout` with severity, rule ID, file/line location, redacted preview, and short fingerprint prefix.
* **`JsonSink`:** Buffers findings and prints a structured JSON object (`findingsCount` and `findings[]`) on flush for CI/CD and scripting.

### 4. `core.engine` (`source/core/engine.d`)
Orchestrates scanning across files and directories:
* **`ScanConfig`:** Configures `targetPath`, `maxFileBytes` (default `1 MB`), `failOn` severity threshold (default `high`), `ignoreDirs` (`.git`, `node_modules`, `.dub`, `dist`, `build`, `target`, `__pycache__`), and binary `ignoreExtensions`.
* **`ScannerEngine`:** Walks files safely via `std.file.dirEntries`, skips ignored directories/extensions/oversized or non-UTF-8 files, runs every registered `Detector`, emits matches to every `Sink`, and returns a `ScanReport` with `failedThreshold`.

---

## Detectors

### 1. `detectors.pattern` (`source/detectors/pattern.d`)
Uses `std.regex` to detect high-confidence known shapes:
* **`SEC-PEM-001` (`critical`):** Private key headers (`RSA`, `EC`, `OPENSSH`, `PGP`, or generic `PRIVATE KEY`).
* **`SEC-TOK-002` (`high`):** Assignments matching `api_key`, `api_secret`, `access_token`, or `secret_key` with values of 16+ token characters. Prefers capture group 1 so redaction targets the secret value rather than the key name.

### 2. `detectors.entropy` (`source/detectors/entropy.d`)
Uses **Shannon entropy scoring** to catch unknown or custom high-randomness tokens:
$$H = -\sum_{i} p_i \log_2(p_i)$$

* **Token extraction:** Scans lines for contiguous token-like characters (`[A-Za-z0-9_\-+/=]`) within `minTokenLength` (default `20`) and `maxTokenLength` (default `256`).
* **Context-aware boosting:** Inspects the 64 characters immediately preceding each token for secret-related keywords (`secret`, `token`, `password`, `api_key`, `private_key`, `bearer`, `auth`, `signing_key`, etc.).
  * **`SEC-ENT-001` (`medium` default):** Standalone high-entropy string meeting `minEntropy` (`4.5`).
  * **`SEC-ENT-002` (`high` default):** Token near a secret keyword, evaluated against the lower `contextEntropyThreshold` (`3.8`) and escalated in severity.

---

## CLI Usage (`source/app.d`)

Built with `std.getopt`:

```bash
# Scan test fixtures with human-readable output
dub run -- --path ./tests/fixtures --format text

# Scan current directory as JSON and fail on high/critical findings
dub run -- --path . --format json --fail-on high

# Disable entropy detection and adjust max file size
dub run -- --path ./src --no-entropy --max-bytes 524288
```

### Flags
| Flag | Default | Description |
| :--- | :--- | :--- |
| `--path`, `-p` | `.` | Target file or directory to scan |
| `--format`, `-f` | `text` | Output format (`text` or `json`) |
| `--fail-on` | `high` | Severity threshold that triggers exit code `1` (`low`, `medium`, `high`, `critical`) |
| `--max-bytes` | `1048576` | Maximum file size in bytes to scan |
| `--no-entropy` | `false` | Disable `EntropyDetector` |

### Exit Codes
* **`0`:** Scan completed with no findings at or above `--fail-on`.
* **`1`:** One or more findings met or exceeded `--fail-on`.
* **`2`:** Invalid CLI arguments, format, or severity value.

---

## Testing & Fixtures

Run all built-in D `unittest` blocks with:
```bash
dub test
```

The synthetic fixture suite under `tests/fixtures/` validates:
* `clean_app.d` — ordinary code baseline (0 findings).
* `sample.env` — pattern match (`SEC-TOK-002`), context-boosted entropy (`SEC-ENT-002`), and standalone entropy (`SEC-ENT-001`).
* `private_key_dummy.pem` — critical PEM header detection (`SEC-PEM-001`).
* `config/settings.json` — nested subdirectory traversal and config scanning.
* `node_modules/should_be_ignored.js` — verifies ignored-directory filtering.

---

## Next Planned Steps
* Add an **allowlist / baseline suppression filter** (by path glob, rule ID, or SHA-256 fingerprint).
* Support loading **external JSON configuration** for custom rules, thresholds, and ignore paths.
* Add **SARIF output** sink and dedicated `ScannerEngine` unit tests.