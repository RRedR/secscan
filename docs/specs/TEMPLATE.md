# Spec: <Feature Name>

- **Status:** Draft | Approved | Implemented
- **Owner:** <Name>
- **Target Modules:** e.g. `source/core/engine.d`, `source/app.d`

## 1. Intent & Non-Goals
- **Goal:** One-paragraph summary of what this feature solves.
- **Non-Goals:** Explicitly list what must NOT be built in this slice.

## 2. Public Interface & Contracts
- CLI flags / config schema / D structs or interfaces introduced or modified.
- Explicit exit codes and error messages for invalid inputs.
- Backward-compatibility guarantees (existing CLI flags, JSON fields, fingerprint format).

## 3. Invariants (Must Always Hold)
- [ ] Security: e.g., Raw secret values never appear in logs, errors, or sink output.
- [ ] Determinism: e.g., Identical inputs produce identical ordered findings and fingerprints.
- [ ] Safety: e.g., Invalid/corrupt/untrusted inputs fail cleanly with exit code `2` or safe skip—never panic.
- [ ] D Contracts: List `in` / `out` / `invariant` clauses to add in code.

## 4. Threat Model & Edge Cases
| Edge Case / Hostile Input | Expected Behavior |
| :--- | :--- |
| Empty / malformed file or config | ... |
| Multi-byte UTF-8 / binary bytes | ... |
| Relative vs. absolute paths / `\` vs. `/` | ... |
| Symlinks / unreadable permissions | ... |
| Large file (> `maxFileBytes`) or huge single line | ... |

## 5. Verification Plan (Write Failing Tests First)
- **Unit tests (`dub test`):** Exact cases to add before implementation.
- **Fixture / CLI tests:** Exact fixtures and expected findings/exit codes.
- **Property / Schema checks:** Properties or schemas that must hold.