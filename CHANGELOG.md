# Changelog

All notable releases of `dfc-check` (Apache-2.0).

## `0.9.9` — 2027-01-01 (locally staged)

- SHA-256 `3a891e80930c021146dd0a7c0d255247e7f5ee7141abee446518da72a0d5b9aa`. Consolidates Delta replay, evidence checks, launcher portability and timeout cleanup.

## `0.9.8` — 2026-12-31 (locally staged successor candidate; pre-publication)

- **Archive:** `dfc-check-0.9.8.tgz` (`130,947 bytes`, `24` entries, SHA-256 `9ec5eca1971ba177b9555a89ad8477ca447c439aa49c4feccb6094d46d6e40f6`, byte-identical rebuild confirmed, `0` boundary violations, `0` privacy hits).
- **Bounded JS/TS AST assertion reconciliation (`A02-CHECK`):** Uses bundled `typescript@5.9.3` (zero new dependencies, zero candidate execution, caps `512 KiB`/file and `50` files with deterministic line-based fallback) to eliminate false hard-blocks on tuple `deepEqual`/`toEqual`, depth-1 local helper extraction, `for..of`/`.forEach`/`.each` parameterization, and exact cross-file assertion relocation.
- **High-confidence catches & fail-closed guards:** Adds `test.todo` / `it.todo` hard-block (`V11`), `parameterized_case_removed` hard-block (`V17`, including single-line array edits where the `for..of`/`assert` line is unchanged), and fixes empty `node --test --test-reporter=spec` file-wrapper bypass (`C05`, now `UNVERIFIED_RUNNER`).
- **Scoped Python `unittest` pairing:** Pure-JS conservative diff analysis continues flagging `self.assertEqual` → weak assertion downgrades while avoiding false blocks when an unrelated weak assertion is added alongside preserved strong assertions. (`python -m unittest` execution counts remain `UNSUPPORTED`; use `pytest` for structured JUnit XML counts.)
- **Installed-package E2E harness:** `scripts/e2e-installed-package.test.mjs` now selects registered artifacts via `DFC_E2E_VERSION` (default `0.9.8`) or `DFC_E2E_TARBALL`+`DFC_E2E_SHA256`, uses disposable `npm_config_cache`, and fails closed on unregistered/missing/mismatched tarballs.
- **Still pending/unqualified:** `LINUX_SUPPORT: UNQUALIFIED`, `HOSTED_CI_PENDING`, `REAL_AI_CLIENT_PENDING`, `COMMERCIAL_VALIDATION: UNPROVEN`, `PUBLIC_PUBLISH_NOW: NOT_AUTHORIZED`.

## `0.9.7` — 2026-12-31 (frozen local candidate; preserved)

- **Archive:** `dfc-check-0.9.7.tgz` (`126,225 bytes`, `24` entries, SHA-256 `6334e0d895acaac775f006d9f7e87f4a17893ab5ca66d2a9210da39d6a74f5e7`, byte-identical rebuild confirmed, `0` boundary violations under the stricter `profile-path` guard).
- **Privacy (`AUDIT-001-01`):** Removed Windows 8.3 profile-path fragment from `scripts/lwc-observer.mjs`; added `profile-path` detection and `import.meta.resolve` tracking in `scripts/check-public-boundary.mjs`.
- **Fail-closed isolation (`AUDIT-001-02`):** `dfc-check workflow --containerize` now fails closed (exit `2`) before executing candidate code because Delta and generators run on the host.
- **Fail-closed signing & verification (`AUDIT-001-07`):** `check`, `delta`, and `workflow` reject missing `--sign-key`, missing `--receipt-out`, missing `--format in-toto` (where required), or failed `--public-key` verification without emitting false-success statuses.
- **Bounded-evidence HTML disclosure (`AUDIT-001-06` / `7Q-DEF-04`):** Rendered HTML reports display `SUMMARY_BOUNDED`, truncated counts, digest commitments, and viewer limits (`2 MiB` browser / `4 MiB` MCP / unbounded CLI).
- **MCP help & version (`OSS-001-DEF-01`):** `dfc-mcp --help`, `-h`, and `--version` exit `0` with explicit usage/version output without starting stdio.
- **Immutable packaging & digest-checked preflight (`AUDIT-001-08`, `AUDIT-001-09`):** `package-dfc-check.mjs` refuses existing versioned tarballs and uses `COPYFILE_EXCL`; preflight checks exact SHA-256 digests.
- **CI & claims alignment (`AUDIT-001-03`, `AUDIT-001-04`, `AUDIT-001-05`):** Verified 40-char Action SHAs, `persist-credentials: false`, `--ignore-scripts`, external SHA-256 download check, and documented npm OIDC/2FA publisher checklist (`PUBLISHER_CONFIGURATION: UNVERIFIED`).
- **Still pending/unqualified:** `LINUX_SUPPORT: UNQUALIFIED`, `HOSTED_CI_PENDING`, `REAL_AI_CLIENT_PENDING`, `COMMERCIAL_VALIDATION: UNPROVEN`, `PUBLIC_PUBLISH_NOW: NOT_AUTHORIZED`.

## `0.9.6` — 2026-12-31 (frozen local candidate — permanently on HOLD)

- **Release restrictions.** This version contains a path fragment, silently ignores workflow isolation and can return workflow success without valid requested signing. Review SECURITY.md. Economic value is unproven.

- **Archive:** `dfc-check-0.9.6.tgz` (`124,816 bytes`, `24` entries, SHA-256 `4dd05d7bc3fca0835c4d63b64d3fd8d12d73938dbe3d9fe6b64f1dabc4e4111e`; `0` boundary violations at intake, fails the stricter `profile-path` guard added after `DFC-AUDIT-001`).
- **Fail-closed case validation (`7Q-DEF-01`):** `dfc-delta` rejects `{ caseId, input }`, missing/empty `id`, and duplicate `id` fail-closed (`INFRASTRUCTURE_FAILED`, exit `2`).
- **Python `unittest` assertion weakening (`7Q-DEF-02`):** detects `self.assertEqual` downgraded to `assertTrue` / `assertIsNotNone` / etc. as `python_unittest_assert_weakened` (`high`).
- **Explicit JS test-rewrite waiver (`B106-DEF-06`):** adds opt-in `--allow-test-rewrite` (default `false`) downgrading **only** `removed_js_assert` into receipt-visible `advisoryHits` (`testRewriteWaived: true`); other rules retain their existing severity.
- **Bounded-evidence transparency (`7Q-DEF-04`):** `dfc-mcp` surfaces `evidenceDetail` (`detailAvailability`, totals, truncation flags, SHA-256 digests) and explicit `sizeLimits` (`2 MiB` browser / `4 MiB` MCP / unbounded CLI). The frozen HTML renderer omits these details.
- **Docs & action metadata (`CI-001-DEF-01`):** README and `action.yml` aligned to `0.9.6`.

### Honest Declared Limitations (`0.9.6`)

- **Windows qualified; Linux/WSL unqualified:** WSL lacks native Linux `node >= 24.0.0` and `pytest` (`LINUX_SUPPORT: UNQUALIFIED`).
- **Hosted GitHub Actions pending:** workflows are locally rehearsed only (`HOSTED_CI_PENDING`).
- **Real third-party AI-client MCP pending:** standalone stdio protocol verified locally (`REAL_AI_CLIENT_PENDING`).
- **Competitive delta benchmark (`B1-06`):** non-blind 14-case JS/TS corpus tied raw `fast-check` (`1/6` vs `1/6`, `pm-75`); DFC Delta adds deterministic replay, signed receipts, approval binding, and check integration — not superior fuzzing discovery over raw `fast-check`.
- **Optional Python dependency guard (`7Q-DEF-05`):** conditional `pytest.mark.skip` guards remain hard-blocked to preserve strict anti-skip guarantees.

## `0.9.5` — 2026-12-31 (locally staged; frozen)

- **Archive:** `dfc-check-0.9.5.tgz` (`123,026 bytes`, `24` entries, SHA-256 `c5ee2bd2fbee2edbe73efe75cb33cdec8b549c98604cc54c110736ee14c62957`).
- Added summary-bounded receipt redaction (`PY-DEF-01`, `50` entries max + SHA-256 digest), LF/CRLF false-positive cancellation (`PY-DEF-02`), JUnit-baseline escalation to `POLICY_REJECTED` (`PY-DEF-03`), explicit timeout booleans (`PY-DEF-04`), browser `TOO_LARGE` classification (`PY-DEF-05`).
- Fixed `delta-core` batch crash accounting (`B106-DEF-01`), `TARGET_NOT_FOUND` classification (`B106-DEF-02`), safe own-property CJS export lookup (`B106-DEF-03`), strict `tape` TAP v12/13/14 runner parsing (`B106-DEF-04`), and Delta timing/count metadata (`B106-DEF-05`).

## `0.9.4` — 2026-12-30 (frozen public release)

- **Archive:** `dfc-check-0.9.4.tgz` (`120,913 bytes`, `24` entries, SHA-256 `555f51754a8e13da5f59fd66a0a362f89ed47b8df47a7b8c0ca17cd7be6066b7`).
- Multi-package SFDX component resolution and LWC adapter fixes (`DFC-SF-004R`).
- Verified offline Python suite (`64,263` passing tests through DFC, `0` false verified passes) and Node/TS qualification (`Avishkar` `174/174` API tests).

## `0.9.0`–`0.9.3` (historical)

- Batched Delta execution, Windows `--lwc-mode` path handling, EISDIR skip for untracked nested directories, and signal-safe `__dfc_observe__` cleanup.

## `0.8.0` and earlier (historical)

- Consolidated `dfc-check`, `dfc-delta`, `dfc-mcp`, `dfc-check workflow`, Ed25519 DSSE in-toto receipts, separately signed behavioral approval envelopes (`PROVENANCE_UNAVAILABLE` without trusted key), Mocha 6/10 strict parsing, and offline WebCrypto browser verification.
