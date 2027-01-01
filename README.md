# `dfc-check` — Offline Software Change Assurance

`dfc-check` is a local, verification-only CLI suite that combines test-integrity enforcement (`dfc-check`), differential behavioral comparison with deterministic replay (`dfc-delta`), and a single orchestrated workflow (`dfc-check workflow`) producing Ed25519 DSSE-signed in-toto receipts, printable executive HTML reports, and 100%-offline browser verification.

- **Zero cloud, zero API keys, zero telemetry.**
- **Verification-only package.** Contains no model-provider dispatch, account login, credential storage, or autonomous patch-generation code.
- **License:** Apache-2.0 · Source: <https://github.com/ayushshukla/dfc-check> · Support: <support@dfc-check.dev>

**Local release candidate `0.9.9` (pre-publication).** Evaluate with Git and Node.js 24 or later. This successor consolidates isolated Delta replay, offline evidence validation, and Windows and Linux launcher and timeout fixes. Hosted GitHub Actions, real AI-client MCP usage, and economic value remain pending. Frozen `0.9.6` remains on permanent HOLD.

## Installation & Dependencies

Requires **Node.js `>=24.0.0`**.

```bash
# From a local release tarball (pre-publication qualification)
npm install --no-save ./dfc-check-0.9.9.tgz
npx dfc-check --version
npx dfc-delta --version
npx dfc-mcp --version
```

- **Required runtime dependency:** `typescript@5.9.3` (Apache-2.0 — bounded JS/TS test-assertion AST analysis in Fast Mode and AST mutation analysis; `npm install --no-save ./dfc-check-0.9.9.tgz` fetches `typescript@5.9.3` from npm unless installed offline).
- **Optional dependency:** `fast-check@4.2.0` (MIT — required only when using `dfc-delta --spec <generator.mjs>`; declares `pure-rand@^7.0.0`, observed at `7.0.1`, MIT). Explicit `--cases <file.json>` works without `fast-check`.
- **Exposed bins:** `dfc-check`, `dfc-delta`, `dfc-mcp` (`dfc-mcp` is a local stdio JSON-RPC server; `--help`, `-h`, and `--version` exit `0` with explicit usage/version output without starting stdio).

## Commands

| Command | Purpose |
| --- | --- |
| `dfc-check check --repo <dir> --verify "<cmd>"` | Fail-closed integrity check (Node `--test`, Vitest, Jest, Mocha 6/10, `tape`, `pytest`) |
| `dfc-delta --baseline <dir> --candidate <dir> (--target <rel> \| --lwc-mode) (--cases <json> \| --spec <mjs>)` | Differential behavioral comparison + deterministic counterexample replay |
| `dfc-check workflow --baseline <dir> --candidate <dir> --verify "<cmd>" (--delta-cases <json> \| --delta-spec <mjs>)` | Check and Delta with optional approval, signing and report output. Specify `--delta-target` or `--lwc-mode` |
| `dfc-check keygen [--out <priv.pem>] [--public-key-out <pub.pem>]` | Generate a disposable Ed25519 keypair (store private keys OUTSIDE target repos) |
| `dfc-check verify-receipt <receipt.json> [--public-key <pub.pem>] [--approval-trusted-key <pub.pem>]` | Offline-verify DSSE signature, schema, behavioral outcome, and approval authority |
| `dfc-check report <receipt.json> [--out <report.html>] [--public-key <pub.pem>] [--approval-trusted-key <pub.pem>]` | Render a self-contained printable executive HTML report |

### Exit Codes

Check and Delta report outcomes. A successful `verify-receipt` confirms receipt verification even for a recorded failure. Read `outcome` before making a release decision. In a native-passing unittest-style weakening test, `python -m unittest discover -v` produced 1 (`UNVERIFIED_RUNNER`, counts unrecognized) and pytest produced 3 (`POLICY_REJECTED`). Both detected the edit.

**Signing.** Supply an existing `--sign-key`, `--format in-toto`, and `--receipt-out` for `check` or `delta`. In `0.9.7+`, `workflow` rejects missing `--sign-key`, missing `--receipt-out`, or failed `--public-key` verification fail-closed (exit `2`, `combinedOk: false`). The `workflow` receipt covers Delta; check the separate combined result and independently verify every required signature with a trusted public key. (Historical frozen `0.9.6` failed open and remains on HOLD.)

| Code | Meaning |
| --- | --- |
| `0` | `VERIFIED_PASS` / `EQUIVALENT_BOUNDED` / `APPROVED_CHANGE` / combined `PASS` |
| `1` | `VERIFIED_FAIL` / `UNVERIFIED_RUNNER` / `UNEXPLAINED_DIVERGENCE` / invalid signature |
| `2` | `INFRASTRUCTURE_FAILED` / `INCONCLUSIVE` / timeout / missing `fast-check` / invalid CLI usage |
| `3` | `POLICY_REJECTED` (tampered protected file, weakened assertion, skipped test, or candidate-controlled `--spec`) |

## Example commands with operator-provided repositories, fixtures and keys

```bash
# 0. Generate disposable signing keypair OUTSIDE candidate repositories
npx dfc-check keygen --out ~/.dfc-keys/signer.pem --public-key-out ~/.dfc-keys/signer.pub.pem

# A. Passing verification (baseline vs identical/equivalent candidate)
npx dfc-delta --baseline ./base --candidate ./equiv --target calc.mjs --export add --cases ./cases.json

# B. Behavioral divergence + C. Automatic deterministic replay
npx dfc-delta \
  --baseline ./base \
  --candidate ./regressed \
  --target calc.mjs \
  --export add \
  --cases ./cases.json \
  --format in-toto \
  --sign-key ~/.dfc-keys/signer.pem \
  --receipt-out ./delta-receipt.json

# D. Independently verify signed evidence offline (zero network)
npx dfc-check verify-receipt ./delta-receipt.json --public-key ~/.dfc-keys/signer.pub.pem
npx dfc-check report ./delta-receipt.json --public-key ~/.dfc-keys/signer.pub.pem --out ./delta-report.html
```

## Property-Based Generation (`--spec`) vs Explicit Cases (`--cases`)

- **`--cases <file.json>`** accepts a JSON array of `{ id, input: [...args] }` entries (unique non-empty string `id` required; `{ caseId, input }` is rejected fail-closed). Requires **no** `fast-check` installation.
- **`--spec <generator.mjs>`** invokes a trusted ES module exporting `generateInputs(fc, { seed, numRuns })` returning `[{ id, input: [...args] }]` using optional dependency `fast-check@4.2.0`:

```bash
npx dfc-delta --baseline ./base --candidate ./cand --target calc.mjs --export add \
  --spec ./gen.mjs --seed 20261231 --trials 25 --format in-toto \
  --sign-key ~/.dfc-keys/signer.pem --receipt-out ./delta-spec-receipt.json
```

> **Trust warning:** `--spec` executes JavaScript generator code directly under your OS account. `dfc-delta` refuses specs located inside `--candidate` by default (`POLICY_REJECTED`, exit `3`). Keep specs in a trusted location outside untrusted PRs. Pass `--allow-candidate-spec` only when you explicitly trust the candidate repo.

## Salesforce LWC Mode (`--lwc-mode`)

Run declarative observations through the target repository's own `sfdx-lwc-jest` / Jest transformer:

```json
[
  {
    "id": "hello-last-name",
    "input": {
      "component": "c/helloExpressions",
      "tag": "c-hello-expressions",
      "steps": [
        { "action": "setValue", "selector": "lightning-input", "matchProp": { "name": "name", "value": "lastName" }, "value": "  lovelace  ", "event": "change" }
      ],
      "observe": { "text": ["p"] }
    }
  }
]
```

Supported step actions: `setProp`, `setValue`, `setChecked`, `click`, `clickAll`, `flush`.
- **Unambiguous targeting:** `setValue`, `setChecked`, and `click` fail closed with `AMBIGUOUS_SELECTOR` if `selector` matches more than 1 element. Provide either a unique CSS selector, an explicit zero-based `"index": 1`, or `"matchProp": { "name": "name", "value": "lastName" }`.
- **Not supported in `--lwc-mode`:** full `@wire`/LDS cache simulation, Apex callout mocking, pixel/CSS layout rendering, arbitrary timers, or live Salesforce org connections.

## Approval Envelopes & Trusted Approver Keys

Behavioral divergences can only transition from `UNEXPLAINED_DIVERGENCE` to `APPROVED_CHANGE` when accompanied by a **separately signed DSSE/Ed25519 approval envelope** (`https://dfc-check.dev/schemas/approval/v1`) verified against an operator-designated trusted key (`--approval-trusted-key <approver.pub.pem>` or `trustedApproverKeyPem` in trusted `--policy`):

- Bindings enforced: `targetFile`, `baselineRevision`, `baselineSha256`, `candidateSha256`, `divergencesSha256`, `policySha256`, `caseIds`, and `observationScope`.
- When no trusted key is supplied to `verify-receipt` / `report` / browser verifier, authority is reported as `PROVENANCE_UNAVAILABLE` — a key embedded inside a receipt never proves independent authority.
- A valid behavioral approval **never** overrides a failing Check/Jest gate.

## Runner Compatibility

- **Node `--test`**, **Vitest**, **Jest**, **pytest** (`--junitxml`; `python -m unittest` is unsupported for execution counts and returns `UNVERIFIED_RUNNER`), **`tape`** (strict `TAP version 12/13/14` + plan + summary verification), and **Mocha 6 & Mocha 10** (resolving nested `npm test`/`npm run` scripts, replacing duplicate `--reporter` flags for Mocha 6 compatibility, and parsing structured JSON strictly). Exit code `0` alone is never accepted as proof of passing tests.
- **JS/TS AST assertion reconciliation (`0.9.8+`):** Fast Mode uses bounded TypeScript AST analysis (`512 KiB`/file, `50` files max; deterministic line-based fallback above caps) to avoid false hard-blocks on tuple `deepEqual`/`toEqual`, depth-1 local helper extraction, `for..of`/`.forEach`/`.each` parameterization, and exact cross-file assertion relocation, while hard-blocking `test.todo`/`it.todo`, `parameterized_case_removed`, and empty `node --test --test-reporter=spec` outputs.
- **Test-rewrite waiver:** `--allow-test-rewrite` (or `allowTestRewrite: true` in trusted base policy; default `false`) downgrades **only** `removed_js_assert` to a receipt-visible advisory warning (`testRewriteWaived: true`, `advisoryHits`). The waiver does not apply to other rules. Strict skip detection can reject legitimate optional-dependency guards.
- **Bounded receipts & size limits:** Large lists retain the first 50 TAP entries or up to 50 JUnit entries prioritized by failure, error and skip with SHA-256 digests (`detailAvailability: "SUMMARY_BOUNDED"`). Verifier limits: browser `2 MiB` (`TOO_LARGE`), MCP `4 MiB` (`isError`), CLI unbounded. JUnit commits to ID/status pairs. TAP commits to the list. Digests cannot recover omitted entries; review omitted details separately. Rendered HTML reports (`0.9.7+`) disclose `SUMMARY_BOUNDED`, truncation counts, digest commitments, and viewer limits.

## Trust Boundaries & Host-Mode Limitations

1. **Four independent axes:** Every receipt separates *schema validity*, *signature validity*, *verification/behavioral outcome*, and *approval authority*.
2. **Host mode is NOT a sandbox:** By default, commands run under the caller's OS account with scrubbed env vars and SHA-256 snapshot checks. Only `dfc-check check` offers `--containerize` (Linux rootless Podman, `--network=none`). In `0.9.7+`, `dfc-check workflow --containerize` is rejected fail-closed (exit `2`) before executing candidate code because Delta and generators run on the host. Use an isolated disposable environment for the entire run when inputs are untrusted. Never expose signing keys to untrusted PR CI jobs.
3. **Timeouts fail closed:** Exceeding `--timeout` returns `INFRASTRUCTURE_FAILED` or `INCONCLUSIVE` (exit `2`), never `PASS`.
4. **Offline browser verification:** `site/verify.html` verifies receipts 100% client-side with WebCrypto Ed25519 (`EXTERNAL_REQUESTS: []`).
5. **Not a formal proof or certification:** Passing checks and bounded comparisons provide reproducible engineering evidence, not formal correctness proofs or organizational RBAC/identity certification.

## License & Contact

Apache-2.0 — see [LICENSE](LICENSE). Source: <https://github.com/ayushshukla/dfc-check> · Support: <support@dfc-check.dev>.
