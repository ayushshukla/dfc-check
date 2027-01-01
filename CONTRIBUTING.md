# Contributing to `dfc-check`

Thank you for contributing to `dfc-check` (`Apache-2.0`).

## Core Design Principles

1. **Fail closed, never fail open.** Exit code `0` alone is never accepted as proof of passing tests. Zero tests, missing summaries, malformed runner output, timeouts, ambiguous selectors, invalid case shapes, and unreadable baselines must fail with non-zero status (`1`, `2`, or `3`).
2. **Zero cloud, zero telemetry, verification-only.** Public distribution files must contain no model-provider dispatch, credential storage, external CDN requests, or telemetry.
3. **Separate trust axes.** Never conflate schema validity, signature validity, verification/behavioral outcome, and approval authority.
4. **Preserve historical evidence.** Never modify or overwrite previously published release archives, frozen benchmark corpora, or signed receipts.

## Prerequisites

- **Node.js `>=24.0.0`**
- `git`
- Optional: `fast-check@4.2.0` (MIT) for `dfc-delta --spec` property-based generation
- Optional: `pytest` for Python JUnit verification tests

## Local Verification Workflow

```bash
# Check CLI versions
npx dfc-check --version
npx dfc-delta --version

# Run fast integrity check on a git repo
npx dfc-check check --repo . --base <base-sha> --head HEAD --verify "npm test"

# Run differential comparison with explicit JSON cases (no fast-check needed)
npx dfc-delta --baseline ./base --candidate ./cand --target path/to/file.mjs --export fnName --cases ./cases.json

# Verify a receipt offline (zero network)
npx dfc-check verify-receipt ./receipt.json --public-key ./signer.pub.pem
```

## Pull Request Expectations

- **Minimal, scope-fenced diffs.** Include a focused regression test for every bug fix (reproduce → fix → test → document).
- **No weakened gates.** Do not skip tests, downgrade strict assertions, relax `dfc.policy.json`, or swallow errors to make CI pass.
- **No secrets or personal paths.** Redact home directories, tokens, emails, and private org identifiers from tests, fixtures, and receipts.
- **Pin GitHub Actions by commit SHA** before enabling hosted workflows (do not invent or guess SHAs; verify against the upstream repository).
- **License compliance.** Keep runtime dependencies permissive (`Apache-2.0` / `MIT`). Document any new dependency and its license in `CHANGELOG.md`.

## License

By submitting a contribution, you agree that your work will be licensed under the [Apache License 2.0](LICENSE).
