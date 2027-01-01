# Security Policy

## Supported Versions

| Version | Status |
| --- | --- |
| `0.9.8` | Locally staged successor candidate (pre-publication; Windows-only qualification; not published) |
| `0.9.7` | Frozen local candidate, preserved (pre-publication) |
| `0.9.6` | Frozen local candidate — **permanently on HOLD** (`DFC-AUDIT-001`). See release restrictions below |
| `0.9.5` | Frozen local artifact, no new distribution |
| `0.9.4` | Historical public artifact, frozen |
| `< 0.9.4` | Historical / unsupported |

## Release restrictions

The frozen 0.9.4 through 0.9.6 archives include a machine-specific path fragment in a comment. Preserve historical artifacts. Qualify a sanitized successor under a fresh version. In 0.9.6, `workflow` ignores `--containerize` and may report success even when requested signing or verification fails. Withhold public release. Verify any existing signature independently and check the recorded outcome.

Before publication the publisher must confirm package and repository ownership, licensing, a monitored disclosure channel, approval of the exact SHA-256 and account 2FA. Use a protected, reviewed release job with [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/) via OIDC where configured. Restrict identity-token access to that job. If initial setup requires a manual release, require explicit approval and interactive npm 2FA. Keep credentials and signing keys away from candidate jobs.

Use a clean trusted checkout and fresh release inputs. Never consume PR artifacts, caches or untrusted build outputs in the release job. Verify full Action pins, archive contents, licenses, paths, signatures and hash before staging. Check the downloaded bytes against the approved digest before promotion. On mismatch stop promotion, withdraw affected recommendations, deprecate the affected version and retain evidence for a new version.

## Reporting a Vulnerability

Do **not** open a public GitHub issue for suspected security vulnerabilities.

Email security reports to **<support@dfc-check.dev>** with:
- Affected version (`dfc-check --version` / tarball SHA-256)
- Minimal reproduction steps and OS / Node.js version (`>=24.0.0`)
- Expected vs. actual trust-boundary behavior (e.g., policy bypass, path escape, secret leak, signature/schema confusion)

Please redact private keys, credentials, customer data, and proprietary source code from reports.

## Trust Boundaries & Host-Mode Limitations

`dfc-check` is a local, offline, verification-only CLI (`Apache-2.0`). Operators must understand the exact boundary of each execution mode:

1. **Host mode is NOT an OS/container sandbox.**
   - By default, `dfc-check`, `dfc-delta`, and `dfc-mcp` execute the configured `--verify` command (and `--spec` generator, if supplied) under the caller's OS user account.
   - Host mode **does** scrub common secret environment variables (`AWS_*`, `GITHUB_TOKEN`, `OPENAI_API_KEY`, etc.), redact token-shaped strings from receipts/HTML reports, protect `dfc.policy.json` from mid-run edits, and check SHA-256 snapshots of protected paths.
   - Host mode **does NOT** provide kernel/filesystem/network isolation. Only Check offers rootless Podman for its verifier. Delta, generators and the combined workflow require separate isolation. Run untrusted work in a disposable, isolated environment without credentials.
2. **Executable `--spec` generators are trusted code.**
   - `dfc-delta --spec <generator.mjs>` rejects specs located inside `--candidate` by default (`POLICY_REJECTED`, exit `3`). Keep generator specs outside untrusted PR trees. Pass `--allow-candidate-spec` only for repositories you explicitly trust.
3. **Never expose signing keys to untrusted PR jobs.**
   - Generate and store Ed25519 private keys outside candidate repositories.
   - Unsigned PR workflows emit `UNSIGNED_HASH_ONLY` receipts. Separate signing into a trusted post-check job or offline operator step.
4. **Four independent verification axes.**
   - Schema validity, signature validity, verification/behavioral outcome, and approval authority are evaluated independently. A key embedded inside a receipt never proves organizational authority (`PROVENANCE_UNAVAILABLE` unless matched against an operator-supplied `--approval-trusted-key`).
5. **Bounded receipts & explicit size limits.**
   - Large lists retain up to 50 entries. JUnit prioritizes failures and commits to ID/status pairs. TAP retains the first 50 and commits to the whole list (`detailAvailability: "SUMMARY_BOUNDED"`).
   - Verifier size limits: offline browser verifier `2 MiB` (`TOO_LARGE`), `dfc-mcp` `4 MiB` (`isError`), CLI unbounded.
6. **Known unqualified environments.**
   - Linux/WSL native execution (`node >= 24.0.0`, `pytest`, rootless Podman), hosted GitHub Actions execution, and live third-party AI coding-client MCP integration remain pending independent qualification.
