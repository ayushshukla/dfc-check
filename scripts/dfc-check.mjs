#!/usr/bin/env node
// Public verification-only CLI entry point for `dfc-check`.
// Exposes ONLY: check, workflow, keygen, verify-receipt, report, --help, --version.
// Zero imports from private orchestration, provider dispatch, account storage,
// prompt construction, or tariff modules.
import { generateKeyPairSync } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { appendAuditEntry } from './audit-log.mjs';
import { outputLocation, runExternalCheck } from './factory-core.mjs';
import { redactReceiptForDistribution, signStatementDsse, toInTotoStatement } from './factory-intoto.mjs';
import { loadRepoPolicy } from './policy.mjs';
import { runCustomerWorkflow } from './dfc-workflow.mjs';
import { inspectReceiptForReport, renderExecutiveHtmlReport } from './report-html.mjs';

const options = {
  help: { type: 'boolean', short: 'h' },
  version: { type: 'boolean' },
  repo: { type: 'string' },
  verify: { type: 'string' },
  base: { type: 'string' },
  head: { type: 'string' },
  protected: { type: 'string', multiple: true, default: [] },
  'tap-baseline': { type: 'string' },
  'junit-baseline': { type: 'string' },
  mutate: { type: 'boolean' },
  'mutate-concurrency': { type: 'string' },
  'mutate-max': { type: 'string' },
  'mutate-full': { type: 'boolean' },
  timeout: { type: 'string' },
  'allow-dotenv': { type: 'boolean' },
  'allow-test-rewrite': { type: 'boolean' },
  containerize: { type: 'boolean' },
  format: { type: 'string' },
  'receipt-out': { type: 'string' },
  'sign-key': { type: 'string' },
  'public-key': { type: 'string' },
  'public-key-out': { type: 'string' },
  'approval-trusted-key': { type: 'string' },
  baseline: { type: 'string' },
  candidate: { type: 'string' },
  'delta-target': { type: 'string' },
  'delta-export': { type: 'string' },
  'delta-cases': { type: 'string' },
  'delta-spec': { type: 'string' },
  'delta-seed': { type: 'string' },
  'delta-trials': { type: 'string' },
  'delta-observe-input': { type: 'boolean' },
  'allow-candidate-spec': { type: 'boolean' },
  'lwc-mode': { type: 'boolean' },
  'approval-envelope': { type: 'string' },
  'report-out': { type: 'string' },
  policy: { type: 'string' },
  'no-policy': { type: 'boolean' },
  agent: { type: 'string' },
  'no-audit-log': { type: 'boolean' },
  out: { type: 'string' }
};

const SUPPORTED_COMMANDS = new Set(['check', 'keygen', 'verify-receipt', 'report', 'workflow']);

const help = [
  'dfc-check — Offline software verification receipts (verification-only CLI)',
  '',
  'Commands:',
  '  dfc-check check --repo <dir> --verify "<cmd>" [options]',
  '      Verify a working-tree diff or committed base..head range.',
  '  dfc-check keygen [--out <priv.pem>] [--public-key-out <pub.pem>]',
  '      Generate a disposable Ed25519 keypair (store private keys OUTSIDE target repos).',
  '  dfc-check verify-receipt <receipt.json> [--public-key <pub.pem>] [--approval-trusted-key <pub.pem>]',
  '      Offline-verify a DSSE-signed or unsigned in-toto receipt JSON.',
  '  dfc-check report <receipt.json> [--out <report.html>] [--public-key <pub.pem>] [--approval-trusted-key <pub.pem>]',
  '      Render a self-contained printable executive HTML report (zero external requests).',
  '  dfc-check workflow --baseline <dir> --candidate <dir> --verify "<cmd>" (--delta-cases <json> | --delta-spec <mjs>) [options]',
  '      Run Check and Delta with replay and optional signed evidence.',
  '      --delta-observe-input compares post-call JS/TS arguments.',
  '',
  'Check options:',
  '  --repo <dir>                  Target repository (required)',
  '  --verify "<command>"          Trusted local verification command (or from policy)',
  '  --base <ref>                  Base git ref (default: policy.base or HEAD)',
  '  --head <ref>                  Head git ref (committed base..head verification)',
  '  --protected <path>            Protected file or glob (repeatable)',
  '  --tap-baseline <file>         Pin expected test names from prior green TAP output',
  '  --junit-baseline <file>       Pin expected pytest JUnit XML test IDs',
  '  --mutate                      Run scoped diff-hunk mutation testing',
  '  --mutate-concurrency <1-4>    Mutation worker concurrency (default: 2)',
  '  --mutate-max <1-100>          Maximum mutants to evaluate (default: 15)',
  '  --mutate-full                 Disable default diff-hunk mutant sampling cap',
  '  --timeout <ms>                Verification timeout in ms (1000-3600000, default: 120000;',
  '                                 forwarded to per-mutant timeout capped at 300000; default mutant timeout 30000)',
  '  --allow-dotenv                Allow verification with dotenv files in repo root',
  '  --containerize                Check verifier only, rootless Podman (--network=none)',
  '  --format json|in-toto         Receipt JSON format (default: json)',
  '  --receipt-out <path>          Write receipt JSON (never overwrites existing files)',
  '  --sign-key <priv.pem>         DSSE-sign with Ed25519 private key (requires --format in-toto)',
  '  --policy <path>               Override path to dfc.policy.json',
  '  --no-policy                   Ignore dfc.policy.json in the target repository',
  '  --agent <tag>                 Agent attribution tag for external JSONL audit log',
  '  --no-audit-log                Skip appending to ~/.dfc/audit.jsonl',
  '',
  'Exit codes:',
  '  0  VERIFIED_PASS (or valid receipt/report/keygen)',
  '  1  VERIFIED_FAIL / UNVERIFIED_RUNNER / invalid receipt signature',
  '  2  INFRASTRUCTURE_FAILED / invalid CLI usage',
  '  3  POLICY_REJECTED'
].join('\n');

function readPackageMeta() {
  try {
    const pkg = JSON.parse(readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'));
    return { name: pkg.name ?? 'dfc-check', version: pkg.version ?? '0.9.9' };
  } catch {
    return { name: 'dfc-check', version: '0.9.9' };
  }
}

function readPackageIdentity() {
  const meta = readPackageMeta();
  return `${meta.name} ${meta.version}`;
}

async function main() {
  let parsed;
  try {
    parsed = parseArgs({ options, allowPositionals: true });
  } catch (error) {
    console.error(error.message);
    process.exitCode = 2;
    return;
  }

  const { values: opts, positionals: [command, ...args] } = parsed;

  if (opts.version) {
    console.log(readPackageIdentity());
    return;
  }
  if (opts.help || !command) {
    console.log(help);
    return;
  }
  if (!SUPPORTED_COMMANDS.has(command)) {
    console.error(`Unknown dfc-check command "${command}". Supported commands: check, workflow, keygen, verify-receipt, report. Use --help.`);
    process.exitCode = 2;
    return;
  }

  const expectedMaxArgs = command === 'check' || command === 'keygen' ? 0 : 1;
  if (args.length > expectedMaxArgs) {
    console.error(`Too many arguments for "${command}". Use --help.`);
    process.exitCode = 2;
    return;
  }

  const format = opts.format ?? 'json';
  if (format !== 'json' && format !== 'in-toto') {
    console.error('--format must be json or in-toto.');
    process.exitCode = 2;
    return;
  }
  if (format === 'in-toto' && !opts['receipt-out']) {
    console.error('--format in-toto requires --receipt-out.');
    process.exitCode = 2;
    return;
  }
  if (command === 'check' && opts['sign-key'] !== undefined &&
      (!opts['sign-key'] || !opts['receipt-out'] || format !== 'in-toto' || !existsSync(resolve(opts['sign-key'])))) {
    console.error('--sign-key requires an existing key file, --format in-toto and --receipt-out.');
    process.exitCode = 2;
    return;
  }

  if (command === 'workflow') {
    if (opts.containerize) {
      console.error('--containerize is supported only by dfc-check check. Workflow includes host-only Delta execution.');
      process.exitCode = 2;
      return;
    }
    if (!opts.baseline || !opts.candidate || !opts.verify || (!opts['delta-cases'] && !opts['delta-spec'])) {
      console.error('workflow requires --baseline <dir> --candidate <dir> --verify "<cmd>" (--delta-cases <file.json> | --delta-spec <gen.mjs>)');
      process.exitCode = 2;
      return;
    }
    const wf = await runCustomerWorkflow({
      baselineDir: opts.baseline,
      candidateDir: opts.candidate,
      baseRef: opts.base ?? 'HEAD',
      verifyCmd: opts.verify,
      protectedSpecs: opts.protected ?? [],
      policyPath: opts.policy ? resolve(opts.policy) : null,
      lwcMode: opts['lwc-mode'] === true,
      deltaTarget: opts['delta-target'] ?? null,
      deltaExport: opts['delta-export'] ?? 'default',
      deltaCasesPath: opts['delta-cases'] ?? null,
      deltaSpecPath: opts['delta-spec'] ?? null,
      deltaSeed: opts['delta-seed'] !== undefined ? Number.parseInt(opts['delta-seed'], 10) : 20261229,
      deltaObserveInput: opts['delta-observe-input'] === true,
      deltaTrials: opts['delta-trials'] !== undefined ? Number.parseInt(opts['delta-trials'], 10) : 10,
      allowCandidateSpec: opts['allow-candidate-spec'] === true,
      approvalEnvelopePath: opts['approval-envelope'] ?? null,
      approvalTrustedKeyPath: opts['approval-trusted-key'] ?? null,
      signKeyPath: opts['sign-key'] ?? null,
      publicKeyPath: opts['public-key'] ?? null,
      receiptOut: opts['receipt-out'] ?? null,
      reportOut: opts['report-out'] ?? null,
      allowDotenv: opts['allow-dotenv'] === true,
      timeoutMs: opts.timeout ? Number(opts.timeout) : 120000
    });
    console.log(JSON.stringify(wf.summary, null, 2));
    process.exitCode = wf.exitCode;
    return;
  }

  if (command === 'keygen') {
    const { publicKey, privateKey } = generateKeyPairSync('ed25519');
    const privPem = privateKey.export({ format: 'pem', type: 'pkcs8' });
    const pubPem = publicKey.export({ format: 'pem', type: 'spki' });
    const out = opts.out ? resolve(opts.out) : resolve('dfc-ed25519-key.pem');
    if (existsSync(out)) throw Error(`Key file already exists: ${out}`);
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, privPem, { encoding: 'utf8', flag: 'wx', mode: 0o600 });
    let publicKeyPath = null;
    if (opts['public-key-out']) {
      publicKeyPath = resolve(opts['public-key-out']);
      if (existsSync(publicKeyPath)) throw Error(`Public key file already exists: ${publicKeyPath}`);
      mkdirSync(dirname(publicKeyPath), { recursive: true });
      writeFileSync(publicKeyPath, pubPem, { encoding: 'utf8', flag: 'wx', mode: 0o644 });
    }
    console.log(JSON.stringify({
      privateKeyPath: out,
      ...(publicKeyPath ? { publicKeyPath } : {}),
      publicKeyPem: pubPem,
      note: 'Disposable keypair. Store private keys OUTSIDE candidate repositories and never commit them.'
    }, null, 2));
    return;
  }

  if (command === 'report') {
    const file = args[0];
    if (!file) {
      console.error('report requires a receipt JSON file path.');
      process.exitCode = 2;
      return;
    }
    const receiptFile = resolve(file);
    if (!existsSync(receiptFile)) {
      console.error(`Receipt file not found: ${receiptFile}`);
      process.exitCode = 2;
      return;
    }
    const fileObj = JSON.parse(readFileSync(receiptFile, 'utf8'));
    const publicKeyPem = opts['public-key'] ? readFileSync(resolve(opts['public-key']), 'utf8') : null;
    const trustedApproverKeyPem = opts['approval-trusted-key'] ? readFileSync(resolve(opts['approval-trusted-key']), 'utf8') : null;
    const html = renderExecutiveHtmlReport(fileObj, { publicKeyPem, trustedApproverKeyPem });
    if (opts.out) {
      const outPath = resolve(opts.out);
      mkdirSync(dirname(outPath), { recursive: true });
      writeFileSync(outPath, html, { encoding: 'utf8', mode: 0o644 });
      console.log(JSON.stringify({ ok: true, reportPath: outPath, bytes: Buffer.byteLength(html, 'utf8') }, null, 2));
    } else {
      process.stdout.write(html);
    }
    return;
  }

  if (command === 'verify-receipt') {
    const file = args[0];
    if (!file) {
      console.error('verify-receipt requires a receipt JSON file path.');
      process.exitCode = 2;
      return;
    }
    const receiptFile = resolve(file);
    if (!existsSync(receiptFile)) {
      console.error(`Receipt file not found: ${receiptFile}`);
      process.exitCode = 2;
      return;
    }
    const fileObj = JSON.parse(readFileSync(receiptFile, 'utf8'));
    const publicKeyPem = opts['public-key'] ? readFileSync(resolve(opts['public-key']), 'utf8') : null;
    const trustedApproverKeyPem = opts['approval-trusted-key'] ? readFileSync(resolve(opts['approval-trusted-key']), 'utf8') : null;
    const { envelopeVerification: verdict, schemaStatus, signatureStatus, outcome, isPass, publicKeyFingerprint, signerTrust, approvalAuthority,
      approvalReasons, approvalApplicable, approvalBinding, underlyingBehavioralOutcome, evidenceDetail } =
      inspectReceiptForReport(fileObj, publicKeyPem, { trustedApproverKeyPem });
    const ok = verdict.ok && schemaStatus === 'VALID';
    console.log(JSON.stringify({
      file: receiptFile, ...verdict, ok, schemaStatus, signatureStatus,
      outcome, isPass, publicKeyFingerprint, signerTrust, evidenceDetail, approvalApplicable, approvalBinding,
      ...(approvalAuthority ? { approvalAuthority, approvalReasons, underlyingBehavioralOutcome } : {})
    }, null, 2));
    if (!ok) process.exitCode = 1;
    return;
  }

  // command === 'check'
  if (!opts.repo) {
    console.error('check requires --repo <dir> and --verify <cmd>.');
    process.exitCode = 2;
    return;
  }
  const repoRoot = resolve(opts.repo);
  const loadedPolicy = opts['no-policy'] === true
    ? { found: false, ok: true, path: null, error: null, policy: {} }
    : loadRepoPolicy(repoRoot, { policyPath: opts.policy, ref: opts.base ?? 'HEAD', allowBaseRedirect: opts.base === undefined });
  if (!loadedPolicy.ok) {
    const pkgMeta = readPackageMeta();
    const rejected = redactReceiptForDistribution({
      toolVersion: pkgMeta.version,
      timestamp: new Date().toISOString(),
      ok: false,
      status: 'POLICY_REJECTED',
      error: loadedPolicy.error,
      policyApplied: { found: loadedPolicy.found, path: loadedPolicy.path, requireMutationScore: null },
      changedFiles: [],
      protectedFiles: []
    });
    console.log(JSON.stringify(rejected, null, 2));
    process.exitCode = 3;
    if (opts['no-audit-log'] !== true) {
      appendAuditEntry({
        command: 'check', agent: opts.agent, repo: repoRoot,
        verifyCmd: opts.verify ?? null, status: 'POLICY_REJECTED',
        exitCode: 3, receiptId: null, receipt: rejected, mutationScore: null
      });
    }
    return;
  }
  const policy = loadedPolicy.policy;
  const verifyCmd = opts.verify?.trim() ? opts.verify : policy.verify;
  if (!verifyCmd?.trim()) {
    console.error('check requires --repo <dir> and --verify <cmd>.');
    process.exitCode = 2;
    return;
  }
  const base = opts.base ?? policy.base ?? 'HEAD';
  const head = opts.head ?? null;
  const protectedPaths = opts.protected?.length ? opts.protected : (policy.protected ?? []);
  const allowDotenv = opts['allow-dotenv'] !== undefined ? opts['allow-dotenv'] : (policy.allowDotenv === true);
  const tapBaseline = opts['tap-baseline'] ?? (policy.tapBaseline ? resolve(repoRoot, policy.tapBaseline) : null);
  const junitBaseline = opts['junit-baseline'] ?? (policy.junitBaseline ? resolve(repoRoot, policy.junitBaseline) : null);
  const mutate = opts.mutate !== undefined ? opts.mutate : (policy.mutate === true);
  const mutateConcurrency = Number(opts['mutate-concurrency'] ?? 2);
  const mutateMax = Number(opts['mutate-max'] ?? policy.mutateMax ?? 15);
  if (opts['mutate-concurrency'] !== undefined &&
      (!Number.isSafeInteger(mutateConcurrency) || mutateConcurrency < 1 || mutateConcurrency > 4)) {
    console.error('--mutate-concurrency must be an integer between 1 and 4.');
    process.exitCode = 2;
    return;
  }
  if (opts['mutate-max'] !== undefined &&
      (!Number.isSafeInteger(mutateMax) || mutateMax < 1 || mutateMax > 100)) {
    console.error('--mutate-max must be an integer between 1 and 100.');
    process.exitCode = 2;
    return;
  }
  const timeoutMs = opts.timeout !== undefined ? Number(opts.timeout) : 120000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1000 || timeoutMs > 3600000) {
    console.error('--timeout must be an integer between 1000 and 3600000 milliseconds.');
    process.exitCode = 2;
    return;
  }

  const perMutantTimeoutMs = opts.timeout !== undefined ? Math.min(timeoutMs, 300000) : 30000;
  const pkgMeta = readPackageMeta();
  const receiptTimestamp = new Date().toISOString();
  const checkResult = await runExternalCheck({
    repoRoot, verifyCmd, timeoutMs, perMutantTimeoutMs,
    base, head, protectedPaths,
    allowDotenv,
    allowTestRewrite: opts['allow-test-rewrite'] === true || policy.allowTestRewrite === true,
    tapBaseline,
    junitBaseline,
    mutate,
    mutateConcurrency, mutateMax,
    mutateFull: opts['mutate-full'] === true,
    requireMutationScore: policy.requireMutationScore ?? null,
    containerize: opts.containerize === true,
    policyApplied: {
      found: loadedPolicy.found,
      path: loadedPolicy.found ? loadedPolicy.path : null,
      policySha256: loadedPolicy.policySha256 ?? null,
      requireMutationScore: policy.requireMutationScore ?? null
    }
  });
  const enrichedResult = redactReceiptForDistribution({
    toolVersion: pkgMeta.version,
    timestamp: receiptTimestamp,
    ...checkResult,
    evidenceContract: 'dfc-evidence-2027-01'
  });
  console.log(JSON.stringify(enrichedResult, null, 2));
  if (opts['receipt-out']) {
    const outBase = resolve(opts['receipt-out']).replace(/\.json$/i, '');
    const receiptPath = outputLocation(outBase + '.json');
    if (existsSync(receiptPath)) throw Error('Receipt output already exists. Choose a new path.');
    mkdirSync(dirname(receiptPath), { recursive: true });
    const receiptDoc = format === 'in-toto'
      ? (opts['sign-key']
          ? signStatementDsse(toInTotoStatement(enrichedResult), readFileSync(resolve(opts['sign-key']), 'utf8'))
          : toInTotoStatement(enrichedResult))
      : enrichedResult;
    writeFileSync(receiptPath, JSON.stringify(receiptDoc, null, 2) + '\n', { encoding: 'utf8', flag: 'wx', mode: 0o600 });
  }
  const exitCode = checkResult.ok ? 0
    : checkResult.status === 'INFRASTRUCTURE_FAILED' ? 2
    : checkResult.status === 'POLICY_REJECTED' ? 3 : 1;
  process.exitCode = exitCode;
  if (opts['no-audit-log'] !== true) {
    appendAuditEntry({
      command: 'check',
      agent: opts.agent,
      repo: repoRoot,
      verifyCmd,
      status: checkResult.status ?? null,
      exitCode,
      receiptId: checkResult.id ?? null,
      receipt: enrichedResult,
      mutationScore: checkResult.assurance?.behavioralConfidence?.mutationScore ?? checkResult.behavioralConfidence?.mutationScore ?? null
    });
  }
}

if (process.argv[1] && existsSync(process.argv[1]) && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url) {
  main().catch((err) => {
    console.error(err.message);
    process.exitCode = 1;
  });
}
