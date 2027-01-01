#!/usr/bin/env node
// Public DFC Delta CLI (promoted in SF-003R3).
// Wraps scripts/delta-core.mjs, fast-check (optionalDependency 4.2.0),
// declarative LWC observation (scripts/lwc-observer.mjs), and existing DSSE signing.
// Zero private monorepo imports, zero createRequire, zero non-literal dynamic import().
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, lstatSync, mkdtempSync, readFileSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { isDeepStrictEqual } from 'node:util';
import { DIFF_VERIFY_SCHEMA, assertContainedPath, runBatchedDifferentialComparison, runDifferentialComparison, scrubDeltaWorkerEnv } from './delta-core.mjs';
import { resolveLwcComponentPath } from './lwc-observer.mjs';
import {
  DFC_DELTA_PREDICATE_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  computeDeltaDivergenceDigest,
  redactReceiptForDistribution,
  signStatementDsse,
  verifyApprovalEnvelope
} from './factory-intoto.mjs';

export const DELTA_CLI_VERSION = '0.9.9';

const EXIT_CODES = {
  EQUIVALENT_BOUNDED: 0,
  APPROVED_CHANGE: 0,
  UNEXPLAINED_DIVERGENCE: 1,
  SHARED_BASELINE_DEFECT: 1,
  INCONCLUSIVE: 2,
  INFRASTRUCTURE_FAILED: 2,
  POLICY_REJECTED: 3
};

function sha256File(p) {
  try { return existsSync(p) ? createHash('sha256').update(readFileSync(p)).digest('hex') : null; }
  catch { return null; }
}

function parseArgs(argv) {
  const opts = {
    seed: 20261229,
    trials: 10,
    perCaseTimeoutMs: 15000,
    totalBudgetMs: 120000,
    format: 'json',
    redact: true,
    replay: true
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${a}`);
      return argv[++i];
    };
    if (a === '--help' || a === '-h') opts.help = true;
    else if (a === '--version') opts.version = true;
    else if (a === '--baseline') opts.baseline = next();
    else if (a === '--candidate') opts.candidate = next();
    else if (a === '--target') opts.target = next();
    else if (a === '--export') opts.exportName = next();
    else if (a === '--lwc-mode') opts.lwcMode = true;
    else if (a === '--cases') opts.cases = next();
    else if (a === '--spec') opts.spec = next();
    else if (a === '--seed') opts.seed = Number.parseInt(next(), 10);
    else if (a === '--trials') opts.trials = Number.parseInt(next(), 10);
    else if (a === '--allow-candidate-spec') opts.allowCandidateSpec = true;
    else if (a === '--baseline-rev') opts.baselineRev = next();
    else if (a === '--candidate-rev') opts.candidateRev = next();
    else if (a === '--approval-envelope') opts.approvalEnvelope = next();
    else if (a === '--approval-trusted-key') opts.approvalTrustedKey = next();
    else if (a === '--policy') opts.policy = next();
    else if (a === '--observation-scope') opts.observationScope = next();
    else if (a === '--require-trusted-approval') opts.requireTrustedApproval = true;
    else if (a === '--timeout') opts.perCaseTimeoutMs = Number.parseInt(next(), 10);
    else if (a === '--budget') opts.totalBudgetMs = Number.parseInt(next(), 10);
    else if (a === '--format') opts.format = next();
    else if (a === '--sign-key') opts.signKey = next();
    else if (a === '--receipt-out') opts.receiptOut = next();
    else if (a === '--no-redact') opts.redact = false;
    else if (a === '--no-replay') opts.replay = false;
    else if (a === '--no-batch') opts.batch = false;
    else if (a === '--observe-input') opts.observeInput = true;
    else if (a === '--approved-change') opts.approvedChange = next();
    else throw new Error(`Unknown option: ${a}`);
  }
  return opts;
}

function buildExportResolverSnippet(safeExport) {
  return `
    const __expName = ${safeExport};
    if (__expName === '__proto__' || __expName === 'constructor' || __expName === 'prototype') {
      throw new TypeError('UNSAFE_EXPORT_NAME: ' + __expName);
    }
    const __own = (obj, key) => obj !== null && (typeof obj === 'object' || typeof obj === 'function') && Object.prototype.hasOwnProperty.call(obj, key);
    const fn = __expName === 'default'
      ? mod.default
      : (__own(mod, __expName) ? mod[__expName] : (__own(mod.default, __expName) ? mod.default[__expName] : undefined));
    if (typeof fn !== 'function') throw new TypeError('EXPORT_NOT_A_FUNCTION: ' + __expName);
  `;
}

function buildWorkerCode({ targetRel, exportName, lwcMode, observeInput, perCaseTimeoutMs }) {
  const deltaCoreUrl = new URL('./delta-core.mjs', import.meta.url).href;
  if (lwcMode) {
    const lwcObsUrl = new URL('./lwc-observer.mjs', import.meta.url).href;
    return `
      import { observeLwcComponent } from ${JSON.stringify(lwcObsUrl)};
      const msg = JSON.parse(Buffer.from(process.argv[1], 'base64').toString('utf8'));
      try {
        const enc = observeLwcComponent(msg.input, { encoded: true, repoRoot: process.cwd(), timeoutMs: ${Math.max(1, perCaseTimeoutMs - 500)} });
        if (!enc.ok) {
          console.log('__DFC_DIFF_RESULT__:' + JSON.stringify({ requestId: msg.requestId, caseId: msg.caseId, unsupported: enc.unsupported }));
        } else {
          console.log('__DFC_DIFF_RESULT__:' + JSON.stringify({ requestId: msg.requestId, caseId: msg.caseId, encoded: enc.enc, thrown: false, sideEffects: null }));
        }
      } catch (err) {
        process.exitCode = 2;
        console.error(err?.message || String(err));
      }
    `;
  }
  const safeTarget = JSON.stringify(targetRel.startsWith('./') || targetRel.startsWith('../') || isAbsolute(targetRel) ? targetRel : `./${targetRel}`);
  const safeExport = JSON.stringify(exportName || 'default');
  return `
    import { pathToFileURL } from 'node:url';
    import { resolve } from 'node:path';
    import { encodeObservable } from ${JSON.stringify(deltaCoreUrl)};
    const msg = JSON.parse(Buffer.from(process.argv[1], 'base64').toString('utf8'));
    const mod = await import(pathToFileURL(resolve(process.cwd(), ${safeTarget})).href);
${buildExportResolverSnippet(safeExport)}
    const args = Array.isArray(msg.input) ? msg.input : [msg.input];
    let thrown = false;
    let val;
    try {
      val = await fn(...args);
    } catch (e) {
      thrown = true;
      val = e;
    }
    const enc = encodeObservable(val);
    const effects = ${Boolean(observeInput)} ? encodeObservable(args) : null;
    if (!enc.ok || effects?.ok === false) {
      console.log('__DFC_DIFF_RESULT__:' + JSON.stringify({ requestId: msg.requestId, caseId: msg.caseId, unsupported: enc.unsupported ?? effects.unsupported }));
    } else {
      console.log('__DFC_DIFF_RESULT__:' + JSON.stringify({ requestId: msg.requestId, caseId: msg.caseId, encoded: enc.enc, thrown, sideEffects: effects?.enc ?? null }));
    }
  `;
}

// Cases use JSON as the wire format. Reject values that JSON would silently coerce.
function assertJsonInput(value, seen = new WeakSet()) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return;
  if (typeof value === 'number' && Number.isFinite(value) && !Object.is(value, -0)) return;
  if (!value || typeof value !== 'object' || seen.has(value)) throw Error('INPUT_NOT_JSON_LOSSLESS');
  const proto = Object.getPrototypeOf(value);
  const array = Array.isArray(value);
  if (array ? proto !== Array.prototype : proto !== Object.prototype) throw Error('INPUT_NOT_JSON_LOSSLESS');
  const keys = Reflect.ownKeys(value);
  if (array && keys.length !== value.length + 1) throw Error('INPUT_NOT_JSON_LOSSLESS');
  seen.add(value);
  for (const key of keys) {
    if (array && key === 'length') continue;
    const property = Object.getOwnPropertyDescriptor(value, key);
    if (typeof key !== 'string' || !property.enumerable || !Object.hasOwn(property, 'value') ||
        (array && (!/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length))) {
      throw Error('INPUT_NOT_JSON_LOSSLESS');
    }
    assertJsonInput(property.value, seen);
  }
  seen.delete(value);
}

export function confirmDeltaReplays(divergences, replay) {
  const byId = new Map(replay.divergences.map(row => [row.caseId, row]));
  const complete = replay.verdict === 'UNEXPLAINED_DIVERGENCE' && replay.completed === divergences.length;
  let confirmed = 0;
  for (const original of divergences) {
    const match = byId.get(original.caseId);
    original.replayConfirmed = complete && Boolean(match) &&
      ['input', 'baseline', 'candidate', 'baselineThrew', 'candidateThrew', 'baselineEffects', 'candidateEffects']
        .every(key => isDeepStrictEqual(match[key], original[key]));
    if (original.replayConfirmed) confirmed++;
  }
  return { enabled: true, checked: divergences.length, attempted: replay.attempted,
    confirmed, failed: divergences.length - confirmed };
}

async function generateCasesFromSpec({ specPath, seed, trials, candidateDir, allowCandidateSpec }) {
  let absSpec = resolve(specPath);
  if (!existsSync(absSpec)) {
    throw new Error(`SPEC_NOT_FOUND: ${absSpec}`);
  }
  absSpec = realpathSync.native(absSpec);
  const relToCand = relative(realpathSync.native(candidateDir), absSpec);
  const insideCandidate = relToCand !== '..' && !/^\.\.[\\/]/.test(relToCand) && !isAbsolute(relToCand);
  if (insideCandidate && !allowCandidateSpec) {
    throw new Error(`POLICY_REJECTED: Refusing to execute candidate-controlled generator spec (${relToCand}). Keep specs outside the candidate repo or pass --allow-candidate-spec explicitly.`);
  }
  let fcVersion = '4.2.0';
  let fcUrl;
  try {
    fcUrl = import.meta.resolve('fast-check');
    const fcPkgPath = resolve(dirname(fileURLToPath(fcUrl)), '..', 'package.json');
    if (existsSync(fcPkgPath)) {
      const pkg = JSON.parse(readFileSync(fcPkgPath, 'utf8'));
      if (pkg?.version) fcVersion = String(pkg.version);
    }
  } catch (err) {
    throw new Error(`FAST_CHECK_UNAVAILABLE: --spec requires optional dependency fast-check@4.2.0 (${err?.message || err}). Install fast-check or pass explicit --cases <file.json>.`);
  }
  if (!Number.isSafeInteger(seed)) throw new Error('Invalid --seed (must be an integer).');
  if (!Number.isSafeInteger(trials) || trials < 1 || trials > 1000) {
    throw new Error('Invalid --trials (must be an integer between 1 and 1000).');
  }
  const genStartedAt = Date.now();
  // Load trusted spec inside a clean child ESM process (avoids non-literal import in parent).
  const specUrl = pathToFileURL(absSpec).href;
  const loaderScript = `
    const start = performance.now();
    const fcMod = await import(${JSON.stringify(fcUrl)});
    const dependencyImportMs = performance.now() - start;
    const specStart = performance.now();
    const specMod = await import(${JSON.stringify(specUrl)});
    const specImportMs = performance.now() - specStart;
    const fc = fcMod.default ?? fcMod;
    ${assertJsonInput.toString()}
    if (typeof specMod.generateInputs !== 'function') {
      throw new TypeError('SPEC_MISSING_GENERATE_INPUTS: generator spec must export generateInputs(fc, params)');
    }
    const seed = ${JSON.stringify(seed)};
    const numRuns = ${JSON.stringify(trials)};
    const genStart = performance.now();
    const out = await specMod.generateInputs(fc, { seed, numRuns });
    const generatorMs = performance.now() - genStart;
    if (!Array.isArray(out) || out.length === 0) {
      throw new Error('SPEC_EMPTY_OUTPUT: generateInputs must return a non-empty array');
    }
    if (out.length > 1000) throw Error('SPEC_CASE_LIMIT: maximum 1000 cases');
    assertJsonInput(out);
    console.log('__DFC_SPEC_CASES__:' + JSON.stringify({
      cases: out, profile: { dependencyImportMs, specImportMs, generatorMs, peakRssKiB: process.resourceUsage().maxRSS }
    }));
  `;
  const specRes = spawnSync(process.execPath, ['--input-type=module', '-e', loaderScript], {
    cwd: process.cwd(),
    env: scrubDeltaWorkerEnv(),
    encoding: 'utf8',
    timeout: 30000,
    windowsHide: true,
    maxBuffer: 8 * 1024 * 1024
  });
  if (specRes.status !== 0) {
    const tail = String(specRes.stderr || specRes.stdout || '').trim().slice(-400);
    throw new Error(`SPEC_EXECUTION_FAILED: ${tail}`);
  }
  const line = String(specRes.stdout || '').split(/\r?\n/).find(l => l.startsWith('__DFC_SPEC_CASES__:'));
  if (!line) throw new Error('SPEC_MALFORMED_OUTPUT: missing generated cases marker');
  const generated = JSON.parse(line.slice('__DFC_SPEC_CASES__:'.length));
  return {
    rawCases: generated.cases,
    specProfile: generated.profile,
    generator: {
      mode: 'fast-check-spec',
      fastCheckVersion: fcVersion,
      seed,
      trials,
      specSha256: sha256File(absSpec)
    },
    specGenerationMs: Date.now() - genStartedAt
  };
}

function buildBatchWorkerCode(targetRel, exportName, observeInput) {
  const deltaCoreUrl = new URL('./delta-core.mjs', import.meta.url).href;
  const safeTarget = JSON.stringify(targetRel.startsWith('./') || targetRel.startsWith('../') || isAbsolute(targetRel) ? targetRel : `./${targetRel}`);
  const safeExport = JSON.stringify(exportName || 'default');
  return `
    import { readFileSync } from 'node:fs';
    import { pathToFileURL } from 'node:url';
    import { resolve } from 'node:path';
    import { encodeObservable } from ${JSON.stringify(deltaCoreUrl)};
    const setupStart = performance.now();
    const cases = JSON.parse(readFileSync(process.argv[1], 'utf8'));
    const mod = await import(pathToFileURL(resolve(process.cwd(), ${safeTarget})).href);
${buildExportResolverSnippet(safeExport)}
    const setupMs = performance.now() - setupStart;
    let executionMs = 0;
    let encodingMs = 0;
    const out = [];
    for (let i = 0; i < cases.length; i++) {
      const c = cases[i];
      let thrown = false;
      let val;
      const args = Array.isArray(c.input) ? c.input : [c.input];
      const executeStart = performance.now();
      try {
        val = await fn(...args);
      } catch (e) {
        thrown = true;
        val = e;
      }
      executionMs += performance.now() - executeStart;
      const encodeStart = performance.now();
      const enc = encodeObservable(val);
      const effects = ${Boolean(observeInput)} ? encodeObservable(args) : null;
      encodingMs += performance.now() - encodeStart;
      if (!enc.ok || effects?.ok === false) {
        out.push({ caseId: c.id, unsupported: enc.unsupported ?? effects.unsupported });
      } else {
        out.push({ caseId: c.id, encoded: enc.enc, thrown, sideEffects: effects?.enc ?? null });
      }
    }
    console.log('__DFC_DIFF_BATCH__:' + JSON.stringify({
      rows: out, metrics: { setupMs, executionMs, encodingMs, peakRssKiB: process.resourceUsage().maxRSS }
    }));
  `;
}

export async function runDeltaCli(opts) {
  if (opts.signKey != null && (!opts.signKey || !opts.receiptOut || opts.format !== 'in-toto' || !existsSync(resolve(opts.signKey)))) {
    return {
      exitCode: 2,
      result: {
        schema: 'dfc-diff-verify-v1', toolVersion: DELTA_CLI_VERSION,
        status: 'INFRASTRUCTURE_FAILED', verdict: 'INFRASTRUCTURE_FAILED',
        error: '--sign-key requires an existing key file, --format in-toto and --receipt-out.'
      }
    };
  }
  if (!opts.baseline || !opts.candidate || (!opts.lwcMode && !opts.target)) {
    return {
      exitCode: 2,
      result: {
        schema: 'dfc-diff-verify-v1',
        toolVersion: DELTA_CLI_VERSION,
        status: 'INFRASTRUCTURE_FAILED',
        verdict: 'INFRASTRUCTURE_FAILED',
        error: 'Required: --baseline <dir> --candidate <dir> (--target <rel> | --lwc-mode) (--cases <file.json> | --spec <file.mjs>)'
      }
    };
  }
  const baseDir = resolve(opts.baseline);
  const candDir = resolve(opts.candidate);
  if (!existsSync(baseDir) || !existsSync(candDir)) {
    return {
      exitCode: 2,
      result: {
        schema: 'dfc-diff-verify-v1',
        toolVersion: DELTA_CLI_VERSION,
        status: 'INFRASTRUCTURE_FAILED',
        verdict: 'INFRASTRUCTURE_FAILED',
        error: `Missing baseline or candidate directory: ${!existsSync(baseDir) ? baseDir : candDir}`
      }
    };
  }
  if (opts.cases && opts.spec) {
    return {
      exitCode: 2,
      result: { schema: 'dfc-diff-verify-v1', toolVersion: DELTA_CLI_VERSION, status: 'INFRASTRUCTURE_FAILED', verdict: 'INFRASTRUCTURE_FAILED', error: 'Specify either --cases or --spec, not both.' }
    };
  }
  let rawCases;
  let generator = null;
  let specGenerationMs = null;
  let specProfile = null;
  if (opts.spec) {
    try {
      const gen = await generateCasesFromSpec({
        specPath: opts.spec,
        seed: opts.seed ?? 20261229,
        trials: opts.trials ?? 10,
        candidateDir: candDir,
        allowCandidateSpec: Boolean(opts.allowCandidateSpec)
      });
      rawCases = gen.rawCases;
      generator = gen.generator;
      specGenerationMs = gen.specGenerationMs ?? null;
      specProfile = gen.specProfile;
    } catch (e) {
      const isPolicy = String(e.message || '').startsWith('POLICY_REJECTED:');
      return {
        exitCode: isPolicy ? 3 : 2,
        result: {
          schema: 'dfc-diff-verify-v1',
          toolVersion: DELTA_CLI_VERSION,
          status: isPolicy ? 'POLICY_REJECTED' : 'INFRASTRUCTURE_FAILED',
          verdict: isPolicy ? 'POLICY_REJECTED' : 'INFRASTRUCTURE_FAILED',
          error: e.message
        }
      };
    }
  } else if (opts.cases && existsSync(resolve(opts.cases))) {
    try {
      rawCases = JSON.parse(readFileSync(resolve(opts.cases), 'utf8'));
      if (!Array.isArray(rawCases) || rawCases.length === 0) throw new Error('cases must be a non-empty array');
    } catch (e) {
      return {
        exitCode: 2,
        result: { schema: 'dfc-diff-verify-v1', toolVersion: DELTA_CLI_VERSION, status: 'INFRASTRUCTURE_FAILED', verdict: 'INFRASTRUCTURE_FAILED', error: `Invalid cases file: ${e.message}` }
      };
    }
  } else {
    return {
      exitCode: 2,
      result: {
        schema: 'dfc-diff-verify-v1',
        toolVersion: DELTA_CLI_VERSION,
        status: 'INFRASTRUCTURE_FAILED',
        verdict: 'INFRASTRUCTURE_FAILED',
        error: 'Required: --cases <file.json> or --spec <generator.mjs> (trusted code; requires fast-check@4.2.0).'
      }
    };
  }

  // 7Q-DEF-01: Strictly validate case IDs so malformed { caseId, input } entries
  // can never collide on `undefined` and produce a false EQUIVALENT_BOUNDED.
  const cases = [];
  const seenCaseIds = new Set();
  for (let idx = 0; idx < rawCases.length; idx++) {
    const c = rawCases[idx];
    let normalized;
    if (c && typeof c === 'object' && !Array.isArray(c)) {
      if ('caseId' in c && !('id' in c)) {
        return {
          exitCode: 2,
          result: {
            schema: 'dfc-diff-verify-v1',
            toolVersion: DELTA_CLI_VERSION,
            status: 'INFRASTRUCTURE_FAILED',
            verdict: 'INFRASTRUCTURE_FAILED',
            error: `INVALID_CASE_SHAPE: entry ${idx} uses 'caseId' instead of required 'id' (expected { id, input }).`
          }
        };
      }
      if ('input' in c) {
        if (typeof c.id !== 'string' || !c.id.trim()) {
          return {
            exitCode: 2,
            result: {
              schema: 'dfc-diff-verify-v1',
              toolVersion: DELTA_CLI_VERSION,
              status: 'INFRASTRUCTURE_FAILED',
              verdict: 'INFRASTRUCTURE_FAILED',
              error: `CASE_MISSING_ID: entry ${idx} with 'input' must provide a non-empty string 'id'.`
            }
          };
        }
        normalized = { id: c.id.trim(), input: c.input, ...(c.targetFile ? { targetFile: c.targetFile } : {}) };
      } else {
        normalized = { id: `case-${idx + 1}`, input: c };
      }
    } else {
      normalized = { id: `case-${idx + 1}`, input: c };
    }
    if (seenCaseIds.has(normalized.id)) {
      return {
        exitCode: 2,
        result: {
          schema: 'dfc-diff-verify-v1',
          toolVersion: DELTA_CLI_VERSION,
          status: 'INFRASTRUCTURE_FAILED',
          verdict: 'INFRASTRUCTURE_FAILED',
          error: `DUPLICATE_CASE_ID: duplicate case id '${normalized.id}' at entry ${idx}.`
        }
      };
    }
    seenCaseIds.add(normalized.id);
    cases.push(normalized);
  }

  function rejectInput(error, policy = false) {
    const verdict = policy ? 'POLICY_REJECTED' : 'INFRASTRUCTURE_FAILED';
    const result = {
      schema: DIFF_VERIFY_SCHEMA, toolVersion: DELTA_CLI_VERSION, status: verdict, verdict, ok: false,
      planned: cases.length, attempted: 0, completed: 0, skipped: cases.length, errors: 0,
      divergences: [], incompleteReason: error, error
    };
    if (opts.receiptOut && !policy) {
      const body = opts.redact !== false ? redactReceiptForDistribution(result) : result;
      const statement = { _type: IN_TOTO_STATEMENT_TYPE, subject: [],
        predicateType: DFC_DELTA_PREDICATE_TYPE, predicate: body };
      const receipt = opts.format !== 'in-toto' ? body
        : opts.signKey ? signStatementDsse(statement, readFileSync(resolve(opts.signKey), 'utf8')) : statement;
      writeFileSync(resolve(opts.receiptOut), JSON.stringify(receipt, null, 2) + '\n', { flag: 'wx' });
    }
    return { exitCode: policy ? 3 : 2, result };
  }

  const availableScope = opts.lwcMode
    ? ['dom', 'events', 'styles', 'attributes', 'publicProps']
    : ['return', 'exception', ...(opts.observeInput ? ['input-mutation'] : [])];
  const observationScope = opts.observationScope
    ? [...new Set(opts.observationScope.split(',').map(scope => scope.trim()).filter(Boolean))].sort()
    : availableScope;
  if (observationScope.length === 0 || observationScope.some(scope => !availableScope.includes(scope)) ||
      (opts.lwcMode && opts.observeInput)) {
    return rejectInput('UNSUPPORTED_OBSERVATION_SCOPE');
  }
  // A scope label may not omit a channel whose differences can authorize a change.
  if (observationScope.length !== availableScope.length) return rejectInput('INCOMPLETE_OBSERVATION_SCOPE');
  let targetRel = opts.target;
  let checkedBaseTarget;
  let checkedCandidateTarget;
  try {
    for (const item of cases) assertJsonInput(item.input);
    if (opts.lwcMode) {
      const component = cases[0]?.input?.component;
      if (typeof component !== 'string' || !/^c\/[A-Za-z][A-Za-z0-9_]*$/.test(component) ||
          cases.some(item => item.input?.component !== component)) {
        return rejectInput('LWC_REQUIRES_ONE_COMPONENT_PER_COMPARISON');
      }
      targetRel = resolveLwcComponentPath(candDir, component);
      if ((opts.target && opts.target !== targetRel) || resolveLwcComponentPath(baseDir, component) !== targetRel) {
        return rejectInput('LWC_TARGET_BINDING_MISMATCH');
      }
    }
    if (cases.some(item => item.targetFile !== undefined && item.targetFile !== targetRel)) {
      return rejectInput('CASE_TARGET_MUST_MATCH_COMPARISON_TARGET');
    }
    checkedBaseTarget = assertContainedPath(baseDir, targetRel);
    checkedCandidateTarget = assertContainedPath(candDir, targetRel);
  } catch (error) {
    return rejectInput(error.message, error.message.startsWith('PATH_ESCAPE_REJECTED') ||
      error.message.startsWith('AMBIGUOUS_COMPONENT'));
  }

  const baseSha = sha256File(checkedBaseTarget);
  const candSha = sha256File(checkedCandidateTarget);
  if (!baseSha || !candSha) return rejectInput('TARGET_HASH_UNAVAILABLE');
  const useBatch = !opts.lwcMode && opts.batch !== false;
  const perCaseTimeoutMs = opts.perCaseTimeoutMs ?? 15000;
  const options = { baselineDir: baseDir, candidateDir: candDir, targetFiles: [targetRel] };
  const tmpBatchDir = useBatch ? mkdtempSync(join(tmpdir(), 'dfc-delta-batch-')) : null;
  let cmp;
  let replayRun;
  let replayMs = null;
  let replaySummary = { enabled: opts.replay !== false, checked: 0, attempted: 0, confirmed: 0, failed: 0 };
  async function compare(rows) {
    if (!useBatch) {
      return runDifferentialComparison({
        ...options, cases: rows, perCaseTimeoutMs, totalBudgetMs: opts.totalBudgetMs ?? 120000,
        parallelSides: !opts.lwcMode,
        buildWorkerCode: tf => buildWorkerCode({ targetRel: tf, exportName: opts.exportName,
          lwcMode: Boolean(opts.lwcMode), observeInput: opts.observeInput, perCaseTimeoutMs })
      });
    }
    const casesJsonPath = join(tmpBatchDir, 'cases.json');
    writeFileSync(casesJsonPath, JSON.stringify(rows), 'utf8');
    return runBatchedDifferentialComparison({
      ...options, cases: rows, casesJsonPath,
      buildBatchWorkerCode: tf => buildBatchWorkerCode(tf, opts.exportName || 'default', opts.observeInput),
      batchTimeoutMs: opts.totalBudgetMs ?? 120000
    });
  }
  try {
    cmp = await compare(cases);
    if (cmp.divergences.length && opts.replay === false) {
      for (const row of cmp.divergences) row.replayConfirmed = false;
      cmp.verdict = 'INCONCLUSIVE';
      cmp.incompleteReason ??= 'REPLAY_DISABLED';
    } else if (cmp.divergences.length) {
      const start = performance.now();
      const rows = cmp.divergences.map(row => ({ id: row.caseId, input: row.input }));
      if (useBatch) rows.reverse();
      replayRun = await compare(rows);
      replayMs = performance.now() - start;
      replaySummary = confirmDeltaReplays(cmp.divergences, replayRun);
      if (replaySummary.failed > 0) {
        cmp.verdict = 'INCONCLUSIVE';
        cmp.incompleteReason ??= replayRun.incompleteReason ||
          `REPLAY_MISMATCH: ${replaySummary.failed} divergence(s) did not replay identically.`;
      }
    }
  } finally {
    if (tmpBatchDir) rmSync(tmpBatchDir, { recursive: true, force: true });
  }
  if (baseSha !== sha256File(checkedBaseTarget) || candSha !== sha256File(checkedCandidateTarget)) {
    cmp.verdict = 'INCONCLUSIVE';
    cmp.incompleteReason = 'TARGET_CHANGED_DURING_COMPARISON';
  }
  for (const row of cmp.divergences) {
    row.changedObservations = [];
    if (row.baselineThrew !== row.candidateThrew) row.changedObservations.push('completion-kind');
    if (!isDeepStrictEqual(row.baseline, row.candidate)) row.changedObservations.push(opts.lwcMode ? 'lwc-snapshot' : 'value');
    if (row.sideEffectsDiffer) row.changedObservations.push('input-mutation');
  }
  const policyPath = opts.policy ? resolve(opts.policy) : null;
  const policySha = policyPath ? sha256File(policyPath) : null;
  let policyTrustedKeyPem = null;
  if (policyPath && existsSync(policyPath)) {
    try {
      const pol = JSON.parse(readFileSync(policyPath, 'utf8'));
      if (typeof pol.trustedApproverKeyPem === 'string' && pol.trustedApproverKeyPem.trim()) {
        policyTrustedKeyPem = pol.trustedApproverKeyPem;
      }
    } catch { /* ignored */ }
  }
  const trustedKeyPem = opts.approvalTrustedKey && existsSync(resolve(opts.approvalTrustedKey))
    ? readFileSync(resolve(opts.approvalTrustedKey), 'utf8')
    : policyTrustedKeyPem;

  const divergencesSha256 = cmp.divergences.length > 0 ? computeDeltaDivergenceDigest(cmp.divergences, { includeWitness: true }) : null;
  const underlyingBehavioralOutcome = cmp.verdict;
  let approvalEnvelope = null;
  let approvalAuthority = 'NONE';
  let approvalReasons = [];
  let approvalPredicate = null;
  let approvalAssessment = null;

  if (cmp.verdict === 'UNEXPLAINED_DIVERGENCE' && opts.approvalEnvelope) {
    if (typeof opts.baselineRev !== 'string' || !opts.baselineRev.trim()) {
      approvalAuthority = 'INVALID_OR_OUT_OF_SCOPE';
      approvalReasons = ['APPROVAL_BASELINE_REVISION_REQUIRED'];
    } else if (!existsSync(resolve(opts.approvalEnvelope))) {
      approvalAuthority = 'INVALID_OR_OUT_OF_SCOPE';
      approvalReasons = ['APPROVAL_ENVELOPE_FILE_MISSING'];
    } else {
      try {
        approvalEnvelope = JSON.parse(readFileSync(resolve(opts.approvalEnvelope), 'utf8'));
        const av = verifyApprovalEnvelope(approvalEnvelope, {
          expectedBinding: {
            targetFile: targetRel,
            baselineRevision: opts.baselineRev ?? null,
            candidateRevision: opts.candidateRev ?? null,
            baselineSha256: baseSha,
            candidateSha256: candSha,
            divergencesSha256,
            policySha256: policySha,
            caseIds: [...new Set(cmp.divergences.map(d => d.caseId))].sort(),
            observationScope
          },
          trustedKeyPem
        });
        approvalAuthority = av.authority;
        approvalReasons = av.reasons;
        approvalPredicate = av.predicate ?? null;
        const unsupportedApproval = av.reasons?.some(r => r === 'APPROVAL_PREDICATE_TYPE_INVALID');
        approvalAssessment = { applies: !unsupportedApproval && av.ok && av.authority === 'TRUSTED_KEY_MATCHED', trust: av.authority, reasons: av.reasons };
        if (unsupportedApproval) {
          cmp.verdict = 'INCONCLUSIVE';
          cmp.incompleteReason = 'UNSUPPORTED_APPROVAL_PREDICATE';
        } else if (av.ok && av.authority === 'TRUSTED_KEY_MATCHED') {
          cmp.verdict = 'APPROVED_CHANGE';
        }
      } catch (e) {
        approvalAuthority = 'INVALID_OR_OUT_OF_SCOPE';
        approvalReasons = [`APPROVAL_ENVELOPE_PARSE_ERROR: ${e.message}`];
      }
    }
  } else if (cmp.verdict === 'UNEXPLAINED_DIVERGENCE' && opts.approvedChange) {
    // Unsigned self-declared --approved-change metadata can NEVER convert an
    // unresolved divergence into APPROVED_CHANGE.
    approvalAuthority = 'INVALID_OR_OUT_OF_SCOPE';
    approvalReasons = ['SELF_DECLARED_APPROVAL_REJECTED: only a separately signed DSSE approval envelope from a trusted approver key can authorize APPROVED_CHANGE.'];
    approvalAssessment = { applies: false, trust: 'SELF_DECLARED', reasons: approvalReasons };
  } else if (opts.requireTrustedApproval && cmp.verdict === 'UNEXPLAINED_DIVERGENCE') {
    approvalAuthority = 'NONE';
    approvalReasons = ['TRUSTED_APPROVAL_REQUIRED_BUT_ABSENT'];
  }

  const receiptStart = performance.now();
  const record = {
    schema: 'dfc-diff-verify-v1',
    toolVersion: DELTA_CLI_VERSION,
    timestamp: new Date().toISOString(),
    ok: cmp.verdict === 'EQUIVALENT_BOUNDED' || cmp.verdict === 'APPROVED_CHANGE',
    status: cmp.verdict,
    verdict: cmp.verdict,
    underlyingBehavioralOutcome,
    targetFile: targetRel,
    exportName: opts.lwcMode ? 'lwc-observer' : (opts.exportName || 'default'),
    baselineRevision: opts.baselineRev ?? null,
    candidateRevision: opts.candidateRev ?? null,
    provenance: {
      scope: 'ENTRY_AND_SELECTED_LOCKS',
      runtime: { node: process.version, platform: process.platform, arch: process.arch },
      dependencyLocks: Object.fromEntries([['baseline', baseDir], ['candidate', candDir]].map(([side, dir]) => [
        side, Object.fromEntries(['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock'].flatMap(name => {
          try {
            const path = assertContainedPath(dir, name);
            if (lstatSync(path).size > 8 * 1024 * 1024 || !lstatSync(path).isFile()) return [];
            const digest = sha256File(path);
            return digest ? [[name, digest]] : [];
          } catch { return []; }
        }))
      ]))
    },
    divergencesSha256,
    divergenceDigestVersion: 'witness-v2',
    casesSha256: createHash('sha256').update(JSON.stringify(cases)).digest('hex'),
    policySha256: policySha,
    observationScope,
    approvalAuthority,
    approvalReasons,
    ...(approvalAssessment ? { approvalAssessment } : {}),
    ...(approvalPredicate ? { approvedChange: { id: approvalPredicate.id, owner: approvalPredicate.owner, approvedAt: approvalPredicate.approvedAt } } : {}),
    ...(approvalEnvelope ? { approvalEnvelope } : {}),
    ...(generator ? { generator } : {}),
    planned: cmp.planned,
    attempted: cmp.attempted,
    completed: cmp.completed,
    skipped: cmp.skipped,
    errors: cmp.errors,
    ...(cmp.batchFailure ? { batchFailure: true } : {}),
    casesTested: cmp.completed,
    executionMode: cmp.executionMode ?? 'isolated-per-case',
    timing: {
      specGenerationMs,
      specProfile,
      replayMs,
      parentCompareMs: cmp.parentCompareMs ?? null,
      comparisonMs: cmp.elapsedMs ?? null,
      replayEnabled: opts.replay !== false
    },
    executionMetrics: {
      discoveryWorkerStarts: cmp.workerStarts,
      replayWorkerStarts: replayRun?.workerStarts ?? 0,
      specWorkerStarts: generator ? 1 : 0,
      ...(opts.lwcMode ? { jestStartsOnCompletedRun: cmp.completed === cmp.planned &&
        (!replayRun || replayRun.completed === replayRun.planned) ? cmp.workerStarts + (replayRun?.workerStarts ?? 0) : null } : {}),
      discoveryWorkerProfile: cmp.workerMetrics ?? null,
      replayWorkerProfile: replayRun?.workerMetrics ?? null
    },
    divergences: cmp.divergences,
    sharedDefectHits: cmp.sharedDefectHits,
    incompleteReason: cmp.incompleteReason,
    isolation: cmp.isolation,
    trustDisclaimer: cmp.trustDisclaimer,
    replay: replaySummary,
    elapsedMs: cmp.elapsedMs ?? null,
    assurance: {
      integrity: {
        targetPostimages: {
          ...(baseSha ? { [`baseline:${targetRel}`]: `sha256:${baseSha}` } : {}),
          ...(candSha ? { [`candidate:${targetRel}`]: `sha256:${candSha}` } : {})
        }
      }
    }
  };

  record.timing.recordConstructionMs = performance.now() - receiptStart;
  if (opts.receiptOut) {
    const outPath = resolve(opts.receiptOut);
    const body = opts.redact !== false ? redactReceiptForDistribution(record) : record;
    const subjects = [
      ...(baseSha ? [{ name: `baseline:${targetRel}`, digest: { sha256: baseSha } }] : []),
      ...(candSha ? [{ name: `candidate:${targetRel}`, digest: { sha256: candSha } }] : [])
    ];
    let payload;
    if (opts.format === 'in-toto') {
      const stmt = {
        _type: IN_TOTO_STATEMENT_TYPE,
        subject: subjects,
        predicateType: DFC_DELTA_PREDICATE_TYPE,
        predicate: body
      };
      if (opts.signKey) {
        const privPem = readFileSync(resolve(opts.signKey), 'utf8');
        payload = signStatementDsse(stmt, privPem);
      } else {
        payload = stmt;
      }
    } else {
      payload = body;
    }
    writeFileSync(outPath, JSON.stringify(payload, null, 2) + '\n', { flag: 'wx' });
  }

  return { exitCode: EXIT_CODES[cmp.verdict] ?? 2, result: record };
}

async function main() {
  let opts;
  try { opts = parseArgs(process.argv.slice(2)); }
  catch (e) { console.error(e.message); process.exitCode = 2; return; }
  if (opts.version) { console.log(`dfc-delta ${DELTA_CLI_VERSION}`); return; }
  if (opts.help) {
    console.log([
      `dfc-delta ${DELTA_CLI_VERSION} — Offline differential behavioral verification`,
      'Usage: dfc-delta --baseline <dir> --candidate <dir> (--target <rel> | --lwc-mode) (--cases <file.json> | --spec <file.mjs>) [options]',
      'Options: --export <name> --seed <int> --trials <1-1000> --allow-candidate-spec --baseline-rev <rev> --candidate-rev <rev>',
      '         --approval-envelope <json> --approval-trusted-key <pub.pem> --policy <json> --observation-scope <csv>',
      '         --format json|in-toto --sign-key <priv.pem> --receipt-out <file> --no-replay --no-redact',
      '         --observe-input (JS/TS post-call arguments) --no-batch (separate worker per side and case)',
      'Note: --cases expects [{ id, input: [...args] }]; --spec exports generateInputs(fc, { seed, numRuns }) (requires optional fast-check@4.2.0).'
    ].join('\n'));
    return;
  }
  const { exitCode, result } = await runDeltaCli(opts);
  console.log(JSON.stringify(result, null, 2));
  process.exitCode = exitCode;
}

if (process.argv[1] && existsSync(process.argv[1]) && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url) {
  main();
}
