// Public DFC Delta differential comparison core (promoted in SF-003R3).
// Zero private monorepo imports, zero LLM calls, zero external npm dependencies.
// Zero createRequire / eval / non-literal dynamic imports.
import { execFile, spawn, spawnSync } from 'node:child_process';
import { existsSync, realpathSync } from 'node:fs';
import { isAbsolute, relative, resolve } from 'node:path';
import { isDeepStrictEqual } from 'node:util';

export const DIFF_VERIFY_SCHEMA = 'dfc-diff-verify-v1';

const SAFE_ENV_KEYS = new Set([
  'CI', 'COMSPEC', 'FORCE_COLOR', 'HOME', 'NODE_ENV', 'NO_COLOR',
  'PATH', 'SystemRoot', 'TEMP', 'TMP', 'USERPROFILE', 'TZ'
]);

export function scrubDeltaWorkerEnv(extra = {}) {
  const out = {};
  for (const k of Object.keys(process.env)) {
    if (SAFE_ENV_KEYS.has(k) || k.startsWith('DFC_LWC_')) {
      out[k] = process.env[k];
    }
  }
  return { ...out, ...extra };
}

/**
 * Unambiguous, collision-free typed encoding for JS observable outcomes.
 * Prevents silent JSON coercion collisions (null vs undefined vs missing key,
 * -0 vs +0, NaN/Infinity, Date, Map/Set, sparse arrays, error name/code/msg).
 */
export function encodeObservable(value, seen = new WeakSet()) {
  if (value === undefined) return { ok: true, enc: { __t: 'undef' } };
  if (value === null) return { ok: true, enc: { __t: 'null' } };
  const t = typeof value;
  if (t === 'boolean' || t === 'string') return { ok: true, enc: { __t: t, v: value } };
  if (t === 'number') {
    if (Number.isNaN(value)) return { ok: true, enc: { __t: 'num', v: 'NaN' } };
    if (value === Infinity) return { ok: true, enc: { __t: 'num', v: 'Inf' } };
    if (value === -Infinity) return { ok: true, enc: { __t: 'num', v: '-Inf' } };
    if (Object.is(value, -0)) return { ok: true, enc: { __t: 'num', v: '-0' } };
    return { ok: true, enc: { __t: 'num', v: String(value) } };
  }
  if (t === 'bigint') return { ok: true, enc: { __t: 'bigint', v: value.toString() } };
  if (t !== 'object') return { ok: false, unsupported: t };
  if (seen.has(value)) return { ok: false, unsupported: 'circular' };
  seen.add(value);
  try {
    if (value instanceof Error) {
      if (typeof value.name !== 'string' || typeof value.message !== 'string') {
        return { ok: false, unsupported: 'non-string-error-name-or-message' };
      }
      const hasCode = Object.hasOwn(value, 'code');
      const code = hasCode ? encodeObservable(value.code, seen) : null;
      if (code && !code.ok) return code;
      return {
        ok: true,
        enc: {
          __t: 'error',
          name: value.name,
          code: hasCode && typeof value.code === 'string' ? value.code : null,
          ...(hasCode && typeof value.code !== 'string' ? { typedCode: code.enc } : {}),
          message: value.message
        }
      };
    }
    if (value instanceof Date) {
      const ms = value.getTime();
      return { ok: true, enc: { __t: 'date', ms: Number.isNaN(ms) ? 'NaN' : ms } };
    }
    if (value instanceof RegExp) {
      const index = encodeObservable(value.lastIndex, seen);
      return index.ok
        ? { ok: true, enc: { __t: 'regexp', source: value.source, flags: value.flags, lastIndex: index.enc } }
        : index;
    }
    if (value instanceof Map) {
      const entries = [];
      for (const [k, v] of value.entries()) {
        const ek = encodeObservable(k, seen);
        const ev = encodeObservable(v, seen);
        if (!ek.ok) return ek;
        if (!ev.ok) return ev;
        entries.push([ek.enc, ev.enc]);
      }
      return { ok: true, enc: { __t: 'map', entries } };
    }
    if (value instanceof Set) {
      const values = [];
      for (const v of value.values()) {
        const ev = encodeObservable(v, seen);
        if (!ev.ok) return ev;
        values.push(ev.enc);
      }
      return { ok: true, enc: { __t: 'set', values } };
    }
    if (Array.isArray(value)) {
      const keys = Reflect.ownKeys(value);
      if (keys.some(key => key !== 'length' &&
        (typeof key !== 'string' || !/^(0|[1-9]\d*)$/.test(key) || Number(key) >= value.length ||
          !Object.hasOwn(Object.getOwnPropertyDescriptor(value, key), 'value')))) {
        return { ok: false, unsupported: 'array-extra-properties-or-accessors' };
      }
      const slots = [];
      for (let i = 0; i < value.length; i++) {
        if (Object.hasOwn(value, i)) {
          const ev = encodeObservable(value[i], seen);
          if (!ev.ok) return ev;
          slots.push([i, ev.enc]);
        }
      }
      return { ok: true, enc: { __t: 'array', len: value.length, slots } };
    }
    const proto = Object.getPrototypeOf(value);
    if (proto !== Object.prototype && proto !== null) {
      return { ok: false, unsupported: `instance:${value.constructor?.name ?? 'unknown'}` };
    }
    if (Object.getOwnPropertySymbols(value).length > 0) {
      return { ok: false, unsupported: 'symbol-keys' };
    }
    const keys = Object.getOwnPropertyNames(value).sort();
    if (keys.some(key => {
      const descriptor = Object.getOwnPropertyDescriptor(value, key);
      return !descriptor.enumerable || !Object.hasOwn(descriptor, 'value');
    })) return { ok: false, unsupported: 'record-hidden-properties-or-accessors' };
    const entries = [];
    for (const k of keys) {
      const ev = encodeObservable(Object.getOwnPropertyDescriptor(value, k).value, seen);
      if (!ev.ok) return ev;
      entries.push([k, ev.enc]);
    }
    return { ok: true, enc: { __t: 'obj', ...(proto === null ? { nullPrototype: true } : {}), entries } };
  } finally {
    seen.delete(value);
  }
}

export function assertContainedPath(rootDir, targetRel) {
  if (typeof targetRel !== 'string' || !targetRel.trim() || targetRel.includes('\0')) {
    throw new Error('PATH_ESCAPE_REJECTED: invalid target path');
  }
  if (isAbsolute(targetRel) || /^[a-zA-Z]:/.test(targetRel) || /^\\\\/.test(targetRel)) {
    throw new Error('PATH_ESCAPE_REJECTED: absolute path forbidden');
  }
  const realRoot = realpathSync.native(resolve(rootDir));
  const candidate = resolve(realRoot, targetRel);
  const rel = relative(realRoot, candidate);
  if (!rel || rel.startsWith('..') || isAbsolute(rel)) {
    throw new Error('PATH_ESCAPE_REJECTED: escapes root');
  }
  if (!existsSync(candidate)) throw new Error('TARGET_NOT_FOUND: ' + targetRel);
  const realCand = realpathSync.native(candidate);
  const realRel = relative(realRoot, realCand);
  if (!realRel || realRel.startsWith('..') || isAbsolute(realRel)) {
    throw new Error('PATH_ESCAPE_REJECTED: symlink escapes root');
  }
  return realCand;
}

const WORKER_MARKER = '__DFC_DIFF_RESULT__:';

function runIsolatedCaseWorker({
  cwd,
  entryCode,
  inputJson,
  requestId,
  caseId,
  timeoutMs = 5000,
  extraEnv = {},
  asynchronous = false
}) {
  const payloadB64 = Buffer.from(JSON.stringify({ requestId, caseId, input: inputJson }), 'utf8').toString('base64');
  const argv = ['--input-type=module', '-e', entryCode, payloadB64];
  const options = {
    cwd: resolve(cwd),
    env: scrubDeltaWorkerEnv(extraEnv),
    encoding: 'utf8',
    timeout: timeoutMs,
    windowsHide: true,
    maxBuffer: 4 * 1024 * 1024
  };
  if (asynchronous) {
    return new Promise(done => execFile(process.execPath, argv, options, (error, stdout, stderr) => {
      const timedOut = Boolean(error?.killed && error.signal);
      done(parseWorkerOutput(stdout, stderr, error ? error.code ?? -1 : 0, timedOut, requestId, caseId));
    }));
  }
  const res = spawnSync(process.execPath, argv, options);
  const timedOut = res.error?.code === 'ETIMEDOUT';
  return parseWorkerOutput(res.stdout || '', res.stderr || '', res.status, timedOut, requestId, caseId);
}

export function parseWorkerOutput(stdout, stderr, exitCode, timedOut, expectedRequestId, expectedCaseId) {
  if (timedOut) return { ok: false, kind: 'TIMEOUT', error: 'Worker execution timed out.' };
  if (exitCode !== 0) return { ok: false, kind: 'CRASH', error: `Worker exited ${exitCode}: ${String(stderr || stdout).slice(0, 300)}` };
  const lines = String(stdout || '').split(/\r?\n/).filter(l => l.startsWith(WORKER_MARKER));
  if (lines.length !== 1) {
    return { ok: false, kind: 'MALFORMED_PROTOCOL', error: `Expected 1 result marker, got ${lines.length}.` };
  }
  let msg;
  try { msg = JSON.parse(lines[0].slice(WORKER_MARKER.length)); }
  catch { return { ok: false, kind: 'MALFORMED_PROTOCOL', error: 'Invalid JSON in worker marker.' }; }
  if (!msg || typeof msg !== 'object' || msg.requestId !== expectedRequestId || msg.caseId !== expectedCaseId) {
    return { ok: false, kind: 'MALFORMED_PROTOCOL', error: 'Worker requestId/caseId mismatch.' };
  }
  if (msg.unsupported) {
    return { ok: false, kind: 'UNSUPPORTED_TYPE', error: `Unsupported observable type: ${msg.unsupported}` };
  }
  if (!('encoded' in msg) || typeof msg.encoded !== 'object' || msg.encoded === null) {
    return { ok: false, kind: 'MALFORMED_PROTOCOL', error: 'Worker result missing encoded observable.' };
  }
  return { ok: true, encoded: msg.encoded, thrown: msg.thrown === true, sideEffects: msg.sideEffects ?? null };
}

function validateCaseIds(cases) {
  const seen = new Set();
  for (let i = 0; i < cases.length; i++) {
    const id = cases[i]?.id;
    if (typeof id !== 'string' || !id.trim()) {
      return `CASE_MISSING_ID: case index ${i} must have a non-empty string id`;
    }
    if (seen.has(id)) {
      return `DUPLICATE_CASE_ID: duplicate case id '${id}' at index ${i}`;
    }
    seen.add(id);
  }
  return null;
}

/**
 * Compare baseline vs candidate on deterministic cases in separate fresh worker processes.
 * Fail-closed: empty targets, budget expiry, crashes, malformed responses, or unsupported
 * types NEVER return EQUIVALENT_BOUNDED.
 */
export async function runDifferentialComparison({
  baselineDir,
  candidateDir,
  targetFiles = [],
  cases = [],
  buildWorkerCode,
  invariantCheck = null,
  isolation = 'trusted-host',
  perCaseTimeoutMs = 5000,
  totalBudgetMs = 30000,
  extraEnv = {},
  parallelSides = false
}) {
  const startedAt = Date.now();
  const base = {
    schema: DIFF_VERIFY_SCHEMA,
    isolation,
    trustDisclaimer: isolation === 'podman'
      ? 'Isolated rootless Podman (network disabled). Bounded observation only.'
      : 'Trusted-local child process (env scrubbed, separate process per case). Not an OS/container sandbox; outbound network not blocked.',
    planned: cases.length,
    attempted: 0,
    completed: 0,
    skipped: 0,
    errors: 0,
    divergences: [],
    sharedDefectHits: [],
    incompleteReason: null,
    workerStarts: 0
  };

  if (!Array.isArray(targetFiles) || targetFiles.length === 0) {
    return { ...base, verdict: 'INCONCLUSIVE', skipped: cases.length, incompleteReason: 'EMPTY_TARGETS' };
  }
  if (!Array.isArray(cases) || cases.length === 0) {
    return { ...base, verdict: 'INCONCLUSIVE', incompleteReason: 'EMPTY_CASES' };
  }
  const caseIdErr = validateCaseIds(cases);
  if (caseIdErr) {
    return { ...base, verdict: 'INFRASTRUCTURE_FAILED', skipped: cases.length, incompleteReason: caseIdErr };
  }
  try {
    for (const rel of targetFiles) {
      assertContainedPath(baselineDir, rel);
      assertContainedPath(candidateDir, rel);
    }
  } catch (e) {
    const isMissing = /^TARGET_NOT_FOUND:/i.test(String(e?.message || ''));
    return { ...base, verdict: isMissing ? 'INFRASTRUCTURE_FAILED' : 'POLICY_REJECTED', skipped: cases.length, incompleteReason: e.message };
  }

  const workerCode = buildWorkerCode(targetFiles[0]);
  for (const c of cases) {
    if (Date.now() - startedAt > totalBudgetMs) {
      base.skipped = base.planned - base.attempted;
      base.incompleteReason = 'BUDGET_EXHAUSTED';
      return { ...base, verdict: 'INCONCLUSIVE', elapsedMs: Date.now() - startedAt };
    }
    base.attempted++;
    const reqId = `req-${base.attempted}-${c.id}`;
    const code = workerCode;
    const options = { entryCode: code, inputJson: c.input, requestId: reqId, caseId: c.id,
      timeoutMs: perCaseTimeoutMs, extraEnv, asynchronous: parallelSides };
    base.workerStarts += 2;
    const [bRes, cRes] = await Promise.all([
      runIsolatedCaseWorker({ ...options, cwd: baselineDir }),
      runIsolatedCaseWorker({ ...options, cwd: candidateDir })
    ]);
    if (!bRes.ok || !cRes.ok) {
      base.errors++;
      base.skipped = base.planned - base.attempted;
      base.incompleteReason = !bRes.ok ? `BASELINE_${bRes.kind}: ${bRes.error}` : `CANDIDATE_${cRes.kind}: ${cRes.error}`;
      return {
        ...base,
        verdict: bRes.kind === 'INFRASTRUCTURE_FAILED' || cRes.kind === 'INFRASTRUCTURE_FAILED' ? 'INFRASTRUCTURE_FAILED' : 'INCONCLUSIVE',
        elapsedMs: Date.now() - startedAt
      };
    }
    base.completed++;
    const bInv = invariantCheck ? invariantCheck(c.input, bRes.encoded) : { ok: true };
    const cInv = invariantCheck ? invariantCheck(c.input, cRes.encoded) : { ok: true };
    const equal = bRes.thrown === cRes.thrown && isDeepStrictEqual(bRes.encoded, cRes.encoded)
      && isDeepStrictEqual(bRes.sideEffects, cRes.sideEffects);
    if (!equal) {
      base.divergences.push({
        caseId: c.id,
        input: c.input,
        baseline: bRes.encoded,
        candidate: cRes.encoded,
        baselineThrew: bRes.thrown,
        candidateThrew: cRes.thrown,
        baselineEffects: bRes.sideEffects,
        candidateEffects: cRes.sideEffects,
        sideEffectsDiffer: !isDeepStrictEqual(bRes.sideEffects, cRes.sideEffects),
        baselineInvariantOk: bInv.ok,
        candidateInvariantOk: cInv.ok
      });
    } else if (!bInv.ok && !cInv.ok) {
      base.sharedDefectHits.push({ caseId: c.id, input: c.input, reason: bInv.reason ?? 'invariant failed on both' });
    }
  }

  const elapsedMs = Date.now() - startedAt;
  if (base.sharedDefectHits.length > 0 && base.divergences.length === 0) {
    return { ...base, verdict: 'SHARED_BASELINE_DEFECT', elapsedMs };
  }
  if (base.divergences.length > 0) {
    return { ...base, verdict: 'UNEXPLAINED_DIVERGENCE', elapsedMs };
  }
  return { ...base, verdict: 'EQUIVALENT_BOUNDED', elapsedMs };
}

const BATCH_MARKER = '__DFC_DIFF_BATCH__:';

function runBatchWorkerAsync({ cwd, entryCode, casesJsonPath, timeoutMs = 30000, extraEnv = {} }) {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, ['--input-type=module', '-e', entryCode, casesJsonPath], {
      cwd: resolve(cwd),
      env: scrubDeltaWorkerEnv(extraEnv),
      windowsHide: true,
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let stdout = '';
    let stderr = '';
    let done = false;
    const finish = (val) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      resolvePromise(val);
    };
    const timer = setTimeout(() => {
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      finish({ ok: false, kind: 'TIMEOUT', error: 'Batched worker timed out.' });
    }, timeoutMs);
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', (d) => {
      stdout += d;
      if (stdout.length > 32 * 1024 * 1024) {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
        finish({ ok: false, kind: 'MALFORMED_PROTOCOL', error: 'Batched worker stdout exceeded 32 MiB limit.' });
      }
    });
    child.stderr.on('data', (d) => { if (stderr.length < 65536) stderr += d; });
    child.on('error', (err) => finish({ ok: false, kind: 'CRASH', error: err.message }));
    child.on('close', (code) => {
      if (code !== 0) {
        return finish({ ok: false, kind: 'CRASH', error: `Batched worker exited ${code}: ${(stderr || stdout).slice(0, 300)}` });
      }
      const lines = stdout.split(/\r?\n/).filter(l => l.startsWith(BATCH_MARKER));
      if (lines.length !== 1) {
        return finish({ ok: false, kind: 'MALFORMED_PROTOCOL', error: `Expected 1 batch marker, got ${lines.length}.` });
      }
      let rows;
      try { rows = JSON.parse(lines[0].slice(BATCH_MARKER.length)); }
      catch { return finish({ ok: false, kind: 'MALFORMED_PROTOCOL', error: 'Invalid JSON in batch marker.' }); }
      const metrics = Array.isArray(rows) ? null : rows?.metrics;
      if (metrics) rows = rows.rows;
      if (!Array.isArray(rows)) {
        return finish({ ok: false, kind: 'MALFORMED_PROTOCOL', error: 'Batch marker payload must be an array.' });
      }
      finish({ ok: true, rows, metrics });
    });
  });
}

/**
 * Parallel batched differential comparison: executes all cases for one side
 * inside 1 fresh isolated baseline process and 1 fresh isolated candidate
 * process concurrently (eliminating repeated Node startup + module-load cost
 * while never sharing workers or module caches across revisions).
 * Callers MUST replay any discovered divergences in a separate fresh process
 * (optionally reversed/shuffled) to detect cross-case state leakage.
 */
export async function runBatchedDifferentialComparison({
  baselineDir,
  candidateDir,
  targetFiles = [],
  cases = [],
  casesJsonPath,
  buildBatchWorkerCode,
  isolation = 'trusted-host',
  batchTimeoutMs = 60000,
  extraEnv = {}
}) {
  const startedAt = Date.now();
  const base = {
    schema: DIFF_VERIFY_SCHEMA,
    executionMode: 'batched-parallel',
    isolation,
    trustDisclaimer: isolation === 'podman'
      ? 'Isolated rootless Podman (network disabled). Bounded observation only.'
      : 'Trusted-local child process (env scrubbed, fresh baseline+candidate process per batch). Not an OS/container sandbox; outbound network not blocked.',
    planned: cases.length,
    attempted: 0,
    completed: 0,
    skipped: 0,
    errors: 0,
    divergences: [],
    sharedDefectHits: [],
    incompleteReason: null,
    workerStarts: 0
  };

  if (!Array.isArray(targetFiles) || targetFiles.length === 0) {
    return { ...base, verdict: 'INCONCLUSIVE', skipped: cases.length, incompleteReason: 'EMPTY_TARGETS' };
  }
  if (!Array.isArray(cases) || cases.length === 0) {
    return { ...base, verdict: 'INCONCLUSIVE', incompleteReason: 'EMPTY_CASES' };
  }
  const caseIdErr = validateCaseIds(cases);
  if (caseIdErr) {
    return { ...base, verdict: 'INFRASTRUCTURE_FAILED', skipped: cases.length, incompleteReason: caseIdErr };
  }
  try {
    for (const rel of targetFiles) {
      assertContainedPath(baselineDir, rel);
      assertContainedPath(candidateDir, rel);
    }
  } catch (e) {
    const isMissing = /^TARGET_NOT_FOUND:/i.test(String(e?.message || ''));
    return { ...base, verdict: isMissing ? 'INFRASTRUCTURE_FAILED' : 'POLICY_REJECTED', skipped: cases.length, incompleteReason: e.message };
  }

  const code = buildBatchWorkerCode(targetFiles[0]);
  base.workerStarts = 2;
  const [bRes, cRes] = await Promise.all([
    runBatchWorkerAsync({ cwd: baselineDir, entryCode: code, casesJsonPath, timeoutMs: batchTimeoutMs, extraEnv }),
    runBatchWorkerAsync({ cwd: candidateDir, entryCode: code, casesJsonPath, timeoutMs: batchTimeoutMs, extraEnv })
  ]);

  if (!bRes.ok || !cRes.ok) {
    base.attempted = 1;
    base.completed = 0;
    base.errors = 1;
    base.skipped = Math.max(0, cases.length - 1);
    base.batchFailure = true;
    base.incompleteReason = !bRes.ok ? `BASELINE_${bRes.kind}: ${bRes.error}` : `CANDIDATE_${cRes.kind}: ${cRes.error}`;
    return { ...base, verdict: 'INCONCLUSIVE', elapsedMs: Date.now() - startedAt };
  }
  if (bRes.rows.length !== cases.length || cRes.rows.length !== cases.length) {
    base.attempted = 1;
    base.completed = 0;
    base.errors = 1;
    base.skipped = Math.max(0, cases.length - 1);
    base.batchFailure = true;
    base.incompleteReason = `BATCH_COUNT_MISMATCH: expected ${cases.length}, got baseline=${bRes.rows.length} candidate=${cRes.rows.length}`;
    return { ...base, verdict: 'INCONCLUSIVE', elapsedMs: Date.now() - startedAt };
  }

  if (bRes.metrics && cRes.metrics) base.workerMetrics = { baseline: bRes.metrics, candidate: cRes.metrics };
  const comparisonStart = performance.now();
  for (let i = 0; i < cases.length; i++) {
    const c = cases[i];
    const br = bRes.rows[i];
    const cr = cRes.rows[i];
    base.attempted++;
    if (!br || !cr || br.caseId !== c.id || cr.caseId !== c.id || br.unsupported || cr.unsupported || !br.encoded || !cr.encoded) {
      base.errors++;
      base.skipped = base.planned - base.attempted;
      base.incompleteReason = br?.unsupported ? `BASELINE_UNSUPPORTED_TYPE: ${br.unsupported}`
        : cr?.unsupported ? `CANDIDATE_UNSUPPORTED_TYPE: ${cr.unsupported}`
        : `MALFORMED_BATCH_ROW at index ${i}`;
      return { ...base, verdict: 'INCONCLUSIVE', elapsedMs: Date.now() - startedAt };
    }
    base.completed++;
    const equal = br.thrown === cr.thrown
      && isDeepStrictEqual(br.encoded, cr.encoded)
      && isDeepStrictEqual(br.sideEffects ?? null, cr.sideEffects ?? null);
    if (!equal) {
      base.divergences.push({
        caseId: c.id,
        input: c.input,
        baseline: br.encoded,
        candidate: cr.encoded,
        baselineThrew: br.thrown === true,
        candidateThrew: cr.thrown === true,
        baselineEffects: br.sideEffects ?? null,
        candidateEffects: cr.sideEffects ?? null,
        sideEffectsDiffer: !isDeepStrictEqual(br.sideEffects ?? null, cr.sideEffects ?? null)
      });
    }
  }

  base.parentCompareMs = performance.now() - comparisonStart;
  const elapsedMs = Date.now() - startedAt;
  if (base.divergences.length > 0) {
    return { ...base, verdict: 'UNEXPLAINED_DIVERGENCE', elapsedMs };
  }
  return { ...base, verdict: 'EQUIVALENT_BOUNDED', elapsedMs };
}
