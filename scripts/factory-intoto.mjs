import { createHash, createPublicKey, sign as cryptoSign, verify as cryptoVerify } from 'node:crypto';

export const IN_TOTO_STATEMENT_TYPE = 'https://in-toto.io/Statement/v1';
export const DFC_PREDICATE_TYPE = 'https://dfc-check.dev/schemas/verification-receipt/v1';
// Finalized DFC Delta behavioral-comparison predicate contract. The predicate
// body is a dfc-diff-verify-v1 record (bounded differential observation —
// never a claim of general software correctness).
export const DFC_DELTA_PREDICATE_TYPE = 'https://dfc-check.dev/schemas/diff-verify/v1';
export const DFC_APPROVAL_PREDICATE_TYPE = 'https://dfc-check.dev/schemas/approval/v1';
export const DELTA_RECORD_SCHEMA = 'dfc-diff-verify-v1';
export const DELTA_VERDICTS = Object.freeze([
  'EQUIVALENT_BOUNDED',
  'UNEXPLAINED_DIVERGENCE',
  'APPROVED_CHANGE',
  'SHARED_BASELINE_DEFECT',
  'INCONCLUSIVE',
  'INFRASTRUCTURE_FAILED',
  'POLICY_REJECTED'
]);
export const DSSE_PAYLOAD_TYPE = 'application/vnd.in-toto+json';
export const DSSE_ENVELOPE_SCHEMA = 'dsse-envelope-v1';
// Honest integrity label for receipts that carry SHA-256 digests but no signature.
export const UNSIGNED_HASH_ONLY = 'UNSIGNED_HASH_ONLY';

function stripShaPrefix(hash) {
  if (typeof hash !== 'string' || !/^(?:sha256:)?[0-9a-f]{64}$/i.test(hash)) {
    throw new TypeError('Expected a SHA-256 postimage digest');
  }
  return hash.replace(/^sha256:/i,'').toLowerCase();
}

export function toInTotoStatement(receiptBody) {
  const postimages = receiptBody?.assurance?.integrity?.targetPostimages ?? {};
  const subject = Object.entries(postimages)
    .filter(([name]) => !Array.isArray(receiptBody.filesChanged) || receiptBody.filesChanged.some(file => file.path === name))
    .sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0)
    .map(([name, digest]) => ({
      name,
      digest: { sha256: stripShaPrefix(digest) }
    }));
  return {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject,
    predicateType: DFC_PREDICATE_TYPE,
    predicate: receiptBody
  };
}

// DSSE pre-authentication encoding: "DSSEv1" SP LEN(type) SP type SP LEN(payload) SP payload
function dssePae(payloadType, payloadBytes) {
  const typeBytes = Buffer.from(payloadType, 'utf8');
  const len = b => String(b.length);
  return Buffer.concat([
    Buffer.from('DSSEv1 ', 'utf8'),
    Buffer.from(len(typeBytes), 'utf8'), Buffer.from(' ', 'utf8'), typeBytes,
    Buffer.from(' ', 'utf8'),
    Buffer.from(len(payloadBytes), 'utf8'), Buffer.from(' ', 'utf8'), payloadBytes
  ]);
}

export function isDsseEnvelope(obj) {
  return !!obj && typeof obj === 'object' && !Array.isArray(obj) &&
    obj.payloadType === DSSE_PAYLOAD_TYPE &&
    typeof obj.payload === 'string' &&
    Array.isArray(obj.signatures);
}

/**
 * Wrap an in-toto statement in a DSSE envelope signed with an Ed25519 private key.
 * @param {object|string} statement - statement object or its canonical JSON string
 * @param {string|Buffer|KeyObject} privateKeyPem - PEM-encoded Ed25519 private key (PKCS8)
 * @param {string} [keyid] - optional key identifier recorded in the signature entry
 */
export function signStatementDsse(statement, privateKeyPem, keyid = '') {
  const payloadBytes = Buffer.from(
    typeof statement === 'string' ? statement : JSON.stringify(statement), 'utf8');
  const pae = dssePae(DSSE_PAYLOAD_TYPE, payloadBytes);
  const sig = cryptoSign(null, pae, privateKeyPem);
  return {
    payloadType: DSSE_PAYLOAD_TYPE,
    payload: payloadBytes.toString('base64'),
    signatures: [{ keyid: String(keyid ?? ''), sig: sig.toString('base64') }]
  };
}

export const MAX_DSSE_SIGNATURES = 16;
export const MAX_RECEIPT_TAP_NAMES = 50;
export const MAX_RECEIPT_JUNIT_TESTS = 50;
export const MAX_RECEIPT_DIAG_TEXT = 4096;

/**
 * Deterministic redaction & minimization applied BEFORE DSSE signing so the
 * Ed25519 signature always covers the exact distributed bytes.
 * Strips secrets and personal absolute paths, and caps verbose tapNames and
 * junitResult.tests arrays while binding full omitted lists via SHA-256 and
 * preserving exact totals plus prioritized failure diagnostics.
 */
function redactReceiptString(value) {
  return String(value)
    .replace(/(?:Bearer\s+\S{6,}|\b(?:sk-|gsk_|AIza|nvapi-|gho_|ghp_|github_pat_|dfc15_)[\w.-]{6,})/gi, '[REDACTED_SECRET]')
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g, '[REDACTED_PRIVATE_KEY]')
    .replace(/\b(?:api[_-]?key|password|token|secret)\s*[:=]\s*["']?[^"'\s,;}]{6,}/gi, '[REDACTED_SECRET]')
    .replace(/\b[\w.+-]+@[\w.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]')
    .replace(/[A-Za-z]:[\\/]+Users[\\/]+[^\\/,"\r\n]+/gi, '<USER_HOME>')
    .replace(/\/(?:Users|home)\/[^/"\s]+/g, '<USER_HOME>')
    .replace(/\b[A-Za-z]:[\\/][^"'<>|\r\n]*?(?=\s|$|["'<>|])/g, '<ABSOLUTE_PATH>')
    .replace(/(?:^|(?<=[\s"']))\/(?:tmp|private|var|mnt|opt)\/[^\s"'<>]+/g, '<ABSOLUTE_PATH>');
}

function capDiagText(val) {
  if (typeof val !== 'string') return val;
  const clean = redactReceiptString(val);
  return clean.length > MAX_RECEIPT_DIAG_TEXT
    ? clean.slice(0, MAX_RECEIPT_DIAG_TEXT) + `...[TRUNCATED_${clean.length - MAX_RECEIPT_DIAG_TEXT}_CHARS]`
    : clean;
}

function digestJsonArray(items) {
  return 'sha256:' + createHash('sha256').update(JSON.stringify(items)).digest('hex');
}

export function redactReceiptForDistribution(node) {
  if (typeof node === 'string') return redactReceiptString(node);
  if (Array.isArray(node)) return node.map(item => redactReceiptForDistribution(item));
  if (!node || typeof node !== 'object') return node;
  const out = {};
  for (const [k, v] of Object.entries(node)) {
    if (k === 'tapNames' && Array.isArray(v) && v.length > MAX_RECEIPT_TAP_NAMES) {
      out[k] = v.slice(0, MAX_RECEIPT_TAP_NAMES).map(item => redactReceiptForDistribution(item));
      out.tapNamesTotal = v.length;
      out.tapNamesTruncated = true;
      out.tapNamesDigestSha256 = digestJsonArray(v);
      out.detailAvailability = 'SUMMARY_BOUNDED';
    } else if (k === 'tests' && Array.isArray(v) && (v.length > MAX_RECEIPT_JUNIT_TESTS || v.some(t => (t?.failure?.text?.length || 0) > MAX_RECEIPT_DIAG_TEXT || (t?.error?.text?.length || 0) > MAX_RECEIPT_DIAG_TEXT))) {
      // Prioritize failed/error/skipped entries so actionable diagnostics stay inside bounded receipts.
      const prioritized = [
        ...v.filter(t => t && (t.status === 'failed' || t.status === 'error')),
        ...v.filter(t => t && t.status === 'skipped'),
        ...v.filter(t => !t || (t.status !== 'failed' && t.status !== 'error' && t.status !== 'skipped'))
      ];
      const kept = prioritized.slice(0, MAX_RECEIPT_JUNIT_TESTS).map(t => {
        if (!t || typeof t !== 'object') return redactReceiptForDistribution(t);
        const rec = redactReceiptForDistribution(t);
        if (rec.failure?.text) rec.failure.text = capDiagText(rec.failure.text);
        if (rec.error?.text) rec.error.text = capDiagText(rec.error.text);
        return rec;
      });
      out[k] = kept;
      if (v.some(t => (t?.failure?.text?.length || 0) > MAX_RECEIPT_DIAG_TEXT ||
        (t?.error?.text?.length || 0) > MAX_RECEIPT_DIAG_TEXT)) out.diagnosticsTruncated = true;
      if (v.length > MAX_RECEIPT_JUNIT_TESTS) {
        out.testsTotal = v.length;
        out.testsTruncated = true;
        out.testsDigestSha256 = digestJsonArray(v.map(t => ({ id: t?.id ?? t?.name ?? '', status: t?.status ?? '' })));
        out.detailAvailability = 'SUMMARY_BOUNDED';
      }
    } else {
      const redactedKey = redactReceiptString(k);
      let key = redactedKey;
      if (key !== k) {
        let n = 1;
        while (Object.hasOwn(out, key) || Object.hasOwn(node, key)) key = `${redactedKey}#${n++}`;
      }
      Object.defineProperty(out, key, { value: redactReceiptForDistribution(v), enumerable: true,
        writable: true, configurable: true });
    }
  }
  if (node.divergenceDigestVersion === 'witness-v2' && Array.isArray(node.divergences) &&
      JSON.stringify(node.divergences) !== JSON.stringify(out.divergences)) out.witnessAvailability = 'REDACTED';
  return out;
}

// BEGIN shared evidence semantics (mirrored in the browser).
const unsignedInteger = value => Number.isSafeInteger(value) && value >= 0;
const digest64 = value => typeof value === 'string' && /^(?:sha256:)?[a-f0-9]{64}$/i.test(value);
const isRecord = value => value !== null && typeof value === 'object' && !Array.isArray(value);

function evidenceChannels(body, modern = false) {
  const v = body?.verify ?? body;
  const channels = [];
  for (const [kind, record, listKey, totalKey, flagKey, digestKey, observed] of [
    ['junit', v?.junitResult, 'tests', 'testsTotal', 'testsTruncated', 'testsDigestSha256', v?.junitResult?.total],
    ['tap', v, 'tapNames', 'tapNamesTotal', 'tapNamesTruncated', 'tapNamesDigestSha256',
      (() => {
        const counts = v?.assurance?.execution?.observedTestCount ?? body?.assurance?.execution?.observedTestCount;
        return counts?.source === 'junit-xml' || ![counts?.passed, counts?.failed, counts?.skipped].every(unsignedInteger)
          ? null : counts.passed + counts.failed + counts.skipped;
      })()]
  ]) {
    if (!record) continue;
    const rows = record[listKey];
    const retained = Array.isArray(rows) ? rows.length : null;
    const total = record[totalKey] ?? observed ?? retained ?? null;
    const digest = record[digestKey] ?? null;
    const bounded = record[flagKey] === true;
    const diagnosticsTruncated = record.diagnosticsTruncated === true;
    if (!bounded && (record[totalKey] != null || digest != null)) {
      return { error: 'Bounded evidence metadata lacks an explicit truncation flag.' };
    }
    if (bounded && (!unsignedInteger(total) || retained === null || retained > 50 || retained >= total ||
        !digest64(digest) || (unsignedInteger(observed) && observed !== total))) {
      return { error: 'Bounded evidence totals, retained samples or digest are inconsistent.' };
    }
    if (modern && !bounded && retained !== null && unsignedInteger(total) && retained !== total) {
      return { error: 'Observed test totals differ from retained detail without a bound.' };
    }
    if (total !== null || retained !== null) channels.push({
      kind, totalObserved: total, samplesRetained: retained ?? 0,
      omittedCount: unsignedInteger(total) ? Math.max(0, total - (retained ?? 0)) : null,
      digest, diagnosticsTruncated,
      availability: bounded ? 'SUMMARY_BOUNDED' : retained === null ? 'DETAIL_UNAVAILABLE' : 'LIST_RETAINED',
      externalEvidence: 'NOT_VERIFIED',
      commitmentScope: bounded ? (kind === 'junit' ? 'ORIGINAL_ORDERED_ID_STATUS_PAIRS' : 'ORIGINAL_ORDERED_TAP_ROWS') : null
    });
  }
  return {
    detailAvailability: channels.some(c => c.availability === 'SUMMARY_BOUNDED') ? 'SUMMARY_BOUNDED'
      : channels.some(c => c.availability === 'LIST_RETAINED') ? 'LIST_RETAINED' : 'DETAIL_UNAVAILABLE',
    channels, witnessAvailability: body?.witnessAvailability ??
      (body?.divergenceDigestVersion === 'witness-v2' ? 'EXACT_RECORDED' : 'LEGACY_OR_NOT_APPLICABLE')
  };
}

function validateCheckEvidence(body) {
  if (!isRecord(body)) return 'Missing Check predicate.';
  const status = body.status;
  if (!['VERIFIED_PASS', 'VERIFIED_FAIL', 'POLICY_REJECTED', 'INFRASTRUCTURE_FAILED', 'UNVERIFIED_RUNNER'].includes(status)) {
    return 'Unknown Check outcome.';
  }
  if (body.ok !== undefined && body.ok !== (status === 'VERIFIED_PASS')) return 'Check ok contradicts its outcome.';
  if (body.schema === DELTA_RECORD_SCHEMA || body.verdict !== undefined) return 'Check predicate carries Delta fields.';
  const modern = body.evidenceContract === 'dfc-evidence-2027-01';
  if (body.evidenceContract != null && !modern) return 'Unknown evidence contract.';
  if (modern && (typeof body.toolVersion !== 'string' || !body.toolVersion ||
      typeof body.timestamp !== 'string' || !Number.isFinite(Date.parse(body.timestamp)) || typeof body.ok !== 'boolean')) {
    return 'Current Check identity or outcome metadata is missing.';
  }
  const ex = [body.assurance?.execution, body.verify?.assurance?.execution].filter(isRecord);
  const codes = [body.exitCode, body.verify?.exitCode, ...ex.map(item => item.exitCode)].filter(v => v != null);
  if (codes.some(v => !Number.isSafeInteger(v)) || new Set(codes).size > 1) return 'Native exit evidence is inconsistent.';
  const runner = !modern && isRecord(body.runner) ? body.runner.name : body.runner;
  const legacyPassed = !modern && (
    (unsignedInteger(body.observedTestCount) && body.observedTestCount > 0 &&
      typeof runner === 'string' && runner.trim()) ||
    ex.some(e => unsignedInteger(e.observedTestCount) && e.observedTestCount > 0 &&
      typeof e.runner === 'string' && e.runner.trim())
  );
  const counts = [body.observedTestCount, body.verify?.observedTestCount, ...ex.map(item => item.observedTestCount)].filter(isRecord);
  const reportedRunners = [runner, ...ex.map(e => e.runner)].filter(v => v != null);
  if (reportedRunners.some(v => typeof v !== 'string' || !v.trim()) || new Set(reportedRunners).size > 1) {
    return 'Native runner identities are inconsistent.';
  }
  for (const key of ['passed', 'failed', 'skipped']) {
    const values = counts.map(c => c[key]).filter(v => v != null);
    if (values.some(v => !unsignedInteger(v)) || new Set(values).size > 1) return 'Native test counts are inconsistent.';
  }
  if (status === 'VERIFIED_PASS') {
    const min = body.policyApplied?.requireMutationScore;
    const score = body.mutationTesting?.mutationScore;
    const noNodes = body.mutationTesting?.note === 'no-mutable-nodes' &&
      body.mutationTesting?.collectionErrors === 0 && body.mutationTesting?.infraErrors === 0;
    if (modern && !ex.some(e => e.executed === true && e.observedTestCount?.passed > 0 &&
        typeof e.nodeVersion === 'string' && e.nodeVersion.trim())) return 'Current pass needs an executed runner record.';
    if (codes[0] !== 0 || (!legacyPassed && !counts.some(c => c.passed > 0)) || counts.some(c => c.failed > 0) ||
        ex.some(e => e.executed === false) || body.protectedFilesTampered?.length > 0 ||
        (body.verify?.status != null && body.verify.status !== 'VERIFIED_PASS') ||
        (min != null && (!Number.isFinite(min) || (!noNodes && (!Number.isFinite(score) || score < min))))) {
      return 'Recorded pass lacks consistent successful runner and policy evidence.';
    }
  } else if (!ex.length && !codes.length &&
      !(['POLICY_REJECTED', 'INFRASTRUCTURE_FAILED'].includes(status) && typeof body.error === 'string' && body.error.trim())) {
    return 'Failure lacks execution evidence or a preflight diagnostic.';
  }
  const native = counts.find(c => c.source === 'junit-xml');
  const junit = body.verify?.junitResult ?? body.junitResult;
  if (native && junit?.valid && ['passed', 'failed', 'skipped'].some(k =>
      native[k] != null && junit[k] != null && native[k] !== junit[k])) return 'JUnit summary contradicts observed test counts.';
  return evidenceChannels(body, modern).error ?? null;
}

function validateStatementEvidence(stmt) {
  if (!isRecord(stmt) || stmt._type !== IN_TOTO_STATEMENT_TYPE || !isRecord(stmt.predicate) ||
      !Array.isArray(stmt.subject)) return 'Invalid in-toto statement.';
  const body = stmt.predicate;
  const names = new Set();
  for (const sub of stmt.subject) {
    if (!isRecord(sub) || typeof sub.name !== 'string' || !sub.name.trim() || names.has(sub.name) ||
        !isRecord(sub.digest) || typeof sub.digest.sha256 !== 'string' ||
        !/^[a-f0-9]{64}$/i.test(sub.digest.sha256)) return 'Invalid or duplicate SHA-256 subject.';
    names.add(sub.name);
    const expected = body.assurance?.integrity?.targetPostimages?.[sub.name];
    if (expected != null && (typeof expected !== 'string' ||
        expected.replace(/^sha256:/i, '').toLowerCase() !== sub.digest.sha256.toLowerCase())) {
      return 'Subject disagrees with recorded target postimage.';
    }
  }
  if (stmt.subject.length === 0 && !(body.status === 'INFRASTRUCTURE_FAILED' &&
      (body.error || body.incompleteReason))) return 'Missing required subject.';
  if (stmt.predicateType === DFC_PREDICATE_TYPE) return validateCheckEvidence(body);
  if (stmt.predicateType === DFC_DELTA_PREDICATE_TYPE) {
    if (body.divergenceDigestVersion === 'witness-v2' &&
        !['baseline','candidate'].every(side => names.has(side + ':' + body.targetFile) &&
          digest64(body.assurance?.integrity?.targetPostimages?.[side + ':' + body.targetFile]))) {
      return 'Current Delta subjects must bind both target postimages.';
    }
    return validateDeltaPredicateBody(body);
  }
  return null;
}

function witnessDigestInput(divs) {
  return canonicalJsonString(divs.map(d => ({
    caseId: d.caseId, baseline: d.baseline, candidate: d.candidate,
    sideEffectsDiffer: d.sideEffectsDiffer === true, input: d.input ?? null,
    baselineThrew: d.baselineThrew === true, candidateThrew: d.candidateThrew === true,
    baselineEffects: d.baselineEffects ?? null, candidateEffects: d.candidateEffects ?? null
  })).sort((a, b) => a.caseId < b.caseId ? -1 : a.caseId > b.caseId ? 1 : 0));
}
function validateApprovalEvidence(stmt) {
  const p = stmt?.predicate;
  const b = p?.binding;
  if (stmt?._type !== IN_TOTO_STATEMENT_TYPE ||
      stmt?.predicateType !== 'https://dfc-check.dev/schemas/approval/v1' || p?.schema !== 'dfc-approval-v1') return 'APPROVAL_PREDICATE_TYPE_INVALID';
  if (!isRecord(b) || typeof p.id !== 'string' || !p.id.trim() ||
      typeof p.owner !== 'string' || !p.owner.trim() ||
      typeof p.approvedAt !== 'string' || !Number.isFinite(Date.parse(p.approvedAt)) ||
      !digest64(b.baselineSha256) || !digest64(b.candidateSha256)) return 'APPROVAL_BINDING_INVALID';
  if (validateStatementEvidence(stmt) || stmt.subject.length !== 2 ||
      stmt.subject.find(s => s.name === `baseline:${b.targetFile || 'target'}`)?.digest?.sha256 !== b.baselineSha256 ||
      stmt.subject.find(s => s.name === `candidate:${b.targetFile || 'target'}`)?.digest?.sha256 !== b.candidateSha256) {
    return 'APPROVAL_SUBJECT_MISMATCH';
  }
  return null;
}
// END shared evidence semantics


// Decode with the native codec and require canonical round-trip encoding.
// A repeated-group regex can exhaust the JS stack on large valid receipts.
function decodeStrictBase64(value) {
  if (typeof value !== 'string' || value.length === 0 || value.length % 4 !== 0) return null;
  const buf = Buffer.from(value, 'base64');
  return buf.toString('base64') === value ? buf : null;
}

function validateInTotoStatement(statement) {
  if (!statement || typeof statement !== 'object' || Array.isArray(statement)) {
    return 'INVALID_STATEMENT: payload must be a JSON object.';
  }
  if (statement._type !== IN_TOTO_STATEMENT_TYPE) {
    return `INVALID_STATEMENT: _type must equal ${IN_TOTO_STATEMENT_TYPE}.`;
  }
  // A failed preflight can resolve no subjects. Preserve that observation
  // without permitting an empty subject list on a successful check.
  const isInfraFailure = statement.predicate?.status === 'INFRASTRUCTURE_FAILED' &&
    ((typeof statement.predicate?.error === 'string' && statement.predicate.error.trim().length > 0) ||
     (typeof statement.predicate?.incompleteReason === 'string' && statement.predicate.incompleteReason.trim().length > 0));
  const failedPreflight = (statement.predicateType === DFC_PREDICATE_TYPE ||
      statement.predicateType === DFC_DELTA_PREDICATE_TYPE) && isInfraFailure;
  if (!Array.isArray(statement.subject) || (statement.subject.length === 0 && !failedPreflight)) {
    return 'INVALID_STATEMENT: subject must be a non-empty array.';
  }
  for (const sub of statement.subject) {
    if (!sub || typeof sub !== 'object' || typeof sub.name !== 'string' || !sub.name.trim()) {
      return 'INVALID_STATEMENT: each subject must have a non-empty name.';
    }
    if (!sub.digest || typeof sub.digest !== 'object' || Array.isArray(sub.digest)) {
      return 'INVALID_STATEMENT: each subject must include a digest object.';
    }
    const entries = Object.entries(sub.digest);
    if (entries.length === 0 || !entries.some(([k, v]) => typeof k === 'string' && k && typeof v === 'string' && /^[0-9a-f]{32,}$/i.test(v))) {
      return 'INVALID_STATEMENT: each subject digest must contain a valid hex digest.';
    }
  }
  if (typeof statement.predicateType !== 'string' || !statement.predicateType.trim()) {
    return 'INVALID_STATEMENT: predicateType must be a non-empty string.';
  }
  if (!statement.predicate || typeof statement.predicate !== 'object' || Array.isArray(statement.predicate)) {
    return 'INVALID_STATEMENT: predicate must be a non-null JSON object.';
  }
  return null;
}

/**
 * Verify a DSSE envelope offline. Returns { ok, signed, integrity, reason? }.
 * Strictly validates base64, signature array bounds, and in-toto Statement/v1
 * schema for both signed DSSE envelopes and bare unsigned statements.
 */
export function inspectEvidenceContract(body, statement = null) {
  if (statement && ![DFC_PREDICATE_TYPE, DFC_DELTA_PREDICATE_TYPE].includes(statement.predicateType)) return { schemaStatus: 'UNSUPPORTED', reason: 'Unsupported predicate type.', evidenceDetail: evidenceChannels(body) };
  const isDelta = statement ? statement.predicateType === DFC_DELTA_PREDICATE_TYPE : body?.schema === DELTA_RECORD_SCHEMA;
  let reason = statement ? validateStatementEvidence(statement)
    : isDelta ? validateDeltaPredicateBody(body) : validateCheckEvidence(body);
  if (!reason && isDelta && body.divergenceDigestVersion === 'witness-v2' &&
      body.witnessAvailability !== 'REDACTED' && body.divergences.length > 0 &&
      computeDeltaDivergenceDigest(body.divergences, { includeWitness: true }) !== body.divergencesSha256) {
    reason = 'Recorded witness does not match its digest.';
  }
  return { schemaStatus: reason ? 'INVALID' : 'VALID', reason, evidenceDetail: evidenceChannels(body) };
}

export function verifyReceiptFile(fileObj, publicKeyPem = null) {
  if (isDsseEnvelope(fileObj)) {
    const payloadBytes = decodeStrictBase64(fileObj.payload);
    if (!payloadBytes) return { ok: false, signed: true, signatureStatus: 'INVALID', schemaStatus: 'INVALID',
      reason: 'INVALID_BASE64: DSSE payload is not valid canonical base64.', assuranceValid: false };
    let statement;
    let evidence;
    try {
      statement = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(payloadBytes));
      const error = validateInTotoStatement(statement);
      evidence = error ? { schemaStatus: 'INVALID', reason: error, evidenceDetail: evidenceChannels(statement?.predicate) }
        : inspectEvidenceContract(statement.predicate, statement);
    } catch {
      evidence = { schemaStatus: 'INVALID', reason: 'INVALID_STATEMENT: signed DSSE payload is not valid UTF-8 JSON.' };
    }
    const rejected = { ...evidence, ok: false, signed: true, integrity: null, assuranceValid: false };
    if (!publicKeyPem) return { ...rejected, signatureStatus: 'KEY_REQUIRED', reason: 'PUBLIC_KEY_REQUIRED: DSSE envelope needs a public key.' };
    if (fileObj.signatures.length < 1 || fileObj.signatures.length > MAX_DSSE_SIGNATURES) {
      return { ...rejected, signatureStatus: 'INVALID', reason: 'INVALID_ENVELOPE: signatures outside supported count.' };
    }
    const pae = dssePae(fileObj.payloadType, payloadBytes);
    for (const entry of fileObj.signatures) {
      if (!entry || typeof entry !== 'object') continue;
      const sigBytes = decodeStrictBase64(entry.sig);
      if (!sigBytes) continue;
      try {
        if (cryptoVerify(null, pae, publicKeyPem, sigBytes)) {
          return { ...evidence, ok: evidence.schemaStatus !== 'INVALID', signed: true, signatureStatus: 'VALID',
            integrity: 'SIGNED_ED25519_DSSE', keyid: entry.keyid ?? '', statement,
            assuranceValid: evidence.schemaStatus === 'VALID' };
        }
      } catch { /* try next signature */ }
    }
    return { ...rejected, signatureStatus: 'INVALID', reason: 'SIGNATURE_INVALID: no envelope signature verifies against the public key.' };
  }
  if (fileObj && fileObj._type === IN_TOTO_STATEMENT_TYPE) {
    const stmtErr = validateInTotoStatement(fileObj);
    const evidence = stmtErr ? { schemaStatus: 'INVALID', reason: stmtErr } :
      inspectEvidenceContract(fileObj.predicate, fileObj);
    return { ...evidence, ok: evidence.schemaStatus !== 'INVALID', signed: false,
      signatureStatus: 'UNSIGNED', integrity: UNSIGNED_HASH_ONLY, assuranceValid: false,
      reason: evidence.reason ?? 'Receipt carries SHA-256 subject digests only; no signature present.' };
  }
  return { ok: false, signed: false, integrity: null, reason: 'UNRECOGNIZED_RECEIPT: not a DSSE envelope or in-toto Statement/v1.' };
}

export function receiptSha256(fileObj) {
  return createHash('sha256').update(JSON.stringify(fileObj)).digest('hex');
}

const DELTA_OK_VERDICTS = new Set(['EQUIVALENT_BOUNDED', 'APPROVED_CHANGE']);
const DELTA_INCOMPLETE_VERDICTS = new Set(['INCONCLUSIVE', 'INFRASTRUCTURE_FAILED', 'POLICY_REJECTED']);

function isNonNegInt(v) { return Number.isInteger(v) && v >= 0; }

/**
 * Validate a dfc-diff-verify-v1 predicate body for reader recognition.
 * Returns null when the predicate is well-formed for its declared verdict,
 * otherwise a short reason string. Fail-closed: a valid signature over a
 * malformed or inconsistent Delta predicate is INVALID, never a pass.
 * Mirrored by site/verify-core.js (browser cannot import this module).
 */
export function validateDeltaPredicateBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    return 'predicate must be a JSON object';
  }
  if (body.schema !== DELTA_RECORD_SCHEMA) {
    return `schema must equal ${DELTA_RECORD_SCHEMA}`;
  }
  if (!DELTA_VERDICTS.includes(body.verdict)) {
    return 'verdict missing or outside the dfc-diff-verify-v1 enum';
  }
  if (body.status !== body.verdict) {
    return 'status must equal verdict';
  }
  if (body.ok !== DELTA_OK_VERDICTS.has(body.verdict)) {
    return 'ok flag inconsistent with verdict';
  }
  for (const k of ['planned', 'attempted', 'completed', 'skipped', 'errors']) {
    if (!isNonNegInt(body[k])) return `${k} must be a non-negative integer`;
  }
  if (body.attempted !== body.completed + body.errors) {
    return 'attempted must equal completed + errors';
  }
  if (body.planned !== body.attempted + body.skipped ||
      (body.casesTested != null && body.casesTested !== body.completed)) return 'Delta case totals are inconsistent.';
  if (DELTA_OK_VERDICTS.has(body.verdict) && (body.errors !== 0 || body.skipped !== 0)) {
    return 'A successful Delta outcome requires complete case accounting.';
  }
  if (!Array.isArray(body.divergences)) return 'divergences must be an array';
  const evidenceIds = new Set();
  for (const d of body.divergences) {
    if (!d || typeof d !== 'object' || typeof d.caseId !== 'string' || !d.caseId) {
      return 'each divergence needs a non-empty caseId';
    }
    if (evidenceIds.has(d.caseId)) return 'Duplicate divergence case identifier.';
    evidenceIds.add(d.caseId);
    if (!d.baseline || typeof d.baseline !== 'object' || !d.candidate || typeof d.candidate !== 'object') {
      return 'each divergence needs baseline and candidate encoded observables';
    }
  }
  const divs = body.divergences;
  if (divs.length > body.completed) return 'More divergences than completed cases.';
  const replay = body.replay;
  if (replay && (!['checked', 'confirmed', 'failed'].every(k => unsignedInteger(replay[k])) ||
      replay.checked !== replay.confirmed + replay.failed || replay.checked > divs.length ||
      replay.confirmed !== divs.filter(d => d.replayConfirmed === true).length ||
      (replay.enabled === false && replay.confirmed > 0) ||
      (replay.attempted != null && (!unsignedInteger(replay.attempted) || replay.attempted > replay.checked ||
        replay.confirmed > replay.attempted)))) return 'Delta replay accounting is contradictory.';
  if (body.divergenceDigestVersion != null && body.divergenceDigestVersion !== 'witness-v2') return 'Unknown divergence binding.';
  if (body.divergenceDigestVersion === 'witness-v2') {
    if (typeof body.toolVersion !== 'string' || !body.toolVersion ||
        typeof body.timestamp !== 'string' || !Number.isFinite(Date.parse(body.timestamp)) ||
        !Array.isArray(body.observationScope) || body.observationScope.length === 0 ||
        body.observationScope.some(v => typeof v !== 'string' || !v.trim()) ||
        new Set(body.observationScope).size !== body.observationScope.length || !digest64(body.casesSha256)) {
      return 'Current Delta identity or observation scope is missing.';
    }
    if (body.verdict === 'APPROVED_CHANGE' && (typeof body.baselineRevision !== 'string' || !body.baselineRevision.trim() ||
        typeof body.targetFile !== 'string' || !body.targetFile.trim() ||
        !['baseline','candidate'].every(side => digest64(body.assurance?.integrity?.targetPostimages?.[side + ':' + body.targetFile])))) {
      return 'Approval needs bound target and revision identity.';
    }
    if (divs.some(d => !Object.hasOwn(d, 'input') ||
        !['baselineThrew','candidateThrew','sideEffectsDiffer'].every(k => typeof d[k] === 'boolean') ||
        !['baselineEffects','candidateEffects'].every(k => Object.hasOwn(d,k)))) return 'Exact witness fields are missing.';
    if (divs.length && !digest64(body.divergencesSha256)) return 'Missing witness digest.';
  }
  const workflow = body.workflowEvidence;
  if (workflow != null) {
    const expectedCheckPass = workflow.check?.status === 'VERIFIED_PASS' && workflow.check.exitCode === 0;
    const combinedPass = expectedCheckPass && DELTA_OK_VERDICTS.has(body.verdict);
    if (!isRecord(workflow.check) || workflow.check.ok !== expectedCheckPass ||
        workflow.combinedOk !== combinedPass || (workflow.combinedStatus === 'PASS') !== combinedPass ||
        (workflow.combinedExitCode === 0) !== combinedPass || ![0,1,2,3].includes(workflow.combinedExitCode)) {
      return 'Combined workflow contradicts its Check or Delta outcome.';
    }
  }
  if (body.verdict === 'APPROVED_CHANGE' && body.underlyingBehavioralOutcome != null &&
      body.underlyingBehavioralOutcome !== 'UNEXPLAINED_DIVERGENCE') return 'Approval contradicts the original Delta outcome.';
  const replayOk = body.replay && typeof body.replay === 'object' &&
    body.replay.checked === divs.length && body.replay.confirmed === divs.length && body.replay.failed === 0;
  if (body.verdict === 'UNEXPLAINED_DIVERGENCE' || body.verdict === 'APPROVED_CHANGE') {
    if (divs.length === 0) return `${body.verdict} requires at least one divergence`;
    if (!divs.every(d => d.replayConfirmed === true)) return 'every divergence must carry replayConfirmed: true';
    if (!replayOk) return 'replay accounting must confirm every divergence (checked=confirmed=divergences, failed=0)';
  }
  if (body.verdict === 'APPROVED_CHANGE') {
    const a = body.approvedChange;
    const assessed = body.approvalAssessment;
    const approved = (a && typeof a === 'object' && a.id && a.owner && a.approvedAt) ||
      (assessed && assessed.applies === true);
    if (!approved) return 'APPROVED_CHANGE requires approval metadata';
  }
  if (body.verdict === 'EQUIVALENT_BOUNDED') {
    if (divs.length !== 0) return 'EQUIVALENT_BOUNDED requires zero divergences';
    if (body.completed === 0) return 'EQUIVALENT_BOUNDED requires at least one completed case';
  }
  if (body.verdict === 'SHARED_BASELINE_DEFECT') {
    if (divs.length !== 0) return 'SHARED_BASELINE_DEFECT requires zero divergences';
    if (!Array.isArray(body.sharedDefectHits) || body.sharedDefectHits.length === 0) {
      return 'SHARED_BASELINE_DEFECT requires sharedDefectHits';
    }
  }
  if (DELTA_INCOMPLETE_VERDICTS.has(body.verdict)) {
    if (typeof body.incompleteReason !== 'string' || !body.incompleteReason.trim()) {
      return `${body.verdict} requires an incompleteReason`;
    }
  }
  return null;
}

export function canonicalJsonString(value) {
  if (Array.isArray(value)) return '[' + value.map(canonicalJsonString).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonicalJsonString(value[k])).join(',') + '}';
  }
  return JSON.stringify(value);
}

/**
 * Deterministic digest over the specific behavioral divergences (excluding
 * timings/ephemeral metadata) so approvals bind to exact observed deltas.
 */
export function computeDeltaDivergenceDigest(divergences, { includeWitness = false } = {}) {
  if (includeWitness) return createHash('sha256').update(witnessDigestInput(divergences ?? [])).digest('hex');
  const normalized = (Array.isArray(divergences) ? divergences : [])
    .map(d => ({
      caseId: d?.caseId ?? '',
      baseline: d?.baseline ?? null,
      candidate: d?.candidate ?? null,
      sideEffectsDiffer: Boolean(d?.sideEffectsDiffer)
    }))
    .sort((a, b) => (a.caseId < b.caseId ? -1 : a.caseId > b.caseId ? 1 : canonicalJsonString(a).localeCompare(canonicalJsonString(b))));
  return createHash('sha256').update(canonicalJsonString(normalized)).digest('hex');
}

function spkiDerHexLocal(pem) {
  if (!pem || typeof pem !== 'string') return null;
  try { return createPublicKey(pem).export({ format: 'der', type: 'spki' }).toString('hex'); }
  catch { return null; }
}

/**
 * Sign a separately serialized DSSE/Ed25519 approval object using the existing
 * in-toto/DSSE infrastructure (no parallel authority platform).
 */
export function signApprovalEnvelope({ approval, binding, privateKeyPem, keyid = '' }) {
  if (!approval || typeof approval !== 'object' || !approval.id || !approval.owner || !approval.approvedAt) {
    throw new TypeError('Approval requires non-empty id, owner, and approvedAt');
  }
  if (!binding || typeof binding !== 'object' || !binding.candidateSha256 || !binding.baselineSha256) {
    throw new TypeError('Approval binding requires candidateSha256 and baselineSha256');
  }
  const subject = [
    { name: `baseline:${binding.targetFile || 'target'}`, digest: { sha256: stripShaPrefix(binding.baselineSha256) } },
    { name: `candidate:${binding.targetFile || 'target'}`, digest: { sha256: stripShaPrefix(binding.candidateSha256) } }
  ];
  const stmt = {
    _type: IN_TOTO_STATEMENT_TYPE,
    subject,
    predicateType: DFC_APPROVAL_PREDICATE_TYPE,
    predicate: {
      schema: 'dfc-approval-v1',
      id: approval.id,
      owner: approval.owner,
      approvedAt: approval.approvedAt,
      ...(approval.ticket ? { ticket: approval.ticket } : {}),
      ...(approval.rationale ? { rationale: approval.rationale } : {}),
      binding: {
        targetFile: binding.targetFile ?? null,
        baselineRevision: binding.baselineRevision ?? null,
        ...(binding.candidateRevision ? { candidateRevision: binding.candidateRevision } : {}),
        baselineSha256: stripShaPrefix(binding.baselineSha256),
        candidateSha256: stripShaPrefix(binding.candidateSha256),
        divergencesSha256: binding.divergencesSha256 ?? null,
        policySha256: binding.policySha256 ?? null,
        caseIds: Array.isArray(binding.caseIds) ? [...new Set(binding.caseIds)].sort() : null,
        observationScope: Array.isArray(binding.observationScope) ? [...new Set(binding.observationScope)].sort() : null
      }
    }
  };
  return signStatementDsse(stmt, privateKeyPem, keyid);
}

/**
 * Independently verify a separately signed DSSE approval envelope against
 * expected run bindings and an operator/base-policy-designated trusted key.
 * Returns { ok, authority, signatureStatus, reasons, predicate }.
 * authority:
 *   - TRUSTED_KEY_MATCHED      (valid sig vs caller-supplied trusted key + all bindings match)
 *   - PROVENANCE_UNAVAILABLE   (envelope present, but caller supplied no trusted key)
 *   - CRYPTO_VALID_UNTRUSTED   (valid sig against embedded key only, not trusted key)
 *   - INVALID_OR_OUT_OF_SCOPE  (bad sig, wrong candidate/baseline/rev/divergences/policy/scope)
 */
export function verifyApprovalEnvelope(envelope, { expectedBinding = {}, trustedKeyPem = null, embeddedPublicKeyPem = null } = {}) {
  const reasons = [];
  if (!isDsseEnvelope(envelope)) {
    return { ok: false, authority: 'INVALID_OR_OUT_OF_SCOPE', signatureStatus: 'INVALID', reasons: ['APPROVAL_ENVELOPE_MALFORMED'], predicate: null };
  }
  const verifyKey = trustedKeyPem || embeddedPublicKeyPem;
  if (!verifyKey) {
    return { ok: false, authority: 'PROVENANCE_UNAVAILABLE', signatureStatus: 'KEY_REQUIRED', reasons: ['NO_TRUSTED_APPROVER_KEY_CONFIGURED'], predicate: null };
  }
  const ver = verifyReceiptFile(envelope, verifyKey);
  if (!ver.ok) {
    return {
      ok: false,
      authority: trustedKeyPem ? 'INVALID_OR_OUT_OF_SCOPE' : 'INVALID_OR_OUT_OF_SCOPE',
      signatureStatus: 'INVALID',
      reasons: [ver.reason || 'APPROVAL_SIGNATURE_INVALID'],
      predicate: null
    };
  }
  const stmt = ver.statement;
  const malformed = validateApprovalEvidence(stmt);
  if (malformed) {
    return { ok: false, authority: 'INVALID_OR_OUT_OF_SCOPE', signatureStatus: 'VALID', reasons: [malformed], predicate: stmt.predicate };
  }
  const b = stmt.predicate.binding || {};
  const checkEq = (field, reasonCode) => {
    if (expectedBinding[field] !== undefined && expectedBinding[field] !== null) {
      if (b[field] !== expectedBinding[field]) reasons.push(`${reasonCode}: expected ${expectedBinding[field]}, got ${b[field] ?? 'missing'}`);
    }
  };
  checkEq('targetFile', 'SCOPE_TARGET_MISMATCH');
  checkEq('baselineSha256', 'BASELINE_ARTIFACT_MISMATCH');
  checkEq('candidateSha256', 'CANDIDATE_ARTIFACT_MISMATCH');
  checkEq('baselineRevision', 'BASELINE_REVISION_MISMATCH');
  checkEq('candidateRevision', 'CANDIDATE_REVISION_MISMATCH');
  if (expectedBinding.candidateRevision === null && b.candidateRevision != null) reasons.push('CANDIDATE_REVISION_MISMATCH');
  checkEq('divergencesSha256', 'DIVERGENCE_DIGEST_MISMATCH');
  if (expectedBinding.policySha256 === null && b.policySha256 != null) {
    reasons.push(`POLICY_DIGEST_MISMATCH: expected none (null), got ${b.policySha256}`);
  } else {
    checkEq('policySha256', 'POLICY_DIGEST_MISMATCH');
  }
  if (Array.isArray(expectedBinding.caseIds) && expectedBinding.caseIds.length > 0) {
    if (!Array.isArray(b.caseIds) || b.caseIds.length === 0) {
      reasons.push('SCOPE_CASE_IDS_MISSING');
    } else {
      const allowed = new Set(b.caseIds);
      const extra = expectedBinding.caseIds.filter(id => !allowed.has(id));
      if (extra.length > 0) reasons.push(`SCOPE_CASE_IDS_MISMATCH: uncovered ${extra.join(',')}`);
    }
  }
  if (Array.isArray(expectedBinding.observationScope) && expectedBinding.observationScope.length > 0) {
    if (!Array.isArray(b.observationScope) || b.observationScope.length === 0) {
      reasons.push('OBSERVATION_SCOPE_MISSING');
    } else {
      const allowed = new Set(b.observationScope);
      const extra = expectedBinding.observationScope.filter(s => !allowed.has(s));
      if (extra.length > 0) reasons.push(`OBSERVATION_SCOPE_MISMATCH: uncovered ${extra.join(',')}`);
    }
  }
  if (reasons.length > 0) {
    return { ok: false, authority: 'INVALID_OR_OUT_OF_SCOPE', signatureStatus: 'VALID', reasons, predicate: stmt.predicate };
  }
  if (trustedKeyPem) {
    const trustedFp = createHash('sha256').update(Buffer.from(spkiDerHexLocal(trustedKeyPem) || '', 'hex')).digest('hex');
    return { ok: true, authority: 'TRUSTED_KEY_MATCHED', signatureStatus: 'VALID', trustedKeyFingerprint: trustedFp, reasons: ['Verified against operator/base-policy trusted key and exact run bindings. Key possession is not organizational authority.'], predicate: stmt.predicate };
  }
  return { ok: false, authority: 'CRYPTO_VALID_UNTRUSTED', signatureStatus: 'VALID', reasons: ['Signature verified against embedded key only — no independent trusted approver key supplied.'], predicate: stmt.predicate };
}
