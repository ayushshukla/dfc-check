// DFC Report — self-contained executive HTML renderer (printable to PDF, zero external deps).
// Zero external scripts, fonts, analytics, or network requests.
// Preserves original signed bytes untouched; strictly separates schema, signature,
// verification outcome, and signer trust.
import { createHash, createPublicKey } from 'node:crypto';
import {
  DFC_DELTA_PREDICATE_TYPE,
  DFC_PREDICATE_TYPE,
  DELTA_RECORD_SCHEMA,
  DSSE_PAYLOAD_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  UNSIGNED_HASH_ONLY,
  isDsseEnvelope,
  inspectEvidenceContract,
  validateDeltaPredicateBody,
  verifyApprovalEnvelope,
  verifyReceiptFile
} from './factory-intoto.mjs';

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function redactDisplayText(value) {
  return String(value ?? '')
    .replace(/(?:Bearer\s+\S{6,}|\b(?:sk-|gsk_|AIza|nvapi-|gho_|ghp_|github_pat_|dfc15_)[\w.-]{6,})/gi, '[REDACTED_SECRET]')
    .replace(/[A-Za-z]:[\\/]+Users[\\/]+[^\\/",\s]+/gi, '<USER_HOME>')
    .replace(/\/(?:Users|home)\/[^/"\s]+/g, '<USER_HOME>');
}

function safeDisplay(value) {
  return escapeHtml(redactDisplayText(value));
}

function spkiFingerprint(publicKeyPem) {
  if (!publicKeyPem) return null;
  try {
    const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
    return createHash('sha256').update(der).digest('hex');
  } catch {
    return null;
  }
}

/**
 * Inspect and normalize a DFC receipt (DSSE envelope, bare in-toto Statement/v1,
 * or plain dfc check JSON) without mutating the original signed bytes.
 */
export function inspectReceiptForReport(receiptObj, publicKeyPem = null, { trustedApproverKeyPem = null } = {}) {
  const sig = verifyReceiptFile(receiptObj, publicKeyPem);
  let schemaStatus = 'UNSUPPORTED';
  let schemaLabel = 'Unknown / Unrecognized';
  let statement = null;
  let body = null;
  let isDelta = false;
  let deltaInvalidReason = null;

  const classifyDeltaBody = () => {
    isDelta = true;
    deltaInvalidReason = validateDeltaPredicateBody(body);
    if (deltaInvalidReason) {
      schemaStatus = 'INVALID';
      schemaLabel += ` — delta predicate invalid: ${deltaInvalidReason}`;
    } else {
      schemaStatus = 'VALID';
      schemaLabel = 'dfc delta behavioral receipt v1 (bounded comparison — not a correctness proof)';
    }
  };

  if (isDsseEnvelope(receiptObj)) {
    schemaStatus = 'VALID';
    schemaLabel = `DSSE (${receiptObj.payloadType})`;
    try {
      const raw = Buffer.from(receiptObj.payload, 'base64').toString('utf8');
      statement = JSON.parse(raw);
      if (statement?._type === IN_TOTO_STATEMENT_TYPE && statement?.predicate && typeof statement.predicate === 'object') {
        body = statement.predicate;
        if (statement.predicateType === DFC_PREDICATE_TYPE) {
          schemaStatus = 'VALID';
          schemaLabel = 'DSSE / in-toto Statement/v1 (dfc receipt v1)';
        } else if (statement.predicateType === DFC_DELTA_PREDICATE_TYPE) {
          classifyDeltaBody();
        } else {
          schemaStatus = 'UNSUPPORTED';
          schemaLabel = `DSSE / unsupported predicateType (${statement.predicateType ?? 'missing'})`;
        }
      } else {
        schemaStatus = 'UNSUPPORTED';
        schemaLabel = `DSSE with unsupported payload schema (${statement?._type ?? 'missing'})`;
      }
    } catch {
      schemaStatus = 'INVALID';
      schemaLabel = 'DSSE with malformed JSON payload';
    }
  } else if (receiptObj && receiptObj._type === IN_TOTO_STATEMENT_TYPE && receiptObj.predicate && typeof receiptObj.predicate === 'object') {
    statement = receiptObj;
    body = receiptObj.predicate;
    if (receiptObj.predicateType === DFC_PREDICATE_TYPE) {
      schemaStatus = 'VALID';
      schemaLabel = 'in-toto Statement/v1 (dfc receipt v1, unsigned)';
    } else if (receiptObj.predicateType === DFC_DELTA_PREDICATE_TYPE) {
      classifyDeltaBody();
    } else {
      schemaStatus = 'UNSUPPORTED';
      schemaLabel = `Unsupported predicateType (${receiptObj.predicateType ?? 'missing'})`;
    }
  } else if (receiptObj && receiptObj.schema === DELTA_RECORD_SCHEMA && receiptObj.predicate === undefined) {
    schemaStatus = 'VALID';
    schemaLabel = 'Plain dfc delta JSON receipt (unsigned)';
    body = receiptObj;
    isDelta = true;
    deltaInvalidReason = validateDeltaPredicateBody(body);
    if (deltaInvalidReason) {
      schemaStatus = 'INVALID';
      schemaLabel = `Plain dfc delta JSON receipt — predicate invalid: ${deltaInvalidReason}`;
    }
  } else if (receiptObj && typeof receiptObj === 'object' && typeof receiptObj.status === 'string') {
    schemaStatus = 'VALID';
    schemaLabel = 'Plain dfc-check JSON receipt (unsigned)';
    body = receiptObj;
  }

  const outcome = body?.status ?? 'UNKNOWN';
  const tamperedList = Array.isArray(body?.protectedFilesTampered) ? body.protectedFilesTampered : [];
  // assurance.execution must be a real non-empty object — an empty {} shell
  // is not execution evidence.
  const execEvidence = e => Boolean(e) && typeof e === 'object' && !Array.isArray(e) && Object.keys(e).length > 0;
  const hasRequiredEvidence = Boolean(
    body && typeof body.status === 'string' && (
      execEvidence(body.assurance?.execution) ||
      execEvidence(body.verify?.assurance?.execution) ||
      body.verify?.status ||
      outcome === 'INFRASTRUCTURE_FAILED' ||
      (body.assurance?.integrity?.targetPostimages &&
        typeof body.exitCode === 'number' &&
        (body.observedTestCount !== undefined || body.runner !== undefined))
    )
  );
  if (schemaStatus === 'VALID' && !isDelta && !hasRequiredEvidence) {
    schemaStatus = 'INVALID';
    schemaLabel += ' (missing required verification evidence)';
  }
  const contract = sig.schemaStatus
    ? sig : inspectEvidenceContract(body, statement);
  if (schemaStatus === 'VALID' && contract.schemaStatus !== 'VALID') {
    schemaStatus = contract.schemaStatus;
    schemaLabel = contract.reason ?? schemaLabel;
  }
  const sigStatus = isDsseEnvelope(receiptObj)
    ? (sig.signatureStatus === 'VALID' ? 'VALID' : (publicKeyPem ? 'INVALID' : 'KEY_REQUIRED'))
    : 'UNSIGNED';
  const isPass = schemaStatus === 'VALID' && sigStatus === 'VALID' && outcome === 'VERIFIED_PASS';
  const trustStatus = sigStatus === 'VALID'
    ? 'UNCONFIRMED (public-key fingerprint only; verify signer identity independently)'
    : 'NONE';

  // Independent approval-authority evaluation (never trusts embedded claims alone).
  let approvalAuthority = null;
  let approvalReasons = [];
  const underlyingBehavioralOutcome = isDelta && body
    ? (body.underlyingBehavioralOutcome ?? (body.divergences?.length > 0 ? 'UNEXPLAINED_DIVERGENCE' : body.verdict ?? null))
    : null;
  if (isDelta && body && (body.approvalEnvelope || body.approvedChange || body.approvalAssessment)) {
    if (schemaStatus !== 'VALID' || sigStatus !== 'VALID' || body.verdict !== 'APPROVED_CHANGE' ||
        body.witnessAvailability === 'REDACTED') {
      approvalAuthority = 'INVALID_OR_OUT_OF_SCOPE';
      approvalReasons = ['Approval applicability requires authenticated, complete and available evidence.'];
    } else if (body.approvalEnvelope) {
      const targetNorm = body.targetFile ?? null;
      const post = body.assurance?.integrity?.targetPostimages ?? {};
      const expectedBinding = {
        targetFile: targetNorm,
        baselineSha256: targetNorm && post[`baseline:${targetNorm}`] ? String(post[`baseline:${targetNorm}`]).replace(/^sha256:/i, '') : null,
        candidateSha256: targetNorm && post[`candidate:${targetNorm}`] ? String(post[`candidate:${targetNorm}`]).replace(/^sha256:/i, '') : null,
        baselineRevision: body.baselineRevision ?? null,
        candidateRevision: body.candidateRevision ?? null,
        divergencesSha256: body.divergencesSha256 ?? null,
        policySha256: body.policySha256 ?? null,
        caseIds: Array.isArray(body.divergences) ? [...new Set(body.divergences.map(d => d?.caseId).filter(Boolean))].sort() : null,
        observationScope: Array.isArray(body.observationScope) ? body.observationScope : null
      };
      if (!trustedApproverKeyPem) {
        approvalAuthority = 'PROVENANCE_UNAVAILABLE';
        approvalReasons = ['No trusted approver key supplied to reader — cannot establish independent approval authority from receipt bytes alone.'];
      } else {
        const av = verifyApprovalEnvelope(body.approvalEnvelope, { expectedBinding, trustedKeyPem: trustedApproverKeyPem });
        approvalAuthority = av.authority;
        approvalReasons = av.reasons;
      }
    } else if (body.approvedChange?.signature) {
      approvalAuthority = trustedApproverKeyPem ? 'CRYPTO_VALID_UNTRUSTED' : 'PROVENANCE_UNAVAILABLE';
      approvalReasons = trustedApproverKeyPem
        ? ['Legacy embedded approval signature is not a separately signed DSSE approval envelope; verify provenance independently.']
        : ['No trusted approver key supplied to reader — embedded key inside a receipt cannot prove independent authority.'];
    } else {
      approvalAuthority = 'SELF_DECLARED';
      approvalReasons = ['Unsigned self-declared approval metadata only — not independently authenticated authority.'];
    }
  } else if (isDelta) {
    approvalAuthority = 'NONE';
  }

  return {
    envelopeVerification: sig,
    schemaStatus,
    schemaLabel,
    predicateType: statement?.predicateType ?? null,
    signatureStatus: sigStatus,
    signatureIntegrity: sig.integrity ?? (isDsseEnvelope(receiptObj) ? 'UNVERIFIED' : UNSIGNED_HASH_ONLY),
    signatureReason: sig.reason ?? null,
    keyId: sig.keyid ?? (receiptObj?.signatures?.[0]?.keyid || null),
    publicKeyFingerprint: sigStatus === 'VALID' ? spkiFingerprint(publicKeyPem) : null,
    signerTrust: trustStatus,
    approvalAuthority,
    approvalReasons,
    approvalApplicable: approvalAuthority === 'TRUSTED_KEY_MATCHED' && body.divergenceDigestVersion === 'witness-v2',
    approvalBinding: approvalAuthority === 'TRUSTED_KEY_MATCHED'
      ? (body.divergenceDigestVersion === 'witness-v2' ? 'EXACT_WITNESS' : 'LEGACY') : null,
    underlyingBehavioralOutcome,
    outcome,
    isPass,
    baseCommit: body?.baseCommit ?? body?.replay?.baseCommit ?? body?.assurance?.baseCommit ?? null,
    headCommit: body?.headCommit ?? null,
    comparisonMode: body?.comparisonMode ?? 'working-tree',
    changedFiles: Array.isArray(body?.changedFiles) ? body.changedFiles : [],
    protectedFiles: Array.isArray(body?.protectedFiles) ? body.protectedFiles : [],
    protectedTampered: tamperedList,
    unmatchedGlobs: Array.isArray(body?.unmatchedProtectedGlobs) ? body.unmatchedProtectedGlobs : [],
    weakenedHits: Array.isArray(body?.weakenedAssertionHits) ? body.weakenedAssertionHits : [],
    policyApplied: body?.policyApplied ?? { found: false, path: null, requireMutationScore: null },
    execution: body?.assurance?.execution ?? body?.verify?.assurance?.execution ?? {},
    isolation: body?.assurance?.isolation ?? body?.verify?.assurance?.isolation ?? {},
    mutation: body?.mutationTesting ?? null,
    error: body?.error ?? body?.verify?.error ?? null,
    subjects: Array.isArray(statement?.subject) ? statement.subject : [],
    hasRequiredEvidence,
    evidenceDetail: (() => {
      const jr = body?.verify?.junitResult ?? body?.junitResult ?? null;
      const v = body?.verify ?? body ?? {};
      const details = contract.evidenceDetail ?? {};
      const detailAvailability = details.error ? null : details.detailAvailability ?? jr?.detailAvailability ?? v?.detailAvailability ?? null;
      return {
        ...details,
        detailAvailability: details.error ? 'INVALID' : detailAvailability ?? 'DETAIL_UNAVAILABLE',
        testsTotal: jr?.testsTotal ?? jr?.total ?? null,
        testsTruncated: jr?.testsTruncated === true,
        testsDigestSha256: jr?.testsDigestSha256 ?? null,
        tapNamesTotal: v?.tapNamesTotal ?? (Array.isArray(v?.tapNames) ? v.tapNames.length : null),
        tapNamesTruncated: v?.tapNamesTruncated === true,
        tapNamesDigestSha256: v?.tapNamesDigestSha256 ?? null
      };
    })(),
    delta: isDelta && body ? {
      verdict: body.verdict ?? null,
      workflowEvidence: body.workflowEvidence ?? null,
      schema: body.schema ?? null,
      planned: body.planned ?? null,
      attempted: body.attempted ?? null,
      completed: body.completed ?? null,
      skipped: body.skipped ?? null,
      errors: body.errors ?? null,
      incompleteReason: body.incompleteReason ?? null,
      isolation: body.isolation ?? null,
      trustDisclaimer: body.trustDisclaimer ?? null,
      generator: body.generator ?? null,
      targetFile: body.targetFile ?? null,
      exportName: body.exportName ?? null,
      divergenceCount: Array.isArray(body.divergences) ? body.divergences.length : 0,
      witnessSample: Array.isArray(body.divergences) ? body.divergences.slice(0, 1) : [],
      divergenceCaseIds: Array.isArray(body.divergences) ? body.divergences.slice(0, 25).map(d => d?.caseId).filter(Boolean) : [],
      replay: body.replay ?? null,
      approvedChange: body.approvedChange ?? null,
      approvalAssessment: body.approvalAssessment ?? null,
      sharedDefectCount: Array.isArray(body.sharedDefectHits) ? body.sharedDefectHits.length : 0,
      elapsedMs: body.elapsedMs ?? null,
      boundedEquivalence: body.verdict === 'EQUIVALENT_BOUNDED'
    } : null,
    deltaInvalidReason
  };
}

export function renderExecutiveHtmlReport(receiptObj, { publicKeyPem = null, trustedApproverKeyPem = null, title = 'DFC Assurance Verification Report' } = {}) {
  const info = inspectReceiptForReport(receiptObj, publicKeyPem, { trustedApproverKeyPem });
  const obs = info.execution?.observedTestCount ?? {};
  const deltaFailOutcomes = new Set(['UNEXPLAINED_DIVERGENCE', 'SHARED_BASELINE_DEFECT', 'POLICY_REJECTED', 'INFRASTRUCTURE_FAILED']);
  const bannerClass = info.isPass
    ? 'banner-pass'
    : ((info.outcome === 'VERIFIED_FAIL' || info.outcome === 'POLICY_REJECTED' || (info.delta && deltaFailOutcomes.has(info.outcome))) ? 'banner-fail' : 'banner-warn');
  const bannerHeadline = info.isPass
    ? 'VERIFIED PASS'
    : info.delta && info.outcome === 'EQUIVALENT_BOUNDED'
      ? 'EQUIVALENT_BOUNDED — BOUNDED OBSERVATIONAL EQUIVALENCE ONLY (NOT A CORRECTNESS PROOF)'
      : info.delta && info.outcome === 'APPROVED_CHANGE'
        ? 'APPROVED_CHANGE — DECLARED APPROVAL COVERAGE (SEE TRUST LABEL)'
        : `${info.outcome} — SOFTWARE NOT VERIFIED AS PASSING`;
  const sigBadgeClass = info.signatureStatus === 'VALID'
    ? 'badge-ok'
    : info.signatureStatus === 'INVALID' ? 'badge-fail' : 'badge-warn';

  const mut = info.mutation;
  const mutHtml = !mut
    ? '<p class="muted">Mutation testing was not executed for this receipt.</p>'
    : mut.skipped
      ? `<p class="muted">Mutation testing skipped: <code>${safeDisplay(mut.skipReason || 'unspecified')}</code> (score: unavailable).</p>`
      : `<div class="kv-grid">
          <div><span class="k">Mutants run</span><span class="v">${safeDisplay(mut.mutantsRun ?? 'unknown')}</span></div>
          <div><span class="k">Killed</span><span class="v">${safeDisplay(mut.mutantsKilled ?? 'unknown')}</span></div>
          <div><span class="k">Infra / Collection errors</span><span class="v">${safeDisplay(`${mut.infraErrors ?? 0} / ${mut.collectionErrors ?? 0}`)}</span></div>
          <div><span class="k">Score</span><span class="v">${mut.mutationScore === null || mut.mutationScore === undefined ? 'null (unavailable)' : safeDisplay(mut.mutationScore)}</span></div>
          <div><span class="k">Duration</span><span class="v">${safeDisplay(mut.durationMs ?? 'unknown')} ms</span></div>
          <div><span class="k">Surviving</span><span class="v">${Array.isArray(mut.survived) ? mut.survived.length : 0}</span></div>
        </div>
        ${Array.isArray(mut.survived) && mut.survived.length > 0
          ? `<ul>${mut.survived.slice(0, 15).map(s => `<li><code>${safeDisplay(s.file)}:${safeDisplay(s.line)}</code> — ${safeDisplay(s.kind)} (<code>${safeDisplay(s.before)}</code> → <code>${safeDisplay(s.after)}</code>)</li>`).join('')}</ul>`
          : ''}`;

  const subjectsHtml = info.subjects.length
    ? `<table><thead><tr><th>File</th><th>SHA-256 Digest</th></tr></thead><tbody>${info.subjects.map(s => `<tr><td><code>${safeDisplay(s.name)}</code></td><td><code class="mono-sm">${safeDisplay(s.digest?.sha256 ?? '')}</code></td></tr>`).join('')}</tbody></table>`
    : '<p class="muted">No subject entries recorded in receipt.</p>';

  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:;">
<title>${escapeHtml(title)} — ${escapeHtml(info.outcome)}</title>
<style>
  :root { --bg:#0f172a; --card:#ffffff; --ink:#0f172a; --muted:#475569; --line:#e2e8f0; --ok:#047857; --ok-bg:#ecfdf5; --fail:#b91c1c; --fail-bg:#fef2f2; --warn:#b45309; --warn-bg:#fffbeb; }
  * { box-sizing: border-box; }
  body { margin:0; font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif; color:var(--ink); background:#f8fafc; line-height:1.5; }
  .wrap { max-width:920px; margin:24px auto; padding:0 16px 40px; }
  .banner { padding:20px 24px; border-radius:10px; border:2px solid; margin-bottom:16px; }
  .banner-pass { background:var(--ok-bg); border-color:var(--ok); color:#064e3b; }
  .banner-fail { background:var(--fail-bg); border-color:var(--fail); color:#7f1d1d; }
  .banner-warn { background:var(--warn-bg); border-color:var(--warn); color:#78350f; }
  .banner h1 { margin:0 0 4px; font-size:22px; }
  .banner p { margin:0; font-size:13px; }
  .four-axes { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:10px; margin-bottom:16px; }
  .axis { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:12px 14px; }
  .axis .label { font-size:11px; text-transform:uppercase; letter-spacing:.04em; color:var(--muted); margin-bottom:4px; }
  .axis .val { font-weight:700; font-size:14px; }
  .badge-ok { color:var(--ok); } .badge-fail { color:var(--fail); } .badge-warn { color:var(--warn); }
  section { background:var(--card); border:1px solid var(--line); border-radius:8px; padding:16px 20px; margin-bottom:14px; }
  section h2 { margin:0 0 10px; font-size:15px; border-bottom:1px solid var(--line); padding-bottom:6px; }
  .kv-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(220px,1fr)); gap:8px 16px; }
  .kv-grid .k { display:block; font-size:11px; color:var(--muted); text-transform:uppercase; }
  .kv-grid .v { display:block; font-size:13px; font-weight:600; word-break:break-all; }
  table { width:100%; border-collapse:collapse; font-size:12px; }
  th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--line); word-break:break-all; }
  th { font-size:11px; text-transform:uppercase; color:var(--muted); }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size:12px; background:#f1f5f9; padding:1px 4px; border-radius:3px; }
  .mono-sm { font-size:11px; }
  .muted { color:var(--muted); font-size:13px; margin:0; }
  .error-box { background:var(--fail-bg); border:1px solid #fecaca; color:#7f1d1d; padding:10px 12px; border-radius:6px; font-size:13px; margin-top:8px; }
  footer { font-size:12px; color:var(--muted); margin-top:18px; }
  @media print { body { background:#fff; } .wrap { margin:0; max-width:none; padding:0; } section, .banner, .axis { break-inside:avoid; } }
</style>
</head>
<body>
<div class="wrap">
  <div class="banner ${bannerClass}">
    <h1>${escapeHtml(bannerHeadline)}</h1>
    <p>${escapeHtml(title)} · Comparison: <strong>${safeDisplay(info.comparisonMode)}</strong> · Offline self-contained HTML (print-to-PDF ready; zero external requests)</p>
    ${info.error ? `<div class="error-box"><strong>Failure / Error:</strong> ${safeDisplay(info.error)}</div>` : ''}
    ${info.schemaStatus === 'UNSUPPORTED' ? `<div class="error-box"><strong>Unsupported Schema:</strong> ${safeDisplay(info.schemaLabel)}. A valid signature over unsupported payload semantics cannot be treated as a verified pass.</div>` : ''}
    ${!info.isPass && info.signatureStatus === 'VALID' ? `<div class="error-box"><strong>Important:</strong> The cryptographic signature is VALID, which confirms evidence integrity only — it does <strong>NOT</strong> mean the software passed verification.</div>` : ''}
  </div>

  <div class="four-axes">
    <div class="axis"><div class="label">1. Schema Validity</div><div class="val ${info.schemaStatus === 'VALID' ? 'badge-ok' : 'badge-fail'}">${safeDisplay(info.schemaStatus)}</div><div class="muted">${safeDisplay(info.schemaLabel)}</div></div>
    <div class="axis"><div class="label">2. Signature Validity</div><div class="val ${sigBadgeClass}">${safeDisplay(info.signatureStatus)}</div><div class="muted">${safeDisplay(info.signatureIntegrity)}</div></div>
    <div class="axis"><div class="label">3. Verification Outcome</div><div class="val ${info.isPass ? 'badge-ok' : 'badge-fail'}">${safeDisplay(info.outcome)}</div><div class="muted">Observed status recorded in receipt</div></div>
    <div class="axis"><div class="label">4. Signer Identity &amp; Trust</div><div class="val badge-warn">${info.signatureStatus === 'VALID' ? 'UNCONFIRMED' : 'NONE'}</div><div class="muted">${safeDisplay(info.signatureStatus === 'VALID' && info.publicKeyFingerprint ? `spki-sha256: ${info.publicKeyFingerprint.slice(0, 16)}…` : (info.signatureStatus === 'INVALID' ? 'Signature invalid — key unverified' : 'No verified key fingerprint'))}</div></div>
  </div>

  <section>
    <h2>Revision &amp; Scope</h2>
    <div class="kv-grid">
      <div><span class="k">Base Commit</span><span class="v"><code>${safeDisplay(info.baseCommit ?? 'unknown')}</code></span></div>
      <div><span class="k">Head Commit</span><span class="v"><code>${safeDisplay(info.headCommit ?? 'working-tree')}</code></span></div>
      <div><span class="k">Changed Files</span><span class="v">${info.changedFiles.length}</span></div>
      <div><span class="k">Protected Files</span><span class="v">${info.protectedFiles.length}</span></div>
    </div>
    ${info.changedFiles.length ? `<p style="margin-top:8px;font-size:12px;">${info.changedFiles.map(f => `<code>${safeDisplay(f)}</code>`).join(' ')}</p>` : ''}
  </section>

  <section>
    <h2>Test Execution &amp; Environment</h2>
    ${(info.evidenceDetail.channels ?? []).map(c => `<p>${safeDisplay(c.kind)} · ${safeDisplay(c.availability)} ·
      observed ${safeDisplay(c.totalObserved ?? 'unknown')} · retained ${safeDisplay(c.samplesRetained)} ·
      omitted ${safeDisplay(c.omittedCount ?? 'unknown')}${c.diagnosticsTruncated ? ' · diagnostics truncated' : ''}.
      ${c.digest ? `Commitment <code>${safeDisplay(c.digest)}</code> (${safeDisplay(c.commitmentScope)}).` : ''}</p>`).join('')}
    <p class="muted">Full external evidence availability is unverified. Omitted details cannot be recovered from a digest.</p>
    <p class="muted">Receipt limits · Browser 2 MiB · MCP 4 MiB · CLI has no explicit size cap</p>
    <div class="kv-grid">
      <div><span class="k">Runner</span><span class="v">${safeDisplay(info.execution?.runner ?? 'unknown')}</span></div>
      <div><span class="k">Passed / Failed / Skipped</span><span class="v">${safeDisplay(obs.passed ?? 'unknown')} / ${safeDisplay(obs.failed ?? 'unknown')} / ${safeDisplay(obs.skipped ?? 'unknown')} (${safeDisplay(obs.source ?? 'unparsed')})</span></div>
      <div><span class="k">Exit Code</span><span class="v">${safeDisplay(info.execution?.exitCode ?? 'unknown')}</span></div>
      <div><span class="k">Platform / Node</span><span class="v">${safeDisplay(info.execution?.platform ?? 'unknown')} · ${safeDisplay(info.execution?.nodeVersion ?? 'unknown')}</span></div>
      <div><span class="k">Network Isolated</span><span class="v">${safeDisplay(info.isolation?.networkIsolated ?? false)}</span></div>
      <div><span class="k">Container Isolated</span><span class="v">${safeDisplay(info.isolation?.containerIsolated ?? false)}</span></div>
    </div>
    ${info.execution?.command ? `<p class="muted" style="margin-top:8px;">Command: <code>${safeDisplay(info.execution.command)}</code></p>` : ''}
  </section>

  <section>
    <h2>Policy &amp; Protected-File Integrity</h2>
    <div class="kv-grid">
      <div><span class="k">Policy Found</span><span class="v">${safeDisplay(info.policyApplied?.found ? (info.policyApplied.path || 'dfc.policy.json') : 'No')}</span></div>
      <div><span class="k">Required Mutation Score</span><span class="v">${safeDisplay(info.policyApplied?.requireMutationScore ?? 'none')}</span></div>
      <div><span class="k">Protected Files Tampered</span><span class="v ${info.protectedTampered.length ? 'badge-fail' : 'badge-ok'}">${info.protectedTampered.length}</span></div>
      <div><span class="k">Weakened Assertions</span><span class="v ${info.weakenedHits.length ? 'badge-fail' : 'badge-ok'}">${info.weakenedHits.length}</span></div>
      <div><span class="k">Unmatched Protected Globs</span><span class="v">${info.unmatchedGlobs.length}</span></div>
    </div>
    ${info.protectedTampered.length ? `<div class="error-box">Tampered protected files: ${info.protectedTampered.map(f => `<code>${safeDisplay(f)}</code>`).join(', ')}</div>` : ''}
    ${info.weakenedHits.length ? `<div class="error-box">Weakened assertions: ${info.weakenedHits.slice(0, 10).map(h => `<code>${safeDisplay(h.kind)}</code>`).join(', ')}</div>` : ''}
  </section>

  <section>
    <h2>Mutation Testing</h2>
    ${mutHtml}
  </section>

  <section>
    <h2>Signed Subject Digests</h2>
    ${subjectsHtml}
  </section>

  ${info.delta ? `<section>
    <h2>Behavioral Comparison (DFC Delta — bounded observation)</h2>
    ${info.delta?.workflowEvidence ? `<p><strong>Combined workflow</strong> ${safeDisplay(info.delta.workflowEvidence.combinedStatus)} · Check ${safeDisplay(info.delta.workflowEvidence.check?.status)}</p>` : ''}
    <p>Witness availability · ${safeDisplay(info.evidenceDetail.witnessAvailability ?? 'UNKNOWN')} ·
      Approval binding · ${safeDisplay(info.approvalBinding ?? 'unverified')}.
      ${info.evidenceDetail.witnessAvailability === 'REDACTED' ? 'Use the restricted original witness for replay.' : 'Review the original receipt and replay status before accepting a change.'}</p>
    ${info.delta?.witnessSample.map(d => `<p>Case <code>${safeDisplay(d.caseId)}</code> · replay ${d.replayConfirmed === true ? 'confirmed' : 'unconfirmed'}</p>
      <pre>${safeDisplay(JSON.stringify({ input: d.input, baseline: d.baseline, candidate: d.candidate }).slice(0, 1800))}</pre>`).join('') ?? ''}

    <div class="kv-grid">
      <div><span class="k">Verdict</span><span class="v">${safeDisplay(info.delta.verdict ?? 'unknown')}</span></div>
      <div><span class="k">Cases (planned / attempted / completed / skipped / errors)</span><span class="v">${safeDisplay(`${info.delta.planned ?? '?'}/${info.delta.attempted ?? '?'}/${info.delta.completed ?? '?'}/${info.delta.skipped ?? '?'}/${info.delta.errors ?? '?'}`)}</span></div>
      <div><span class="k">Divergences</span><span class="v">${safeDisplay(info.delta.divergenceCount)}</span></div>
      <div><span class="k">Replay (checked / confirmed / failed)</span><span class="v">${info.delta.replay ? safeDisplay(`${info.delta.replay.checked ?? '?'}/${info.delta.replay.confirmed ?? '?'}/${info.delta.replay.failed ?? '?'}`) : 'not recorded'}</span></div>
      <div><span class="k">Target / Export</span><span class="v"><code>${safeDisplay(info.delta.targetFile ?? '?')}</code> · ${safeDisplay(info.delta.exportName ?? '?')}</span></div>
      <div><span class="k">Isolation</span><span class="v">${safeDisplay(info.delta.isolation ?? 'unknown')}</span></div>
      <div><span class="k">Generator</span><span class="v">${info.delta.generator ? safeDisplay(`${info.delta.generator.mode ?? '?'} seed=${info.delta.generator.seed ?? '?'} trials=${info.delta.generator.trials ?? '?'} fc=${info.delta.generator.fastCheckVersion ?? '?'}`) : 'explicit cases'}</span></div>
      <div><span class="k">Elapsed</span><span class="v">${safeDisplay(info.delta.elapsedMs ?? 'unknown')} ms</span></div>
    </div>
    ${info.delta.incompleteReason ? `<p class="muted" style="margin-top:8px;">Incomplete reason: <code>${safeDisplay(info.delta.incompleteReason)}</code></p>` : ''}
    ${info.delta.divergenceCaseIds.length ? `<p style="margin-top:8px;font-size:12px;">Diverging cases: ${info.delta.divergenceCaseIds.map(c => `<code>${safeDisplay(c)}</code>`).join(' ')}</p>` : ''}
    ${info.delta.approvedChange || info.delta.approvalAssessment ? (() => {
      const a = info.delta.approvedChange || {};
      const asm = info.delta.approvalAssessment || {};
      const trust = asm.trust ?? 'SELF_DECLARED';
      return `<div class="kv-grid" style="margin-top:10px;">
        <div><span class="k">Approval ID / Owner</span><span class="v"><code>${safeDisplay(a.id ?? '?')}</code> · ${safeDisplay(a.owner ?? '?')}</span></div>
        <div><span class="k">Approved At</span><span class="v">${safeDisplay(a.approvedAt ?? '?')}</span></div>
        <div><span class="k">Approval Trust</span><span class="v badge-warn">${safeDisplay(trust)}</span></div>
        <div><span class="k">Reader Authority</span><span class="v badge-warn">${safeDisplay(info.approvalAuthority ?? 'PROVENANCE_UNAVAILABLE')}</span></div>
        <div><span class="k">Underlying Outcome</span><span class="v">${safeDisplay(info.underlyingBehavioralOutcome ?? info.delta.verdict ?? 'unknown')}</span></div>
        <div><span class="k">Approval Applies</span><span class="v">${safeDisplay(asm.applies === undefined ? 'self-declared (unassessed)' : (asm.applies ? 'yes' : 'no'))}</span></div>
      </div>
      <div class="error-box" style="background:var(--warn-bg);border-color:#fcd34d;color:#78350f;">Approval authority (reader-verified): <code>${safeDisplay(info.approvalAuthority ?? 'PROVENANCE_UNAVAILABLE')}</code>. An embedded key inside a signed receipt never proves independent authority. Trust label: <code>${safeDisplay(trust)}</code>${(info.approvalReasons?.length || asm.reasons?.length) ? ` · reasons: ${[...(info.approvalReasons || []), ...(asm.reasons || [])].map(safeDisplay).join(', ')}` : ''}</div>`;
    })() : ''}
    <p class="muted" style="margin-top:8px;">${safeDisplay(info.delta.trustDisclaimer || 'Bounded differential observation over declared inputs and projection. Equivalence is limited to the observed surface, trial count and seed — it is not a proof of correctness.')}</p>
  </section>` : ''}

  <section>
    <h2>Trust Limitations &amp; Honest Scope</h2>
    <p class="muted">${safeDisplay(info.isolation?.scopeDisclaimer || 'Host-mode verification uses scrubbed environment variables and whole-file SHA-256 checks. Outbound network egress is not blocked unless container isolation is enabled. Not a formal correctness proof or compliance certification.')}</p>
    ${info.signatureReason ? `<p class="muted" style="margin-top:6px;">Signature note: ${safeDisplay(info.signatureReason)}</p>` : ''}
  </section>

  <footer>Generated offline by <code>dfc-check report</code>. Zero external scripts, fonts, analytics, or network calls. Original signed bytes were not modified. To verify offline: <code>dfc-check verify-receipt &lt;receipt.json&gt; --public-key &lt;pubkey.pem&gt;</code>.</footer>
</div>
</body>
</html>
`;
}
