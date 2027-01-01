#!/usr/bin/env node
// Minimal reusable DFC customer workflow orchestrator (SF-003R3).
// Reuses runExternalCheck (Check), runDeltaCli (Delta + replay + approval),
// verifyReceiptFile (receipt verification), and renderExecutiveHtmlReport (HTML report).
// Never reports combined PASS when any required stage fails, is unsupported, or is inconclusive.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { runExternalCheck } from './factory-core.mjs';
import { runDeltaCli } from './dfc-delta.mjs';
import {
  DFC_DELTA_PREDICATE_TYPE,
  IN_TOTO_STATEMENT_TYPE,
  redactReceiptForDistribution,
  signStatementDsse,
  verifyReceiptFile
} from './factory-intoto.mjs';
import { renderExecutiveHtmlReport } from './report-html.mjs';

export async function runCustomerWorkflow({
  baselineDir,
  candidateDir,
  baseRef = 'HEAD',
  verifyCmd,
  protectedSpecs = [],
  policyPath = null,
  lwcMode = false,
  deltaTarget = null,
  deltaExport = 'default',
  deltaCasesPath = null,
  deltaSpecPath = null,
  deltaSeed = 20261229,
  deltaTrials = 10,
  deltaObserveInput = false,
  allowCandidateSpec = false,
  approvalEnvelopePath = null,
  approvalTrustedKeyPath = null,
  signKeyPath = null,
  publicKeyPath = null,
  receiptOut = null,
  reportOut = null,
  allowDotenv = false,
  timeoutMs = 120000
}) {
  const stages = {
    check: { status: 'NOT_RUN', ok: false, exitCode: null },
    delta: { status: 'NOT_RUN', ok: false, exitCode: null },
    approval: { authority: 'NONE', ok: true, reasons: [] },
    receipt: { signed: false, verified: false, path: receiptOut },
    report: { generated: false, path: reportOut }
  };

  function receiptFailure(error) {
    stages.receipt.error = error;
    return {
      exitCode: 2,
      summary: { schema: 'dfc-workflow-v1', combinedStatus: 'INFRASTRUCTURE_FAILED', combinedOk: false, stages }
    };
  }
  if ((signKeyPath !== null || publicKeyPath !== null || reportOut !== null) && !receiptOut) {
    return receiptFailure('Signing, verification and reporting require --receipt-out.');
  }
  if (signKeyPath !== null && (!signKeyPath || !existsSync(resolve(signKeyPath)))) {
    return receiptFailure('Missing --sign-key file.');
  }
  if (publicKeyPath !== null && (!signKeyPath || !publicKeyPath || !existsSync(resolve(publicKeyPath)))) {
    return receiptFailure('Workflow verification requires --sign-key and an existing --public-key file.');
  }

  // Stage 1: Check integrity verification on candidate directory
  let checkResult = null;
  try {
    checkResult = await runExternalCheck({
      repoRoot: resolve(candidateDir),
      base: baseRef,
      verifyCmd,
      protectedPaths: protectedSpecs,
      allowDotenv,
      timeoutMs
    });
    const status = checkResult.status ?? 'INFRASTRUCTURE_FAILED';
    stages.check = {
      status,
      ok: checkResult.ok === true && status === 'VERIFIED_PASS',
      exitCode: checkResult.ok === true && status === 'VERIFIED_PASS' ? 0 : (status === 'POLICY_REJECTED' ? 3 : status === 'INFRASTRUCTURE_FAILED' ? 2 : 1),
      runner: checkResult.assurance?.execution?.runner ?? null,
      observedTestCount: checkResult.assurance?.execution?.observedTestCount ?? null
    };
  } catch (e) {
    stages.check = { status: 'INFRASTRUCTURE_FAILED', ok: false, exitCode: 2, error: e.message };
  }

  // Stage 2 & 3: Delta behavioral comparison + replay + trusted approval evaluation
  let deltaResult = null;
  if ((deltaCasesPath && existsSync(resolve(deltaCasesPath))) || deltaSpecPath) {
    const { exitCode, result } = await runDeltaCli({
      baseline: baselineDir,
      candidate: candidateDir,
      target: deltaTarget,
      exportName: deltaExport,
      lwcMode,
      cases: deltaCasesPath && existsSync(resolve(deltaCasesPath)) ? deltaCasesPath : undefined,
      spec: deltaSpecPath ?? undefined,
      seed: deltaSeed,
      trials: deltaTrials,
      allowCandidateSpec,
      baselineRev: baseRef,
      policy: policyPath,
      approvalEnvelope: approvalEnvelopePath,
      approvalTrustedKey: approvalTrustedKeyPath,
      format: 'json',
      replay: true,
      observeInput: deltaObserveInput,
      perCaseTimeoutMs: lwcMode ? Math.max(30000, Math.min(timeoutMs, 60000)) : 15000,
      totalBudgetMs: Math.max(timeoutMs, 120000)
    });
    deltaResult = result;
    stages.delta = {
      status: result.verdict,
      underlyingBehavioralOutcome: result.underlyingBehavioralOutcome,
      ok: result.verdict === 'EQUIVALENT_BOUNDED' || result.verdict === 'APPROVED_CHANGE',
      exitCode,
      replay: result.replay,
      casesTested: result.casesTested ?? 0,
      observationScope: result.observationScope ?? [],
      executionMode: result.executionMode ?? null,
      divergences: result.divergences?.length ?? 0,
      incompleteReason: result.incompleteReason ?? null
    };
    stages.approval = {
      authority: result.approvalAuthority ?? 'NONE',
      ok: result.verdict !== 'UNEXPLAINED_DIVERGENCE' || result.approvalAuthority === 'TRUSTED_KEY_MATCHED',
      reasons: result.approvalReasons ?? []
    };
  } else {
    stages.delta = { status: 'INCONCLUSIVE', ok: false, exitCode: 2, error: 'Missing --delta-cases file' };
  }

  // Combined verdict: strictly FAIL/HOLD if ANY required stage did not pass.
  const combinedOk = stages.check.ok && stages.delta.ok;
  let combinedStatus = 'PASS';
  let combinedExitCode = 0;
  if (!combinedOk) {
    if (stages.check.status === 'POLICY_REJECTED') {
      combinedStatus = 'POLICY_REJECTED';
      combinedExitCode = 3;
    } else if (stages.check.status === 'INFRASTRUCTURE_FAILED' || stages.delta.status === 'INFRASTRUCTURE_FAILED' || stages.delta.status === 'INCONCLUSIVE') {
      combinedStatus = stages.delta.status === 'INCONCLUSIVE' ? 'INCONCLUSIVE' : 'INFRASTRUCTURE_FAILED';
      combinedExitCode = 2;
    } else {
      combinedStatus = 'FAIL';
      combinedExitCode = 1;
    }
  }

  // Stage 4: Signed DSSE receipt (Delta predicate carrying exact approval + replay) & HTML report
  const trustedKeyPem = approvalTrustedKeyPath && existsSync(resolve(approvalTrustedKeyPath))
    ? readFileSync(resolve(approvalTrustedKeyPath), 'utf8')
    : null;
  if (deltaResult && receiptOut) {
    let receiptObj;
    const redacted = redactReceiptForDistribution({
      ...deltaResult,
      workflowEvidence: {
        check: stages.check,
        combinedStatus,
        combinedOk,
        combinedExitCode
      }
    });
    const post = deltaResult.assurance?.integrity?.targetPostimages ?? {};
    const subjects = Object.entries(post).map(([name, val]) => ({ name, digest: { sha256: String(val).replace(/^sha256:/i, '') } }));
    const stmt = {
      _type: IN_TOTO_STATEMENT_TYPE,
      subject: subjects,
      predicateType: DFC_DELTA_PREDICATE_TYPE,
      predicate: redacted
    };
    if (signKeyPath) {
      receiptObj = signStatementDsse(stmt, readFileSync(resolve(signKeyPath), 'utf8'));
      stages.receipt.signed = true;
    } else {
      receiptObj = stmt;
    }
    const pubPem = publicKeyPath ? readFileSync(resolve(publicKeyPath), 'utf8') : null;
    if (publicKeyPath) {
      const vr = verifyReceiptFile(receiptObj, pubPem);
      stages.receipt.verified = vr.ok && vr.signed === true;
      stages.receipt.integrity = vr.integrity;
      if (!stages.receipt.verified) return receiptFailure('Receipt verification failed for --public-key.');
    }
    writeFileSync(resolve(receiptOut), JSON.stringify(receiptObj, null, 2) + '\n', { flag: 'wx' });
    if (reportOut) {
      const html = renderExecutiveHtmlReport(receiptObj, { publicKeyPem: pubPem, trustedApproverKeyPem: trustedKeyPem });
      writeFileSync(resolve(reportOut), html, { flag: 'wx' });
      stages.report.generated = true;
    }
  }

  return {
    exitCode: combinedExitCode,
    summary: {
      schema: 'dfc-workflow-v1',
      combinedStatus,
      combinedOk,
      stages
    }
  };
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  console.log('Use runCustomerWorkflow() or invoke via dfc-check workflow.');
}
