// Append-only external JSONL audit log for `dfc check` and `dfc run`.
// Writes metadata and cryptographic hashes only — never raw source code, diffs, or env vars.
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { homedir, userInfo } from 'node:os';
import { dirname, isAbsolute, relative, resolve } from 'node:path';

function runGit(repoRoot, args) {
  if (!repoRoot) return null;
  try {
    const res = spawnSync('git', args, {
      cwd: repoRoot,
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5000
    });
    if (res.status !== 0) return null;
    const value = (res.stdout || '').trim();
    return value || null;
  } catch {
    return null;
  }
}

export function resolveAuditLogPath(env = process.env) {
  const override = env?.DFC_AUDIT_LOG;
  if (typeof override === 'string' && override.trim()) return resolve(override.trim());
  return resolve(homedir(), '.dfc', 'audit.jsonl');
}

export function resolveAttribution(repoRoot, env = process.env) {
  let osUser = null;
  try {
    osUser = userInfo().username || null;
  } catch {
    osUser = null;
  }
  const user =
    env?.GITHUB_ACTOR ||
    env?.DFC_USER ||
    runGit(repoRoot, ['config', 'user.email']) ||
    osUser ||
    'unknown';
  const ci = env?.GITHUB_ACTIONS === 'true'
    ? {
        provider: 'github-actions',
        runId: env.GITHUB_RUN_ID ?? null,
        repository: env.GITHUB_REPOSITORY ?? null,
        sha: env.GITHUB_SHA ?? null
      }
    : null;
  return { user, ci };
}

function hashReceipt(receipt) {
  if (receipt === undefined || receipt === null) return null;
  const serialized = typeof receipt === 'string' ? receipt : JSON.stringify(receipt);
  return createHash('sha256').update(serialized, 'utf8').digest('hex');
}

export function appendAuditEntry(entry, { logPath, env = process.env } = {}) {
  const target = logPath ? resolve(logPath) : resolveAuditLogPath(env);
  try {
    // Redact the user's home directory: the audit log records metadata, not
    // personal filesystem layout. Paths under ~ collapse to '~/...'.
    let repo = null;
    if (entry?.repo) {
      const resolvedRepo = resolve(entry.repo);
      const relHome = relative(homedir(), resolvedRepo);
      const insideHome = relHome === '' || (!relHome.startsWith('..') && !isAbsolute(relHome));
      repo = (insideHome ? (relHome === '' ? '~' : '~/' + relHome) : resolvedRepo).replaceAll('\\', '/');
    }
    const { user, ci } = resolveAttribution(entry?.repo ?? null, env);
    const commit = entry?.commit !== undefined ? entry.commit : runGit(entry?.repo ?? null, ['rev-parse', 'HEAD']);
    const mutationScore = typeof entry?.mutationScore === 'number' && Number.isFinite(entry.mutationScore)
      ? entry.mutationScore
      : null;

    const record = {
      schema: 'dfc-audit-v1',
      timestamp: new Date().toISOString(),
      command: entry?.command ?? null,
      user,
      agent: entry?.agent || env?.DFC_AGENT || 'unknown',
      ci,
      repo,
      commit: commit ?? null,
      verifyCmd: entry?.verifyCmd ?? null,
      status: entry?.status ?? null,
      exitCode: typeof entry?.exitCode === 'number' ? entry.exitCode : null,
      receiptId: entry?.receiptId ?? null,
      receiptSha256: entry?.receiptSha256 ?? hashReceipt(entry?.receipt),
      mutationScore
    };

    mkdirSync(dirname(target), { recursive: true });
    appendFileSync(target, JSON.stringify(record) + '\n', { encoding: 'utf8' });
    return { ok: true, path: target, entry: record };
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    process.stderr.write(`DFC audit log warning: failed to write ${target}: ${message}\n`);
    return { ok: false, path: target, error: message };
  }
}

export function computeAuditMetrics({ logPath, env = process.env, days = 30 } = {}) {
  const target = logPath ? resolve(logPath) : resolveAuditLogPath(env);
  const generatedAt = new Date().toISOString();
  const windowDays = Number.isFinite(days) && days > 0 ? Math.floor(days) : 30;
  const cutoff = new Date(Date.now() - windowDays * 86400000).toISOString().slice(0, 10);

  if (!existsSync(target)) {
    return {
      schema: 'dfc-metrics-v1',
      generatedAt,
      totalChecks: 0,
      passCount: 0,
      failCount: 0,
      infraFailCount: 0,
      policyRejectedCount: 0,
      passRate: null,
      avgMutationScore: null,
      byStatus: {},
      byAgent: {},
      malformedLines: 0,
      daily: [],
      recent: []
    };
  }

  let content = '';
  try {
    content = readFileSync(target, 'utf8');
  } catch {
    content = '';
  }

  let totalChecks = 0;
  let passCount = 0;
  let failCount = 0;
  let infraFailCount = 0;
  let policyRejectedCount = 0;
  let mutationSum = 0;
  let mutationCount = 0;
  let malformedLines = 0;
  const byStatus = {};
  const byAgent = {};
  const dailyMap = new Map();
  const parsedEntries = [];

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line) continue;
    let entry;
    try {
      entry = JSON.parse(line);
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        malformedLines++;
        continue;
      }
    } catch {
      malformedLines++;
      continue;
    }
    totalChecks++;
    const status = typeof entry.status === 'string' && entry.status ? entry.status : 'UNKNOWN';
    byStatus[status] = (byStatus[status] || 0) + 1;
    if (status === 'VERIFIED_PASS') passCount++;
    else if (status === 'VERIFIED_FAIL') failCount++;
    else if (status === 'INFRASTRUCTURE_FAILED') infraFailCount++;
    else if (status === 'POLICY_REJECTED') policyRejectedCount++;

    const agent = typeof entry.agent === 'string' && entry.agent ? entry.agent : 'unknown';
    byAgent[agent] = (byAgent[agent] || 0) + 1;

    if (typeof entry.mutationScore === 'number' && Number.isFinite(entry.mutationScore)) {
      mutationSum += entry.mutationScore;
      mutationCount++;
    }

    const date = typeof entry.timestamp === 'string' && /^\d{4}-\d{2}-\d{2}/.test(entry.timestamp)
      ? entry.timestamp.slice(0, 10)
      : null;
    if (date && date >= cutoff) {
      let bucket = dailyMap.get(date);
      if (!bucket) {
        bucket = { date, total: 0, passed: 0, failed: 0 };
        dailyMap.set(date, bucket);
      }
      bucket.total++;
      if (status === 'VERIFIED_PASS') bucket.passed++;
      else bucket.failed++;
    }

    parsedEntries.push(entry);
  }

  const daily = [...dailyMap.values()].sort((a, b) => a.date.localeCompare(b.date));
  const recent = parsedEntries.slice(-20).reverse();

  return {
    schema: 'dfc-metrics-v1',
    generatedAt,
    totalChecks,
    passCount,
    failCount,
    infraFailCount,
    policyRejectedCount,
    passRate: totalChecks > 0 ? Number((passCount / totalChecks).toFixed(4)) : null,
    avgMutationScore: mutationCount > 0 ? Number((mutationSum / mutationCount).toFixed(4)) : null,
    byStatus,
    byAgent,
    malformedLines,
    daily,
    recent
  };
}
