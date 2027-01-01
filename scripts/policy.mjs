// Per-repo declarative policy loader and validator (`dfc.policy.json`).
// Schema: dfc-policy-v1. Rejects unknown keys and invalid types cleanly so
// callers fail closed with POLICY_REJECTED.
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { isAbsolute, join, resolve } from 'node:path';

export const POLICY_SCHEMA = 'dfc-policy-v1';

const ALLOWED_KEYS = new Set([
  'schema',
  'protected',
  'verify',
  'base',
  'mutate',
  'mutateMax',
  'requireMutationScore',
  'allowDotenv',
  'maxRetries',
  'tapBaseline',
  'junitBaseline'
]);

function isSafeRelativePath(value) {
  if (typeof value !== 'string') return false;
  const trimmed = value.trim();
  if (!trimmed) return false;
  const normalized = trimmed.replace(/\\/g, '/');
  if (isAbsolute(normalized) || /^[a-zA-Z]:/.test(normalized)) return false;
  return !normalized.split('/').some(seg => seg === '..');
}

export function validatePolicy(raw) {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { ok: false, error: 'Policy must be a JSON object.', policy: {} };
  }
  const unknown = Object.keys(raw).filter(key => !ALLOWED_KEYS.has(key));
  if (unknown.length > 0) {
    return { ok: false, error: `Unknown policy key(s): ${unknown.join(', ')}`, policy: {} };
  }
  if (raw.schema !== undefined && raw.schema !== POLICY_SCHEMA) {
    return { ok: false, error: `Unsupported policy schema "${String(raw.schema)}". Expected "${POLICY_SCHEMA}".`, policy: {} };
  }
  const policy = {};
  if (raw.schema !== undefined) policy.schema = POLICY_SCHEMA;

  if (raw.protected !== undefined) {
    if (!Array.isArray(raw.protected) || !raw.protected.every(isSafeRelativePath)) {
      return { ok: false, error: 'Policy "protected" must be an array of safe repo-relative paths.', policy: {} };
    }
    policy.protected = raw.protected.map(p => p.trim());
  }
  if (raw.verify !== undefined) {
    if (typeof raw.verify !== 'string' || !raw.verify.trim()) {
      return { ok: false, error: 'Policy "verify" must be a non-empty string.', policy: {} };
    }
    policy.verify = raw.verify;
  }
  if (raw.base !== undefined) {
    if (typeof raw.base !== 'string' || !raw.base.trim()) {
      return { ok: false, error: 'Policy "base" must be a non-empty string.', policy: {} };
    }
    policy.base = raw.base.trim();
  }
  if (raw.mutate !== undefined) {
    if (typeof raw.mutate !== 'boolean') {
      return { ok: false, error: 'Policy "mutate" must be a boolean.', policy: {} };
    }
    policy.mutate = raw.mutate;
  }
  if (raw.mutateMax !== undefined) {
    if (!Number.isSafeInteger(raw.mutateMax) || raw.mutateMax < 1 || raw.mutateMax > 100) {
      return { ok: false, error: 'Policy "mutateMax" must be an integer between 1 and 100.', policy: {} };
    }
    policy.mutateMax = raw.mutateMax;
  }
  if (raw.requireMutationScore !== undefined) {
    if (raw.requireMutationScore !== null &&
        (typeof raw.requireMutationScore !== 'number' ||
         !Number.isFinite(raw.requireMutationScore) ||
         raw.requireMutationScore < 0 ||
         raw.requireMutationScore > 1)) {
      return { ok: false, error: 'Policy "requireMutationScore" must be null or a number between 0 and 1.', policy: {} };
    }
    policy.requireMutationScore = raw.requireMutationScore;
  }
  if (raw.allowDotenv !== undefined) {
    if (typeof raw.allowDotenv !== 'boolean') {
      return { ok: false, error: 'Policy "allowDotenv" must be a boolean.', policy: {} };
    }
    policy.allowDotenv = raw.allowDotenv;
  }
  if (raw.maxRetries !== undefined) {
    if (!Number.isSafeInteger(raw.maxRetries) || raw.maxRetries < 0 || raw.maxRetries > 4) {
      return { ok: false, error: 'Policy "maxRetries" must be an integer between 0 and 4.', policy: {} };
    }
    policy.maxRetries = raw.maxRetries;
  }
  if (raw.tapBaseline !== undefined) {
    if (!isSafeRelativePath(raw.tapBaseline)) {
      return { ok: false, error: 'Policy "tapBaseline" must be a safe repo-relative path.', policy: {} };
    }
    policy.tapBaseline = raw.tapBaseline.trim();
  }
  if (raw.junitBaseline !== undefined) {
    if (!isSafeRelativePath(raw.junitBaseline)) {
      return { ok: false, error: 'Policy "junitBaseline" must be a safe repo-relative path.', policy: {} };
    }
    policy.junitBaseline = raw.junitBaseline.trim();
  }

  return { ok: true, error: null, policy };
}

function parsePolicyText(text, target) {
  let parsed;
  try {
    parsed = JSON.parse(String(text).replace(/^\uFEFF/, ''));
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    return { found: true, ok: false, path: target, error: `Malformed policy JSON (${target}): ${message}`, policy: {} };
  }
  const validated = validatePolicy(parsed);
  if (!validated.ok) {
    return { found: true, ok: false, path: target, error: `Invalid policy (${target}): ${validated.error}`, policy: {} };
  }
  return { found: true, ok: true, path: target, error: null, policy: validated.policy,
    policySha256: createHash('sha256').update(String(text), 'utf8').digest('hex') };
}

// When `ref` is given (a git ref such as the check base), the policy is read
// from that committed baseline — never from the candidate worktree — so a
// candidate cannot weaken the policy that governs its own verification.
// Falls back to the worktree file only outside a git repository.
export function loadRepoPolicy(repoRoot, { policyPath, ref, _hops = 0, allowBaseRedirect = true } = {}) {
  const explicit = typeof policyPath === 'string' && policyPath.trim();
  if (ref && !explicit) {
    const root = resolve(repoRoot || '.');
    const target = `${String(ref)}:dfc.policy.json`;
    const shown = spawnSync('git', ['show', '--end-of-options', target], {
      cwd: root, encoding: 'utf8', windowsHide: true, timeout: 5000
    });
    if (shown.status === 0 && typeof shown.stdout === 'string') {
      // Committed baseline policy exists: parse it strictly even if empty or
      // whitespace — never fall through to the candidate worktree file.
      const parsed = parsePolicyText(shown.stdout, target);
      // A policy file's own "base" field may redirect policy loading only when
      // the caller did not pin an explicit ref — an explicit --base must stay
      // authoritative and never be silently redirected.
      if (allowBaseRedirect && parsed.ok && parsed.policy.base && parsed.policy.base !== ref && _hops < 2) {
        const baseTarget = `${parsed.policy.base}:dfc.policy.json`;
        const baseCheck = spawnSync('git', ['show', '--end-of-options', baseTarget], {
          cwd: root, encoding: 'utf8', windowsHide: true, timeout: 5000
        });
        if (baseCheck.status === 0 && typeof baseCheck.stdout === 'string') {
          return parsePolicyText(baseCheck.stdout, baseTarget);
        }
      }
      return parsed;
    }
    // Baseline has no policy file at this ref. Fall through to the worktree
    // file so a malformed or invalid dfc.policy.json still fails closed —
    // and so repos that never committed a policy keep their previous
    // worktree-policy behavior.
  }
  const target = explicit ? resolve(policyPath.trim()) : join(resolve(repoRoot || '.'), 'dfc.policy.json');
  if (!existsSync(target)) {
    if (explicit) {
      return { found: false, ok: false, path: target, error: `Policy file not found: ${target}`, policy: {} };
    }
    return { found: false, ok: true, path: target, error: null, policy: {} };
  }
  return parsePolicyText(readFileSync(target, 'utf8'), target);
}
