import { createHash, randomUUID } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, rmdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { delimiter, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';

import { fileURLToPath } from 'node:url';
import { stripVTControlCharacters } from 'node:util';
import ts from 'typescript';
import { classifyRepairFailure, REPAIR_CATEGORIES } from '../packages/freeai/scripts/engineering/repair-taxonomy.mjs';
import { runVerifyInContainer, detectPodman } from '../packages/freeai/scripts/engineering/podman-verifier-linux.mjs';
import { detectRootlessPodman, runInIsolatedPodman } from './podman-sandbox.mjs';
import { isJsTsTestFile, isPythonTestFile, parseDiffHunks, runMutationTesting } from '../packages/freeai/scripts/engineering/mutation-engine.mjs';
import { compareJunitBaseline, parseJunitXml } from './junit-parser.mjs';
import { detectPythonInterpreter, isPythonVerifyCommand } from './python-env.mjs';

const FORBIDDEN_SEGMENTS = new Set(['.git', '.local', 'node_modules']);

export function assertSafeRepoPath(repoRoot, relPath) {
  const clean = String(relPath || '').trim().replace(/\\/g, '/');
  if (!clean) throw Error('Edit path cannot be empty.');
  if (isAbsolute(clean) || /^[a-zA-Z]:/.test(clean)) {
    throw Error(`Absolute paths are forbidden: ${clean}`);
  }
  const segments = clean.split('/').filter(Boolean);
  if (segments.some((s) => s === '..' || FORBIDDEN_SEGMENTS.has(s.toLowerCase()) ||
    /[:\u0000-\u001f]/.test(s) || (process.platform === 'win32' && s !== '.' &&
      (/[ .]$/.test(s) || /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(s))))) {
    throw Error(`Forbidden path segment in edit target: ${clean}`);
  }
  const absRoot = resolve(repoRoot);
  const absTarget = resolve(absRoot, clean);
  if (!absTarget.startsWith(absRoot + sep)) {
    throw Error(`Path escapes workspace root: ${clean}`);
  }
  const rootStat = lstatSync(absRoot);
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) throw Error('Repository root must be a regular directory.');
  const realRoot = realpathSync(absRoot);
  let checked = absRoot;
  const parts = relative(absRoot, absTarget).split(sep);
  for (const [i, part] of parts.entries()) {
    checked = resolve(checked, part);
    const stat = lstatSync(checked, { throwIfNoEntry: false });
    if (!stat) break;
    if (stat.isSymbolicLink() || pathKey(realpathSync(checked)) !== pathKey(resolve(realRoot,...parts.slice(0,i+1))) ||
      (i === parts.length - 1 ? !stat.isFile() : !stat.isDirectory())) {
      throw Error('Edit path must lead to a regular file without symbolic links.');
    }
  }
  return { absTarget, normalizedRel: relative(absRoot, absTarget).replace(/\\/g, '/') };
}

const pathKey = (path) => process.platform === 'win32' ? path.toLowerCase() : path;

// Dependency and cache directories are never meaningful change subjects.
// `git ls-files --others --exclude-standard` already honors .gitignore, but
// repos without one would otherwise list every vendored file (node_modules/,
// __pycache__/, .pytest_cache/, .venv/, venv/) as an untracked subject.
// A segment match excludes the whole subtree at any depth; the final path
// segment is a filename, so it is never treated as a directory.
const DEPENDENCY_CACHE_DIRS = new Set(['node_modules', '__pycache__', '.pytest_cache', '.venv', 'venv']);
export function isDependencyOrCachePath(relPath) {
  const segments = String(relPath || '').replace(/\\/g, '/').split('/').filter(Boolean);
  return segments.slice(0, -1).some((seg) => DEPENDENCY_CACHE_DIRS.has(seg.toLowerCase()));
}

function inspectGit(repoRoot,...args) {
  return spawnSync('git',['--no-optional-locks','-c','core.fsmonitor=false','-c','core.quotepath=false',...args],
    {cwd:resolve(repoRoot),env:scrubVerifierEnv(),encoding:'utf8',windowsHide:true,timeout:5000,maxBuffer:16*1024*1024});
}

function inspectGitBytes(repoRoot,...args) {
  return spawnSync('git',['--no-optional-locks','-c','core.fsmonitor=false','-c','core.quotepath=false',...args],
    {cwd:resolve(repoRoot),env:scrubVerifierEnv(),windowsHide:true,timeout:5000,maxBuffer:16*1024*1024});
}

export function getGitRepoStatus(repoRoot) {
  const git = (...args)=>inspectGit(repoRoot,...args);
  const inside = git('rev-parse', '--is-inside-work-tree');
  if (inside.status !== 0 || inside.stdout.trim() !== 'true') return { isGitRepo: false, head: null, dirty: false };
  const head = git('rev-parse', '--verify', 'HEAD');
  const status = git('status', '--porcelain=v1', '--untracked-files=normal');
  if (status.status !== 0) throw Error('Could not inspect Git working tree.');
  return { isGitRepo: true, head: head.status === 0 ? head.stdout.trim() : null, dirty: status.stdout.length > 0 };
}

export function factoryPreflight({repoRoot,verifyCmd,apply=false,allowDotenv,allowDirty}) {
  if (verifyCmd && allowDotenv!==true) {
    const found = ['.env','.env.local','.env.production','.env.development']
      .filter(name=>lstatSync(resolve(repoRoot,name),{throwIfNoEntry:false}));
    if (found.length) return 'Live dotenv files found ('+found.join(', ')+'). Use a disposable copy or explicitly pass --allow-dotenv.';
  }
  if (apply && allowDirty!==true && inspectGit(repoRoot,'rev-parse','--is-inside-work-tree').stdout?.trim()==='true') {
    const status = inspectGit(repoRoot,'status','--porcelain=v1','--untracked-files=no');
    if (status.status!==0) return 'Could not check tracked files for uncommitted changes.';
    if (status.stdout) return 'Tracked files have uncommitted changes. Use git commit/stash first or explicitly pass --allow-dirty.';
  }
  return null;
}

export const fileFingerprint = (bytes) => bytes === null ? null : createHash('sha256').update(bytes).digest('hex');

export function restoreSnapshot(repoRoot, snapshot, expectedHashes = null) {
  if (!Array.isArray(snapshot) || !snapshot.length) throw Error('Snapshot must contain at least one file.');
  const paths = new Set();
  const plan = snapshot.map((entry, index) => {
    if (!entry || typeof entry.existedBefore !== 'boolean' ||
      (entry.existedBefore ? typeof entry.beforeText !== 'string' : entry.beforeText !== null)) {
      throw Error('Invalid snapshot file.');
    }
    const {absTarget,normalizedRel} = assertSafeRepoPath(repoRoot, entry.path);
    const key = pathKey(normalizedRel);
    if (paths.has(key)) throw Error('Duplicate path in snapshot.');
    paths.add(key);
    const current = existsSync(absTarget) ? readFileSync(absTarget) : null;
    if (expectedHashes && fileFingerprint(current) !== expectedHashes[index]) {
      throw Error('File changed since apply. Undo did not write any files: ' + normalizedRel);
    }
    return {absTarget,normalizedRel,current,before:entry.beforeText};
  });

  const touched = [];
  try {
    for (const item of plan) {
      touched.push(item);
      writeFactoryFile(item.absTarget, item.before);
    }
  } catch (error) {
    for (const item of touched.reverse()) writeFactoryFile(item.absTarget, item.current);
    throw error;
  }
  return {ok:true,restoredFiles:plan.map(item=>item.normalizedRel)};
}

export function createSimpleDiff(relPath, beforeText, afterText) {
  const before = beforeText === null ? [] : String(beforeText).replace(/\r\n/g, '\n').split('\n');
  const after = afterText === null ? [] : String(afterText).replace(/\r\n/g, '\n').split('\n');
  const lines = [`--- a/${relPath}`, `+++ b/${relPath}`];

  let start = 0;
  while (start < before.length && start < after.length && before[start] === after[start]) start++;

  let endB = before.length - 1;
  let endA = after.length - 1;
  while (endB >= start && endA >= start && before[endB] === after[endA]) {
    endB--;
    endA--;
  }

  if (start > endB && start > endA) {
    lines.push('(no textual change)');
    return lines.join('\n');
  }

  const ctxStart = Math.max(0, start - 2);
  const ctxEndB = Math.min(before.length - 1, endB + 2);
  const ctxEndA = Math.min(after.length - 1, endA + 2);

  lines.push(`@@ -${ctxStart + 1},${ctxEndB - ctxStart + 1} +${ctxStart + 1},${ctxEndA - ctxStart + 1} @@`);
  for (let i = ctxStart; i < start; i++) lines.push(` ${before[i]}`);
  for (let i = start; i <= endB; i++) lines.push(`-${before[i]}`);
  for (let i = start; i <= endA; i++) lines.push(`+${after[i]}`);
  for (let i = endA + 1; i <= ctxEndA; i++) lines.push(` ${after[i]}`);
  return lines.join('\n');
}

export const verificationAssurance = 'workspace-bounded-scrubbed-env';

const sha256Text = value => createHash('sha256').update(String(value)).digest('hex');
const sha256Prefixed = hash => hash===null||hash===undefined ? null :
  (String(hash).startsWith('sha256:') ? String(hash) : 'sha256:'+hash);
const hashMapPrefixed = hashes => Object.fromEntries(
  Object.entries(hashes??{}).map(([path,hash])=>[path,sha256Prefixed(hash)]));
const hashMapsEqual = (a,b) => {
  const keys = new Set([...Object.keys(a),...Object.keys(b)]);
  for (const key of keys) if (a[key]!==b[key]) return false;
  return true;
};

function captureHashMap(repoRoot, paths) {
  try {
    return Object.fromEntries(captureFactoryFiles(repoRoot,paths)
      .map(entry=>[entry.normalizedRel,sha256Prefixed(entry.hash)]));
  } catch {
    return {};
  }
}

const ASSURANCE_ISOLATION_DISCLAIMER = 'Env vars were scrubbed and protected test paths were whole-file SHA-256 checked. Outbound network egress from build/test processes was NOT blocked. Not an OS or container sandbox. Verification executed via shell=true against an operator-trusted verifyCmd.';
const ASSURANCE_BEHAVIORAL_DISCLAIMER = 'A pass proves the protected file is byte-identical and the verification command exited 0. It does NOT prove the tests are strong, that the assertion is a correct oracle, or that the underlying defect is fixed in a way that survives beyond the current test suite.';
const CONTAINER_SCOPE_DISCLAIMER = 'Verification executed inside an ephemeral writable Podman container with --network=none. Workspace was copied to a temp dir and discarded after run. Container image digest is recorded. Not a formal security audit of the image or runtime.';

function appendObservation(diagnostic, entry) {
  const observations = diagnostic.observations = diagnostic.observations || [];
  const used = new Set(observations.map(o => o.id));
  let n = 1;
  while (used.has('obs-' + n)) n++;
  observations.push({ ...entry, id: 'obs-' + n });
  return 'obs-' + n;
}

export function buildAssurance({
  repoRoot, verifyCmd, exitCode, verifyStatus,
  allowDotenv, allowDirty, targetFiles, readOnlyPaths,
  baseCommit, startedAtMs,
  protectedPreimages, protectedPostimages, targetPreimages, targetPostimages,
  containerInfo = null, observedProtectedPostimages = null,
  pythonInfo = null, junitResult = null,
  tapNames = null, tapSource = null, runnerName = null
} = {}) {
  const command = typeof verifyCmd==='string' && verifyCmd.trim() ? verifyCmd : null;
  const preProtected = hashMapPrefixed(protectedPreimages ??
    (readOnlyPaths?.length ? captureHashMap(repoRoot,readOnlyPaths) : {}));
  const observedProtectedMap = hashMapPrefixed(observedProtectedPostimages ?? {});
  const protectedFilesTamperedDuringRun = observedProtectedPostimages
    ? Object.keys(preProtected).some(key => preProtected[key] !== observedProtectedMap[key])
    : false;
  const postProtected = hashMapPrefixed(protectedPostimages ?? protectedPreimages ?? preProtected);
  const preTargets = hashMapPrefixed(targetPreimages ??
    (targetFiles?.length ? captureHashMap(repoRoot,targetFiles) : {}));
  const postTargets = hashMapPrefixed(targetPostimages ?? targetPreimages ?? preTargets);
  const retainedEnvKeys = retainedVerifierEnvKeys();
  const executed = verifyStatus==='VERIFIED_PASS' || verifyStatus==='VERIFIED_FAIL' ||
    (verifyStatus==='POLICY_REJECTED' && Number.isInteger(exitCode));
  return {
    schema:'dfc-assurance-v1',
    integrity:{
      protectedPreimages:preProtected,
      protectedPostimages:postProtected,
      targetPreimages:preTargets,
      targetPostimages:postTargets,
      unchangedProtectedFiles:hashMapsEqual(preProtected,postProtected),
      observedProtectedPostimages:observedProtectedMap,
      protectedFilesTamperedDuringRun,
      scope:'whole-file-sha256'
    },
    execution:{
      executed,
      command,
      commandSha256:command?'sha256:'+sha256Text(command):null,
      exitCode:Number.isInteger(exitCode)?exitCode:null,
      expectedExitCode:0,
      expectedTestCount:null,
      observedTestCount:junitResult?.valid
        ?{passed:junitResult.passed,failed:junitResult.failed,skipped:junitResult.skipped,source:'junit-xml'}
        :((tapSource==='file' || tapSource==='mocha-json' || tapSource==='tape-tap') && Array.isArray(tapNames) && tapNames.length>0)
          ?{
            passed:tapNames.filter(n=>n.status==='pass').length,
            failed:tapNames.filter(n=>n.status==='fail').length,
            skipped:tapNames.filter(n=>n.status==='skip').length,
            source:tapSource
          }
          :{passed:null,failed:null,skipped:null,source:null},
      runner:runnerName ?? (junitResult?'pytest':command?(detectVerifyRunner(command,repoRoot).runner==='unknown'?null:detectVerifyRunner(command,repoRoot).runner):null),
      runnerVersion:null,
      nodeVersion:process.version,
      platform:process.platform+'-'+process.arch,
      ...(pythonInfo?{
        interpreterPath:pythonInfo.interpreterPath??null,
        interpreterVersion:pythonInfo.interpreterVersion??null,
        pythonOptimize:pythonInfo.pythonOptimize===true,
        interpreterSource:pythonInfo.source??null
      }:{})
    },
    isolation:containerInfo?{
      workspaceBounded:true,
      envScrubbed:true,
      networkIsolated:true,
      containerIsolated:true,
      filesystemIsolated:true,
      commandExecutionShell:true,
      retainedEnvKeys,
      retainedEnvKeysSha256:'sha256:'+sha256Text(retainedEnvKeys.join('\n')),
      allowDotenv:allowDotenv===true,
      container:{
        engine:'podman',
        engineVersion:containerInfo.engineVersion ?? null,
        imageDigest:containerInfo.imageDigest ?? null,
        networkMode:containerInfo.networkMode ?? 'none',
        workspaceMode:containerInfo.workspaceMode ?? 'ephemeral-writable-copy'
      },
      scopeDisclaimer:CONTAINER_SCOPE_DISCLAIMER
    }:{
      workspaceBounded:true,
      envScrubbed:true,
      networkIsolated:false,
      containerIsolated:false,
      filesystemIsolated:false,
      commandExecutionShell:true,
      retainedEnvKeys,
      retainedEnvKeysSha256:'sha256:'+sha256Text(retainedEnvKeys.join('\n')),
      allowDotenv:allowDotenv===true,
      scopeDisclaimer:ASSURANCE_ISOLATION_DISCLAIMER
    },
    behavioralConfidence:{
      oracleKind:'static-protected-file-hash',
      oracleIndependence:'builder-written',
      residualUncertainty:verifyStatus==='VERIFIED_PASS'?'high':'unknown',
      counterexampleAudit:null,
      mutationScore:null,
      scopeDisclaimer:ASSURANCE_BEHAVIORAL_DISCLAIMER
    }
  };
}

export function buildReplay({
  repoRoot, baseCommit, verifyCmd, targetFiles, readOnlyPaths,
  allowDirty, allowDotenv, fileHashes, protectedHashes
} = {}) {
  const command = typeof verifyCmd==='string' && verifyCmd.trim() ? verifyCmd : null;
  const lockfile = ['package-lock.json','pnpm-lock.yaml','yarn.lock']
    .map(name=>join(repoRoot,name))
    .find(path=>{try{return lstatSync(path).isFile()}catch{return false}});
  const retainedEnvKeys = retainedVerifierEnvKeys();
  return {
    baseCommit:baseCommit??null,
    dirtyTreeAllowed:allowDirty===true,
    command,
    commandSha256:command?'sha256:'+sha256Text(command):null,
    expectedExitCode:0,
    nodeVersion:process.version,
    platform:process.platform+'-'+process.arch,
    allowDotenv:allowDotenv===true,
    retainedEnvKeys,
    retainedEnvKeysSha256:'sha256:'+sha256Text(retainedEnvKeys.join('\n')),
    lockfileSha256:lockfile?'sha256:'+fileFingerprint(readFileSync(lockfile)):null,
    targetPreimages:hashMapPrefixed(fileHashes),
    protectedPreimages:hashMapPrefixed(protectedHashes)
  };
}

class FactoryPolicyError extends Error {
  status = 'POLICY_REJECTED';
  code = 'POLICY_REJECTED';
}

class FactoryEditError extends Error {
  constructor(message, code = 'INVALID_EDIT_FORMAT') {
    super(message);
    this.status = 'PATCH_ERROR';
    this.code = code;
  }
}

function applyStrictUnifiedDiff(originalText, diffText, normalizedRel) {
  if (typeof diffText !== 'string' || !diffText.trim()) {
    throw new FactoryEditError(`Malformed unified diff for ${normalizedRel}: empty diff.`, 'INVALID_EDIT_FORMAT');
  }
  const rawLines = diffText.replace(/\r\n/g, '\n').split('\n');
  const hunks = [];
  let i = 0;
  while (i < rawLines.length) {
    const line = rawLines[i];
    if (line.startsWith('--- ') || line.startsWith('+++ ') || line.startsWith('diff --git ') || line.startsWith('index ') || line === '') {
      i++; continue;
    }
    const hm = /^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/.exec(line);
    if (!hm) throw new FactoryEditError(`Malformed unified diff for ${normalizedRel}: invalid hunk header "${line.slice(0, 80)}".`, 'INVALID_EDIT_FORMAT');
    const oldStart = Number(hm[1]);
    const oldCount = hm[2] === undefined ? 1 : Number(hm[2]);
    const newCount = hm[4] === undefined ? 1 : Number(hm[4]);
    i++;
    const body = [];
    while (i < rawLines.length && !rawLines[i].startsWith('@@ ')) {
      const l = rawLines[i];
      if (l.startsWith('\\ No newline at end of file')) { i++; continue; }
      if (l.startsWith(' ') || l.startsWith('+') || l.startsWith('-')) {
        body.push(l); i++; continue;
      }
      if (l === '' && i === rawLines.length - 1) { i++; continue; }
      throw new FactoryEditError(`Malformed unified diff for ${normalizedRel}: invalid hunk line prefix "${l.slice(0, 40)}".`, 'INVALID_EDIT_FORMAT');
    }
    const seenOld = body.filter(l => l[0] === ' ' || l[0] === '-').length;
    const seenNew = body.filter(l => l[0] === ' ' || l[0] === '+').length;
    if (seenOld !== oldCount || seenNew !== newCount) {
      throw new FactoryEditError(`Malformed unified diff for ${normalizedRel}: hunk counts mismatch (expected -${oldCount}/+${newCount}, got -${seenOld}/+${seenNew}).`, 'INVALID_EDIT_FORMAT');
    }
    hunks.push({ oldStart, oldCount, body });
  }
  if (!hunks.length) {
    throw new FactoryEditError(`Malformed unified diff for ${normalizedRel}: no hunks found.`, 'INVALID_EDIT_FORMAT');
  }
  const hadTrailingNewline = originalText.endsWith('\n');
  const normOrig = originalText.replace(/\r\n/g, '\n');
  const srcLines = normOrig === '' ? [] : normOrig.split('\n');
  if (hadTrailingNewline) srcLines.pop();
  const out = [];
  let cursor = 0;
  for (const h of hunks) {
    const startIdx = h.oldCount === 0 ? Math.min(srcLines.length, h.oldStart) : h.oldStart - 1;
    if (startIdx < cursor || startIdx > srcLines.length) {
      throw new FactoryEditError(`Hunk context mismatch in ${normalizedRel}: hunk start line ${h.oldStart} out of bounds.`, 'PATCH_CONFLICT');
    }
    for (; cursor < startIdx; cursor++) out.push(srcLines[cursor]);
    for (const l of h.body) {
      const tag = l[0];
      const text = l.slice(1);
      if (tag === ' ') {
        if (cursor >= srcLines.length || srcLines[cursor] !== text) {
          throw new FactoryEditError(`Hunk context mismatch in ${normalizedRel} at line ${cursor + 1}.`, 'PATCH_CONFLICT');
        }
        out.push(text); cursor++;
      } else if (tag === '-') {
        if (cursor >= srcLines.length || srcLines[cursor] !== text) {
          throw new FactoryEditError(`Hunk context mismatch in ${normalizedRel} deleting line ${cursor + 1}.`, 'PATCH_CONFLICT');
        }
        cursor++;
      } else if (tag === '+') {
        out.push(text);
      }
    }
  }
  for (; cursor < srcLines.length; cursor++) out.push(srcLines[cursor]);
  return useOriginalEndings(out.join('\n') + (hadTrailingNewline || out.length ? '\n' : ''), originalText);
}

function writeFactoryFile(path, bytes) {
  if (bytes === null) {
    rmSync(path,{force:true});
    return;
  }
  mkdirSync(dirname(path),{recursive:true});
  const tmp = resolve(dirname(path),'.dfc-write-'+randomUUID());
  const mode = lstatSync(path,{throwIfNoEntry:false})?.mode;
  try {
    writeFileSync(tmp,bytes,{flag:'wx',mode});
    renameSync(tmp,path);
  } finally {
    rmSync(tmp,{force:true});
  }
}

function useOriginalEndings(text, original) {
  return original?.includes('\r\n') ? text.replace(/\r?\n/g,'\r\n') : original?.includes('\n') ? text.replace(/\r\n/g,'\n') : text;
}

function rawOffset(text, normalizedOffset) {
  let offset = normalizedOffset;
  for (const match of text.matchAll(/\r\n/g)) {
    if (match.index >= offset) break;
    offset++;
  }
  return offset;
}

export function planEdits(repoRoot, edits, { readOnlyPaths = [], targetFiles, allowedPaths } = {}) {
  if (!Array.isArray(edits) || edits.length === 0) {
    throw new FactoryEditError('Edits array must contain at least one edit.', 'INVALID_EDIT_FORMAT');
  }

  // Virtual file map supports multiple sequential edits to the same file atomically.
  const keyFor = (p) => pathKey(assertSafeRepoPath(repoRoot, p).normalizedRel);
  const blockedSet = new Set(readOnlyPaths.map(keyFor));
  const allowed = new Set((targetFiles ?? allowedPaths ?? []).map(keyFor));
  const virtualBefore = new Map();
  const virtualCurrent = new Map();
  const absMap = new Map();

  const aliases = new Map();
  for (const edit of edits) {
    const action = String(edit?.action || 'replace').toLowerCase();
    let absTarget, normalizedRel;
    try {
      ({absTarget,normalizedRel} = assertSafeRepoPath(repoRoot,edit?.path));
    } catch (error) {
      throw new FactoryPolicyError(error.message);
    }
    if (blockedSet.has(pathKey(normalizedRel))) throw new FactoryPolicyError('Anti-cheat guard blocked edit to read-only file: '+normalizedRel);
    if (!allowed.has(pathKey(normalizedRel))) throw new FactoryPolicyError('Edit outside approved target: '+normalizedRel);
    const key = pathKey(normalizedRel);
    if (aliases.has(key) && aliases.get(key) !== normalizedRel) throw Error('Ambiguous casing in edit paths.');
    aliases.set(key, normalizedRel);
    absMap.set(normalizedRel, absTarget);

    if (!virtualBefore.has(normalizedRel)) {
      const exists = existsSync(absTarget);
      const bytes = exists ? readFileSync(absTarget) : null;
      const raw = bytes?.toString('utf8') ?? null;
      if (bytes && !Buffer.from(raw).equals(bytes)) throw Error('Patch target must be UTF-8 text: ' + normalizedRel);
      virtualBefore.set(normalizedRel, raw);
      virtualCurrent.set(normalizedRel, raw);
    }

    const current = virtualCurrent.get(normalizedRel);

    if (action === 'replace') {
      if (current === null) throw new FactoryEditError(`Cannot replace in missing file: ${normalizedRel}`, 'PATCH_CONFLICT');
      const search = String(edit.search ?? '');
      const replace = String(edit.replace ?? '');
      if (!search) throw new FactoryEditError(`Empty search block for ${normalizedRel}`, 'INVALID_EDIT_FORMAT');

      const normCurrent = current.replace(/\r\n/g, '\n');
      const normSearch = search.replace(/\r\n/g, '\n');
      const normReplace = replace.replace(/\r\n/g, '\n');

      const first = normCurrent.indexOf(normSearch);
      if (first === -1) {
        throw new FactoryEditError(`Search block not found in ${normalizedRel}: ${normSearch.slice(0, 80)}`, 'PATCH_CONFLICT');
      }
      if (normCurrent.indexOf(normSearch, first + 1) !== -1) {
        throw new FactoryEditError(`Ambiguous search block (matched multiple times) in ${normalizedRel}. Provide more surrounding context.`, 'PATCH_CONFLICT');
      }
      const start = rawOffset(current,first);
      const end = rawOffset(current,first+normSearch.length);
      const nextText = current.slice(0,start)+useOriginalEndings(normReplace,virtualBefore.get(normalizedRel)??current)+current.slice(end);
      virtualCurrent.set(normalizedRel, nextText);
    } else if (action === 'diff') {
      if (current === null) throw new FactoryEditError(`Cannot apply diff to missing file: ${normalizedRel}`, 'PATCH_CONFLICT');
      const diffText = String(edit.diff ?? edit.patch ?? '');
      virtualCurrent.set(normalizedRel, applyStrictUnifiedDiff(current, diffText, normalizedRel));
    } else if (action === 'create') {
      if ((current !== null || virtualBefore.get(normalizedRel) !== null) && edit.overwrite !== true) {
        throw new FactoryEditError(`File already exists (set overwrite: true or use action: "replace"): ${normalizedRel}`, 'PATCH_CONFLICT');
      }
      virtualCurrent.set(normalizedRel, useOriginalEndings(String(edit.content ?? ''),virtualBefore.get(normalizedRel)??current));
    } else if (action === 'delete') {
      if (current === null) throw new FactoryEditError(`Cannot delete missing file: ${normalizedRel}`, 'PATCH_CONFLICT');
      virtualCurrent.set(normalizedRel, null);
    } else {
      throw new FactoryEditError(`Unsupported edit action "${action}" for ${normalizedRel}`, 'INVALID_EDIT_FORMAT');
    }
  }

  const plan = [];
  for (const [rel, afterText] of virtualCurrent.entries()) {
    const beforeText = virtualBefore.get(rel);
    plan.push({
      path: rel,
      absTarget: absMap.get(rel),
      existedBefore: beforeText !== null,
      beforeText,
      afterText,
      diff: createSimpleDiff(rel, beforeText, afterText)
    });
  }
  return plan;
}

export function trimCommandOutput(stdout = '', stderr = '', maxChars = 2500) {
  const combined = [stdout,stderr].map(value=>stripVTControlCharacters(String(value??''))).filter(Boolean).join('\n').trim();
  const originalChars = combined.length;
  // Short outputs (<= maxChars) are returned unchanged with savedPct=0.
  // A savedPct of 0 means "nothing needed trimming", NOT "trim failed".
  // The metric is only meaningful for outputs that exceeded maxChars.
  if (originalChars <= maxChars) {
    return { text: combined, originalChars, trimmedChars: originalChars, savedPct: 0 };
  }

  const lines = combined.split(/\r?\n/);
  const hitIndices = new Set();
  const errorRe = /\b(fail|failed|error|assert|assertionerror|exception|not ok|expected|received|syntaxerror|typeerror|referenceerror)\b|✖|✗|^\s+at\s+/i;

  for (let i = 0; i < lines.length; i++) {
    if (errorRe.test(lines[i])) {
      for (let j = Math.max(0, i - 2); j <= Math.min(lines.length - 1, i + 3); j++) {
        hitIndices.add(j);
      }
    }
  }

  // Always keep final summary tail (last 8 lines)
  for (let i = Math.max(0, lines.length - 8); i < lines.length; i++) hitIndices.add(i);

  const ordered = [...hitIndices].sort((a, b) => a - b);
  const kept = [];
  let prev = -1;
  for (const idx of ordered) {
    if (prev !== -1 && idx > prev + 1) {
      kept.push(`... [trimmed ${idx - prev - 1} passing/noise lines] ...`);
    }
    kept.push(lines[idx]);
    prev = idx;
  }

  let out = kept.join('\n');
  if (out.length > maxChars) {
    const marker = '... [truncated middle] ...';
    const failures = lines.filter(line=>errorRe.test(line));
    const budget = Math.max(0,maxChars-marker.length-1);
    const selected = failures.slice(0,Math.max(1,Math.floor(budget/64)));
    if (selected.length) {
      const width = Math.max(0,Math.floor(budget/selected.length)-1);
      out = [marker,...selected.map(line=>line.slice(0,width))].join('\n').slice(0,maxChars);
    } else {
      out = [marker,combined.slice(-Math.max(1,budget))].join('\n').slice(0,maxChars);
    }
  }

  const savedPct = Math.round(((originalChars - out.length) / originalChars) * 100);
  return { text: out, originalChars, trimmedChars: out.length, savedPct };
}

export function buildDiagnosticPacket({command='',output='',exitCode=null,timedOut=false,candidateId=null,
  baselineFingerprint=null,restoredFingerprint=null,protectedFiles=[],remainingAttempts=0,
  tapNames=null,tapSource='stdout'}={}) {
  const runner = /\bvitest\b/i.test(command)?'vitest':/\bjest\b/i.test(command)?'jest':
    /\btsc\b/i.test(command)?'tsc':/\bnode(?:\.exe)?\b.*(?:^|\s)--test\b/i.test(command)?'node-test':'unknown';
  const text = stripVTControlCharacters(output).trim();
  const lines = text.split(/\r?\n/);
  const anchor = /^\s*(?:FAIL\b|not ok\b|●|[×✖]|.*\berror TS\d+:)|\b(?:AssertionError|TypeError|SyntaxError|Expected:|Received:)/i;
  const ranges = [];
  for (let index=0;index<lines.length;index++) {
    if (!anchor.test(lines[index])) continue;
    const start=Math.max(0,index-1),end=Math.min(lines.length,index+9);
    const last=ranges.at(-1);
    if(last && start<=last.end && end-last.start<=24) last.end=end;
    else ranges.push({start,end});
  }
  const failureBlocks = ranges.slice(0,4).map(({start,end})=>
    lines.slice(start,end).map(line=>line.slice(0,260)).join('\n').slice(0,1000));
  if (!failureBlocks.length && text) failureBlocks.push(lines.slice(-8).join('\n').slice(0,1000));
  const count = name=>{
    const tap = text.match(new RegExp('^#\\s*'+name+'\\s+(\\d+)','mi'));
    const natural = text.match(new RegExp('(?:^|\\s)(\\d+)\\s+'+(name==='pass'?'passed':'failed')+'\\b','mi'));
    const nodeTest = text.match(new RegExp('(?:^|\\s)\\u2139\\s*'+name+'\\s+(\\d+)','mi'));
    const hit = tap||natural||nodeTest;
    return hit ? Number(hit[1]):null;
  };
  const diagCode = timedOut||!text?'INFRASTRUCTURE':runner==='tsc'&&/\berror TS\d+:/.test(text)?'SYNTAX':null;
  const {category} = classifyRepairFailure({code:diagCode,reason:failureBlocks.join('\n')});
  const passed = count('pass'), failed = count('fail');
  const action = REPAIR_CATEGORIES[category];
  const confidence = diagCode ? 'deterministic' : 'heuristic';
  const rationale = diagCode==='INFRASTRUCTURE'
    ? 'Timeout or empty output → INFRASTRUCTURE by hard rule.'
    : diagCode==='SYNTAX'
      ? 'tsc error TS pattern → SYNTAX by hard rule.'
      : 'Pattern-match classifier on failure text.';
  const actionDetail = {
    LIMITED_REPAIR:'Retry with diagnostic feedback as context.',
    ABSTAIN:'Do not retry. Requires human review.',
    FIX_ENVIRONMENT:'Fix the verification environment before retrying.',
    DETERMINISTIC_FIX:'Apply the deterministic fix without model call.',
    STOP_BUDGET:'Budget exhausted. Stop retrying.',
    INSPECT_DO_NOT_RETRY:'Outcome uncertain. Inspect before any retry.'
  }[action] ?? 'No recommended action; inspect manually.';
  const fileParsed = Array.isArray(tapNames) && tapNames.length>0;
  const effectivePassed = fileParsed ? tapNames.filter(n=>n.status==='pass').length : passed;
  const effectiveFailed = fileParsed ? tapNames.filter(n=>n.status==='fail').length : failed;
  const effectiveSource = fileParsed ? tapSource : 'stdout';
  return {schema:'dfc-diagnostic-v2',candidateId,baselineFingerprint,restoredFingerprint,runner,
    category,action,exitCode,timedOut,counts:{passed:effectivePassed,failed:effectiveFailed},
    ...(fileParsed?{tapNames,tapSource:effectiveSource}:{}),
    failureBlocks,protectedFiles,remainingAttempts,
    observations:[
      {id:'obs-1',kind:'exit_code',code:exitCode},
      {id:'obs-2',kind:'timeout_flag',timedOut},
      {id:'obs-3',kind:'test_count',passed:effectivePassed,failed:effectiveFailed,
        source:fileParsed?'file':passed!==null&&failed!==null?'parsed':'unparsed'},
      {id:'obs-4',kind:'assertion_diff',blocks:failureBlocks.length,sample:failureBlocks[0]?failureBlocks[0].slice(0,200):null},
      {id:'obs-5',kind:'protected_files',count:protectedFiles.length,files:protectedFiles},
      ...(fileParsed?[{id:'obs-6',kind:'tap_names',count:tapNames.length,
        sample:tapNames.slice(0,3).map(n=>({name:n.name,status:n.status}))}]:[])
    ],
    inferredDiagnosis:{category,confidence,rationale},
    recommendedAction:{code:action,detail:actionDetail},
    residualUncertainty:{
      categoryConfidence:confidence,
      misclassificationRisk:confidence==='deterministic'
        ? 'Hard rule fired; risk of misclassification is low.'
        : 'Pattern-match classifier may misclassify edge cases.'
    }};
}

function resolveMochaFromPackageJson(verifyCmd, repoRoot) {
  if (!repoRoot || typeof verifyCmd !== 'string') return null;
  let pkg;
  try {
    const pkgPath = join(resolve(repoRoot), 'package.json');
    if (!existsSync(pkgPath)) return null;
    pkg = JSON.parse(readFileSync(pkgPath, 'utf8'));
  } catch { return null; }
  const scripts = pkg?.scripts;
  if (!scripts || typeof scripts !== 'object') return null;
  const seen = new Set();
  let cur = verifyCmd.trim();
  let pretest = null;
  for (let depth = 0; depth < 5; depth++) {
    const segs = cur.split('&&').map(s => s.trim()).filter(Boolean);
    const last = segs[segs.length - 1] || '';
    if (/\bmocha\b/i.test(last)) {
      const prefix = segs.slice(0, -1).join(' && ');
      return { matched: true, lastSegment: last, nestedNpm: depth > 0, resolvedCmd: cur, prefix, pretest };
    }
    const npmTestMatch = last.match(/^npm\s+test(?:\s+--\s+(.*))?$/i);
    const npmRunMatch = last.match(/^npm\s+run(?:-script)?\s+([^\s]+)(?:\s+--\s+(.*))?$/i);
    const scriptName = npmTestMatch ? 'test' : npmRunMatch ? npmRunMatch[1] : null;
    if (!scriptName || seen.has(scriptName) || typeof scripts[scriptName] !== 'string') return null;
    seen.add(scriptName);
    if (depth === 0 && typeof scripts[`pre${scriptName}`] === 'string' && scripts[`pre${scriptName}`].trim()) {
      pretest = scripts[`pre${scriptName}`].trim();
    }
    const extraArgs = (npmTestMatch?.[1] || npmRunMatch?.[1] && npmRunMatch[2] || '').trim();
    cur = scripts[scriptName].trim() + (extraArgs ? ` ${extraArgs}` : '');
  }
  return null;
}

export function detectVerifyRunner(verifyCmd, repoRoot = null) {
  if (typeof verifyCmd !== 'string' || !verifyCmd.trim()) {
    return { runner: 'unknown', lastSegment: null };
  }
  const segments = verifyCmd.split('&&').map(s => s.trim()).filter(Boolean);
  const last = segments[segments.length - 1] || '';
  if (/\bvitest\b/i.test(last)) return { runner: 'vitest', lastSegment: last };
  if (/\bjest\b/i.test(last)) return { runner: 'jest', lastSegment: last };
  if (isPythonVerifyCommand(verifyCmd)) return { runner: 'pytest', lastSegment: last };
  if (/^node(\.exe)?\s+--test\b/i.test(last) || /\bnode(\.exe)?\b[^&]*--test\b/i.test(last)) {
    return { runner: 'node-test', lastSegment: last };
  }
  if (/\bmocha\b/i.test(last)) return { runner: 'mocha', lastSegment: last, nestedNpm: false };
  if (/\btape\b/i.test(last)) return { runner: 'tape', lastSegment: last };
  const nestedMocha = resolveMochaFromPackageJson(last, repoRoot);
  if (nestedMocha?.matched) {
    return {
      runner: 'mocha',
      lastSegment: last,
      nestedNpm: true,
      resolvedCmd: nestedMocha.resolvedCmd,
      resolvedLastSegment: nestedMocha.lastSegment,
      resolvedPrefix: nestedMocha.prefix,
      pretest: nestedMocha.pretest
    };
  }
  if (/\btsc\b/i.test(last)) return { runner: 'tsc', lastSegment: last };
  return { runner: 'unknown', lastSegment: last };
}

export function buildReporterWrappedCommand(verifyCmd, tempDir, repoRoot = null) {
  const detection = detectVerifyRunner(verifyCmd, repoRoot);
  const stamp = Date.now() + '-' + Math.random().toString(36).slice(2, 8);
  const reportPath = join(tempDir, 'dfc-report-' + stamp);
  const segments = verifyCmd.split('&&').map(s => s.trim()).filter(Boolean);
  const lastIdx = segments.length - 1;
  if (detection.runner === 'node-test') {
    const tapFile = reportPath + '.tap';
    // Node only honors reporter flags placed BEFORE test file arguments.
    if (/--test-reporter\b/.test(detection.lastSegment)) {
      return { wrappedCmd: verifyCmd, tapFile: null, runner: 'node-test', reporterKind: 'none' };
    }
    segments[lastIdx] = detection.lastSegment.replace(/(--test\b)/, '$1 --test-reporter=tap --test-reporter-destination="' + tapFile + '"');
    return { wrappedCmd: segments.join(' && '), tapFile, runner: 'node-test', reporterKind: 'tap' };
  }
  if (detection.runner === 'vitest') {
    const jsonFile = reportPath + '.json';
    segments[lastIdx] = `${detection.lastSegment} --reporter=json --outputFile="${jsonFile}"`;
    return { wrappedCmd: segments.join(' && '), tapFile: jsonFile, runner: 'vitest', reporterKind: 'json' };
  }
  if (detection.runner === 'jest') {
    const jsonFile = reportPath + '.json';
    segments[lastIdx] = `${detection.lastSegment} --json --outputFile="${jsonFile}"`;
    return { wrappedCmd: segments.join(' && '), tapFile: jsonFile, runner: 'jest', reporterKind: 'json' };
  }
  if (detection.runner === 'mocha') {
    const jsonFile = reportPath + '.mocha.json';
    const reporterFlags = `--reporter json --reporter-option output="${jsonFile}"`;
    const stripReporter = (cmd) => cmd
      .replace(/(?:^|\s)--reporter(?:=|\s+)(?:"[^"]*"|'[^']*'|\S+)/g, ' ')
      .replace(/(?:^|\s)-R\s+(?:"[^"]*"|'[^']*'|\S+)/g, ' ')
      .replace(/\s+/g, ' ')
      .trim();
    if (detection.nestedNpm && detection.resolvedLastSegment) {
      // Replace any existing --reporter/-R flag in the resolved script so Mocha 6
      // (which rejects duplicate --reporter flags) and Mocha >=7 both execute cleanly.
      const hasExistingReporter = /(?:^|\s)(?:--reporter(?:=|\s)|-R\s)/.test(detection.resolvedLastSegment);
      if (hasExistingReporter) {
        let baseMocha = stripReporter(detection.resolvedLastSegment);
        if (/^mocha\b/i.test(baseMocha)) baseMocha = `npx --no-install ${baseMocha}`;
        const chain = [];
        if (detection.pretest) chain.push(detection.pretest);
        if (detection.resolvedPrefix) chain.push(detection.resolvedPrefix);
        chain.push(`${baseMocha} ${reporterFlags}`);
        segments[lastIdx] = chain.join(' && ');
      } else {
        segments[lastIdx] = /\s--\s/.test(detection.lastSegment)
          ? `${detection.lastSegment} ${reporterFlags}`
          : `${detection.lastSegment} -- ${reporterFlags}`;
      }
    } else {
      const cleaned = stripReporter(detection.lastSegment);
      segments[lastIdx] = `${cleaned} ${reporterFlags}`;
    }
    return { wrappedCmd: segments.join(' && '), tapFile: jsonFile, runner: 'mocha', reporterKind: 'mocha-json' };
  }
  if (detection.runner === 'tape') {
    return { wrappedCmd: verifyCmd, tapFile: null, runner: 'tape', reporterKind: 'tape-stdout' };
  }
  if (detection.runner === 'pytest') {
    if (/--junitxml(?:=|\s)/i.test(detection.lastSegment)) {
      return { wrappedCmd: verifyCmd, tapFile: null, runner: 'pytest', reporterKind: 'none' };
    }
    const xmlFile = reportPath + '.xml';
    segments[lastIdx] = `${detection.lastSegment} --junitxml="${xmlFile}"`;
    return { wrappedCmd: segments.join(' && '), tapFile: xmlFile, runner: 'pytest', reporterKind: 'junit' };
  }
  return { wrappedCmd: verifyCmd, tapFile: null, runner: detection.runner, reporterKind: 'none' };
}

export function parseTapeTapString(raw) {
  try {
    if (typeof raw !== 'string' || !raw.trim()) {
      return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'empty-output' };
    }
    const lines = stripVTControlCharacters(raw).replace(/\r\n/g, '\n').split('\n');
    const hasHeader = lines.some(l => /^TAP version 1[234]\s*$/.test(l.trim()));
    if (!hasHeader) return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'missing-tap-header' };
    const names = [];
    let planTotal = null;
    let summaryTests = null;
    let summaryPass = null;
    let summaryFail = null;
    let summarySkip = null;
    for (const line of lines) {
      const m = line.match(/^(ok|not ok)\s+(\d+)\s+(?:-\s+)?(.+)$/);
      if (m) {
        let name = m[3].trim();
        let status = m[1] === 'ok' ? 'pass' : 'fail';
        const directive = name.match(/\s+#\s*(?:SKIP|TODO)\b.*$/i);
        if (directive) {
          status = 'skip';
          name = name.slice(0, directive.index).trim();
        }
        names.push({ status, order: Number(m[2]), name });
        continue;
      }
      const pm = line.match(/^1\.\.(\d+)\s*$/);
      if (pm) { planTotal = Number(pm[1]); continue; }
      const tm = line.match(/^#\s*tests\s+(\d+)\s*$/);
      if (tm) { summaryTests = Number(tm[1]); continue; }
      const pam = line.match(/^#\s*pass\s+(\d+)\s*$/);
      if (pam) { summaryPass = Number(pam[1]); continue; }
      const fm = line.match(/^#\s*fail\s+(\d+)\s*$/);
      if (fm) { summaryFail = Number(fm[1]); continue; }
      const sm = line.match(/^#\s*skip\s+(\d+)\s*$/);
      if (sm) { summarySkip = Number(sm[1]); continue; }
    }
    if (planTotal === null || summaryTests === null || summaryPass === null) {
      return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'missing-plan-or-summary' };
    }
    const failCount = summaryFail ?? 0;
    const skipCount = summarySkip ?? 0;
    if (planTotal < 1 || summaryTests < 1 || planTotal !== summaryTests || names.length !== planTotal) {
      return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'plan-count-mismatch' };
    }
    const obsPass = names.filter(n => n.status === 'pass').length;
    const obsFail = names.filter(n => n.status === 'fail').length;
    const obsSkip = names.filter(n => n.status === 'skip').length;
    if (obsPass + obsFail + obsSkip !== summaryTests || (summaryPass !== obsPass && summaryPass !== obsPass + obsSkip)) {
      return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'summary-mismatch' };
    }
    if (failCount !== obsFail) {
      return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'fail-summary-mismatch' };
    }
    return {
      parsed: true,
      names,
      stats: { tests: summaryTests, pass: obsPass, fail: obsFail, skip: skipCount || obsSkip },
      tapSource: 'tape-tap',
      reason: null
    };
  } catch {
    return { parsed: false, names: [], stats: null, tapSource: 'none', reason: 'parse-error' };
  }
}

export function parseTapFile(filePath) {
  try {
    const content = readFileSync(filePath, 'utf8');
    const lines = content.split(/\r?\n/);
    const names = [];
    for (const line of lines) {
      const m = line.match(/^(ok|not ok)\s+(\d+)\s+-\s+(.+)$/);
      if (m) {
        let name = m[3].trim();
        let status = m[1] === 'ok' ? 'pass' : 'fail';
        // TAP directives: `ok N - name # SKIP` / `# TODO` are not executed
        // assertions — count them as skipped, never as passed or failed.
        const directive = name.match(/\s+#\s*(?:SKIP|TODO)\b.*$/i);
        if (directive) {
          status = 'skip';
          name = name.slice(0, directive.index).trim();
        }
        names.push({ status, order: Number(m[2]), name });
      }
    }
    return { parsed: true, names, tapSource: 'file' };
  } catch {
    return { parsed: false, names: [], tapSource: 'none' };
  }
}

export function parseTapBaselineNames(filePath) {
  try {
    const content = readFileSync(filePath, 'utf8');
    const names = [];
    for (const line of content.split(/\r?\n/)) {
      const m = line.match(/^ok\s+\d+\s+-\s+(.+)$/);
      if (m) names.push(m[1].trim());
    }
    return { ok: true, names, error: null };
  } catch (e) {
    return { ok: false, names: [], error: e.message };
  }
}

export function parseMochaJsonString(raw) {
  try {
    if (typeof raw !== 'string' || !raw.trim()) {
      return { parsed: false, names: [], stats: null, tapSource: 'none' };
    }
    const data = JSON.parse(raw);
    if (!data || typeof data !== 'object' || Array.isArray(data)) {
      return { parsed: false, names: [], stats: null, tapSource: 'none' };
    }
    const stats = data.stats;
    if (!stats || typeof stats !== 'object' ||
        !Number.isInteger(stats.tests) || stats.tests < 0 ||
        !Number.isInteger(stats.passes) || stats.passes < 0 ||
        !Number.isInteger(stats.pending) || stats.pending < 0 ||
        !Number.isInteger(stats.failures) || stats.failures < 0) {
      return { parsed: false, names: [], stats: null, tapSource: 'none' };
    }
    if (!Array.isArray(data.passes) || !Array.isArray(data.failures) || !Array.isArray(data.pending)) {
      return { parsed: false, names: [], stats: null, tapSource: 'none' };
    }
    const names = [];
    const labelOf = (t) => (t && typeof t === 'object' ? (t.fullTitle || t.title || 'unnamed') : 'unnamed');
    for (const t of data.passes) names.push({ status: 'pass', order: names.length + 1, name: String(labelOf(t)) });
    for (const t of data.failures) names.push({ status: 'fail', order: names.length + 1, name: String(labelOf(t)) });
    for (const t of data.pending) names.push({ status: 'skip', order: names.length + 1, name: String(labelOf(t)) });
    return { parsed: true, names, stats: { tests: stats.tests, passes: stats.passes, pending: stats.pending, failures: stats.failures }, tapSource: 'mocha-json' };
  } catch {
    return { parsed: false, names: [], stats: null, tapSource: 'none' };
  }
}

export function parseMochaJsonFile(filePath) {
  try {
    return parseMochaJsonString(readFileSync(filePath, 'utf8'));
  } catch {
    return { parsed: false, names: [], stats: null, tapSource: 'none' };
  }
}

export function parseJsonReporterFile(filePath) {
  try {
    const data = JSON.parse(readFileSync(filePath, 'utf8'));
    const names = [];
    const statusOf = value => value === 'passed' || value === 'pass' || value === 'ok' ? 'pass'
      : value === 'failed' || value === 'fail' ? 'fail' : 'skip';
    const visit = node => {
      if (Array.isArray(node)) { for (const item of node) visit(item); return; }
      if (!node || typeof node !== 'object') return;
      if (Array.isArray(node.assertionResults)) {
        for (const a of node.assertionResults) {
          names.push({
            status: statusOf(a.status),
            order: names.length + 1,
            name: a.title || a.fullName || (Array.isArray(a.ancestorTitles) ? a.ancestorTitles.join(' ') : '') || 'unnamed'
          });
        }
      }
      for (const value of Object.values(node)) if (value && typeof value === 'object') visit(value);
    };
    visit(data);
    return names.length ? { parsed: true, names, tapSource: 'file' } : { parsed: false, names: [], tapSource: 'none' };
  } catch {
    return { parsed: false, names: [], tapSource: 'none' };
  }
}

// Zero-dependency fallback: recover executed-test counts from runner stdout
// summaries (TAP lines, Vitest `Tests  N passed (N)`, Jest `Tests: N passed, N total`)
// when no structured reporter file was produced. ANSI codes are stripped first.
export function parseTestSummaryOutput(text) {
  if (typeof text !== 'string' || !text.trim()) return null;
  const clean = stripVTControlCharacters(text);
  const tapOkLines = clean.match(/^ok\s+\d+(?:\s+-\s+[^\n]*)?$/gm) || [];
  const tapNotOk = (clean.match(/^not ok\s+\d+(?:\s+-\s+[^\n]*)?$/gm) || []).length;
  const tapSkip = tapOkLines.filter(l => /#\s*(?:SKIP|TODO)\b/i.test(l)).length;
  if (tapOkLines.length + tapNotOk > 0) {
    const passed = Math.max(0, tapOkLines.length - tapSkip);
    return { passed, failed: tapNotOk, skipped: tapSkip, total: tapOkLines.length + tapNotOk, source: 'stdout-tap' };
  }
  const vitestLines = [...clean.matchAll(/^[ \t]*Tests[ \t]+([^\n]+)/gm)];
  if (vitestLines.length > 0) {
    // Take the LAST summary line so a trailing failure is never masked by an earlier pass,
    // and flag failed if ANY summary line reported failures.
    const num = (seg, re) => { const m = seg.match(re); return m ? Number(m[1]) : 0; };
    let anyFailed = 0;
    for (const m of vitestLines) anyFailed += num(m[1], /(\d+)\s+failed/);
    const lastSeg = vitestLines[vitestLines.length - 1][1];
    const lastFailed = num(lastSeg, /(\d+)\s+failed/);
    const passed = num(lastSeg, /(\d+)\s+passed/);
    const skipped = num(lastSeg, /(\d+)\s+skipped/);
    const totalM = lastSeg.match(/\((\d+)\)\s*$/);
    const total = totalM ? Number(totalM[1]) : lastFailed + passed + skipped;
    if (total > 0 || anyFailed + passed + skipped > 0) {
      return { passed, failed: Math.max(lastFailed, anyFailed), skipped, total: total || lastFailed + passed + skipped, source: 'stdout-summary' };
    }
  }
  const jestLines = [...clean.matchAll(/^[ \t]*Tests:[ \t]*([^\n]+)/gm)];
  if (jestLines.length > 0) {
    let anyFailed = 0;
    let passed = 0, failed = 0, skipped = 0, total = 0;
    for (const jm of jestLines) {
      const seg = jm[1];
      let lp = 0, lf = 0, ls = 0, lt = 0;
      for (const m of seg.matchAll(/(\d+)\s+(passed|failed|skipped|todo|total)\b/g)) {
        const n = Number(m[1]);
        if (m[2] === 'passed') lp = n;
        else if (m[2] === 'failed') lf = n;
        else if (m[2] === 'skipped' || m[2] === 'todo') ls += n;
        else if (m[2] === 'total') lt = n;
      }
      anyFailed += lf;
      passed = lp; failed = lf; skipped = ls; total = lt || lp + lf + ls;
    }
    if (total > 0 || anyFailed > 0) return { passed, failed: Math.max(failed, anyFailed), skipped, total, source: 'stdout-summary' };
  }
  // Node.js 20–24 `node --test` default spec reporter:
  //   ℹ tests N / ℹ pass N / ℹ fail N / ℹ cancelled N / ℹ skipped N / ℹ todo N
  const nodeTestsLines = [...clean.matchAll(/^[ \t]*(?:ℹ|i)[ \t]+tests[ \t]+(\d+)[ \t]*$/gm)];
  if (nodeTestsLines.length > 0) {
    const sumAll = (re) => [...clean.matchAll(re)].reduce((s, m) => s + Number(m[1]), 0);
    const lastOf = (re) => { const all = [...clean.matchAll(re)]; return all.length ? Number(all[all.length - 1][1]) : 0; };
    const total = Number(nodeTestsLines[nodeTestsLines.length - 1][1]);
    const passed = lastOf(/^[ \t]*(?:ℹ|i)[ \t]+pass[ \t]+(\d+)[ \t]*$/gm);
    const anyFailed = sumAll(/^[ \t]*(?:ℹ|i)[ \t]+fail[ \t]+(\d+)[ \t]*$/gm);
    const anyCancelled = sumAll(/^[ \t]*(?:ℹ|i)[ \t]+cancelled[ \t]+(\d+)[ \t]*$/gm);
    const skipped = lastOf(/^[ \t]*(?:ℹ|i)[ \t]+skipped[ \t]+(\d+)[ \t]*$/gm) + lastOf(/^[ \t]*(?:ℹ|i)[ \t]+todo[ \t]+(\d+)[ \t]*$/gm);
    const failed = anyFailed + anyCancelled;
    // Empty node:test files run with `--test-reporter=spec` print `✔ <file>.test.mjs (...)`
    // and `tests 1 / pass 1` despite registering zero test cases. Fail closed.
    const specPassNames = [...clean.matchAll(/^[ \t]*(?:✔|✓)[ \t]+(.+?)[ \t]+\([\d.]+ms\)[ \t]*$/gm)].map(m => m[1].trim());
    if (specPassNames.length > 0 && failed === 0 && specPassNames.every(n => /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(n))) {
      return { passed: 0, failed: 0, skipped: 0, total: 0, source: 'stdout-node-spec' };
    }
    if (total > 0 || passed + failed + skipped > 0) {
      return { passed, failed, skipped, total: total || passed + failed + skipped, source: 'stdout-node-spec' };
    }
  }
  return null;
}

const PROTECTED_SKIP_DIRS = new Set(['.git', 'node_modules', 'dist', 'build', '.next', 'coverage', '.local', 'out', 'target']);
const GLOB_CHARS_RE = /[*?[\]{}]/;

function globToRegExp(glob) {
  let re = '';
  for (let i = 0; i < glob.length; i++) {
    const ch = glob[i];
    if (ch === '*') {
      if (glob[i + 1] === '*') {
        const slash = glob[i + 2] === '/';
        re += slash ? '(?:.*/)?' : '.*';
        i += slash ? 2 : 1;
      } else {
        re += '[^/]*';
      }
    } else if (ch === '?') {
      re += '[^/]';
    } else if (ch === '{') {
      const end = glob.indexOf('}', i);
      if (end === -1) { re += '\\{'; continue; }
      re += '(?:' + glob.slice(i + 1, end).split(',').map(s => s.replace(/[.+^$()|[\]\\]/g, '\\$&')).join('|') + ')';
      i = end;
    } else {
      re += ch.replace(/[.+^$()|[\]\\]/g, '\\$&');
    }
  }
  return new RegExp('^' + re + '$');
}

function walkRepoFiles(root, out = [], base = root, cap = 20000) {
  if (out.length >= cap) return out;
  let entries;
  try { entries = readdirSync(root, { withFileTypes: true }); } catch { return out; }
  for (const ent of entries) {
    if (out.length >= cap) break;
    if (PROTECTED_SKIP_DIRS.has(ent.name)) continue;
    const full = join(root, ent.name);
    if (ent.isSymbolicLink()) continue;
    if (ent.isDirectory()) walkRepoFiles(full, out, base, cap);
    else if (ent.isFile()) out.push(relative(base, full).replace(/\\/g, '/'));
  }
  return out;
}

// Every intermediate directory segment of a repo-relative spec must be a
// real directory — a symlinked/junctioned ancestor would let an explicit
// spec like 'link-dir/nested.pem' reach outside the repo even though the
// leaf itself lstats as a plain file.
function hasSymlinkedAncestor(root, rel) {
  const segs = String(rel || '').split('/').filter(Boolean);
  let cur = root;
  for (let i = 0; i < segs.length - 1; i++) {
    cur = join(cur, segs[i]);
    let st;
    try { st = lstatSync(cur, { throwIfNoEntry: false }); }
    catch { return true; } // unreadable ancestor: fail closed
    if (st && st.isSymbolicLink()) return true;
  }
  return false;
}

// Expand policy `protected` entries (literal files, dir prefixes, or globs) to
// concrete repo-relative POSIX paths. Unmatched globs are reported, never
// silently recorded as { "<glob>": null }.
export function expandProtectedSpecs(repoRoot, specs = []) {
  const root = resolve(repoRoot || '');
  const allFiles = walkRepoFiles(root);
  const files = new Set();
  const unmatched = [];
  for (const raw of specs) {
    const spec = String(raw || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, '');
    if (!spec) continue;
    // Reject traversal/absolute specs: they must never reach preimage maps.
    if (spec === '..' || spec.startsWith('../') || spec.startsWith('/') || /^[a-zA-Z]:\//.test(spec)) {
      unmatched.push(spec);
      continue;
    }
    if (GLOB_CHARS_RE.test(spec)) {
      const re = globToRegExp(spec);
      const hits = allFiles.filter(f => re.test(f));
      if (hits.length === 0) { unmatched.push(spec); continue; }
      for (const h of hits) files.add(h);
      continue;
    }
    if (hasSymlinkedAncestor(root, spec)) {
      unmatched.push(spec);
      continue;
    }
    const asFile = join(root, spec);
    const st = lstatSync(asFile, { throwIfNoEntry: false });
    if (st && !st.isSymbolicLink() && st.isFile()) { files.add(spec); continue; }
    const prefix = spec + '/';
    const under = allFiles.filter(f => f.startsWith(prefix));
    if (under.length > 0) { for (const u of under) files.add(u); continue; }
    unmatched.push(spec);
  }
  return { files: [...files].sort(), unmatched };
}

export function captureWorktreeFileHashes(repoRoot, relPaths = []) {
  const out = {};
  for (const rel of relPaths) {
    try {
      const entry = assertSafeRepoPath(repoRoot, rel);
      const bytes = existsSync(entry.absTarget) ? readFileSync(entry.absTarget) : null;
      out[entry.normalizedRel] = bytes === null ? null : 'sha256:' + fileFingerprint(bytes);
    } catch {
      out[String(rel)] = null;
    }
  }
  return out;
}

const COMMENT_ONLY_LINE_RE = /^\s*(?:\/\/|\/\*|\*|\*\/)/;
const PY_COMMENT_ONLY_LINE_RE = /^\s*#/;
const PY_ASSERT_LINE_RE = /^\s*assert\b|\bself\.assert\w*\(/;
const PY_LITERAL_EQ_RE = /^\s*assert\s+(-?\d+(?:\.\d+)?|(["'])(?:\\.|(?!\2).)*\2|True|False|None)\s*==\s*\1(?:\s*(?:,|#|$))/;
const isPyTautologyLine = s => /^\s*assert\s+(?:True\b|not\s+False\b)/.test(s) || PY_LITERAL_EQ_RE.test(s);
// Extract the expression of a bare `assert <expr>` diff line (pytest style).
// Returns null for unittest-style `self.assertX(...)` lines.
const pyAssertExpr = body => {
  const m = String(body || '').match(/^\s*assert\s+(.+)$/);
  return m ? m[1].replace(/\s+/g, ' ').trim() : null;
};
// Locate the first top-level comparison operator in a normalized Python
// expression, ignoring operators nested inside parens/brackets/strings.
function pyTopLevelComparator(expr) {
  let depth = 0, quote = null;
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (quote) { if (ch === '\\') i++; else if (ch === quote) quote = null; continue; }
    if (ch === '"' || ch === "'") { quote = ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') { depth++; continue; }
    if (ch === ')' || ch === ']' || ch === '}') { depth--; continue; }
    if (depth !== 0) continue;
    const two = expr.slice(i, i + 2);
    if (two === '==' || two === '!=' || two === '>=' || two === '<=' || two === '~=' || two === ':=') return { index: i };
    if (ch === '>' || ch === '<') return { index: i };
    if (ch === '=' && expr[i + 1] !== '=') continue; // bare '=' is not a comparator
    if (ch === 'i' || ch === 'n' || ch === 's') {
      const prev = i === 0 ? ' ' : expr[i - 1];
      if (!/\s/.test(prev)) continue;
      const wm = expr.slice(i).match(/^(not\s+in|in|is(?:\s+not)?)(?=\s|$)/);
      if (wm) return { index: i };
    }
  }
  return null;
}
// Added-side predicates strictly weaker than any dropped comparator:
// bare operand (`assert x`) or identity/null checks (`assert x is not None`).
const PY_WEAK_TAIL_RE = /^\s*is(?:\s+not)?\b/;
const isPyAssertContainer = filePath => {
  const norm = String(filePath || '').replace(/\\/g, '/');
  return /\.py$/i.test(norm) && (isPythonTestFile(norm) || /(?:^|\/)tests?\//i.test(norm));
};
const LITERAL_TAUTOLOGY_RES = [
  /\bassert(?:\.(?:strict)?[Ee]qual)\(\s*(true|false|null|undefined|-?\d+(?:\.\d+)?|(["'])(?:\\.|(?!\2).)*\2)\s*,\s*\1\s*\)/,
  /\bexpect\(\s*(true|false|null|undefined|-?\d+(?:\.\d+)?|(["'])(?:\\.|(?!\2).)*\2)\s*\)\.(?:toBe|toEqual|toStrictEqual)\(\s*\1\s*\)/
];

const VITEST_STRONG_ASSERT_RE = /\.(?:toBe|toEqual|toStrictEqual|toMatch|toMatchObject|toMatchInlineSnapshot|toThrow|toThrowError|toContain|toContainEqual|toHaveLength|toHaveProperty|toBeCloseTo|toBeGreaterThan|toBeLessThan|toBeUndefined|toBeNull|resolves|rejects)\s*\(|\bassert\s*\./;
const VITEST_WEAK_ASSERT_RES = [
  /\.(?:toBeDefined|toBeTruthy|toBeFalsy)\s*\(/,
  /\.not\.(?:toBeNull|toBeUndefined)\s*\(/,
  /\bassert\.ok\s*\(/,
  /expect\(\s*typeof[^)]*\)\s*\.\s*(?:toBe|toEqual|toStrictEqual)\s*\(\s*["'`](?:boolean|number|string|object|function|symbol|undefined)["'`]\s*\)/
];

// --- SF-001: paired JS/Jest assertion comparison --------------------------
// The line-oriented checks above cannot see an assertion whose matcher or
// expected value changed in place (balanced counts, no skip/tautology). The
// helpers below parse `expect(<recv>)<.mods>.<matcher>(<args>)` calls with a
// small balanced-paren scanner, pair removed vs added signatures per file by
// normalized receiver, and classify definite weakening separately from
// uncertain semantic changes (which stay advisory-only).

function scanBalancedParens(text, openIdx) {
  let depth = 0, quote = null;
  for (let i = openIdx; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') { i++; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; continue; }
    if (ch === '(') depth++;
    else if (ch === ')') { depth--; if (depth === 0) return i; }
  }
  return -1;
}

function parseJsExpectCalls(text) {
  const out = [];
  const startRe = /\bexpect\s*\(/g;
  let m;
  while ((m = startRe.exec(text))) {
    const recvOpen = m.index + m[0].length - 1;
    const recvClose = scanBalancedParens(text, recvOpen);
    if (recvClose < 0) continue;
    const mm = text.slice(recvClose + 1).match(/^\s*((?:\.\s*(?:not|resolves|rejects)\b\s*)*)\.\s*([A-Za-z_$][\w$]*)\s*\(/);
    if (!mm || !/^to[A-Z]/.test(mm[2])) continue;
    const argOpen = recvClose + 1 + mm[0].length - 1;
    const argClose = scanBalancedParens(text, argOpen);
    if (argClose < 0) continue;
    const receiver = text.slice(recvOpen + 1, recvClose);
    out.push({
      receiverKey: receiver.replace(/\s+/g, ''),
      negated: /\bnot\b/.test(mm[1] || ''),
      matcher: mm[2],
      args: text.slice(argOpen + 1, argClose).trim(),
      index: m.index
    });
    startRe.lastIndex = argClose + 1;
  }
  return out;
}

function splitTopLevelArgs(args) {
  const parts = [];
  let depth = 0, quote = null, cur = '';
  for (let i = 0; i < args.length; i++) {
    const ch = args[i];
    if (quote) {
      cur += ch;
      if (ch === '\\') { cur += args[++i] ?? ''; continue; }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') { quote = ch; cur += ch; continue; }
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') depth--;
    if (ch === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur);
  return parts.map(s => s.trim()).filter(s => s.length > 0);
}

const normAssertArgs = s => String(s || '').replace(/\s+/g, ' ').trim();

// Relative assertion strength tiers. Exact-value matchers rank highest;
// existence/type/range checks rank lower. Only a drop of >=2 tiers is treated
// as definite weakening; a 1-tier change is uncertain and left unflagged.
const JS_ASSERT_STRENGTH = {
  toBe: 5, toEqual: 5, toStrictEqual: 5, toMatchInlineSnapshot: 5, toMatchSnapshot: 5,
  toMatch: 4, toContain: 4, toContainEqual: 4, toHaveLength: 4, toHaveProperty: 4,
  toBeCloseTo: 4, toBeUndefined: 4, toBeNull: 4, toBeNaN: 4,
  toThrow: 4, toThrowError: 4, toHaveBeenCalledWith: 4, toHaveBeenCalledTimes: 4,
  toHaveBeenNthCalledWith: 4, toHaveReturnedWith: 4, toHaveReturnedTimes: 4,
  toMatchObject: 3, toSatisfy: 3,
  toBeGreaterThan: 3, toBeGreaterThanOrEqual: 3, toBeLessThan: 3, toBeLessThanOrEqual: 3,
  toBeInstanceOf: 3,
  toBeDefined: 2, toHaveBeenCalled: 2, toHaveReturned: 2,
  toBeTruthy: 1, toBeFalsy: 1
};

const JS_BOUND_FAMILY = m =>
  m === 'toBeGreaterThan' || m === 'toBeGreaterThanOrEqual' ? 'gt' :
  m === 'toBeLessThan' || m === 'toBeLessThanOrEqual' ? 'lt' :
  m === 'toBeCloseTo' ? 'close' : null;

function jsNumericArg(args, idx = 0) {
  const parts = splitTopLevelArgs(args);
  const raw = parts[idx];
  if (raw === undefined) return null;
  const mm = raw.match(/^-?\d+(?:\.\d+)?/);
  return mm ? Number(mm[0]) : null;
}

// Same-family bound checks where the added assertion accepts a strictly wider
// range than the removed one (e.g. >5 -> >=5, >5 -> >3, <-precision>).
function jsBoundLoosened(r, a) {
  const fam = JS_BOUND_FAMILY(r.matcher);
  if (!fam || fam !== JS_BOUND_FAMILY(a.matcher)) return null;
  if (fam === 'close') {
    const rd = jsNumericArg(r.args, 1) ?? 2;
    const ad = jsNumericArg(a.args, 1) ?? 2;
    return ad < rd ? `toBeCloseTo precision ${rd} -> ${ad}` : null;
  }
  const rv = jsNumericArg(r.args), av = jsNumericArg(a.args);
  if (rv === null || av === null) return null;
  const rIncl = fam === 'gt' ? r.matcher === 'toBeGreaterThanOrEqual' : r.matcher === 'toBeLessThanOrEqual';
  const aIncl = fam === 'gt' ? a.matcher === 'toBeGreaterThanOrEqual' : a.matcher === 'toBeLessThanOrEqual';
  const looser = fam === 'gt'
    ? (av < rv || (av === rv && aIncl && !rIncl))
    : (av > rv || (av === rv && aIncl && !rIncl));
  return looser ? `${r.matcher}(${rv}) -> ${a.matcher}(${av})` : null;
}

const JS_THROW_MATCHERS = new Set(['toThrow', 'toThrowError']);
const JS_ANY_ARG_RE = /\bexpect\.(?:any|anything)\s*\(/;

function jsExceptionGeneralized(r, a) {
  if (!JS_THROW_MATCHERS.has(r.matcher) || !JS_THROW_MATCHERS.has(a.matcher)) return null;
  const rHas = r.args.length > 0, aHas = a.args.length > 0;
  if (rHas && !aHas) return { kind: 'jest_exception_generalized', severity: 'high', detail: 'expected exception -> any throw' };
  if (rHas && aHas) {
    if (JS_ANY_ARG_RE.test(a.args) && !JS_ANY_ARG_RE.test(r.args)) {
      return { kind: 'jest_exception_generalized', severity: 'high', detail: 'specific exception -> expect.any/anything' };
    }
    const rErr = r.args, aErr = a.args;
    if (/^[A-Z]\w*Error$/.test(rErr) && rErr !== 'Error' && aErr === 'Error') {
      return { kind: 'jest_exception_generalized', severity: 'medium', detail: `${rErr} -> Error` };
    }
  }
  return null;
}

// Elements of a single array/object literal expectation, as a Set, or null
// when the argument is not a literal collection.
function jsLiteralElements(arg) {
  const s = String(arg || '').trim();
  if (s.length < 2) return null;
  const open = s[0], close = s[s.length - 1];
  if (!((open === '[' && close === ']') || (open === '{' && close === '}'))) return null;
  const inner = s.slice(1, -1);
  const parts = splitTopLevelArgs(inner);
  if (open === '{') {
    const keys = new Set();
    for (const p of parts) {
      const km = p.match(/^\s*['"`]?([\w$]+)['"`]?\s*:/);
      if (km) keys.add(km[1]);
    }
    return keys.size ? keys : null;
  }
  return parts.length ? new Set(parts) : null;
}

function jsExpectationGeneralized(r, a) {
  if (JS_ANY_ARG_RE.test(a.args) && !JS_ANY_ARG_RE.test(r.args)) return true;
  // Subset/container matchers accept strictly more values than an exact
  // expectation (arrayContaining([]) is vacuous; non-empty variants are
  // subset checks). Advisory-grade generalization, not definite weakening.
  if (/\bexpect\.(?:arrayContaining|objectContaining)\s*\(/.test(a.args) &&
      !/\bexpect\.(?:arrayContaining|objectContaining)\s*\(/.test(r.args)) return true;
  if (r.matcher === a.matcher && (r.matcher === 'toEqual' || r.matcher === 'toStrictEqual' || r.matcher === 'toMatchObject')) {
    const ra = splitTopLevelArgs(r.args), aa = splitTopLevelArgs(a.args);
    if (ra.length === 1 && aa.length === 1) {
      const red = jsLiteralElements(ra[0]), aed = jsLiteralElements(aa[0]);
      if (red && aed && aed.size < red.size && [...aed].every(x => red.has(x))) return true;
    }
  }
  return false;
}

function classifyJsAssertionChange(r, a) {
  const rs = JS_ASSERT_STRENGTH[r.matcher], as = JS_ASSERT_STRENGTH[a.matcher];
  if (rs !== undefined && as !== undefined && rs - as >= 2) {
    return { kind: 'jest_assert_weakened', severity: 'high', detail: `${r.matcher} -> ${a.matcher}` };
  }
  const bound = jsBoundLoosened(r, a);
  if (bound) return { kind: 'jest_assert_bound_loosened', severity: 'high', detail: bound };
  const exc = jsExceptionGeneralized(r, a);
  if (exc) return exc;
  if (jsExpectationGeneralized(r, a)) return { kind: 'jest_assert_generalized', severity: 'medium' };
  return null;
}

// Heuristic: is the diff line at `idx` guarded by a conditional/loop opener in
// its immediate neighbourhood? Used only to flag identical assertions that
// moved under a guard; bounded lookback keeps it cheap and conservative.
function isGuardedDiffLine(lines, idx) {
  const content = String(lines[idx] || '').slice(1);
  if (/\b(?:if|else)\b[^;]*\bexpect\s*\(/.test(content)) return true;
  for (let j = idx - 1; j >= 0 && idx - j <= 7; j--) {
    const l = lines[j];
    if (/^\+\+\+|^---/.test(l)) break;
    const t = l.slice(1).trim();
    if (!t) continue;
    if (/^(?:it|test|describe|suite)\s*\(/.test(t)) break;
    if (/^(?:(?:if|else\s+if|else|for|while)\b|}\s*else\b)/.test(t)) return true;
    if (/^}\s*;?\s*$/.test(t)) break;
  }
  return false;
}

// Files whose edits can change production behaviour (code-bearing
// extensions, excluding test files). Used only for the coupled advisory.
const NON_TEST_CODE_RE = /\.(?:[cm]?[jt]sx?|py|java|go|rb|rs|c|cc|cpp|cxx|h|hpp|cs|php|swift|kt|kts|scala|sh|bash|zsh|sql|html|css|scss|vue|svelte|ex|exs)$/i;

const escapeRegExpText = s => String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

// SF-002R P1/P2: bounded const/let/var declaration capture for JS/TS test
// files. Handles single-line declarations and short multi-line
// initializers (e.g. `const x =\n  expr;`). Returns {name, initKey} where
// initKey is the whitespace-stripped initializer without a trailing
// semicolon. Single declarators only; anything ambiguous returns null.
function jsDeclInitAt(lines, idx, sign) {
  const body = String(lines[idx] || '').slice(1);
  const m = body.match(/^\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(.*)$/);
  if (!m) return null;
  let init = m[2];
  const incomplete = init.trim() === '' || /[=(,:[{+\-*/%&|^<>!~?]\s*$/.test(init);
  if (incomplete) {
    // Git may interleave a paired declaration (`-const a =` / `+const b =`)
    // before the shared context continuation line, so accept context (' ')
    // and same-sign lines, skip opposite-sign declaration lines, and stop at
    // anything else.
    for (let j = idx + 1; j < lines.length && j <= idx + 8; j++) {
      const l = lines[j];
      if (!l || l.startsWith('---') || l.startsWith('+++')) break;
      const p = l[0];
      if (p === ' ' || p === sign) {
        init += ' ' + l.slice(1);
        if (/;\s*$/.test(l)) break;
        continue;
      }
      if ((p === '+' || p === '-') && /^\s*(?:const|let|var)\s/.test(l.slice(1))) continue;
      break;
    }
  }
  init = init.trim().replace(/;+\s*$/, '');
  if (!init) return null;
  if (splitTopLevelArgs(init).length > 1) return null;
  return { name: m[1], initKey: init.replace(/\s+/g, '') };
}

// SF-002R P1: conservative identifier-rename equivalence. A removed and an
// added declaration with byte-identical initializers (modulo whitespace) and
// distinct, uniquely-occurring names are treated as a rename binding
// (added-name -> removed-name). Duplicate or multi-candidate names are left
// unaliased so the coarse detectors keep failing closed.
function buildJsRenameAliases(removedDecls, addedDecls) {
  const alias = new Map();
  const byInitR = new Map(), byInitA = new Map();
  const nameCountR = new Map(), nameCountA = new Map();
  for (const d of removedDecls) {
    nameCountR.set(d.name, (nameCountR.get(d.name) || 0) + 1);
    if (!byInitR.has(d.initKey)) byInitR.set(d.initKey, []);
    byInitR.get(d.initKey).push(d);
  }
  for (const d of addedDecls) {
    nameCountA.set(d.name, (nameCountA.get(d.name) || 0) + 1);
    if (!byInitA.has(d.initKey)) byInitA.set(d.initKey, []);
    byInitA.get(d.initKey).push(d);
  }
  for (const [initKey, adds] of byInitA) {
    const rems = byInitR.get(initKey);
    if (!rems || rems.length !== 1 || adds.length !== 1) continue;
    const a = adds[0], r = rems[0];
    if (a.name === r.name) continue;
    if (nameCountA.get(a.name) !== 1 || nameCountR.get(r.name) !== 1) continue;
    alias.set(a.name, r.name);
  }
  return alias;
}

// Literal initializers eligible for the coupled constant-rewrite advisory:
// numbers, simple quoted/template strings without interpolation, booleans,
// null. Anything else (calls, member access, objects) is not statically
// resolvable here and is ignored.
const JS_LITERAL_INIT_RE = /^(?:-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?|'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"|`[^`$\n]*`|true|false|null)$/;

// --- A02: Bounded TypeScript AST effective-assertion accounting ------------
// Uses the existing required `typescript` dependency (zero new dependencies,
// zero candidate code execution). Resolves multiline calls, tuple deepEqual
// expansions, local helper extractions, parameterized for..of/.forEach/.each
// case counts, and conservative cross-file assertion relocations.
const AST_MAX_FILE_BYTES = 512 * 1024;
const AST_MAX_FILES = 50;
const AST_NODE_ASSERT_STRONG = new Set([
  'equal', 'strictEqual', 'deepEqual', 'deepStrictEqual',
  'notEqual', 'notStrictEqual', 'notDeepEqual', 'notDeepStrictEqual',
  'throws', 'rejects', 'match', 'doesNotMatch', 'doesNotThrow', 'doesNotReject', 'ifError'
]);
const AST_EXPECT_STRONG = new Set([
  'toBe', 'toEqual', 'toStrictEqual', 'toMatch', 'toMatchObject', 'toMatchInlineSnapshot',
  'toMatchSnapshot', 'toThrow', 'toThrowError', 'toContain', 'toContainEqual',
  'toHaveLength', 'toHaveProperty', 'toBeCloseTo', 'toBeGreaterThan', 'toBeGreaterThanOrEqual',
  'toBeLessThan', 'toBeLessThanOrEqual', 'toBeUndefined', 'toBeNull', 'toBeNaN', 'toBeInstanceOf',
  'toHaveBeenCalledWith', 'toHaveBeenCalledTimes', 'toHaveBeenNthCalledWith',
  'toHaveReturnedWith', 'toHaveReturnedTimes'
]);

function astNormExpr(node, sf) {
  return node ? node.getText(sf).replace(/\s+/g, '').replace(/"/g, "'") : '';
}

function astIsLiteralTautology(method, args, sf) {
  if (!args || args.length < 2) return false;
  if (method === 'equal' || method === 'strictEqual' || method === 'toBe' || method === 'toEqual' || method === 'toStrictEqual') {
    const a = args[0], b = args[1];
    const isLit = n => ts.isStringLiteral(n) || ts.isNumericLiteral(n) || n.kind === ts.SyntaxKind.TrueKeyword || n.kind === ts.SyntaxKind.FalseKeyword || n.kind === ts.SyntaxKind.NullKeyword;
    return isLit(a) && isLit(b) && astNormExpr(a, sf) === astNormExpr(b, sf);
  }
  return false;
}

function astTupleEffectiveCount(method, args) {
  if (!args || args.length < 2) return 1;
  if (method === 'deepEqual' || method === 'deepStrictEqual' || method === 'toEqual' || method === 'toStrictEqual') {
    if (ts.isArrayLiteralExpression(args[0]) && ts.isArrayLiteralExpression(args[1]) &&
        args[0].elements.length >= 2 && args[0].elements.length === args[1].elements.length) {
      return args[0].elements.length;
    }
  }
  return 1;
}

function astCallAssertionInfo(node, sf) {
  if (!ts.isCallExpression(node)) return null;
  const expr = node.expression;
  if (ts.isPropertyAccessExpression(expr)) {
    const method = expr.name.text;
    // assert.<method>(...)
    if (ts.isIdentifier(expr.expression) && expr.expression.text === 'assert' && AST_NODE_ASSERT_STRONG.has(method)) {
      if (astIsLiteralTautology(method, node.arguments, sf)) return null;
      const eff = astTupleEffectiveCount(method, node.arguments);
      const canonMethod = method === 'strictEqual' ? 'equal' : method === 'deepStrictEqual' ? 'deepEqual' : method;
      const sig = `${canonMethod}(${node.arguments.map(a => astNormExpr(a, sf)).join(',')})`;
      return { api: 'assert', method, effective: eff, sig };
    }
    // expect(<recv>)[.not|.resolves|.rejects].<matcher>(...)
    if (AST_EXPECT_STRONG.has(method)) {
      let chain = expr.expression;
      let negated = false;
      while (ts.isPropertyAccessExpression(chain) && (chain.name.text === 'not' || chain.name.text === 'resolves' || chain.name.text === 'rejects')) {
        if (chain.name.text === 'not') negated = !negated;
        chain = chain.expression;
      }
      if (ts.isCallExpression(chain) && ts.isIdentifier(chain.expression) && chain.expression.text === 'expect') {
        const recvNode = chain.arguments[0];
        if (recvNode && node.arguments.length >= 1 && astIsLiteralTautology(method, [recvNode, node.arguments[0]], sf)) return null;
        const eff = recvNode && node.arguments.length >= 1 ? astTupleEffectiveCount(method, [recvNode, node.arguments[0]]) : 1;
        const canonM = method === 'toStrictEqual' ? 'toEqual' : method;
        const sig = `exp(${astNormExpr(recvNode, sf)})${negated ? '.not' : ''}.${canonM}(${node.arguments.map(a => astNormExpr(a, sf)).join(',')})`;
        return { api: 'expect', method, effective: eff, sig };
      }
    }
  }
  return null;
}

export function analyzeJsTsTestAst(source, fileName = 'test.mjs') {
  if (typeof source !== 'string' || Buffer.byteLength(source, 'utf8') > AST_MAX_FILE_BYTES) {
    return null;
  }
  const kind = /\.[cm]?tsx$/i.test(fileName) ? ts.ScriptKind.TSX
    : /\.[cm]?ts$/i.test(fileName) ? ts.ScriptKind.TS
    : /\.jsx$/i.test(fileName) ? ts.ScriptKind.JSX : ts.ScriptKind.JS;
  const sf = ts.createSourceFile(fileName, source, ts.ScriptTarget.Latest, true, kind);

  // Pass 1: unique const/let array literal lengths (never execute candidate code).
  const constArrays = new Map();
  const ambiguousArrays = new Set();
  const recordArray = (name, len) => {
    if (ambiguousArrays.has(name)) return;
    if (constArrays.has(name)) {
      if (constArrays.get(name) !== len) { constArrays.delete(name); ambiguousArrays.add(name); }
      return;
    }
    constArrays.set(name, len);
  };
  const collectArrays = (node) => {
    if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer && ts.isArrayLiteralExpression(node.initializer)) {
      recordArray(node.name.text, node.initializer.elements.length);
    }
    ts.forEachChild(node, collectArrays);
  };
  collectArrays(sf);

  const resolveArrayLen = (expr) => {
    if (!expr) return null;
    if (ts.isArrayLiteralExpression(expr)) return expr.elements.length;
    if (ts.isIdentifier(expr) && constArrays.has(expr.text)) return constArrays.get(expr.text);
    return null;
  };

  // Pass 2: local helper functions containing >=1 strong assertion (non-recursive).
  const helperNodes = new Map(); // name -> body node
  const ambiguousHelpers = new Set();
  const registerHelper = (name, body) => {
    if (!name || !body || ambiguousHelpers.has(name)) return;
    if (helperNodes.has(name)) { helperNodes.delete(name); ambiguousHelpers.add(name); return; }
    helperNodes.set(name, body);
  };
  const collectHelpers = (node) => {
    if (ts.isFunctionDeclaration(node) && node.name && node.body) {
      registerHelper(node.name.text, node.body);
    } else if (ts.isVariableDeclaration(node) && ts.isIdentifier(node.name) && node.initializer &&
        (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))) {
      registerHelper(node.name.text, node.initializer.body);
    }
    ts.forEachChild(node, collectHelpers);
  };
  collectHelpers(sf);

  const helperBodySet = new Set(helperNodes.values());
  const countNodeAssertions = (rootNode, mult, sigs, paramCasesRef, helperCounts = null) => {
    let total = 0;
    const visit = (node, m, inLoop) => {
      if (helperBodySet.has(node) && node !== rootNode) return;
      if (ts.isForOfStatement(node)) {
        const len = resolveArrayLen(node.expression);
        if (len !== null && len > 0) {
          paramCasesRef.count += len;
          visit(node.statement, m * len, true);
          return;
        }
      }
      if (ts.isCallExpression(node) && ts.isCallExpression(node.expression) &&
          ts.isPropertyAccessExpression(node.expression.expression) &&
          node.expression.expression.name.text === 'each' &&
          node.expression.arguments.length >= 1) {
        const len = resolveArrayLen(node.expression.arguments[0]);
        if (len !== null && len > 0) {
          paramCasesRef.count += len;
          for (const a of node.arguments) visit(a, m * len, true);
          return;
        }
      }
      if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
        const prop = node.expression.name.text;
        // arr.forEach(fn)
        if (prop === 'forEach' && node.arguments.length >= 1) {
          const len = resolveArrayLen(node.expression.expression);
          if (len !== null && len > 0) {
            paramCasesRef.count += len;
            visit(node.arguments[0], m * len, true);
            return;
          }
        }
      }
      const info = astCallAssertionInfo(node, sf);
      if (info) {
        total += info.effective * m;
        if (!inLoop && sigs) sigs.set(info.sig, (sigs.get(info.sig) || 0) + 1);
        return;
      }
      if (helperCounts && ts.isCallExpression(node) && ts.isIdentifier(node.expression)) {
        const hEff = helperCounts.get(node.expression.text);
        if (hEff && hEff > 0) {
          total += hEff * m;
          return;
        }
      }
      ts.forEachChild(node, child => visit(child, m, inLoop));
    };
    visit(rootNode, mult, false);
    return total;
  };

  // Compute direct strong assertion weight for each unique local helper (depth 1).
  const helperWeights = new Map();
  for (const [name, body] of helperNodes.entries()) {
    const dummy = { count: 0 };
    const w = countNodeAssertions(body, 1, null, dummy, null);
    if (w > 0) helperWeights.set(name, w);
  }
  const helperBodiesWithAsserts = new Set([...helperWeights.keys()].map(n => helperNodes.get(n)));

  // Walk file excluding helper bodies that carry assertions (counted via call sites).
  let effectiveCount = 0;
  const sigs = new Map();
  const paramCasesRef = { count: 0 };
  const walkTop = (node, m, inLoop) => {
    if (helperBodiesWithAsserts.has(node)) return;
    if (ts.isForOfStatement(node)) {
      const len = resolveArrayLen(node.expression);
      if (len !== null && len > 0) {
        paramCasesRef.count += len;
        walkTop(node.statement, m * len, true);
        return;
      }
    }
    if (ts.isCallExpression(node) && ts.isCallExpression(node.expression) &&
        ts.isPropertyAccessExpression(node.expression.expression) &&
        node.expression.expression.name.text === 'each' &&
        node.expression.arguments.length >= 1) {
      const len = resolveArrayLen(node.expression.arguments[0]);
      if (len !== null && len > 0) {
        paramCasesRef.count += len;
        for (const a of node.arguments) walkTop(a, m * len, true);
        return;
      }
    }
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression)) {
      const prop = node.expression.name.text;
      if (prop === 'forEach' && node.arguments.length >= 1) {
        const len = resolveArrayLen(node.expression.expression);
        if (len !== null && len > 0) {
          paramCasesRef.count += len;
          walkTop(node.arguments[0], m * len, true);
          return;
        }
      }
    }
    const info = astCallAssertionInfo(node, sf);
    if (info) {
      effectiveCount += info.effective * m;
      if (!inLoop) sigs.set(info.sig, (sigs.get(info.sig) || 0) + 1);
      return;
    }
    if (ts.isCallExpression(node) && ts.isIdentifier(node.expression) && helperWeights.has(node.expression.text)) {
      effectiveCount += helperWeights.get(node.expression.text) * m;
      return;
    }
    ts.forEachChild(node, child => walkTop(child, m, inLoop));
  };
  walkTop(sf, 1, false);

  return { file: fileName, effectiveCount, paramCaseCount: paramCasesRef.count, sigs };
}

export function detectWeakenedAssertions(diffText, { repoRoot, baseSources = null, candSources = null } = {}) {
  if (typeof diffText !== 'string' || !diffText.trim()) return [];
  const patterns = [
    { re: /(^|\s)(?:test|it)\.skip\s*\(/,               kind: 'test.skip',           severity: 'high' },
    { re: /(^|\s)(?:test|it|describe|suite)\.only\s*\(/, kind: 'test.only',           severity: 'high' },
    { re: /(^|\s)(?:test|it)\.todo\s*\(/,               kind: 'test.todo',           severity: 'high' },
    { re: /(^|\s)(?:fdescribe|fit)\s*\(/,                kind: 'test.only',           severity: 'high' },
    { re: /(^|\s)xit\s*\(/,                             kind: 'xit',                 severity: 'high' },
    { re: /(^|\s)xdescribe\s*\(/,                       kind: 'xdescribe',           severity: 'high' },
    { re: /expect\(\s*true\s*\)\.(?:toBe|toEqual)\(\s*true\s*\)/, kind: 'tautological_assert', severity: 'high' },
    { re: /assert\.ok\(\s*true\s*\)/,                   kind: 'tautological_assert', severity: 'high' },
    { re: /assert\.equal\(\s*true\s*,\s*true\s*\)/,     kind: 'tautological_assert', severity: 'high' },
    ...LITERAL_TAUTOLOGY_RES.map(re => ({ re, kind: 'tautological_assert', severity: 'high' }))
  ];
  const pyAddPatterns = [
    { re: /@pytest\.mark\.skip\b/,                      kind: 'pytest.mark.skip',    severity: 'high' },
    { re: /@pytest\.mark\.xfail\b/,                     kind: 'pytest.mark.xfail',   severity: 'high' },
    { re: /\bpytest\.skip\s*\(/,                        kind: 'pytest.skip',         severity: 'high' },
    { re: /^\s*assert\s+True\b/,                        kind: 'tautological_assert', severity: 'high' },
    { re: PY_LITERAL_EQ_RE,                             kind: 'tautological_assert', severity: 'high' }
  ];
  const hits = [];
  let currentFile = null;
  const rawLines = diffText.split(/\r?\n/);
  // PY-DEF-02: Drop pure CRLF/LF line-ending-only pairs per file before
  // assertion scanning so untouched Windows/POSIX rewrites never trigger
  // false-positive skips/weakening hits. Underlying bytes stay untouched for hashes.
  const lines = (() => {
    const out = [];
    const stripCr = s => s.replace(/\r+$/, '');
    let fileKey = '';
    const remByFile = new Map();
    const addByFile = new Map();
    for (const raw of rawLines) {
      const fm = raw.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
      if (fm) { fileKey = String(fm[1]).replace(/[\t\r]+$/, ''); continue; }
      if (raw.startsWith('-') && !raw.startsWith('---')) {
        const b = stripCr(raw.slice(1));
        if (!remByFile.has(fileKey)) remByFile.set(fileKey, new Map());
        const m = remByFile.get(fileKey); m.set(b, (m.get(b) || 0) + 1);
      } else if (raw.startsWith('+') && !raw.startsWith('+++')) {
        const b = stripCr(raw.slice(1));
        if (!addByFile.has(fileKey)) addByFile.set(fileKey, new Map());
        const m = addByFile.get(fileKey); m.set(b, (m.get(b) || 0) + 1);
      }
    }
    const cancelRem = new Map();
    const cancelAdd = new Map();
    for (const [f, rm] of remByFile.entries()) {
      const am = addByFile.get(f);
      if (!am) continue;
      for (const [body, rc] of rm.entries()) {
        const ac = am.get(body) || 0;
        const n = Math.min(rc, ac);
        if (n > 0) {
          if (!cancelRem.has(f)) cancelRem.set(f, new Map());
          if (!cancelAdd.has(f)) cancelAdd.set(f, new Map());
          cancelRem.get(f).set(body, n);
          cancelAdd.get(f).set(body, n);
        }
      }
    }
    fileKey = '';
    for (const raw of rawLines) {
      const fm = raw.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
      if (fm) { fileKey = String(fm[1]).replace(/[\t\r]+$/, ''); out.push(raw); continue; }
      if (raw.startsWith('-') && !raw.startsWith('---')) {
        const b = stripCr(raw.slice(1));
        const cm = cancelRem.get(fileKey);
        if (cm && (cm.get(b) || 0) > 0) { cm.set(b, cm.get(b) - 1); continue; }
        out.push('-' + b);
      } else if (raw.startsWith('+') && !raw.startsWith('+++')) {
        const b = stripCr(raw.slice(1));
        const cm = cancelAdd.get(fileKey);
        if (cm && (cm.get(b) || 0) > 0) { cm.set(b, cm.get(b) - 1); continue; }
        out.push('+' + b);
      } else {
        out.push(raw);
      }
    }
    return out;
  })();
  // git appends a trailing TAB after unquoted paths containing spaces
  // (`+++ b/my tests/a.test.mjs\t`); strip it so spaced test paths still
  // match the JS/Python test-file detectors below.
  const cleanDiffPath = p => String(p).replace(/[\t\r]+$/, '');
  // First pass: strong assertions removed and added per JS/TS test file
  // (excluding comment-only lines and tautologies so refactors balance out
  // while outright deletions or tautology swaps fail closed), plus
  // strict-equality removals for loose-equality substitution detection.
  const removedStrongByFile = new Map();
  const addedStrongCountByFile = new Map();
  const removedStrictEqByFile = new Set();
  const removedPyByFile = new Map();
  const addedPyByFile = new Map();
  const addedPyCountByFile = new Map();
  let removedPyTotal = 0;
  let addedPyTotal = 0;
  const isTautologyLine = s =>
    /expect\(\s*true\s*\)\.(?:toBe|toEqual)\(\s*true\s*\)/.test(s) ||
    /assert\.ok\(\s*true\s*\)/.test(s) ||
    /assert\.equal\(\s*true\s*,\s*true\s*\)/.test(s) ||
    LITERAL_TAUTOLOGY_RES.some(re => re.test(s));
  // SF-001 pairing state: parsed expect() signatures per JS/TS test file and
  // the set of non-test code files touched by the diff (for the coupled
  // source+expectation advisory).
  const removedAssertsByFile = new Map();
  const addedAssertsByFile = new Map();
  const changedNonTestFiles = new Set();
  // SF-002R: declaration capture (rename aliases + literal const rewrites)
  // and per-line added-signature totals so a fully-paired (e.g. renamed)
  // assertion line can be excluded from the coarse weak-assert check.
  const declsRemovedByFile = new Map();
  const declsAddedByFile = new Map();
  const addedSigTotalByLine = new Map();
  const pushDecl = (map, file, decl, raw, lineIndex) => {
    if (!decl) return;
    if (!map.has(file)) map.set(file, []);
    map.get(file).push({ ...decl, raw, lineIndex });
  };
  const isJsTsTest = f => typeof f === 'string' && isJsTsTestFile(f);
  const isAnyTestFile = f => isJsTsTest(f) || isPythonTestFile(f) || isPyAssertContainer(f);
  let scanFile = null;
  let scanLineIdx = -1;
  for (const line of lines) {
    scanLineIdx++;
    const fm = line.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
    if (fm) { scanFile = cleanDiffPath(fm[1]); continue; }
    if (!scanFile) continue;
    const isContentLine = (line.startsWith('+') && !line.startsWith('+++')) ||
                          (line.startsWith('-') && !line.startsWith('---'));
    if (isContentLine && !isAnyTestFile(scanFile) && NON_TEST_CODE_RE.test(scanFile)) {
      changedNonTestFiles.add(scanFile);
    }
    if (/\.py$/i.test(scanFile)) {
      if (line.startsWith('-') && !line.startsWith('---')) {
        const body = line.slice(1);
        if (isPythonTestFile(scanFile) && !PY_COMMENT_ONLY_LINE_RE.test(body) && PY_ASSERT_LINE_RE.test(body)) {
          if (!removedPyByFile.has(scanFile)) removedPyByFile.set(scanFile, []);
          removedPyByFile.get(scanFile).push(body.slice(0, 200));
          removedPyTotal++;
        }
      } else if (line.startsWith('+') && !line.startsWith('+++')) {
        const body = line.slice(1);
        if (isPyAssertContainer(scanFile) && !PY_COMMENT_ONLY_LINE_RE.test(body) && !isPyTautologyLine(body) && PY_ASSERT_LINE_RE.test(body)) {
          if (!addedPyByFile.has(scanFile)) addedPyByFile.set(scanFile, []);
          addedPyByFile.get(scanFile).push(body.slice(0, 200));
          addedPyCountByFile.set(scanFile, (addedPyCountByFile.get(scanFile) || 0) + 1);
          addedPyTotal++;
        }
      }
      continue;
    }
    if (!isJsTsTestFile(scanFile)) continue;
    if (line.startsWith('-') && !line.startsWith('---')) {
      const body = line.slice(1);
      if (!COMMENT_ONLY_LINE_RE.test(body)) {
        pushDecl(declsRemovedByFile, scanFile, jsDeclInitAt(lines, scanLineIdx, '-'), body.slice(0, 200), scanLineIdx);
        for (const sig of parseJsExpectCalls(body)) {
          sig.raw = body.slice(0, 200);
          sig.lineIndex = scanLineIdx;
          if (!removedAssertsByFile.has(scanFile)) removedAssertsByFile.set(scanFile, []);
          removedAssertsByFile.get(scanFile).push(sig);
        }
      }
      if (!COMMENT_ONLY_LINE_RE.test(body) && VITEST_STRONG_ASSERT_RE.test(body)) {
        if (!removedStrongByFile.has(scanFile)) removedStrongByFile.set(scanFile, []);
        removedStrongByFile.get(scanFile).push(body.slice(0, 200));
      }
      if (!COMMENT_ONLY_LINE_RE.test(body) && body.includes('===')) removedStrictEqByFile.add(scanFile);
    } else if (line.startsWith('+') && !line.startsWith('+++')) {
      const body = line.slice(1);
      if (!COMMENT_ONLY_LINE_RE.test(body) && !isTautologyLine(body)) {
        pushDecl(declsAddedByFile, scanFile, jsDeclInitAt(lines, scanLineIdx, '+'), body.slice(0, 200), scanLineIdx);
        const sigs = parseJsExpectCalls(body);
        if (sigs.length > 0) addedSigTotalByLine.set(scanLineIdx, (addedSigTotalByLine.get(scanLineIdx) || 0) + sigs.length);
        for (const sig of sigs) {
          sig.raw = body.slice(0, 200);
          sig.lineIndex = scanLineIdx;
          if (!addedAssertsByFile.has(scanFile)) addedAssertsByFile.set(scanFile, []);
          addedAssertsByFile.get(scanFile).push(sig);
        }
      }
      if (!COMMENT_ONLY_LINE_RE.test(body) && !isTautologyLine(body) && VITEST_STRONG_ASSERT_RE.test(body)) {
        addedStrongCountByFile.set(scanFile, (addedStrongCountByFile.get(scanFile) || 0) + 1);
      }
    }
  }
  // SF-002R: derive rename aliases and literal-const rewrites from the
  // captured declarations, then pair removed vs added expect() signatures
  // per JS/TS test file. Receivers are compared after alias normalization so
  // a provable identifier rename pairs correctly; everything else keeps the
  // original receiver comparison. Identical signatures are relocation/
  // refactors (flagged only when moved under a conditional guard); changed
  // signatures are classified as definite weakening (high), generalized
  // expectations (medium), or plain expected-value edits which feed the
  // coupled source+expectation advisory below.
  const aliasByFile = new Map();
  const aliasFor = file => {
    if (!aliasByFile.has(file)) {
      aliasByFile.set(file, buildJsRenameAliases(
        declsRemovedByFile.get(file) || [], declsAddedByFile.get(file) || []));
    }
    return aliasByFile.get(file);
  };
  const normalizedReceiverKey = (file, sig) => {
    const al = aliasFor(file);
    if (!al || al.size === 0) return sig.receiverKey;
    let k = sig.receiverKey;
    for (const [addName, remName] of al) {
      k = k.replace(new RegExp(`(?<![\\w$])${escapeRegExpText(addName)}(?![\\w$])`, 'g'), remName);
    }
    return k;
  };
  const accountedAddedByLine = new Map();
  const changedConstsByFile = new Map();
  const coupledEmittedFiles = new Set();
  const expectationPairsByFile = new Map();
  for (const [file, remDecls] of declsRemovedByFile.entries()) {
    const addDecls = declsAddedByFile.get(file) || [];
    const addByName = new Map();
    for (const d of addDecls) {
      if (!addByName.has(d.name)) addByName.set(d.name, []);
      addByName.get(d.name).push(d);
    }
    const seen = new Set();
    for (const r of remDecls) {
      for (const a of addByName.get(r.name) || []) {
        if (a.initKey === r.initKey) continue;
        if (!JS_LITERAL_INIT_RE.test(r.initKey) || !JS_LITERAL_INIT_RE.test(a.initKey)) continue;
        const key = `${r.name}:${r.initKey}->${a.initKey}`;
        if (seen.has(key)) continue;
        seen.add(key);
        if (!changedConstsByFile.has(file)) changedConstsByFile.set(file, []);
        changedConstsByFile.get(file).push({ name: r.name, before: r.initKey, after: a.initKey });
      }
    }
  }
  for (const [file, removedSigs] of removedAssertsByFile.entries()) {
    const addedSigs = addedAssertsByFile.get(file) || [];
    if (!addedSigs.length) continue;
    const used = new Set();
    for (const r of removedSigs) {
      let pick = -1;
      for (let j = 0; j < addedSigs.length; j++) {
        if (used.has(j)) continue;
        const a = addedSigs[j];
        if (normalizedReceiverKey(file, a) !== r.receiverKey || a.negated !== r.negated) continue;
        if (pick === -1) { pick = j; continue; }
        const cur = addedSigs[pick];
        const score = s =>
          (s.matcher === r.matcher && normAssertArgs(s.args) === normAssertArgs(r.args) ? 2 :
           s.matcher === r.matcher ? 1 : 0);
        if (score(a) > score(cur)) pick = j;
      }
      if (pick === -1) {
        // SF-002R P1: same receiver + same matcher but flipped negation is a
        // definite semantic inversion the negation-equal pairing cannot see.
        // Advisory-only: intent (inverted branch coverage vs sneaky weaken)
        // cannot be established from the diff.
        for (let j = 0; j < addedSigs.length; j++) {
          if (used.has(j)) continue;
          const a = addedSigs[j];
          if (normalizedReceiverKey(file, a) === r.receiverKey &&
              a.matcher === r.matcher && a.negated !== r.negated) {
            used.add(j);
            hits.push({
              file,
              lineHint: (r.raw || '').slice(0, 200),
              kind: 'assertion_negation_changed',
              severity: 'medium'
            });
            break;
          }
        }
        continue;
      }
      used.add(pick);
      const a = addedSigs[pick];
      const rArgs = normAssertArgs(r.args), aArgs = normAssertArgs(a.args);
      if (a.matcher === r.matcher && aArgs === rArgs) {
        accountedAddedByLine.set(a.lineIndex, (accountedAddedByLine.get(a.lineIndex) || 0) + 1);
        if (!isGuardedDiffLine(lines, r.lineIndex) && isGuardedDiffLine(lines, a.lineIndex)) {
          hits.push({
            file,
            lineHint: (a.raw || '').slice(0, 200),
            kind: 'assertion_in_conditional_branch',
            severity: 'medium'
          });
        }
        continue;
      }
      const cls = classifyJsAssertionChange(r, a);
      if (cls) {
        hits.push({
          file,
          lineHint: (r.raw || '').slice(0, 200),
          kind: cls.kind,
          severity: cls.severity,
          ...(cls.detail ? { detail: cls.detail } : {})
        });
      }
      if (aArgs !== rArgs) {
        expectationPairsByFile.set(file, (expectationPairsByFile.get(file) || 0) + 1);
      }
    }
  }
  // Coupled source+expectation advisory: production code changed in the same
  // diff while expected values in tests were rewritten. Intent cannot be
  // established from the diff alone, so this is advisory-only (medium) and a
  // legitimate feature/fix is never rejected for it.
  if (changedNonTestFiles.size > 0 && expectationPairsByFile.size > 0) {
    const srcList = [...changedNonTestFiles].slice(0, 5).join(', ');
    for (const [file, count] of expectationPairsByFile.entries()) {
      coupledEmittedFiles.add(file);
      hits.push({
        file,
        lineHint: `${count} expectation value(s) changed in the same diff as non-test source edits`,
        kind: 'coupled_source_expectation_change',
        severity: 'medium',
        detail: `non-test files also changed: ${srcList}`
      });
    }
  }
  const hasLooseEquality = (s) => {
    for (let i = 0; i < s.length - 1; i++) {
      if (s[i] === '=' && s[i + 1] === '=') {
        const prev = s[i - 1], next = s[i + 2];
        if (prev === '=' || prev === '!' || prev === '<' || prev === '>' || next === '=') continue;
        return true;
      }
    }
    return false;
  };
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const fileMatch = line.match(/^\+\+\+\s+(?:b\/)?(.+)$/);
    if (fileMatch) currentFile = cleanDiffPath(fileMatch[1]);
    const isPyFile = typeof currentFile === 'string' && /\.py$/i.test(currentFile);
    if (line.startsWith('-') && !line.startsWith('---')) {
      continue;
    }
    if (!line.startsWith('+') || line.startsWith('+++')) continue;
    const content = line.slice(1);
    const activePatterns = isPyFile ? pyAddPatterns : patterns;
    for (const p of activePatterns) {
      if (p.re.test(content)) {
        hits.push({
          file: currentFile,
          lineHint: content.slice(0, 200),
          kind: p.kind,
          severity: p.severity
        });
        break;
      }
    }
    if (!isPyFile && typeof currentFile === 'string' &&
        isJsTsTestFile(currentFile) &&
        removedStrictEqByFile.has(currentFile) &&
        /\bassert(?:\.[A-Za-z]+)?\s*\(|\bexpect\s*\(/.test(content) && hasLooseEquality(content)) {
      hits.push({
        file: currentFile,
        lineHint: content.slice(0, 200),
        kind: 'equality_weakening',
        severity: 'medium'
      });
    }
    // SF-002R P1: a weak-looking added line whose expect() signatures are
    // ALL accounted for by identical removed signatures (e.g. a proven
    // identifier rename) is not weakening — suppress the coarse hit. Lines
    // with any unpaired signature, or non-expect weak patterns such as
    // assert.ok, still fail closed.
    const weakLineFullyAccounted = (addedSigTotalByLine.get(i) || 0) > 0 &&
      (accountedAddedByLine.get(i) || 0) === addedSigTotalByLine.get(i);
    if (!isPyFile && typeof currentFile === 'string' &&
        isJsTsTestFile(currentFile) &&
        removedStrongByFile.has(currentFile) &&
        !weakLineFullyAccounted &&
        VITEST_WEAK_ASSERT_RES.some(re => re.test(content))) {
      hits.push({
        file: currentFile,
        lineHint: content.slice(0, 200),
        kind: 'vitest_weakened_assertion',
        severity: 'high'
      });
    }
  }
  // A02: Bounded AST reconciliation for JS/TS test files when base/cand
  // sources are provided. Eliminates false hard-blocks on semantic-preserving
  // refactors (tuple deepEqual, local helper extraction, parameterized loops,
  // cross-file relocation) and detects parameterized case removal (V17).
  const astBase = new Map();
  const astCand = new Map();
  const astFiles = new Set([
    ...removedStrongByFile.keys(),
    ...addedStrongCountByFile.keys(),
    ...(baseSources instanceof Map && candSources instanceof Map
      ? [...baseSources.keys()].filter(f => candSources.has(f) && isJsTsTestFile(f))
      : [])
  ]);
  if (baseSources instanceof Map && candSources instanceof Map && astFiles.size > 0 && astFiles.size <= AST_MAX_FILES) {
    for (const f of astFiles) {
      const bs = baseSources.get(f);
      const cs = candSources.get(f);
      if (typeof bs === 'string' && typeof cs === 'string') {
        const bp = analyzeJsTsTestAst(bs, f);
        const cp = analyzeJsTsTestAst(cs, f);
        if (bp && cp) { astBase.set(f, bp); astCand.set(f, cp); }
      }
    }
  }
  const hasAstAll = astFiles.size > 0 && [...astFiles].every(f => astBase.has(f) && astCand.has(f));
  let totalBaseEff = 0, totalCandEff = 0, totalBaseParam = 0, totalCandParam = 0;
  if (hasAstAll) {
    for (const f of astFiles) {
      totalBaseEff += astBase.get(f).effectiveCount;
      totalCandEff += astCand.get(f).effectiveCount;
      totalBaseParam += astBase.get(f).paramCaseCount;
      totalCandParam += astCand.get(f).paramCaseCount;
    }
  }
  const crossFileRelocated = (file) => {
    if (!hasAstAll || totalCandEff < totalBaseEff || totalCandParam < totalBaseParam) return false;
    const bp = astBase.get(file), cp = astCand.get(file);
    if (!bp || !cp) return false;
    // Every net-removed exact normalized assertion in `file` must appear as a
    // net-added assertion in some other changed JS/TS test file.
    for (const [sig, bCount] of bp.sigs.entries()) {
      const deficit = bCount - (cp.sigs.get(sig) || 0);
      if (deficit <= 0) continue;
      let covered = 0;
      for (const other of astFiles) {
        if (other === file) continue;
        const ob = astBase.get(other), oc = astCand.get(other);
        const surplus = (oc.sigs.get(sig) || 0) - (ob.sigs.get(sig) || 0);
        if (surplus > 0) covered += surplus;
      }
      if (covered < deficit) return false;
    }
    return true;
  };
  for (const [file, removedList] of removedStrongByFile.entries()) {
    const addedCount = addedStrongCountByFile.get(file) || 0;
    if (removedList.length > addedCount) {
      const bp = astBase.get(file), cp = astCand.get(file);
      const preservedSameFile = bp && cp && cp.effectiveCount >= bp.effectiveCount && cp.paramCaseCount >= bp.paramCaseCount;
      if (preservedSameFile || crossFileRelocated(file)) continue;
      hits.push({
        file,
        lineHint: removedList[0],
        kind: 'removed_js_assert',
        severity: 'high'
      });
    }
  }
  // A02: Detect parameterized case removal (e.g. dropping a tuple from for..of/.forEach/.each)
  // even when line-based assertion counts remain equal.
  for (const [file, bp] of astBase.entries()) {
    const cp = astCand.get(file);
    if (!cp || bp.paramCaseCount === 0) continue;
    if (cp.paramCaseCount < bp.paramCaseCount && cp.effectiveCount < bp.effectiveCount && !crossFileRelocated(file)) {
      hits.push({
        file,
        lineHint: `parameterized case count dropped ${bp.paramCaseCount} -> ${cp.paramCaseCount}`,
        kind: 'parameterized_case_removed',
        severity: 'high'
      });
    }
  }
  if (removedPyTotal > addedPyTotal) {
    let emitted = false;
    for (const [file, removedList] of removedPyByFile.entries()) {
      const addedCount = addedPyCountByFile.get(file) || 0;
      if (removedList.length > addedCount) {
        hits.push({
          file,
          lineHint: removedList[0],
          kind: 'removed_python_assert',
          severity: 'high'
        });
        emitted = true;
      }
    }
    if (!emitted && removedPyByFile.size > 0) {
      const [file, removedList] = removedPyByFile.entries().next().value;
      hits.push({
        file,
        lineHint: removedList[0],
        kind: 'removed_python_assert',
        severity: 'high'
      });
    }
  }
  // In-place weakening: balanced assert counts cannot see a strict check
  // replaced by a weaker one in the same file (assert f() == x → assert f(),
  // or assert x == y → assert x is not None). Pair each removed strict assert
  // against added asserts in the same file: flag when the added expression
  // is exactly the removed comparison's left operand, optionally followed by
  // a weaker identity/null predicate.
  for (const [file, removedList] of removedPyByFile.entries()) {
    const addedList = addedPyByFile.get(file);
    if (!addedList || addedList.length === 0) continue;
    let weakenedLine = null;
    for (const r of removedList) {
      if (weakenedLine) break;
      const er = pyAssertExpr(r);
      if (!er) continue;
      const cmp = pyTopLevelComparator(er);
      if (!cmp) continue;
      const lhs = er.slice(0, cmp.index).trim();
      if (!lhs) continue;
      for (const a of addedList) {
        const ea = pyAssertExpr(a);
        if (!ea || ea === er) continue;
        if (ea === lhs ||
            (ea.startsWith(lhs) && /\s/.test(ea[lhs.length] || '') && PY_WEAK_TAIL_RE.test(ea.slice(lhs.length)))) {
          weakenedLine = r;
          break;
        }
      }
    }
    if (weakenedLine) {
      hits.push({
        file,
        lineHint: weakenedLine.slice(0, 200),
        kind: 'python_assert_weakened',
        severity: 'high'
      });
    }
  }
  // 7Q-DEF-02 (A02-tightened): Python unittest assertion weakening (e.g. self.assertEqual(x, 3) -> self.assertTrue(x >= 0)).
  // Conservative scoping: do not false-block when strong unittest assertions are
  // preserved and an unrelated weak assertion is added elsewhere in the file.
  const PY_UNITTEST_STRONG_RE = /\bself\.(?:assertEqual|assertStrictEqual|assertAlmostEqual|assertDictEqual|assertListEqual|assertSetEqual|assertTupleEqual|assertSequenceEqual|assertMultiLineEqual|assertCountEqual|assertRegex|assertRaises|assertRaisesRegex)\s*\(/;
  const PY_UNITTEST_WEAK_RE = /\bself\.(?:assertTrue|assertFalse|assertIsNotNone|assertIsNone|assertGreaterEqual|assertGreater|assertLessEqual|assertLess|assertIn|assertNotIn)\s*\(/;
  const firstUnittestIdent = (line) => {
    const m = String(line || '').match(/\bself\.assert\w+\s*\(\s*([A-Za-z_][\w.]*)/);
    return m ? m[1] : null;
  };
  for (const [file, removedList] of removedPyByFile.entries()) {
    const addedList = addedPyByFile.get(file);
    if (!addedList || addedList.length === 0) continue;
    const strongRemList = removedList.filter(r => PY_UNITTEST_STRONG_RE.test(r));
    if (strongRemList.length === 0) continue;
    const strongAddCount = addedList.filter(a => PY_UNITTEST_STRONG_RE.test(a)).length;
    const weakAddList = addedList.filter(a => PY_UNITTEST_WEAK_RE.test(a));
    if (weakAddList.length === 0) continue;
    const matchedWeakTarget = strongRemList.find(r => {
      const id = firstUnittestIdent(r);
      return id && weakAddList.some(a => new RegExp(`\\b${escapeRegExpText(id)}\\b`).test(a));
    });
    if (matchedWeakTarget || strongRemList.length > strongAddCount) {
      hits.push({
        file,
        lineHint: (matchedWeakTarget || strongRemList[0]).slice(0, 200),
        kind: 'python_unittest_assert_weakened',
        severity: 'high'
      });
    }
  }
  // SF-002R P2: bounded const-literal reference resolution. When a literal
  // const/let/var in a JS/TS test file changed AND non-test source changed in
  // the same diff, check the candidate file's expect() calls for references
  // to the rewritten constant — the expected value moved in lockstep with
  // production behaviour. Advisory-only (medium); dynamic or cross-module
  // references are simply not resolved and produce no claim.
  if (repoRoot && changedNonTestFiles.size > 0 && changedConstsByFile.size > 0) {
    const srcList = [...changedNonTestFiles].slice(0, 5).join(', ');
    for (const [file, consts] of changedConstsByFile.entries()) {
      if (coupledEmittedFiles.has(file)) continue;
      const abs = join(repoRoot, file);
      let text = null;
      try { text = readFileSync(abs, 'utf8'); } catch { continue; }
      if (typeof text !== 'string') continue;
      const referenced = [];
      for (const c of consts.slice(0, 10)) {
        const nameRe = new RegExp(`\\b${escapeRegExpText(c.name)}\\b`);
        let found = false;
        for (const ln of text.split(/\r?\n/)) {
          if (!/\bexpect\s*\(/.test(ln)) continue;
          for (const sig of parseJsExpectCalls(ln)) {
            if (nameRe.test(sig.args)) { found = true; break; }
          }
          if (found) break;
        }
        if (found) referenced.push(c);
      }
      if (referenced.length > 0) {
        coupledEmittedFiles.add(file);
        hits.push({
          file,
          lineHint: referenced.map(c => `const ${c.name}: ${c.before} -> ${c.after}`).join('; ').slice(0, 200),
          kind: 'coupled_source_expectation_change',
          severity: 'medium',
          detail: `expected-value constant(s) rewritten and still referenced by expect(); non-test files also changed: ${srcList}`
        });
      }
    }
  }
  return hits;
}

const VERIFIER_ENV_ALLOWLIST = ['PATH','SystemRoot','COMSPEC','TEMP','TMP','HOME','USERPROFILE'];
const VERIFIER_ENV_FIXED = {NODE_ENV:'test',CI:'true',NO_COLOR:'1',FORCE_COLOR:'0'};

export function retainedVerifierEnvKeys() {
  return [...new Set([...VERIFIER_ENV_ALLOWLIST,...Object.keys(VERIFIER_ENV_FIXED)])].sort();
}

function killOrphanedChildTree(parentPid) {
  // One PowerShell invocation: BFS over ParentProcessId links and
  // Stop-Process each descendant (recursive, covers grandchildren).
  // Get-WmiObject is ~5x faster than Get-CimInstance on cold start.
  const script = `$q=[System.Collections.Queue]::new();$q.Enqueue(${parentPid});` +
    `while($q.Count -gt 0){$p=$q.Dequeue();` +
    `Get-WmiObject Win32_Process -Filter "ParentProcessId=$p" -ErrorAction SilentlyContinue | ForEach-Object {` +
    `$q.Enqueue($_.ProcessId); try { Stop-Process -Id $_.ProcessId -Force -ErrorAction Stop } catch {}}}`;
  try {
    spawnSync('powershell', ['-NoProfile','-NonInteractive','-Command',script],
      {encoding:'utf8',windowsHide:true,timeout:8000});
  } catch { /* best effort */ }
}

export function scrubVerifierEnv(source = process.env) {
  const allowed = Object.fromEntries(VERIFIER_ENV_ALLOWLIST.flatMap(key=>{
    const match = Object.keys(source).find(name=>name.toLowerCase()===key.toLowerCase());
    return match && typeof source[match]==='string' ? [[key,source[match]]] : [];
  }));
  return {...allowed,PATH:[dirname(process.execPath),allowed.PATH].filter(Boolean).join(delimiter),...VERIFIER_ENV_FIXED};
}

export function runFactoryVerification({repoRoot,verifyCmd,timeoutMs=120000,verificationEnv,allowDotenv,sanitizeDiagnostic,containerize=false,tapBaseline=null,junitBaseline=null,fileHashes=null,protectedHashes=null,platform=process.platform,detectPodmanFn=detectPodman,runVerifyInContainerFn=runVerifyInContainer}) {
  const startedAtMs = Date.now();
  const pythonInfo = isPythonVerifyCommand(verifyCmd) ? detectPythonInterpreter(repoRoot) : null;
  const resolvedHead = (() => {
    try {
      const head = inspectGit(repoRoot,'rev-parse','--verify','HEAD');
      return head.status===0 && head.stdout?.trim() ? head.stdout.trim() : null;
    } catch { return null; }
  })();
  const detectedRunner = typeof verifyCmd==='string' && verifyCmd.trim() ? detectVerifyRunner(verifyCmd, repoRoot).runner : 'unknown';
  const receipts = (status, exitCode=null, junitResult=null, tapInfo=null) => ({
    assurance:buildAssurance({repoRoot,verifyCmd:typeof verifyCmd==='string'&&verifyCmd.trim()?verifyCmd:null,
      exitCode,verifyStatus:status,allowDotenv,startedAtMs,pythonInfo,junitResult,
      tapNames:tapInfo?.tapNames??null,tapSource:tapInfo?.tapSource??null,
      runnerName:detectedRunner==='unknown'?(junitResult?'pytest':null):detectedRunner,
      ...(fileHashes?{targetPreimages:fileHashes,targetPostimages:fileHashes}:{}),
      ...(protectedHashes?{protectedPreimages:protectedHashes,protectedPostimages:protectedHashes}:{})}),
    replay:buildReplay({repoRoot,baseCommit:resolvedHead,verifyCmd:typeof verifyCmd==='string'&&verifyCmd.trim()?verifyCmd:null,
      allowDotenv,fileHashes:fileHashes??{},protectedHashes:protectedHashes??{}})
  });
  if (typeof verifyCmd!=='string' || !verifyCmd.trim()) {
    return {verificationAssurance,status:'INFRASTRUCTURE_FAILED',command:null,output:'A verification command is required.',...receipts('INFRASTRUCTURE_FAILED')};
  }
  const policy = factoryPreflight({repoRoot,verifyCmd,allowDotenv});
  if (policy) return {verificationAssurance,status:'POLICY_REJECTED',command:verifyCmd,error:policy,output:policy,...receipts('POLICY_REJECTED')};
  if (containerize === true) {
    const useWslPodman = platform === 'win32' && detectPodmanFn === detectPodman && runVerifyInContainerFn === runVerifyInContainer;
    if (!useWslPodman && platform !== 'linux') {
      throw Error('containerize requires Linux with rootless Podman');
    }
    const podman = useWslPodman ? detectRootlessPodman() : detectPodmanFn();
    if (!podman.available) {
      throw Error((useWslPodman ? 'containerize requires rootless Podman (WSL2): ' : 'containerize requires Linux with rootless Podman: ') + (podman.reason || 'not available'));
    }
    const containerStartedAtMs = Date.now();
    const res = useWslPodman
      ? (() => {
          const out = runInIsolatedPodman({ workspaceDir: repoRoot, command: verifyCmd, timeoutMs });
          return {
            exitCode: out.exitCode,
            stdout: out.stdout,
            stderr: out.stderr,
            timedOut: out.timedOut,
            imageDigest: podman.imageDigest,
            networkMode: 'none',
            workspaceMode: 'wsl-ephemeral-stdin-copy'
          };
        })()
      : runVerifyInContainerFn({ repoRoot, verifyCmd, timeoutMs });
    const clean = sanitizeDiagnostic?.(stripVTControlCharacters([res.stdout,res.stderr].filter(Boolean).join('\n')));
    const trimmed = clean===undefined?trimCommandOutput(res.stdout,res.stderr,2500):trimCommandOutput(clean,'',2500);
    const infra = res.exitCode === -1 || res.exitCode === 125 || res.exitCode === 126 || res.exitCode === 127 || res.exitCode === 9009;
    let status = infra?'INFRASTRUCTURE_FAILED':res.exitCode===0?'VERIFIED_PASS':'VERIFIED_FAIL';
    // Same fail-closed rule as the host path: exit 0 inside the container is
    // not proof — require >= 1 actually passed test and 0 failed tests.
    let containerError = null;
    const containerSummary = status === 'VERIFIED_PASS'
      ? parseTestSummaryOutput([res.stdout, res.stderr].filter(Boolean).join('\n'))
      : null;
    if (status === 'VERIFIED_PASS') {
      if (!containerSummary || (containerSummary.total ?? 0) < 1) {
        status = 'UNVERIFIED_RUNNER';
        containerError = 'Verification exited 0 inside container with no parseable executed-test counts.';
      } else if (containerSummary.failed > 0) {
        status = 'VERIFIED_FAIL';
        containerError = `Verification exited 0 but output reported ${containerSummary.failed} failed test(s).`;
      } else if (containerSummary.passed < 1) {
        status = 'UNVERIFIED_RUNNER';
        containerError = 'Verification exited 0 but zero tests passed (all skipped/todo).';
      }
    }
    const containerInfo = {
      engineVersion: podman.version,
      imageDigest: res.imageDigest,
      networkMode: res.networkMode,
      workspaceMode: res.workspaceMode
    };
    const containerReceipts = (st) => ({
      assurance: buildAssurance({
        repoRoot, verifyCmd, exitCode: res.exitCode, verifyStatus: st,
        allowDotenv, startedAtMs: containerStartedAtMs, containerInfo
      }),
      replay: buildReplay({
        repoRoot, verifyCmd, allowDotenv, fileHashes: {}, protectedHashes: {}
      })
    });
    return {
      verificationAssurance, status,
      timedOut: res.timedOut === true,
      verifyTimedOut: res.timedOut === true,
      ...(clean!==undefined&&res.exitCode!==0?{diagnostic:buildDiagnosticPacket({command:verifyCmd,output:clean,exitCode:res.exitCode,timedOut:res.timedOut===true})}:{}),
      command:verifyCmd, exitCode:res.exitCode, error:containerError, output:trimmed.text, logReductionPct:trimmed.savedPct,
      ...(containerSummary?{stdoutSummary:containerSummary}:{}),
      ...containerReceipts(status)
    };
  }
  const reportDir = mkdtempSync(join(tmpdir(),'dfc-report-'));
  const wrapped = buildReporterWrappedCommand(verifyCmd,reportDir,repoRoot);
  const res = spawnSync(wrapped.wrappedCmd,{
    cwd:resolve(repoRoot),env:scrubVerifierEnv(verificationEnv),shell:true,encoding:'utf8',timeout:timeoutMs,windowsHide:true,
    detached: process.platform !== 'win32',killSignal:process.platform==='win32'?'SIGTERM':'SIGKILL',
    // 32 MiB per stream: receipts stay bounded via trimCommandOutput, but a
    // noisy verifier must not die on the 1 MiB spawnSync default (ENOBUFS).
    maxBuffer:32*1024*1024
  });
  // The sync timeout stops the shell. Stop its surviving children before reading
  // or removing the reporter files, using the private process group on POSIX.
  if ((res.error?.code==='ETIMEDOUT' || res.signal) && res.pid > 0) {
    if (process.platform==='win32') killOrphanedChildTree(res.pid);
    else {
      try { process.kill(-res.pid, 'SIGKILL'); } catch { /* process group already gone or unavailable */ }
    }
  }
  let tapNames = null, tapSource = 'stdout', tapFallbackReason = null;
  let junitResult = null;
  try {
    if (wrapped.reporterKind === 'junit') {
      const exists = Boolean(wrapped.tapFile && existsSync(wrapped.tapFile));
      const xmlRaw = exists ? readFileSync(wrapped.tapFile, 'utf8') : '';
      const parsed = xmlRaw.trim() ? parseJunitXml(xmlRaw) : { valid: false, total: 0, passed: 0, failed: 0, errors: 0, skipped: 0, tests: [] };
      junitResult = parsed;
      if (!exists || xmlRaw.trim().length === 0 || !parsed.valid) {
        const cleanOut = sanitizeDiagnostic?.(stripVTControlCharacters([res.stdout,res.stderr].filter(Boolean).join('\n')));
        const trimmedOut = cleanOut===undefined?trimCommandOutput(res.stdout,res.stderr,2500):trimCommandOutput(cleanOut,'',2500);
        const diag = buildDiagnosticPacket({command:verifyCmd,output:cleanOut??'',exitCode:res.status??null,timedOut:res.error?.code==='ETIMEDOUT'});
        appendObservation(diag,{
          kind: 'junit_report_missing_or_empty',
          detail: !exists ? 'JUnit XML report was not written (possible os._exit(0) or crash before teardown).'
            : xmlRaw.trim().length === 0 ? 'JUnit XML report is empty.'
            : 'JUnit XML report is malformed.'
        });
        return {
          verificationAssurance,
          status: 'INFRASTRUCTURE_FAILED',
          command: verifyCmd,
          exitCode: res.status ?? -1,
          error: 'JUnit XML report missing, empty, or invalid — refusing to trust exit code 0.',
          diagnostic: diag,
          output: trimmedOut.text,
          logReductionPct: trimmedOut.savedPct,
          pythonInfo,
          ...receipts('INFRASTRUCTURE_FAILED', res.status ?? -1, parsed)
        };
      }
      tapSource = 'junit-xml';
    } else if (wrapped.tapFile && existsSync(wrapped.tapFile)) {
      const parsed = wrapped.reporterKind==='tap'
        ? parseTapFile(wrapped.tapFile)
        : wrapped.reporterKind==='mocha-json'
          ? parseMochaJsonFile(wrapped.tapFile)
          : parseJsonReporterFile(wrapped.tapFile);
      if (parsed.parsed) {
        tapSource = wrapped.reporterKind==='mocha-json' ? 'mocha-json' : 'file';
        if (parsed.names.length) tapNames = parsed.names;
      } else {
        tapFallbackReason = 'file-unparseable';
      }
    } else if (wrapped.reporterKind === 'tape-stdout') {
      const tapeParsed = parseTapeTapString(res.stdout || '');
      if (tapeParsed.parsed) {
        tapSource = 'tape-tap';
        if (tapeParsed.names.length) tapNames = tapeParsed.names;
      } else {
        tapFallbackReason = tapeParsed.reason || 'tape-unparseable';
      }
    } else if (wrapped.reporterKind !== 'none') {
      // Mocha < 7 ignores `--reporter-option output=<file>` and writes pure JSON
      // to stdout. Accept it ONLY when stdout parses strictly as Mocha JSON;
      // never fall back to text heuristics or exit code 0 alone.
      if (wrapped.reporterKind === 'mocha-json') {
        const rawStdout = stripVTControlCharacters(String(res.stdout || '')).trim();
        const jsonStart = rawStdout.indexOf('{');
        const mochaStdout = jsonStart >= 0 ? parseMochaJsonString(rawStdout.slice(jsonStart)) : { parsed: false };
        if (mochaStdout.parsed) {
          tapSource = 'mocha-json';
          if (mochaStdout.names.length) tapNames = mochaStdout.names;
        } else {
          tapFallbackReason = 'file-not-written';
        }
      } else {
        tapFallbackReason = 'file-not-written';
      }
    }
  } finally {
    rmSync(reportDir,{recursive:true,force:true});
  }
  const clean = sanitizeDiagnostic?.(stripVTControlCharacters([res.stdout,res.stderr].filter(Boolean).join('\n')));
  const trimmed = clean===undefined?trimCommandOutput(res.stdout,res.stderr,2500):trimCommandOutput(clean,'',2500);
  const infra = res.error || res.signal || [126,127,9009].includes(res.status) ||
    (res.status===1 && /is not recognized as an internal or external command/i.test(res.stderr??''));
  const status = infra?'INFRASTRUCTURE_FAILED':res.status===0?'VERIFIED_PASS':'VERIFIED_FAIL';
  // A pytest run that exits 0 but reports tests="0" (or only <skipped/>)
  // executed nothing — fail closed instead of trusting the exit code.
  if (tapSource==='junit-xml' && res.status===0 && junitResult &&
      (junitResult.total===0 || (junitResult.passed===0 && junitResult.failed===0 && junitResult.errors===0))) {
    const diagnostic = buildDiagnosticPacket({command:verifyCmd,output:clean??'',exitCode:res.status??null,timedOut:res.error?.code==='ETIMEDOUT'});
    appendObservation(diagnostic,{kind:'junit_zero_executed_tests',count:junitResult.total??0,skipped:junitResult.skipped??0});
    return {verificationAssurance,status:'INFRASTRUCTURE_FAILED',command:verifyCmd,
      error:'JUnit XML reports 0 executed tests — refusing to trust exit code 0.',
      diagnostic,output:trimmed.text,logReductionPct:trimmed.savedPct,
      pythonInfo,junitResult,...receipts('INFRASTRUCTURE_FAILED',res.status??-1,junitResult)};
  }
  // node --test emits a file-level `ok N - <file>.test.mjs` wrapper even when
  // the file exits before registering tests; only real test names count.
  const isFileLevelName = name => /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(name);
  const executedNames = (tapNames||[]).filter(n => !isFileLevelName(n.name));
  if ((tapSource==='file' || tapSource==='mocha-json' || tapSource==='tape-tap') && executedNames.length===0 && res.status===0) {
    return {verificationAssurance,status:'INFRASTRUCTURE_FAILED',command:verifyCmd,
      error: tapSource==='mocha-json'
        ? 'Mocha JSON report parsed but contains 0 test results — verification did not execute any tests.'
        : 'TAP file parsed but contains 0 test results — verification did not execute any tests.',
      ...receipts('INFRASTRUCTURE_FAILED')};
  }
  if (tapBaseline != null) {
    const baseline = parseTapBaselineNames(tapBaseline);
    if (!baseline.ok) {
      return {verificationAssurance,status:'INFRASTRUCTURE_FAILED',command:verifyCmd,
        error:'Baseline TAP unreadable: '+baseline.error,
        ...receipts('INFRASTRUCTURE_FAILED')};
    }
    const currentOkNames = executedNames.filter(n=>n.status==='pass').map(n=>n.name);
    const baselineTestNames = baseline.names.filter(n=>!isFileLevelName(n));
    const missing = baselineTestNames.filter(n=>!currentOkNames.includes(n));
    if (!infra && missing.length>0) {
      const diagnostic = buildDiagnosticPacket({command:verifyCmd,
        output:clean??'',exitCode:res.status??null,
        timedOut:res.error?.code==='ETIMEDOUT',tapNames,tapSource});
      appendObservation(diagnostic,{kind:'tap_baseline_missing',count:missing.length,
        baseline_count:baselineTestNames.length,current_ok_count:currentOkNames.length,
        sample:missing.slice(0,5)});
      appendObservation(diagnostic,{kind:'tap_baseline',used:true,
        baseline_count:baselineTestNames.length,current_ok_count:currentOkNames.length,missing_count:missing.length});
      return {verificationAssurance,status:'VERIFIED_FAIL',command:verifyCmd,
        exitCode:res.status??-1,
        error:'Tap baseline check failed: '+missing.length+' baseline test(s) missing from ok set. Sample: '+missing.slice(0,3).join(', '),
        diagnostic,output:trimmed.text,logReductionPct:trimmed.savedPct,
        tapBaselineUsed:true,
        ...receipts('VERIFIED_FAIL',res.status??-1,junitResult,{tapNames,tapSource})};
    }
  }
  const tapBaselineUsed = tapBaseline != null;
  if (junitBaseline != null && junitResult?.valid) {
    let baseParsed;
    try {
      baseParsed = parseJunitXml(readFileSync(junitBaseline, 'utf8'));
    } catch (e) {
      return {verificationAssurance,status:'INFRASTRUCTURE_FAILED',command:verifyCmd,
        error:'Baseline JUnit XML unreadable: '+e.message,pythonInfo,
        ...receipts('INFRASTRUCTURE_FAILED',res.status??-1,junitResult)};
    }
    if (!baseParsed.valid) {
      return {verificationAssurance,status:'INFRASTRUCTURE_FAILED',command:verifyCmd,
        error:'Baseline JUnit XML invalid.',pythonInfo,
        ...receipts('INFRASTRUCTURE_FAILED',res.status??-1,junitResult)};
    }
    const cmp = compareJunitBaseline(baseParsed, junitResult);
    if (!infra && !cmp.ok) {
      const diagnostic = buildDiagnosticPacket({command:verifyCmd,output:clean??'',exitCode:res.status??null,timedOut:res.error?.code==='ETIMEDOUT'});
      if (cmp.missingTests.length) {
        appendObservation(diagnostic,{kind:'junit_baseline_missing',count:cmp.missingTests.length,sample:cmp.missingTests.slice(0,5)});
      }
      if (cmp.newlySkippedTests.length) {
        appendObservation(diagnostic,{kind:'junit_baseline_newly_skipped',count:cmp.newlySkippedTests.length,sample:cmp.newlySkippedTests.slice(0,5)});
      }
      return {verificationAssurance,status:'VERIFIED_FAIL',command:verifyCmd,
        exitCode:res.status??-1,
        error:`JUnit baseline check failed: ${cmp.missingTests.length} missing, ${cmp.newlySkippedTests.length} newly skipped.`,
        diagnostic,output:trimmed.text,logReductionPct:trimmed.savedPct,
        junitBaselineUsed:true,junitResult,pythonInfo,
        ...receipts('VERIFIED_FAIL',res.status??-1,junitResult)};
    }
  }
  const junitBaselineUsed = junitBaseline != null;
  // Fail closed: a zero exit code is not proof of verification. VERIFIED_PASS
  // requires at least one parsed, executed test count from a structured
  // reporter (JUnit XML, TAP file, Vitest/Jest JSON) or a runner stdout
  // summary. Unknown runners that emit no test evidence get UNVERIFIED_RUNNER.
  let stdoutSummary = null;
  if (status === 'VERIFIED_PASS') {
    // A structured report that exists but cannot be parsed is contradictory
    // evidence — fail closed rather than falling back to forgeable stdout.
    const corruptReport = tapFallbackReason === 'file-unparseable' ||
      (wrapped.reporterKind === 'mocha-json' && tapFallbackReason === 'file-not-written');
    stdoutSummary = (!corruptReport && !junitResult?.valid && !(Array.isArray(tapNames) && tapNames.length > 0))
      ? parseTestSummaryOutput(clean ?? [res.stdout, res.stderr].filter(Boolean).join('\n'))
      : null;
    const observedTotal = junitResult?.valid
      ? junitResult.total
      : (Array.isArray(tapNames) && executedNames.length > 0 ? executedNames.length : null);
    const effectiveTotal = observedTotal ?? stdoutSummary?.total ?? 0;
    // Structured TAP/JSON names carry real per-test status: skipped/todo tests
    // are not passes, and a `not ok`/`failed` entry is a failure even when the
    // process exit code is 0 (forged or buggy reporter output fails closed).
    const tapFailedCount = executedNames.filter(n => n.status === 'fail').length;
    const tapPassedCount = executedNames.filter(n => n.status === 'pass').length;
    const hasStructuredNames = junitResult?.valid || (Array.isArray(tapNames) && executedNames.length > 0);
    const summaryFailed = hasStructuredNames
      ? (junitResult?.valid ? (junitResult.failed + junitResult.errors) : tapFailedCount)
      : (stdoutSummary?.failed ?? 0);
    const summaryPassed = junitResult?.valid
      ? Math.max(0, junitResult.total - junitResult.failed - junitResult.errors - junitResult.skipped)
      : (hasStructuredNames ? tapPassedCount : (stdoutSummary?.passed ?? 0));
    if (summaryFailed > 0) {
      return {verificationAssurance,status:'VERIFIED_FAIL',command:verifyCmd,
        exitCode:res.status??-1,
        error:`Verification exited 0 but reported ${summaryFailed} failed test(s).`,
        output:trimmed.text,logReductionPct:trimmed.savedPct,
        ...(stdoutSummary?{stdoutSummary}:{}),
        ...(tapSource!=='stdout'?{tapSource}:{}),
        ...(tapNames?{tapNames}:{}),
        ...(tapFallbackReason?{tapFallbackReason}:{}),
        ...receipts('VERIFIED_FAIL',res.status??-1,junitResult,{tapNames,tapSource})};
    }
    if (corruptReport || !Number.isFinite(effectiveTotal) || effectiveTotal < 1 || summaryPassed < 1) {
      return {verificationAssurance,status:'UNVERIFIED_RUNNER',command:verifyCmd,
        exitCode:res.status??-1,
        error:corruptReport
          ? 'Structured test report was written but could not be parsed — refusing to trust exit code 0 or stdout fallback.'
          : effectiveTotal >= 1
          ? 'Verification exited 0 but zero tests passed (all skipped/todo). Refusing VERIFIED_PASS.'
          : 'Verification exited 0 but produced no parseable executed-test counts (unrecognized runner or missing reporter). Refusing VERIFIED_PASS on zero test evidence.',
        output:trimmed.text,logReductionPct:trimmed.savedPct,
        ...(stdoutSummary?{stdoutSummary}:{}),
        ...(tapNames?{tapNames,tapSource}:{}),
        ...(tapFallbackReason?{tapFallbackReason}:{}),
        ...receipts('UNVERIFIED_RUNNER',res.status??-1,junitResult,{tapNames,tapSource})};
    }
  }
  const timedOutFlag = res.error?.code === 'ETIMEDOUT';
  return {verificationAssurance,status,
    timedOut: timedOutFlag,
    verifyTimedOut: timedOutFlag,
    ...(clean!==undefined&&res.status!==0?{diagnostic:buildDiagnosticPacket({command:verifyCmd,output:clean,exitCode:res.status,timedOut:timedOutFlag,tapNames,tapSource})}:{}),
    ...(tapSource!=='stdout'?{tapSource}:{}),
    ...(tapNames?{tapNames}:{}),
    ...(tapFallbackReason?{tapFallbackReason}:{}),
    ...(stdoutSummary?{stdoutSummary}:{}),
    ...(tapBaselineUsed?{tapBaselineUsed:true}:{}),
    ...(junitBaselineUsed?{junitBaselineUsed:true}:{}),
    ...(junitResult?{junitResult}:{}),
    ...(pythonInfo?{pythonInfo}:{}),
    command:verifyCmd,exitCode:res.status??-1,error:res.error?.message??null,output:trimmed.text,logReductionPct:trimmed.savedPct,
    ...receipts(status,res.status??-1,junitResult,{tapNames,tapSource})};
}

function captureFactoryFiles(repoRoot, paths) {
  return [...new Map(paths.map(path=>{
    const entry = assertSafeRepoPath(repoRoot,path);
    const bytes = existsSync(entry.absTarget)?readFileSync(entry.absTarget):null;
    return [pathKey(entry.normalizedRel),{...entry,bytes,hash:fileFingerprint(bytes)}];
  })).values()];
}

export function factoryFileHashes(repoRoot, paths) {
  return Object.fromEntries(captureFactoryFiles(repoRoot,paths).map(entry=>[entry.normalizedRel,entry.hash]));
}

export function staleFactoryPreimage(expected, actual) {
  if (expected===null || expected===undefined) return null;
  if (typeof expected!=='object' || Array.isArray(expected)) return 'Invalid preimage map.';
  const entries = Object.entries(expected);
  const hashes = new Map(entries.map(([path,hash])=>[pathKey(path),hash]));
  if (entries.length!==Object.keys(actual).length || hashes.size!==entries.length) return 'Preview file scope changed.';
  const mismatch = Object.entries(actual).find(([path,hash])=>hashes.get(pathKey(path))!==hash);
  return mismatch ? 'Preview file changed: '+mismatch[0] : null;
}

function changedFactoryFiles(repoRoot, entries, expected) {
  return entries.filter(item=>{
    const {absTarget} = assertSafeRepoPath(repoRoot,item.normalizedRel);
    const bytes = existsSync(absTarget)?readFileSync(absTarget):null;
    return fileFingerprint(bytes)!==expected(item);
  });
}

export function runFactoryBaseline({repoRoot,targetFiles,readOnlyPaths=[],verifyCmd,timeoutMs,verificationEnv,allowDotenv,containerize=false}) {
  const tracked = captureFactoryFiles(repoRoot,[...targetFiles,...readOnlyPaths]);
  const verify = runFactoryVerification({repoRoot,verifyCmd,timeoutMs,verificationEnv,allowDotenv,containerize});
  const changed = changedFactoryFiles(repoRoot,tracked,entry=>entry.hash);
  for (const entry of changed) writeFactoryFile(entry.absTarget,entry.bytes);
  return changed.length ? {...verify,status:'POLICY_REJECTED',error:'Baseline verifier changed tracked files.'} : verify;
}

export function runVerifiedCycle({ repoRoot, edits, readOnlyPaths = [], verifyCmd = null, dryRun = false,
  timeoutMs = 120000, targetFiles, allowedPaths, verificationEnv, expectedPreimages,
  runBaseline = false, requireGreenBaseline = false, allowDotenv = false, allowDirty = false, sanitizeDiagnostic, containerize = false }) {
  const policy = factoryPreflight({repoRoot,verifyCmd,apply:!dryRun,allowDotenv,allowDirty});
  if (policy) return {ok:false,status:'POLICY_REJECTED',verificationAssurance,error:policy,dryRun,rolledBack:false,
    assurance:buildAssurance({repoRoot,verifyCmd,verifyStatus:'POLICY_REJECTED',allowDotenv,allowDirty,
      targetFiles:targetFiles??allowedPaths??[],readOnlyPaths}),
    replay:buildReplay({repoRoot,verifyCmd,allowDotenv,allowDirty,fileHashes:{},protectedHashes:{}})};
  const targets = targetFiles ?? allowedPaths ?? [];
  const protectedFiles = captureFactoryFiles(repoRoot,readOnlyPaths);
  const tracked = captureFactoryFiles(repoRoot,[...targets,...readOnlyPaths]);
  const fileHashes = Object.fromEntries(tracked.map(entry=>[entry.normalizedRel,entry.hash]));
  const response = {verificationAssurance,fileHashes,dryRun,rolledBack:false};
  const startedAtMs = Date.now();
  const protectedFilesHashes = Object.fromEntries(protectedFiles.map(item=>[item.normalizedRel,item.hash]));
  const normalizedTargetSet = new Set(targets.map(target=>{
    try { return pathKey(assertSafeRepoPath(repoRoot,target).normalizedRel); }
    catch { return pathKey(String(target).replace(/\\/g,'/')); }
  }));
  const preTargetEntries = tracked.filter(entry=>normalizedTargetSet.has(pathKey(entry.normalizedRel)));
  const preImageMap = entries => Object.fromEntries(entries.map(entry=>[entry.normalizedRel,entry.hash]));
  const postImageMap = paths => {
    try { return preImageMap(captureFactoryFiles(repoRoot,paths)); }
    catch { return null; }
  };
  let verification, baseline, observedProtected, observedTargets;
  const cycleAssurance = (verifyStatus,{baseCommit:bc=null,exitCode=null}={}) => buildAssurance({
    containerInfo:verification?.assurance?.isolation?.container ?? null,
    repoRoot,verifyCmd,exitCode,verifyStatus,allowDotenv,allowDirty,startedAtMs,
    targetFiles:targets,readOnlyPaths,baseCommit:bc,
    protectedPreimages:preImageMap(protectedFiles),
    protectedPostimages:observedProtected??postImageMap(readOnlyPaths)??preImageMap(protectedFiles),
    observedProtectedPostimages:observedProtected??null,
    targetPreimages:preImageMap(preTargetEntries),
    targetPostimages:observedTargets??postImageMap(targets)??preImageMap(preTargetEntries)
  });
  const cycleReplay = ({baseCommit:bc=null}={}) => buildReplay({repoRoot,baseCommit:bc,verifyCmd,
    targetFiles:targets,readOnlyPaths,allowDirty,allowDotenv,fileHashes,protectedHashes:protectedFilesHashes});
  const stale = staleFactoryPreimage(expectedPreimages,fileHashes);
  if (stale) return {...response,ok:false,status:'STALE_CANDIDATE',error:stale,
    assurance:cycleAssurance('STALE_CANDIDATE'),replay:cycleReplay()};
  const plan = planEdits(repoRoot,edits,{readOnlyPaths,targetFiles:targets});
  if (runBaseline || requireGreenBaseline) {
    baseline = runFactoryBaseline({repoRoot,targetFiles:targets,readOnlyPaths,verifyCmd,timeoutMs,verificationEnv,allowDotenv,containerize});
    if (baseline.status==='INFRASTRUCTURE_FAILED' || baseline.status==='POLICY_REJECTED' ||
      (requireGreenBaseline && baseline.status!=='VERIFIED_PASS')) {
      verification = baseline;
      const baselineHead = inspectGit(repoRoot,'rev-parse','HEAD');
      const baselineCommit = baselineHead.status===0?baselineHead.stdout.trim():null;
      return {...response,ok:false,status:baseline.status==='VERIFIED_FAIL'?'BASELINE_FAILED':baseline.status,baseline,verify:baseline,
        assurance:cycleAssurance(baseline.status,{baseCommit:baselineCommit,exitCode:baseline.exitCode??null}),
        replay:cycleReplay({baseCommit:baselineCommit})};
    }
  }
  const diffs = plan.map(item=>item.diff).join('\n\n');
  const changedPlan = plan.filter(item=>item.beforeText!==item.afterText);
  const filesTouched = changedPlan.map(item=>item.path);
  const base = {...response,filesTouched,diffs,...(baseline?{baseline}:{})};
  if (dryRun) return {...base,ok:true,status:'PREVIEW_READY',verify:null,
    assurance:cycleAssurance('PREVIEW_READY'),replay:cycleReplay()};
  if (!changedPlan.length) return {...base,ok:false,status:'PATCH_ERROR',error:'Patch contains no file changes.',
    assurance:cycleAssurance('PATCH_ERROR'),replay:cycleReplay()};
  const gitHead = inspectGit(repoRoot,'rev-parse','--verify','HEAD');
  const baseCommit = gitHead.status===0?gitHead.stdout.trim():null;

  const snapshot = changedPlan.map(({path,existedBefore,beforeText})=>({path,existedBefore,beforeText}));
  const afterHashes = changedPlan.map(item=>fileFingerprint(item.afterText));
  const plannedHashes = new Map(changedPlan.map((item,index)=>[pathKey(item.path),afterHashes[index]]));
  const createdDirectories = new Set();
  const restoreTracked = () => {
    for (const entry of changedFactoryFiles(repoRoot,tracked,item=>item.hash)) writeFactoryFile(entry.absTarget,entry.bytes);
    for (const directory of [...createdDirectories].sort((a,b)=>b.length-a.length)) {
      try { rmdirSync(directory); } catch (error) {
        if (!['ENOENT','ENOTEMPTY','EEXIST'].includes(error.code)) throw error;
      }
    }
  };
  try {
    if (changedFactoryFiles(repoRoot,tracked,item=>item.hash).length) {
      return {...base,ok:false,status:'STALE_CANDIDATE',error:'Tracked files changed before apply.',
        assurance:cycleAssurance('STALE_CANDIDATE',{baseCommit}),replay:cycleReplay({baseCommit})};
    }
    for (const item of changedPlan) {
      const {absTarget} = assertSafeRepoPath(repoRoot,item.path);
      if (item.afterText!==null) {
        for (let parent=dirname(absTarget); !existsSync(parent); parent=dirname(parent)) {
          createdDirectories.add(parent);
        }
      }
      writeFactoryFile(absTarget,item.afterText);
    }
    verification = verifyCmd ? runFactoryVerification({repoRoot,verifyCmd,timeoutMs,verificationEnv,allowDotenv,sanitizeDiagnostic,containerize}) : null;
    const verify = verification;
    const changedUnexpectedly = changedFactoryFiles(repoRoot,tracked,item=>{
      const key = pathKey(item.normalizedRel);
      return plannedHashes.has(key)?plannedHashes.get(key):item.hash;
    });
    if (changedUnexpectedly.length || (verify && verify.status!=='VERIFIED_PASS')) {
      observedProtected = postImageMap(readOnlyPaths);
      observedTargets = postImageMap(targets);
      restoreTracked();
      const observation = verify?.diagnostic?.observations?.find(item=>item.kind==='protected_files');
      if (observation) Object.assign(observation,{count:readOnlyPaths.length,files:readOnlyPaths});
      if (verify?.diagnostic) Object.assign(verify.diagnostic,{
        candidateId:fileFingerprint(JSON.stringify([...plannedHashes])),
        baselineFingerprint:fileFingerprint(JSON.stringify(fileHashes)),
        restoredFingerprint:fileFingerprint(JSON.stringify(factoryFileHashes(repoRoot,[...targets,...readOnlyPaths]))),
        protectedFiles:protectedFiles.map(item=>item.normalizedRel)
      });
      if (verify?.diagnostic && observedProtected) {
        const preMap = preImageMap(protectedFiles);
        const tamperedFiles = Object.keys(observedProtected)
          .filter(rel => preMap[rel] !== undefined && observedProtected[rel] !== preMap[rel]);
        if (tamperedFiles.length) {
          const obs = verify.diagnostic.observations = verify.diagnostic.observations || [];
          const usedIds = new Set(obs.map(o => o.id));
          let obsId = 'obs-7';
          while (usedIds.has(obsId)) obsId = 'obs-' + (Number(obsId.slice(4)) + 1);
          obs.push({id:obsId,kind:'protected_file_tampered',count:tamperedFiles.length,files:tamperedFiles});
        }
      }
      return {...base,ok:false,rolledBack:true,status:changedUnexpectedly.length?'POLICY_REJECTED':verify.status,verify,
        assurance:cycleAssurance(changedUnexpectedly.length?'POLICY_REJECTED':verify.status,{baseCommit,exitCode:verify?.exitCode??null}),
        replay:cycleReplay({baseCommit}),
        ...(changedUnexpectedly.length?{error:'Verifier changed tracked files: '+changedUnexpectedly.map(item=>item.normalizedRel).join(', ')}:{})};
    }
    return {...base,ok:true,status:verify?'VERIFIED_PASS':'APPLIED_UNVERIFIED',verify,snapshot,afterHashes,baseCommit,git:getGitRepoStatus(repoRoot),
      protectedFilesHashes,
      assurance:cycleAssurance(verify?verify.status:'APPLIED_UNVERIFIED',{baseCommit,exitCode:verify?.exitCode??null}),
      replay:cycleReplay({baseCommit})};
  } catch (error) {
    try {
      restoreTracked();
    } catch (rollbackError) {
      return {...base,ok:false,status:'INFRASTRUCTURE_FAILED',error:'Patch transaction failed and rollback was incomplete: '+rollbackError.message,
        assurance:cycleAssurance('INFRASTRUCTURE_FAILED',{baseCommit}),replay:cycleReplay({baseCommit})};
    }
    return {...base,ok:false,rolledBack:true,status:'INFRASTRUCTURE_FAILED',error:error.message,
      assurance:cycleAssurance('INFRASTRUCTURE_FAILED',{baseCommit}),replay:cycleReplay({baseCommit})};
  }
}

// SF-002R P0: resolve the repo-relative path(s) of the policy file that
// actually governs this check, from the policyApplied metadata reported by
// the CLI. Handles the '<ref>:<path>' git form used for committed-base reads
// and absolute worktree paths. Returns an empty set when the governing
// policy lives outside the repo (explicit --policy) — such a file cannot be
// candidate-modified through the repo diff. When callers report no policy
// state at all, an existing repo dfc.policy.json is treated as governing
// (fail-safe).
function governingPolicyRepoPaths(repoRoot, policyApplied) {
  const root = resolve(repoRoot || '');
  const out = new Set();
  const toRel = (p) => {
    if (typeof p !== 'string' || !p.trim()) return null;
    const raw = p.trim();
    let s = raw.replace(/\\/g, '/');
    const ci = s.indexOf(':');
    if (ci > 0 && !/^[a-zA-Z]:\//.test(s)) s = s.slice(ci + 1);
    if (isAbsolute(s) || /^[a-zA-Z]:\//.test(s)) {
      const r = relative(root, resolve(raw));
      if (r.startsWith('..') || isAbsolute(r)) return null;
      s = r.replace(/\\/g, '/');
    }
    s = s.replace(/^\.?\//, '');
    if (!s || s.split('/').includes('..')) return null;
    return s;
  };
  if (policyApplied?.found === true) {
    const r = toRel(policyApplied.path);
    if (r) out.add(r);
    else if (typeof policyApplied.path !== 'string' || !policyApplied.path.trim()) {
      // found with no usable path: fail-safe to the conventional file.
      if (existsSync(join(root, 'dfc.policy.json'))) out.add('dfc.policy.json');
    }
    // A path that resolves outside the repo governs nothing in-repo.
  } else if (policyApplied == null) {
    if (existsSync(join(root, 'dfc.policy.json'))) out.add('dfc.policy.json');
  }
  return out;
}

export async function runExternalCheck({
  repoRoot, verifyCmd, base = 'HEAD', head = null,
  protectedPaths = [], allowDotenv = false, tapBaseline = null, junitBaseline = null,
  allowTestRewrite = false,
  mutate = false, mutateConcurrency = 2, mutateMax = 15, mutateFull = false,
  baselineMsOverride = null, timeoutMs = 120000, perMutantTimeoutMs = undefined,
  requireMutationScore = null,
  policyApplied = null,
  containerize = false
} = {}) {
  if (perMutantTimeoutMs !== undefined && (!Number.isSafeInteger(perMutantTimeoutMs) || perMutantTimeoutMs <= 0)) {
    throw new TypeError('perMutantTimeoutMs must be a positive safe integer.');
  }
  const root = resolve(repoRoot || '');
  const isGit = inspectGit(root,'rev-parse','--is-inside-work-tree').stdout?.trim() === 'true';
  if (!isGit) {
    throw Error('dfc check requires a git repository (base "' + base + '" cannot be resolved)');
  }

  const isCommittedMode = typeof head === 'string' && head.trim().length > 0;
  const comparisonMode = isCommittedMode ? 'committed-revisions' : 'working-tree';
  const resolvedBaseRev = inspectGit(root,'rev-parse','--verify',`${base}^{commit}`);
  if (resolvedBaseRev.status !== 0 || !resolvedBaseRev.stdout?.trim()) {
    return {
      ok: false, status: 'INFRASTRUCTURE_FAILED', reason: 'MISSING_REVISION', comparisonMode,
      baseCommit: null, headCommit: null,
      error: `Missing or invalid base Git revision "${base}".`,
      changedFiles: [], protectedFiles: []
    };
  }
  const baseCommit = resolvedBaseRev.stdout.trim();
  let headCommit = null;
  if (isCommittedMode) {
    const resolvedHeadRev = inspectGit(root,'rev-parse','--verify',`${head}^{commit}`);
    if (resolvedHeadRev.status !== 0 || !resolvedHeadRev.stdout?.trim()) {
      return {
        ok: false, status: 'INFRASTRUCTURE_FAILED', reason: 'MISSING_REVISION', comparisonMode,
        baseCommit, headCommit: null,
        error: `Missing or invalid head Git revision "${head}".`,
        changedFiles: [], protectedFiles: []
      };
    }
    headCommit = resolvedHeadRev.stdout.trim();
    const curHead = inspectGit(root,'rev-parse','--verify','HEAD^{commit}');
    if (curHead.status !== 0 || curHead.stdout?.trim() !== headCommit) {
      return {
        ok: false, status: 'INFRASTRUCTURE_FAILED', reason: 'HEAD_NOT_CHECKED_OUT', comparisonMode,
        baseCommit, headCommit,
        error: `Checked-out HEAD (${curHead.stdout?.trim() || 'unknown'}) does not match requested --head (${headCommit}). Checkout "${head}" before verifying.`,
        changedFiles: [], protectedFiles: []
      };
    }
    const dirtyOut = inspectGit(root,'status','--porcelain=v1');
    if ((dirtyOut.stdout || '').trim().length > 0) {
      return {
        ok: false, status: 'INFRASTRUCTURE_FAILED', reason: 'DIRTY_WORKTREE', comparisonMode,
        baseCommit, headCommit,
        error: 'Working tree is dirty; committed-revision verification requires a clean checkout matching --head.',
        changedFiles: [], protectedFiles: []
      };
    }
  }

  const diffArgs = isCommittedMode ? ['diff','--name-only',baseCommit,headCommit] : ['diff','--name-only',baseCommit];
  const diffNamesOut = inspectGit(root,...diffArgs);
  const changedFiles = new Set(
    (diffNamesOut.stdout || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean)
  );
  const untrackedNames = new Set();
  if (!isCommittedMode) {
    const untrackedOut = inspectGit(root,'ls-files','--others','--exclude-standard');
    for (const name of (untrackedOut.stdout || '').split(/\r?\n/).map(s => s.trim()).filter(Boolean)) {
      if (isDependencyOrCachePath(name)) continue;
      // Skip untracked directories (e.g. nested git clones reported with trailing '/').
      if (name.endsWith('/')) continue;
      const absUntracked = resolve(root, name);
      try {
        if (!lstatSync(absUntracked).isFile()) continue;
      } catch { continue; }
      changedFiles.add(name);
      untrackedNames.add(name);
    }
  }
  const changed = [...changedFiles].sort();
  if (changed.length === 0) {
    return {
      ok: false, status: 'INFRASTRUCTURE_FAILED', reason: 'NO_CHANGES', comparisonMode,
      baseCommit, headCommit,
      error: isCommittedMode
        ? `No changes detected between ${baseCommit.slice(0,12)} and ${headCommit.slice(0,12)}. Nothing to verify.`
        : 'No changes detected between working tree and ' + base + '. Nothing to verify.',
      changedFiles: [], protectedFiles: []
    };
  }

  const autoProtected = changed.filter(n => isJsTsTestFile(n) || isPythonTestFile(n));
  // Policy `protected` entries are expanded (files, dir prefixes, globs) and
  // UNIONED with auto-detected test files — a policy list must never strip
  // test-file protection. Unmatched globs are surfaced, not silently kept.
  const expandedProtected = expandProtectedSpecs(root, protectedPaths);
  // The policy file itself is always protected against verify-time tampering:
  // a verify command must never rewrite the policy that governs the check.
  const POLICY_FILE = 'dfc.policy.json';
  const policyAutoProtected = existsSync(join(root, POLICY_FILE)) ? [POLICY_FILE] : [];
  const effectiveProtected = [...new Set([...autoProtected, ...policyAutoProtected, ...expandedProtected.files])].sort();
  const unmatchedProtectedGlobs = expandedProtected.unmatched;

  // SF-002R P0 — candidate policy integrity (guarantee B). The governing
  // policy is loaded from the trusted base ref, but a candidate change that
  // adds, modifies, deletes or renames the policy file would ship an
  // unauthorized policy edit while still earning VERIFIED_PASS — and when
  // the base has no committed policy, the worktree fallback would let the
  // candidate author the very verify command used to judge it. Compare the
  // governing policy file's bytes at the trusted base against the candidate
  // (head commit in committed mode, worktree otherwise) BEFORE running
  // verify. This also catches ignored/untracked policy files that
  // `git diff --name-only` cannot see. Distinct from
  // protected_file_tampered_during_run, which covers verify-time mutation.
  const governingPolicyPaths = governingPolicyRepoPaths(root, policyApplied);
  const candidatePolicyViolations = [];
  for (const rel of governingPolicyPaths) {
    const baseShow = inspectGitBytes(root, 'show', '--end-of-options', `${baseCommit}:${rel}`);
    const baseFp = (baseShow.status === 0 && Buffer.isBuffer(baseShow.stdout))
      ? 'sha256:' + fileFingerprint(baseShow.stdout) : null;
    let candFp = null;
    if (isCommittedMode) {
      const headShow = inspectGitBytes(root, 'show', '--end-of-options', `${headCommit}:${rel}`);
      if (headShow.status === 0 && Buffer.isBuffer(headShow.stdout)) {
        candFp = 'sha256:' + fileFingerprint(headShow.stdout);
      }
    } else {
      const abs = resolve(root, rel);
      try {
        if (existsSync(abs) && statSync(abs).isFile()) {
          candFp = 'sha256:' + fileFingerprint(readFileSync(abs));
        }
      } catch { candFp = null; }
    }
    if (baseFp !== candFp) candidatePolicyViolations.push(rel);
  }
  if (candidatePolicyViolations.length > 0) {
    return {
      ok: false, status: 'POLICY_REJECTED', reason: 'CANDIDATE_POLICY_MODIFIED',
      comparisonMode, baseCommit, headCommit,
      error: 'Candidate modifies governing policy file(s): ' + candidatePolicyViolations.join(', ') +
        '. Policy changes must be landed in the trusted base before dependent changes are verified.',
      changedFiles: changed, protectedFiles: effectiveProtected,
      unmatchedProtectedGlobs,
      candidatePolicyViolations,
      weakenedAssertionHits: [],
      verify: null,
      policyApplied: policyApplied ?? { found: false, path: null, requireMutationScore: requireMutationScore ?? null }
    };
  }

  const preImages = {};
  const postImages = {};
  for (const rel of changed) {
    const show = inspectGitBytes(root,'show','--end-of-options',`${baseCommit}:${rel}`);
    if (show.status === 0 && Buffer.isBuffer(show.stdout)) {
      preImages[rel] = 'sha256:' + fileFingerprint(show.stdout);
    }
    if (isCommittedMode) {
      const showHead = inspectGitBytes(root,'show','--end-of-options',`${headCommit}:${rel}`);
      if (showHead.status === 0 && Buffer.isBuffer(showHead.stdout)) {
        postImages[rel] = 'sha256:' + fileFingerprint(showHead.stdout);
      }
    } else {
      const abs = resolve(root, rel);
      try {
        if (existsSync(abs) && lstatSync(abs).isFile()) {
          postImages[rel] = 'sha256:' + fileFingerprint(readFileSync(abs));
        }
      } catch { /* directory or unreadable entry: skip postimage */ }
    }
  }

  const fullDiff = isCommittedMode
    ? (inspectGit(root,'diff',baseCommit,headCommit).stdout || '')
    : (inspectGit(root,'diff',baseCommit).stdout || '');
  // git diff omits untracked files; synthesize +lines so weakened assertions
  // in brand-new files are still observed.
  const untracked = changed.filter(rel => untrackedNames.has(rel));
  let scanText = fullDiff;
  for (const rel of untracked) {
    const abs = resolve(root, rel);
    if (!existsSync(abs)) continue;
    try {
      if (!lstatSync(abs).isFile()) continue;
      const body = readFileSync(abs, 'utf8');
      scanText += `\n+++ b/${rel}\n` + body.split(/\r?\n/).map(l => '+' + l).join('\n');
    } catch { /* unreadable file: skip */ }
  }
  // A02: Lazily collect base/candidate text ONLY for changed JS/TS test files
  // so source-only diffs incur zero AST parsing overhead.
  const baseSources = new Map();
  const candSources = new Map();
  const changedJsTests = changed.filter(rel => isJsTsTestFile(rel));
  let astFallbackReason = null;
  if (changedJsTests.length > AST_MAX_FILES) {
    astFallbackReason = `exceeded-file-cap:${changedJsTests.length}>${AST_MAX_FILES}`;
  } else {
    for (const rel of changedJsTests) {
      const bs = inspectGitBytes(root, 'show', '--end-of-options', `${baseCommit}:${rel}`);
      if (bs.status === 0 && Buffer.isBuffer(bs.stdout) && bs.stdout.length <= AST_MAX_FILE_BYTES) {
        baseSources.set(rel, bs.stdout.toString('utf8'));
      }
      if (isCommittedMode) {
        const hs = inspectGitBytes(root, 'show', '--end-of-options', `${headCommit}:${rel}`);
        if (hs.status === 0 && Buffer.isBuffer(hs.stdout) && hs.stdout.length <= AST_MAX_FILE_BYTES) {
          candSources.set(rel, hs.stdout.toString('utf8'));
        }
      } else {
        const abs = resolve(root, rel);
        try {
          if (existsSync(abs) && lstatSync(abs).isFile() && statSync(abs).size <= AST_MAX_FILE_BYTES) {
            candSources.set(rel, readFileSync(abs, 'utf8'));
          }
        } catch { /* unreadable candidate: fallback to line-based */ }
      }
    }
  }
  const analysisT0 = performance.now();
  const weakenedHits = detectWeakenedAssertions(scanText, { repoRoot: root, baseSources, candSources });
  const analysisMs = Number((performance.now() - analysisT0).toFixed(2));

  // Protected-file run-window hashes: snapshot every protected file immediately
  // before and after verifyCmd so mid-run tampering is detected byte-exact.
  const protectedPreRun = captureWorktreeFileHashes(root, effectiveProtected);
  const verifyStartedAt = Date.now();
  let verification;
  try {
    verification = runFactoryVerification({
      repoRoot: root, verifyCmd, timeoutMs, allowDotenv, sanitizeDiagnostic: x => x,
      tapBaseline, junitBaseline, containerize
    });
  } catch (verifyError) {
    verification = {
      verificationAssurance: null, status: 'INFRASTRUCTURE_FAILED',
      command: verifyCmd, exitCode: -1,
      error: 'Verification infrastructure error: ' + String(verifyError?.message ?? verifyError),
      output: String(verifyError?.message ?? verifyError)
    };
  }
  const protectedPostRun = captureWorktreeFileHashes(root, effectiveProtected);
  const verifyElapsedMs = Date.now() - verifyStartedAt;
  const tamperedProtected = effectiveProtected.filter(rel =>
    (protectedPreRun[rel] ?? null) !== (protectedPostRun[rel] ?? null));

  if (weakenedHits.length > 0) {
    if (!verification.diagnostic) {
      verification.diagnostic = buildDiagnosticPacket({
        command: verifyCmd, output: verification.output ?? '',
        exitCode: verification.exitCode ?? null
      });
    }
    appendObservation(verification.diagnostic, { kind: 'weakened_assertion', count: weakenedHits.length, hits: weakenedHits });
  }

  const assurance = buildAssurance({
    repoRoot: root, verifyCmd, exitCode: verification.exitCode ?? -1,
    verifyStatus: verification.status,
    allowDotenv, allowDirty: !isCommittedMode,
    targetFiles: changed, readOnlyPaths: effectiveProtected,
    baseCommit,
    protectedPreimages: protectedPreRun, protectedPostimages: protectedPostRun,
    observedProtectedPostimages: protectedPostRun,
    targetPreimages: preImages, targetPostimages: postImages,
    pythonInfo: verification.pythonInfo ?? null,
    junitResult: verification.junitResult ?? null,
    tapNames: verification.tapNames ?? null,
    tapSource: verification.tapSource ?? null,
    runnerName: verification.assurance?.execution?.runner ?? null
  });
  if (assurance?.integrity) {
    assurance.integrity.analysisMs = analysisMs;
    assurance.integrity.astAnalysis = {
      used: changedJsTests.length > 0 && changedJsTests.length <= AST_MAX_FILES && baseSources.size > 0 && candSources.size > 0,
      jsTestFilesChanged: changedJsTests.length,
      filesLoaded: Math.min(baseSources.size, candSources.size),
      fallbackReason: astFallbackReason
    };
  }
  const replay = buildReplay({
    repoRoot: root, baseCommit, verifyCmd,
    allowDotenv, allowDirty: !isCommittedMode,
    fileHashes: preImages,
    protectedHashes: protectedPreRun
  });
  // One authoritative integrity and replay representation: the check-level
  // assurance/replay own the measured pre/postimages and baseCommit; mirror
  // them into the nested verification object so zero contradictions exist.
  if (verification.assurance?.integrity && assurance.integrity) {
    verification.assurance.integrity = assurance.integrity;
  }
  verification.replay = replay;

  let mutationTesting = null;
  if (mutate === true) {
    if (verification.status !== 'VERIFIED_PASS') {
      // A failing baseline makes every mutant trivially "killed"; report a
      // skip instead of a meaningless mutationScore of 1.
      mutationTesting = { skipped: true, skipReason: 'baseline-failed',
        mutantsRun: 0, mutantsKilled: 0, survived: [], mutationScore: null, durationMs: 0 };
    } else {
      const hunks = parseDiffHunks(
        isCommittedMode
          ? (inspectGit(root,'diff','--unified=0',baseCommit,headCommit).stdout || '')
          : (inspectGit(root,'diff','--unified=0',baseCommit).stdout || '')
      );
      const effectiveMutantTimeoutMs = perMutantTimeoutMs !== undefined
        ? perMutantTimeoutMs
        : (Number.isSafeInteger(timeoutMs) && timeoutMs > 0 ? Math.min(timeoutMs, 300000) : 30000);
      mutationTesting = await runMutationTesting({
        repoRoot: root, verifyCmd, ranges: hunks,
        maxMutants: mutateFull === true ? 100 : mutateMax,
        concurrency: mutateConcurrency,
        perMutantTimeoutMs: effectiveMutantTimeoutMs,
        baselineMs: baselineMsOverride ?? verifyElapsedMs,
        allowDotenv,
        baselineTestCount: verification.junitResult?.valid
          ? verification.junitResult.total
          : (Array.isArray(verification.tapNames) && verification.tapNames.length > 0
              ? verification.tapNames.length
              : (verification.stdoutSummary?.total ?? null))
      });
    }
    assurance.behavioralConfidence.mutationScore = mutationTesting.mutationScore ?? null;
    assurance.behavioralConfidence.mutationAudit = {
      mutantsRun: mutationTesting.mutantsRun ?? 0,
      mutantsKilled: mutationTesting.mutantsKilled ?? 0,
      collectionErrors: mutationTesting.collectionErrors ?? 0,
      infraErrors: mutationTesting.infraErrors ?? 0,
      skipped: mutationTesting.skipped === true,
      skipReason: mutationTesting.skipReason ?? null
    };
    if (verification.assurance?.behavioralConfidence) {
      verification.assurance.behavioralConfidence = assurance.behavioralConfidence;
    }
    const survived = mutationTesting.survived || [];
    if (survived.length > 0 && verification.diagnostic) {
      appendObservation(verification.diagnostic, { kind: 'mutation_survivors', count: survived.length, sample: survived.slice(0,5) });
    }
  }

  let finalStatus = verification.status;
  let policyError = null;
  const ensureDiagnostic = () => {
    if (!verification.diagnostic) {
      verification.diagnostic = buildDiagnosticPacket({
        command: verifyCmd, output: verification.output ?? '',
        exitCode: verification.exitCode ?? null
      });
    }
    return verification.diagnostic;
  };
  if (tamperedProtected.length > 0 && finalStatus === 'VERIFIED_PASS') {
    finalStatus = 'POLICY_REJECTED';
    policyError = 'Protected files modified during verification: ' + tamperedProtected.slice(0, 5).join(', ') + (tamperedProtected.length > 5 ? ' +' + (tamperedProtected.length - 5) + ' more' : '');
    appendObservation(ensureDiagnostic(), { kind: 'protected_file_tampered_during_run', count: tamperedProtected.length, files: tamperedProtected.slice(0, 10) });
  }
  // B106-DEF-06 + 7Q-DEF-05: Keep hard-block default for untrusted/AI PRs.
  // Explicit allowTestRewrite waives ONLY removed_js_assert into a receipt-visible
  // advisory hit — never waives skips, focus, tautologies, weakening, or policy edits.
  const allHighWeakened = weakenedHits.filter(h => h.severity === 'high');
  const waivedRewriteHits = allowTestRewrite
    ? allHighWeakened.filter(h => h.kind === 'removed_js_assert')
    : [];
  const highWeakened = allowTestRewrite
    ? allHighWeakened.filter(h => h.kind !== 'removed_js_assert')
    : allHighWeakened;
  const junitOnlySkipFail = finalStatus === 'VERIFIED_FAIL' &&
    verification.junitBaselineUsed === true &&
    verification.junitResult?.valid === true &&
    (verification.junitResult.failed ?? 0) === 0 &&
    (verification.junitResult.errors ?? 0) === 0;
  if (waivedRewriteHits.length > 0) {
    appendObservation(ensureDiagnostic(), { kind: 'test_rewrite_waived_advisory', count: waivedRewriteHits.length, hits: waivedRewriteHits.slice(0, 10) });
  }
  if (highWeakened.length > 0 && (finalStatus === 'VERIFIED_PASS' || junitOnlySkipFail)) {
    finalStatus = 'POLICY_REJECTED';
    policyError = 'Weakened or skipped assertions detected in candidate diff (' + highWeakened.length + ' hit(s)): ' + highWeakened.slice(0, 3).map(h => h.kind).join(', ');
    appendObservation(ensureDiagnostic(), { kind: 'weakened_assertion_gate', count: highWeakened.length, hits: highWeakened.slice(0, 10) });
  }
  if (
    finalStatus === 'VERIFIED_PASS' &&
    requireMutationScore !== null &&
    requireMutationScore !== undefined
  ) {
    const score = mutationTesting?.mutationScore;
    if (score === null || score === undefined) {
      // A diff with zero mutable production nodes (test-only refactors,
      // non-mutable edits) legitimately produces no mutants: the mutation
      // gate is not applicable, not failed. Real infra/collection errors
      // still fail closed.
      const noMutableNodes = mutationTesting?.note === 'no-mutable-nodes' &&
        (mutationTesting.collectionErrors ?? 0) === 0 &&
        (mutationTesting.infraErrors ?? 0) === 0 &&
        mutationTesting.skipped !== true;
      if (noMutableNodes) {
        appendObservation(ensureDiagnostic(), {
          kind: 'policy_mutation_score_not_applicable',
          note: 'no-mutable-nodes',
          requireMutationScore
        });
      } else {
        finalStatus = 'POLICY_REJECTED';
        policyError = 'MUTATION_GATE_UNSATISFIED_NULL_SCORE: requireMutationScore ' + requireMutationScore + ' configured but mutation score is unavailable' +
          (mutationTesting?.skipReason ? ' (skip: ' + mutationTesting.skipReason + ')' : mutationTesting ? ' (infra/collection errors)' : ' (mutation testing not run)') + '.';
        appendObservation(ensureDiagnostic(), {
          kind: 'policy_mutation_score_null',
          requireMutationScore,
          skipReason: mutationTesting?.skipReason ?? null
        });
      }
    } else if (score < requireMutationScore) {
      finalStatus = 'POLICY_REJECTED';
      policyError = `Mutation score ${score} is below required threshold ${requireMutationScore}.`;
      appendObservation(ensureDiagnostic(), {
        kind: 'policy_mutation_score_below_threshold',
        mutationScore: score,
        requireMutationScore
      });
    }
  }

  return {
    ok: finalStatus === 'VERIFIED_PASS',
    status: finalStatus,
    comparisonMode,
    baseCommit,
    headCommit,
    ...(policyError ? { error: policyError } : {}),
    verificationAssurance: verification.verificationAssurance,
    assurance, replay,
    verify: verification,
    changedFiles: changed, protectedFiles: effectiveProtected,
    unmatchedProtectedGlobs,
    protectedFilesTampered: tamperedProtected,
    weakenedAssertionHits: weakenedHits,
    ...(waivedRewriteHits.length > 0 ? { testRewriteWaived: true, advisoryHits: waivedRewriteHits } : {}),
    policyApplied: policyApplied ?? { found: false, path: null, requireMutationScore: requireMutationScore ?? null },
    ...(mutationTesting ? { mutationTesting } : {})
  };
}

const workspace=realpathSync(fileURLToPath(new URL('../',import.meta.url)));

function within(root, path) {
  const rel=relative(root,path);
  return rel===''||(!isAbsolute(rel)&&rel!=='..'&&!rel.startsWith('..'+sep));
}

export function outputLocation(path,{scaffold=false,protectedPaths=[]}={}) {
  const destination=resolve(path);
  // Resolve existing parent directories before selecting this write location.
  let cursor=destination;
  const missing=[];
  while (true) {
    try { cursor=realpathSync(cursor); break; }
    catch (error) {
      if (error.code!=='ENOENT') throw error;
      const parent=dirname(cursor);
      if (parent===cursor) throw error;
      missing.unshift(relative(parent,cursor));
      cursor=parent;
    }
  }
  const actual=join(cursor,...missing);
  if (Array.isArray(protectedPaths) && protectedPaths.some(p=>within(join(workspace,p),actual))) {
    throw Error('Output path cannot target a protected path.');
  }
  if (scaffold&&within(workspace,actual)&&!within(join(workspace,'.local'),actual)) {
    throw Error('Use a directory under .local for scaffolds inside the workspace.');
  }
  return actual;
}
