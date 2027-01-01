// Reusable declarative LWC observation adapter (promoted in SF-003R3).
// Invokes the target repository's own Jest / sfdx-lwc-jest configuration in a
// fresh child process. Zero component-specific expected answers.
// Zero createRequire / eval / shell=true.
import { spawnSync } from 'node:child_process';
import { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { encodeObservable } from './delta-core.mjs';

const __dir = dirname(fileURLToPath(import.meta.url));
const VALID_COMPONENT_SPEC = /^c\/[A-Za-z][A-Za-z0-9_]*$/;

const DEFAULT_OBSERVE_REL = 'force-app/main/default/lwc/__dfc_observe__/__tests__/dfcObserve.test.js';
const DEFAULT_STALE_AGE_MS = 10 * 60 * 1000;

/**
 * Resolve an LWC component's JS source path using sfdx-project.json
 * packageDirectories. Preserves the single-package force-app default when
 * sfdx-project.json is absent or no match is found, and throws
 * AMBIGUOUS_COMPONENT if multiple package directories contain the component.
 */
export function resolveLwcComponentPath(repoRoot, componentSpec) {
  const name = String(componentSpec || '').replace(/^c\//, '');
  const fallback = `force-app/main/default/lwc/${name}/${name}.js`;
  if (!name) return fallback;
  const cwd = resolve(repoRoot);
  const sfdxPath = join(cwd, 'sfdx-project.json');
  if (!existsSync(sfdxPath)) return fallback;
  let pkgDirs = [];
  try {
    const cfg = JSON.parse(readFileSync(sfdxPath, 'utf8'));
    if (Array.isArray(cfg?.packageDirectories)) {
      pkgDirs = cfg.packageDirectories
        .map(entry => String(entry?.path || '').replace(/\\/g, '/').replace(/^\.\//, '').replace(/\/+$/, ''))
        .filter(p => p && !p.startsWith('/') && !p.split('/').includes('..'));
    }
  } catch {
    return fallback;
  }
  const uniqueDirs = [...new Set(pkgDirs)];
  const matches = [];
  for (const pkg of uniqueDirs) {
    const rel = `${pkg}/main/default/lwc/${name}/${name}.js`;
    if (existsSync(join(cwd, rel))) {
      matches.push(rel);
    }
  }
  if (matches.length > 1) {
    throw new Error(`AMBIGUOUS_COMPONENT: ${componentSpec} found in multiple packageDirectories: ${matches.join(', ')}`);
  }
  return matches.length === 1 ? matches[0] : fallback;
}

function getObserveRootDir(cwd, testHostPath) {
  if (testHostPath !== DEFAULT_OBSERVE_REL) throw Error('LWC_CUSTOM_TEST_HOST_UNSUPPORTED');
  let dir = cwd;
  const segments = testHostPath.split('/').slice(0, -1);
  for (const segment of segments) {
    dir = join(dir, segment);
    const stat = lstatSync(dir, { throwIfNoEntry: false });
    if (stat && !stat.isDirectory()) throw Error('LWC_TEST_HOST_REQUIRES_REAL_DIRECTORIES');
  }
  return dirname(dir);
}

function isTreeOlderThan(dirPath, cutoffMs) {
  const dirStat = lstatSync(dirPath);
  if (!dirStat.isDirectory() || dirStat.mtimeMs > cutoffMs) return false;
  for (const entry of readdirSync(dirPath, { withFileTypes: true })) {
    const full = join(dirPath, entry.name);
    if (entry.isDirectory()) {
      if (!isTreeOlderThan(full, cutoffMs)) return false;
    } else if (!entry.isFile() || lstatSync(full).mtimeMs > cutoffMs) {
      return false;
    }
  }
  return true;
}

/**
 * Remove a stale __dfc_observe__ directory left by a force-killed worker
 * only when the directory and every entry inside it are strictly older than
 * maxAgeMs — never touching an active concurrent observation run.
 */
export function cleanupStaleObserveDir(repoRoot, { testHostPath = DEFAULT_OBSERVE_REL, maxAgeMs = DEFAULT_STALE_AGE_MS, nowMs = Date.now() } = {}) {
  const cwd = resolve(repoRoot);
  const targetDir = getObserveRootDir(cwd, testHostPath);
  if (!existsSync(targetDir)) return false;
  try {
    if (!isTreeOlderThan(targetDir, nowMs - maxAgeMs)) return false;
    rmSync(targetDir, { recursive: true, force: true });
    return true;
  } catch {
    return false;
  }
}

/**
 * Observe one declarative LWC interaction inside repoRoot using the repo's
 * own sfdx-lwc-jest transformer and simulated DOM.
 */
export function observeLwcComponent(input, { repoRoot = process.cwd(), timeoutMs = 15000, encoded = false } = {}) {
  if (!input || typeof input !== 'object' || !input.component || !input.tag) {
    throw new Error('LWC observation requires { component, tag }.');
  }
  if (!VALID_COMPONENT_SPEC.test(String(input.component))) {
    throw new Error(`Invalid LWC component specifier: ${input.component} (expected c/<name>)`);
  }
  const resolved = resolve(repoRoot);
  const cwd = existsSync(resolved) ? realpathSync.native(resolved) : resolved;
  const jestBin = join(cwd, 'node_modules', 'jest', 'bin', 'jest.js');
  if (!existsSync(jestBin)) {
    throw new Error(`INFRASTRUCTURE_FAILED: jest binary not found at ${jestBin}`);
  }
  const testHostRel = input.testHostPath ?? DEFAULT_OBSERVE_REL;
  getObserveRootDir(cwd, testHostRel);
  cleanupStaleObserveDir(cwd, { testHostPath: testHostRel });
  const tempDir = mkdtempSync(join(tmpdir(), 'dfc-lwc-obs-'));
  const outputFile = join(tempDir, 'observation.json');
  const testHostAbs = join(cwd, testHostRel);
  const hostDir = dirname(testHostAbs);
  const observeRootDir = getObserveRootDir(cwd, testHostRel);
  const createdObserveRoot = !existsSync(observeRootDir);
  const createdDir = !existsSync(hostDir);
  const runnerSrc = readFileSync(join(__dir, 'lwc-jest-runner.cjs'), 'utf8');
  // Prepend a static ES import for the declared component so sfdx-lwc-jest's
  // moduleNameMapper/transformer resolves it identically to upstream tests.
  const encoder = encoded ? `globalThis.__DFC_LWC_ENCODE__ = (${encodeObservable.toString()});\n` : '';
  const wrappedTest = `import DfcObservedComponent from ${JSON.stringify(input.component)};\nglobalThis.__DFC_LWC_CTOR__ = DfcObservedComponent;\n${encoder}${runnerSrc}\n`;

  let cleaned = false;
  let ownsHost = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    if (ownsHost) {
      try { rmSync(testHostAbs, { force: true }); } catch { /* ignore */ }
    }
    if (createdDir && existsSync(hostDir)) {
      try { rmdirSync(hostDir); } catch { /* ignore */ }
    }
    if (createdObserveRoot && observeRootDir !== hostDir && existsSync(observeRootDir)) {
      try { rmdirSync(observeRootDir); } catch { /* ignore */ }
    }
    try { rmSync(tempDir, { recursive: true, force: true }); } catch { /* ignore */ }
  };
  const onSignal = (sig) => { cleanup(); process.exit(sig === 'SIGINT' ? 130 : 143); };
  process.once('SIGINT', onSignal);
  process.once('SIGTERM', onSignal);
  process.once('exit', cleanup);

  try {
    if (createdDir) mkdirSync(hostDir, { recursive: true });
    writeFileSync(testHostAbs, wrappedTest, { encoding: 'utf8', flag: 'wx' });
    ownsHost = true;
    // Normalize Windows short paths to Jest's real <rootDir> for --runTestsByPath.
    const testHostArg = realpathSync.native(testHostAbs).replace(/\\/g, '/');
    const res = spawnSync(
      process.execPath,
      [jestBin, '--runInBand', '--runTestsByPath', '--cache=false', '--silent', '--ci', '--watchAll=false', '--coverage=false', testHostArg],
      {
        cwd,
        encoding: 'utf8',
        timeout: timeoutMs,
        windowsHide: true,
        env: {
          ...process.env,
          DFC_LWC_INPUT: JSON.stringify(input),
          DFC_LWC_OUTPUT: outputFile
        }
      }
    );
    if (res.error?.code === 'ETIMEDOUT') {
      throw new Error('LWC observation timed out');
    }
    if (res.status !== 0 || !existsSync(outputFile)) {
      const tail = String(res.stderr || res.stdout || '').slice(-1200);
      throw new Error(`LWC observation failed (exit ${res.status}): ${tail}`);
    }
    return JSON.parse(readFileSync(outputFile, 'utf8'));
  } finally {
    process.removeListener('SIGINT', onSignal);
    process.removeListener('SIGTERM', onSignal);
    process.removeListener('exit', cleanup);
    cleanup();
  }
}

export default observeLwcComponent;
