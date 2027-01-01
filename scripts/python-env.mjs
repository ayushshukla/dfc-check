// Zero-dependency Python interpreter and virtual-environment auto-detection.
import { spawnSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { join, resolve } from 'node:path';

const PROBE_SCRIPT = [
  'import json, sys',
  'try:',
  '    import pytest',
  '    has_pytest = True',
  'except Exception:',
  '    has_pytest = False',
  'print(json.dumps({"interpreterPath": sys.executable, "interpreterVersion": sys.version.split()[0], "pythonOptimize": bool(sys.flags.optimize), "hasPytest": has_pytest}))'
].join('\n');

function toolOnPath(name) {
  const cmd = process.platform === 'win32' ? 'where.exe' : 'which';
  const r = spawnSync(cmd, [name], { encoding: 'utf8', windowsHide: true, timeout: 5000 });
  if (r.status !== 0 || !r.stdout?.trim()) return null;
  return r.stdout.trim().split(/\r?\n/)[0].trim() || null;
}

function probeCandidate(command, argsPrefix, source) {
  try {
    const r = spawnSync(command, [...argsPrefix, '-c', PROBE_SCRIPT], {
      encoding: 'utf8',
      windowsHide: true,
      timeout: 5000
    });
    if (r.error || r.status !== 0 || !r.stdout?.trim()) return null;
    const lines = r.stdout.trim().split(/\r?\n/);
    const info = JSON.parse(lines[lines.length - 1]);
    if (!info || typeof info.interpreterPath !== 'string') return null;
    return {
      found: true,
      command,
      argsPrefix,
      source,
      interpreterPath: info.interpreterPath,
      interpreterVersion: typeof info.interpreterVersion === 'string' ? info.interpreterVersion : null,
      pythonOptimize: info.pythonOptimize === true,
      hasPytest: info.hasPytest === true
    };
  } catch {
    return null;
  }
}

export function detectPythonInterpreter(repoRoot, env = process.env) {
  const root = resolve(repoRoot || '.');
  const candidates = [];

  if (typeof env?.DFC_PYTHON === 'string' && env.DFC_PYTHON.trim()) {
    candidates.push({ command: env.DFC_PYTHON.trim(), argsPrefix: [], source: 'env:DFC_PYTHON' });
  }

  const venvRel = process.platform === 'win32'
    ? ['Scripts', 'python.exe']
    : ['bin', 'python'];

  for (const venvDir of ['.venv', 'venv']) {
    const candidate = join(root, venvDir, ...venvRel);
    if (existsSync(candidate)) {
      candidates.push({ command: candidate, argsPrefix: [], source: `venv:${venvDir}` });
    }
  }

  if (existsSync(join(root, 'poetry.lock')) && toolOnPath('poetry')) {
    candidates.push({ command: 'poetry', argsPrefix: ['run', 'python'], source: 'poetry' });
  }
  if (existsSync(join(root, 'Pipfile.lock')) && toolOnPath('pipenv')) {
    candidates.push({ command: 'pipenv', argsPrefix: ['run', 'python'], source: 'pipenv' });
  }

  candidates.push({ command: 'python3', argsPrefix: [], source: 'path:python3' });
  candidates.push({ command: 'python', argsPrefix: [], source: 'path:python' });

  for (const c of candidates) {
    const probed = probeCandidate(c.command, c.argsPrefix, c.source);
    if (probed) return probed;
  }

  return {
    found: false,
    command: null,
    argsPrefix: [],
    source: null,
    interpreterPath: null,
    interpreterVersion: null,
    pythonOptimize: false,
    hasPytest: false
  };
}

export function isPythonVerifyCommand(verifyCmd) {
  if (typeof verifyCmd !== 'string' || !verifyCmd.trim()) return false;
  const segments = verifyCmd.split('&&').map(s => s.trim()).filter(Boolean);
  const last = segments[segments.length - 1] || '';
  return /(?:^|[\s"'\\/])pytest(?:\.(?:exe|cmd|bat))?(?:["']|\s|$)/i.test(last)
    || /\bpython3?(?:\.(?:exe|cmd|bat))?\s+-m\s+pytest\b/i.test(last);
}
