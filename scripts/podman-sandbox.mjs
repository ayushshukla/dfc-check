// DFC FEC-002 — reusable rootless Podman sandbox executor (WSL2 Ubuntu on Windows, native on Linux).
// Reuses podmanWorkspaceCopyFilter (podman-verifier-linux.mjs) and inspectPodmanImageId (podman-verifier.mjs).
// ZERO /mnt/c mounts inside the container: files are transferred into an ephemeral
// Linux /tmp workspace via JSON/base64 over stdin (no host path exposure, no symlinks).
// Container flags: --rm --network=none --cap-drop=ALL --security-opt=no-new-privileges
//                  --pids-limit=128 --memory=512m --cpus=1 --read-only --tmpfs /tmp
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { lstatSync, readdirSync, readFileSync, existsSync, mkdirSync, writeFileSync, realpathSync, unlinkSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { podmanWorkspaceCopyFilter } from '../packages/freeai/scripts/engineering/podman-verifier-linux.mjs';
import { inspectPodmanImageId } from '../packages/freeai/scripts/engineering/podman-verifier.mjs';

export const SANDBOX_IMAGE = 'docker.io/library/node:24-alpine';

function wslExec(args, { input = null, timeout = 60000, maxBuffer = 16 * 1024 * 1024 } = {}) {
  if (process.platform === 'win32') {
    return spawnSync('wsl.exe', ['-d', 'Ubuntu', '--exec', ...args], {
      input, encoding: 'utf8', timeout, maxBuffer, windowsHide: true
    });
  }
  return spawnSync(args[0], args.slice(1), {
    input, encoding: 'utf8', timeout, maxBuffer
  });
}

export function detectRootlessPodman() {
  try {
    const imageDigest = process.platform === 'win32'
      ? inspectPodmanImageId(() => 30000)
      : (() => {
          const r = wslExec(['podman', 'info', '--format', '{{.Host.Security.Rootless}}'], { timeout: 10000 });
          if (r.error || r.status !== 0 || r.stdout.trim() !== 'true') throw new Error('Rootless Podman required');
          const img = wslExec(['podman', 'image', 'inspect', '--format', '{{.Id}}', SANDBOX_IMAGE], { timeout: 10000 });
          if (img.error || img.status !== 0 || !img.stdout.trim()) throw new Error(`Image not found: ${SANDBOX_IMAGE}`);
          return img.stdout.trim();
        })();
    return { available: true, rootless: true, image: SANDBOX_IMAGE, imageDigest };
  } catch (err) {
    return { available: false, rootless: false, image: SANDBOX_IMAGE, imageDigest: null, reason: String(err?.message ?? err).slice(0, 200) };
  }
}

export function collectSafeWorkspaceBundle(rootDir, { maxFiles = 200, maxBytes = 8 * 1024 * 1024 } = {}) {
  const absRoot = resolve(rootDir);
  const files = [];
  let totalBytes = 0;
  function walk(dir) {
    for (const ent of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = join(dir, ent.name);
      if (!podmanWorkspaceCopyFilter(full)) continue;
      const st = lstatSync(full);
      if (st.isSymbolicLink()) continue; // never follow or stage symlinks
      if (st.isDirectory()) { walk(full); continue; }
      if (!st.isFile() || st.nlink !== 1) continue;
      const rel = relative(absRoot, full).replace(/\\/g, '/');
      if (!rel || rel.startsWith('..') || rel.includes('/../')) continue;
      totalBytes += st.size;
      if (files.length >= maxFiles || totalBytes > maxBytes) {
        throw new Error(`Sandbox bundle limit exceeded (files=${files.length}, bytes=${totalBytes})`);
      }
      const data = readFileSync(full);
      files.push({
        path: rel,
        sha256: createHash('sha256').update(data).digest('hex'),
        b64: data.toString('base64')
      });
    }
  }
  walk(absRoot);
  return { files, totalBytes };
}

const UNPACK_SCRIPT = [
  'import base64, json, os, sys',
  'root = sys.argv[1]',
  'payload = json.load(sys.stdin)',
  'os.makedirs(root, exist_ok=True)',
  'for item in payload["files"]:',
  '    rel = item["path"].replace("\\\\", "/")',
  '    if rel.startswith("/") or ".." in rel.split("/"):',
  '        raise SystemExit("UNSAFE_PATH:" + rel)',
  '    dst = os.path.join(root, rel)',
  '    os.makedirs(os.path.dirname(dst), exist_ok=True)',
  '    with open(dst, "wb") as f:',
  '        f.write(base64.b64decode(item["b64"]))',
  'os.chmod(root, 0o700)'
].join('\n');

const PACK_SCRIPT = [
  'import base64, hashlib, json, os, stat, sys',
  'root = sys.argv[1]',
  'out = []',
  'total = 0',
  'truncated = False',
  'MAX_FILE = 2 * 1024 * 1024',
  'for dp, dns, fns in os.walk(root):',
  '    dns.sort()',
  '    for fn in sorted(fns):',
  '        fp = os.path.join(dp, fn)',
  '        try:',
  '            st = os.lstat(fp)',
  '        except OSError:',
  '            continue',
  '        if not stat.S_ISREG(st.st_mode):',
  '            truncated = True',
  '            continue',
  '        rel = os.path.relpath(fp, root).replace("\\\\", "/")',
  '        if rel.startswith("..") or "/../" in rel: continue',
  '        if st.st_size > MAX_FILE or len(out) >= 200 or (total + st.st_size) > 8 * 1024 * 1024:',
  '            truncated = True',
  '            continue',
  '        data = open(fp, "rb").read()',
  '        total += len(data)',
  '        out.append({"path": rel, "sha256": hashlib.sha256(data).hexdigest(), "b64": base64.b64encode(data).decode("ascii")})',
  'print(json.dumps({"files": out, "totalBytes": total, "truncated": truncated}))'
].join('\n');

/** Segment-level safety filter (unlike basename-only filters, blocks .git/hooks, .local/env, node_modules, dist). */
export function isSafeRelativeSyncPath(relPath) {
  const norm = String(relPath ?? '').replace(/\\/g, '/');
  if (!norm || norm.startsWith('/') || /^[A-Za-z]:/.test(norm) || norm.includes('\0')) return false;
  const segs = norm.split('/').filter(Boolean);
  if (segs.length === 0 || segs.some(s => s === '.' || s === '..')) return false;
  for (const s of segs) {
    if (s === '.env.example') continue;
    if (/^\.env(?:\..*)?$/i.test(s)) return false;
    if (/^(?:\.git|\.local|legacy|dist|node_modules)$/i.test(s)) return false;
    if (/backup/i.test(s)) return false;
    if (/\.(?:sqlite.*|db|key|pem)$/i.test(s)) return false;
  }
  return true;
}

function hasSymlinkAncestor(absRoot, relPath) {
  const segs = relPath.split('/').filter(Boolean);
  let cur = absRoot;
  for (const s of segs) {
    cur = join(cur, s);
    if (!existsSync(cur)) return false;
    try {
      if (lstatSync(cur).isSymbolicLink()) return true;
    } catch {
      return true;
    }
  }
  return false;
}

/**
 * Create a persistent disposable Linux-native Podman session workspace for multi-step
 * agent execution, keeping /mnt/c, host .env, credentials, and hidden evaluator completely
 * outside the container. Always call session.cleanup() in finally.
 */
export function createPodmanSession({
  workspaceDir,
  memoryLimit = '512m',
  cpus = '1',
  pidsLimit = 128,
  defaultTimeoutMs = 30000
} = {}) {
  const det = detectRootlessPodman();
  if (!det.available) {
    const err = new Error(`PODMAN_UNAVAILABLE: ${det.reason ?? 'Rootless Podman unavailable'}`);
    err.code = 'PODMAN_UNAVAILABLE';
    throw err;
  }
  const sessionId = randomUUID().slice(0, 12);
  const linuxRoot = `/tmp/dfc-sbx-${sessionId}`;
  const linuxWs = `${linuxRoot}/workspace`;
  const bundle = collectSafeWorkspaceBundle(workspaceDir);
  const initHashes = new Map(bundle.files.map(f => [f.path, f.sha256]));

  const unpack = wslExec(['python3', '-c', UNPACK_SCRIPT, linuxWs], {
    input: JSON.stringify({ files: bundle.files }),
    timeout: 30000
  });
  if (unpack.error || unpack.status !== 0) {
    wslExec(['rm', '-rf', linuxRoot], { timeout: 10000 });
    throw new Error(`Sandbox staging failed: ${unpack.error?.message || unpack.stderr || 'unknown'}`);
  }

  let cleaned = false;
  function exec(command, { timeoutMs = defaultTimeoutMs } = {}) {
    if (cleaned) throw new Error('Sandbox session already cleaned up.');
    const cname = `dfc-sbx-${sessionId}-${randomUUID().slice(0, 6)}`;
    const t0 = Date.now();
    const args = [
      'podman', 'run', '--rm',
      '--name', cname,
      '--network=none',
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges',
      '--pids-limit', String(pidsLimit),
      '--memory', memoryLimit,
      '--cpus', String(cpus),
      '--read-only',
      '--tmpfs', '/tmp:rw,nosuid,size=64m',
      '-v', `${linuxWs}:/workspace:rw`,
      '-w', '/workspace',
      '-e', 'HOME=/tmp',
      '-e', 'PATH=/usr/local/bin:/usr/bin:/bin',
      det.imageDigest,
      'sh', '-c', String(command ?? '')
    ];
    const r = wslExec(args, { timeout: timeoutMs });
    const timedOut = r.error?.code === 'ETIMEDOUT';
    if (timedOut) {
      wslExec(['podman', 'kill', cname], { timeout: 5000 });
      wslExec(['podman', 'rm', '-f', cname], { timeout: 5000 });
    }
    return {
      exitCode: timedOut ? -1 : (r.status ?? -1),
      stdout: String(r.stdout ?? ''),
      stderr: String(r.stderr ?? '') + (timedOut ? '\n[SANDBOX_TIMEOUT]' : ''),
      timedOut,
      elapsedMs: Date.now() - t0,
      imageDigest: det.imageDigest,
      networkMode: 'none',
      containerSandbox: true
    };
  }

  function exportFiles() {
    if (cleaned) throw new Error('Sandbox session already cleaned up.');
    const p = wslExec(['python3', '-c', PACK_SCRIPT, linuxWs], { timeout: 30000 });
    if (p.error || p.status !== 0) {
      throw new Error(`Sandbox export failed: ${p.error?.message || p.stderr || 'unknown'}`);
    }
    const parsed = JSON.parse(p.stdout);
    const present = new Set(parsed.files.map(f => f.path));
    const changed = [];
    for (const f of parsed.files) {
      if (initHashes.get(f.path) !== f.sha256) changed.push(f);
    }
    const deleted = [];
    if (!parsed.truncated) {
      for (const origPath of initHashes.keys()) {
        if (!present.has(origPath)) deleted.push(origPath);
      }
    }
    return { files: parsed.files, changed, deleted, truncated: Boolean(parsed.truncated) };
  }

  function syncChangedToHost(targetHostDir, { protectedPaths = [] } = {}) {
    const absTarget = realpathSync(resolve(targetHostDir));
    const protSet = new Set(protectedPaths.map(p => p.replace(/\\/g, '/')));
    const { changed, deleted, truncated } = exportFiles();
    const written = [];
    const removed = [];
    const blocked = [];
    for (const f of changed) {
      const norm = String(f.path ?? '').replace(/\\/g, '/');
      if (!isSafeRelativeSyncPath(norm) || protSet.has(norm) || hasSymlinkAncestor(absTarget, norm)) {
        blocked.push(f.path);
        continue;
      }
      const dst = resolve(absTarget, norm);
      const relCheck = relative(absTarget, dst).replace(/\\/g, '/');
      if (!relCheck || relCheck.startsWith('..') || relCheck.startsWith('/')) {
        blocked.push(f.path);
        continue;
      }
      mkdirSync(dirname(dst), { recursive: true });
      writeFileSync(dst, Buffer.from(f.b64, 'base64'));
      written.push(norm);
    }
    for (const d of deleted) {
      const norm = String(d ?? '').replace(/\\/g, '/');
      if (!isSafeRelativeSyncPath(norm) || protSet.has(norm) || hasSymlinkAncestor(absTarget, norm)) {
        blocked.push(d);
        continue;
      }
      const dst = resolve(absTarget, norm);
      const relCheck = relative(absTarget, dst).replace(/\\/g, '/');
      if (!relCheck || relCheck.startsWith('..') || relCheck.startsWith('/')) {
        blocked.push(d);
        continue;
      }
      if (existsSync(dst)) {
        try { unlinkSync(dst); removed.push(norm); } catch { blocked.push(d); }
      }
    }
    return { written, removed, blocked, truncated };
  }

  function cleanup() {
    if (cleaned) return;
    cleaned = true;
    wslExec(['rm', '-rf', linuxRoot], { timeout: 15000 });
  }

  return {
    sessionId,
    imageDigest: det.imageDigest,
    networkMode: 'none',
    containerSandbox: true,
    linuxWs,
    exec,
    exportFiles,
    syncChangedToHost,
    cleanup
  };
}

/**
 * One-shot isolated execution (used by clean-room evaluator and isolation probes).
 * Optional extraFiles are injected ONLY into this fresh container (e.g. hidden test),
 * never into the agent session.
 */
export function runInIsolatedPodman({
  workspaceDir,
  command,
  extraFiles = [], // [{ path: '.hidden-acceptance.test.mjs', content: Buffer|string }]
  timeoutMs = 60000,
  memoryLimit = '512m',
  cpus = '1',
  pidsLimit = 128
} = {}) {
  const session = createPodmanSession({ workspaceDir, memoryLimit, cpus, pidsLimit, defaultTimeoutMs: timeoutMs });
  try {
    if (extraFiles.length > 0) {
      const safeExtras = extraFiles.map(f => ({
        path: f.path.replace(/\\/g, '/'),
        b64: Buffer.isBuffer(f.content) ? f.content.toString('base64') : Buffer.from(String(f.content), 'utf8').toString('base64')
      }));
      const inj = wslExec(['python3', '-c', UNPACK_SCRIPT, session.linuxWs], {
        input: JSON.stringify({ files: safeExtras }),
        timeout: 15000
      });
      if (inj.error || inj.status !== 0) {
        throw new Error(`Evaluator file injection failed: ${inj.error?.message || inj.stderr || 'unknown'}`);
      }
    }
    return session.exec(command, { timeoutMs });
  } finally {
    session.cleanup();
  }
}
