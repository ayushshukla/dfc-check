// podman-verifier-linux.mjs — Linux-native rootless Podman verification adapter.
// Zero external dependencies. Complements podman-verifier.mjs (Windows-WSL path),
// which is untouched. On non-Linux platforms detectPodman() reports unavailable
// and runVerifyInContainer() throws — never crashes the caller.

import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { cpSync, mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, join, resolve } from 'node:path';

export const DEFAULT_IMAGE = 'node:24-slim';

export function detectPodman() {
  if (process.platform !== 'linux') return { available:false, reason:'Linux required' };
  try {
    const ver = spawnSync('podman', ['--version'], { encoding: 'utf8', timeout: 10000 });
    if (ver.error || ver.status !== 0 || typeof ver.stdout !== 'string' || !ver.stdout.trim()) {
      return { available: false, reason: 'podman binary not found or not executable' };
    }
    const rootless = spawnSync('podman', ['info', '--format', '{{.Host.Security.Rootless}}'], {
      encoding: 'utf8',
      timeout: 10000
    });
    if (rootless.error || rootless.status !== 0) {
      return { available: false, reason: 'podman info failed' };
    }
    if ((rootless.stdout ?? '').trim() !== 'true') {
      return { available: false, reason: 'podman is not running rootless' };
    }
    const token = ver.stdout.trim().split(/\s+/).pop();
    return { available: true, version: `podman version ${token}` };
  } catch (err) {
    return { available: false, reason: err?.message ?? 'podman detection failed' };
  }
}

// Bounded copy filter for disposable container workspaces: drops VCS state,
// local state, backups, build output, dotenv secrets (but keeps
// .env.example), and key/database material. node_modules is kept — verify
// commands may need installed dependencies inside the container.
export function podmanWorkspaceCopyFilter(src) {
  const name = basename(src);
  if (name === '.env.example') return true;
  if (/^\.env(?:\..*)?$/i.test(name)) return false;
  if (/^(?:\.git|\.local|legacy|dist)$/i.test(name)) return false;
  if (/backup/i.test(name)) return false;
  if (/\.(?:sqlite.*|db|key|pem)$/i.test(name)) return false;
  return true;
}

export function runVerifyInContainer({ repoRoot, verifyCmd, timeoutMs = 120000, image = null } = {}) {
  if (process.platform !== 'linux') {
    throw new Error('runVerifyInContainer requires Linux with rootless Podman');
  }
  if (typeof verifyCmd !== 'string' || verifyCmd.trim() === '') {
    throw new Error('verifyCmd required');
  }
  const resolvedImage = image || process.env.DFC_PODMAN_IMAGE || DEFAULT_IMAGE;
  const tmp = mkdtempSync(join(tmpdir(), 'dfc-podman-'));
  try {
    const workspace = join(tmp, 'workspace');
    cpSync(resolve(repoRoot), workspace, { recursive: true, dereference: false,
      filter: podmanWorkspaceCopyFilter
    });

    const inspect = spawnSync('podman', ['image', 'inspect', '--format', '{{.Id}}', resolvedImage], {
      encoding: 'utf8',
      timeout: 10000
    });
    if (inspect.error || inspect.status !== 0 || !(inspect.stdout ?? '').trim()) {
      throw new Error(`Podman image not found: ${resolvedImage}`);
    }
    const imageDigest = inspect.stdout.trim();
    const containerName = `dfc-verify-${randomUUID()}`;

    const startedAtMs = Date.now();
    const res = spawnSync(
      'podman',
      [
        'run', '--rm', '--name', containerName,
        '--network=none',
        '--security-opt', 'no-new-privileges',
        '-v', `${workspace}:/workspace:rw`,
        '-w', '/workspace',
        imageDigest,
        'sh', '-c', verifyCmd
      ],
      { encoding: 'utf8', timeout: timeoutMs, killSignal: 'SIGKILL' }
    );
    const timedOut = res.error?.code === 'ETIMEDOUT';
    if (res.error || res.signal) {
      // The Podman client can be killed while the named container is still running.
      spawnSync('podman', ['rm', '--force', '--ignore', containerName], { timeout: 5000 });
    }
    const elapsedMs = Date.now() - startedAtMs;

    return {
      exitCode: res.error || res.signal ? -1 : (res.status ?? -1),
      stdout: res.stdout ?? '',
      stderr: (res.stderr ?? '') + (timedOut ? '\n[SANDBOX_TIMEOUT]' : ''),
      timedOut,
      imageDigest,
      elapsedMs,
      networkMode: 'none',
      workspaceMode: 'ephemeral-writable-copy'
    };
  } finally {
    try { rmSync(tmp, { recursive: true, force: true }); } catch { /* best effort */ }
  }
}
