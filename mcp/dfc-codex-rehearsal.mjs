// Project-local adapter for the synthetic Codex rehearsal documented in README.md.
import { spawn } from 'node:child_process';
import { realpathSync } from 'node:fs';
import { isAbsolute, join, relative, sep } from 'node:path';
import { createInterface } from 'node:readline';

const [entry, repo, evidenceDir] = process.argv.slice(2).map(file => realpathSync(file));
if (!entry || !repo || !evidenceDir) throw new Error('Supply installed MCP entry, synthetic fixture and evidence directory.');
const verify = 'node --test contract.test.mjs';
const env = Object.fromEntries(Object.entries(process.env).filter(([key]) =>
  /^(path|pathext|systemroot|systemdrive|comspec|windir|temp|tmp|tmpdir|home|userprofile|localappdata|appdata)$/i.test(key)));
env.DFC_AUDIT_LOG = join(evidenceDir, 'rehearsal-audit.jsonl');
const child = spawn(process.execPath, [entry], { cwd: repo, env, stdio: ['pipe', 'pipe', 'inherit'] });
child.stdout.pipe(process.stdout);
child.on('error', error => { console.error(error.message); process.exitCode = 1; });
child.on('exit', (code) => { process.exitCode = code ?? 1; });
child.stdin.on('error', error => {
  if (error.code !== 'EPIPE') { console.error(error.message); process.exitCode = 1; }
});

function insideEvidence(file) {
  try {
    if (typeof file !== 'string' || !isAbsolute(file)) return false;
    const path = relative(evidenceDir, realpathSync(file));
    return path !== '' && path !== '..' && !path.startsWith('..' + sep) && !isAbsolute(path);
  } catch { return false; }
}

const lines = createInterface({ input: process.stdin });
lines.on('close', () => child.stdin.end());
lines.on('line', line => {
  let rpc;
  try { rpc = JSON.parse(line); } catch { child.stdin.write(line + '\n'); return; }
  if (rpc?.method === 'tools/call') {
    const { name, arguments: args } = rpc.params ?? {};
    let allowed = false;
    if (name === 'dfc_verify_change' && args) {
      try {
        allowed = Object.keys(args).every(key => ['repo', 'verify'].includes(key))
          && isAbsolute(args.repo) && realpathSync(args.repo) === repo
          && (args.verify === undefined || args.verify === verify);
      } catch { /* invalid fixture path */ }
      if (allowed) rpc.params.arguments = { repo, verify, timeout: 15000 };
    } else if (name === 'dfc_delta_inspect' && args) {
      allowed = insideEvidence(args.receipt)
        && (args.publicKey === undefined || insideEvidence(args.publicKey))
        && (args.approvalTrustedKey === undefined || insideEvidence(args.approvalTrustedKey));
    }
    if (!allowed) {
      process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: rpc.id ?? null,
        result: { isError: true, content: [{ type: 'text', text: 'Tool arguments are outside the synthetic rehearsal scope.' }] }
      }) + '\n');
      return;
    }
  }
  child.stdin.write(JSON.stringify(rpc) + '\n');
});
