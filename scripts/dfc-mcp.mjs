#!/usr/bin/env node
// dfc-mcp — local stdio MCP server exposing dfc-check verification tools.
// Zero cloud calls, zero background daemons, zero external dependencies.
// dfc_verify_change spawns the sibling dfc-check CLI in a child process;
// dfc_delta_inspect reads a local receipt file. Nothing leaves the machine.
import { spawnSync } from 'node:child_process';
import { closeSync, existsSync, fstatSync, openSync, readFileSync, readSync, realpathSync, statSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { inspectReceiptForReport } from './report-html.mjs';

export const SERVER_INFO = { name: 'dfc-mcp', version: '0.9.9' };
export const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const MAX_RECEIPT_FILE_BYTES = 4 * 1024 * 1024;

const VERIFY_ARG_KEYS = new Set([
  'repo', 'verify', 'base', 'head', 'protected', 'mutate',
  'mutate-concurrency', 'mutate-max', 'mutate-full', 'timeout',
  'allow-dotenv', 'containerize', 'format', 'agent'
]);
const INSPECT_ARG_KEYS = new Set(['receipt', 'publicKey', 'approvalTrustedKey']);

export const MCP_TOOLS = [
  {
    name: 'dfc_verify_change',
    description:
      'Run dfc-check verification on a local git repository: working-tree diff (default) or committed base..head range. ' +
      'Executes the sibling dfc-check CLI locally — no network, no cloud, no daemons. Returns the JSON receipt ' +
      '(status VERIFIED_PASS / VERIFIED_FAIL / POLICY_REJECTED / INFRASTRUCTURE_FAILED / UNVERIFIED_RUNNER).',
    inputSchema: {
      type: 'object',
      properties: {
        repo: { type: 'string', description: 'Path to the target git repository (required).' },
        verify: { type: 'string', description: 'Trusted local verification command. Falls back to dfc.policy.json verify when omitted.' },
        base: { type: 'string', description: 'Base git ref (default: policy base or HEAD).' },
        head: { type: 'string', description: 'Head git ref for committed base..head verification.' },
        protected: { type: 'array', items: { type: 'string' }, description: 'Protected file paths or globs (repeatable in CLI; array here).' },
        mutate: { type: 'boolean', description: 'Run scoped diff-hunk mutation testing.' },
        'mutate-concurrency': { type: 'integer', minimum: 1, maximum: 4, description: 'Mutation worker concurrency (default 2).' },
        'mutate-max': { type: 'integer', minimum: 1, maximum: 100, description: 'Maximum mutants to evaluate (default 15).' },
        'mutate-full': { type: 'boolean', description: 'Disable default diff-hunk mutant sampling cap.' },
        timeout: { type: 'integer', minimum: 1000, maximum: 3600000, description: 'Verification timeout in ms (default 120000).' },
        'allow-dotenv': { type: 'boolean' },
        containerize: { type: 'boolean', description: 'Verify in rootless Podman with --network=none where available.' },
        format: { type: 'string', enum: ['json', 'in-toto'], description: 'Receipt format (default json; in-toto requires receipt-out, not supported here).' },
        agent: { type: 'string', description: 'Agent attribution tag for the local audit log.' }
      },
      required: ['repo'],
      additionalProperties: false
    }
  },
  {
    name: 'dfc_delta_inspect',
    description:
      'Inspect a dfc-check receipt file (plain JSON, in-toto Statement/v1, or DSSE envelope) and return the four ' +
      'verification axes plus differential evidence: changed files, weakened-assertion hits, protected-file ' +
      'tampering, mutation score, execution and isolation metadata. Local file read only.',
    inputSchema: {
      type: 'object',
      properties: {
        receipt: { type: 'string', description: 'Path to the receipt JSON file (required).' },
        publicKey: { type: 'string', description: 'Optional Ed25519 receipt public key file (SPKI PEM).' },
        approvalTrustedKey: { type: 'string', description: 'Independently trusted approval public key file (SPKI PEM).' }
      },
      required: ['receipt'],
      additionalProperties: false
    }
  }
];

function isPlainObject(v) {
  return Boolean(v) && typeof v === 'object' && !Array.isArray(v);
}

function rejectUnknownArgs(args, allowed) {
  for (const key of Object.keys(args)) {
    if (!allowed.has(key)) return `Unknown argument "${key}".`;
  }
  return null;
}

/** Returns an error string when arguments are invalid, else null. */
export function validateToolArguments(name, args) {
  if (!isPlainObject(args)) return 'arguments must be a JSON object.';
  if (name === 'dfc_verify_change') {
    const bad = rejectUnknownArgs(args, VERIFY_ARG_KEYS);
    if (bad) return bad;
    if (typeof args.repo !== 'string' || !args.repo.trim()) return 'repo is required and must be a non-empty string.';
    const repoPath = resolve(args.repo);
    if (!existsSync(repoPath) || !statSync(repoPath).isDirectory()) {
      return `repo path does not exist or is not a directory: ${args.repo}`;
    }
    for (const key of ['verify', 'base', 'head', 'agent']) {
      if (args[key] !== undefined && (typeof args[key] !== 'string' || !args[key].trim())) {
        return `${key} must be a non-empty string when provided.`;
      }
    }
    if (args.protected !== undefined) {
      if (!Array.isArray(args.protected) || args.protected.some(p => typeof p !== 'string' || !p.trim())) {
        return 'protected must be an array of non-empty strings.';
      }
    }
    for (const key of ['mutate', 'mutate-full', 'allow-dotenv', 'containerize']) {
      if (args[key] !== undefined && typeof args[key] !== 'boolean') return `${key} must be a boolean.`;
    }
    if (args.format !== undefined && args.format !== 'json' && args.format !== 'in-toto') {
      return 'format must be "json" or "in-toto".';
    }
    if (args.format === 'in-toto') return 'format "in-toto" is not supported by dfc_verify_change (it requires --receipt-out); use "json".';
    if (args['mutate-concurrency'] !== undefined) {
      const n = args['mutate-concurrency'];
      if (!Number.isSafeInteger(n) || n < 1 || n > 4) return 'mutate-concurrency must be an integer between 1 and 4.';
    }
    if (args['mutate-max'] !== undefined) {
      const n = args['mutate-max'];
      if (!Number.isSafeInteger(n) || n < 1 || n > 100) return 'mutate-max must be an integer between 1 and 100.';
    }
    if (args.timeout !== undefined) {
      const n = args.timeout;
      if (!Number.isSafeInteger(n) || n < 1000 || n > 3600000) return 'timeout must be an integer between 1000 and 3600000 milliseconds.';
    }
    return null;
  }
  if (name === 'dfc_delta_inspect') {
    const bad = rejectUnknownArgs(args, INSPECT_ARG_KEYS);
    if (bad) return bad;
    if (typeof args.receipt !== 'string' || !args.receipt.trim()) return 'receipt is required and must be a non-empty string.';
    const receiptPath = resolve(args.receipt);
    if (!existsSync(receiptPath) || !statSync(receiptPath).isFile()) {
      return `receipt file does not exist: ${args.receipt}`;
    }
    if (statSync(receiptPath).size > MAX_RECEIPT_FILE_BYTES) {
      return `receipt file exceeds ${MAX_RECEIPT_FILE_BYTES} bytes: ${args.receipt}`;
    }
    for (const key of ['publicKey', 'approvalTrustedKey']) {
      if (args[key] !== undefined && (typeof args[key] !== 'string' || !args[key].trim())) {
        return `${key} must be a non-empty string when provided.`;
      }
    }
    return null;
  }
  return `Unknown tool "${name}".`;
}

function toolError(text) {
  return { content: [{ type: 'text', text }], isError: true };
}

function textResult(payload) {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    structuredContent: payload,
    isError: false
  };
}

function defaultCliPath() {
  return resolve(dirname(fileURLToPath(import.meta.url)), 'dfc-check.mjs');
}

function runVerifyChange(args, deps = {}) {
  const spawn = deps.spawnSync ?? spawnSync;
  const cliPath = deps.cliPath ?? defaultCliPath();
  if (!existsSync(cliPath)) return toolError(`dfc-check CLI not found next to dfc-mcp: ${cliPath}`);

  const argv = ['check', '--repo', resolve(args.repo)];
  if (args.verify !== undefined) argv.push('--verify', args.verify);
  if (args.base !== undefined) argv.push('--base', args.base);
  if (args.head !== undefined) argv.push('--head', args.head);
  for (const p of args.protected ?? []) argv.push('--protected', p);
  if (args.mutate === true) argv.push('--mutate');
  if (args['mutate-concurrency'] !== undefined) argv.push('--mutate-concurrency', String(args['mutate-concurrency']));
  if (args['mutate-max'] !== undefined) argv.push('--mutate-max', String(args['mutate-max']));
  if (args['mutate-full'] === true) argv.push('--mutate-full');
  if (args.timeout !== undefined) argv.push('--timeout', String(args.timeout));
  if (args['allow-dotenv'] === true) argv.push('--allow-dotenv');
  if (args.containerize === true) argv.push('--containerize');
  if (args.agent !== undefined) argv.push('--agent', args.agent);

  const timeoutMs = Number.isSafeInteger(args.timeout) ? args.timeout : 120000;
  const res = spawn(process.execPath, [cliPath, ...argv], {
    encoding: 'utf8',
    timeout: timeoutMs + 120000,
    maxBuffer: 64 * 1024 * 1024,
    windowsHide: true
  });
  if (res.error) return toolError(`dfc-check spawn failed: ${res.error.message}`);
  if (res.status === null) return toolError(`dfc-check did not exit cleanly (signal ${res.signal ?? 'unknown'}).`);
  let receipt;
  try {
    receipt = JSON.parse(String(res.stdout || '').trim());
  } catch {
    return toolError(`dfc-check produced no parseable receipt JSON.\nstdout: ${String(res.stdout || '').slice(0, 2000)}\nstderr: ${String(res.stderr || '').slice(0, 2000)}`);
  }
  return textResult({ exitCode: res.status, receipt });
}

function runDeltaInspect(args) {
  const receiptPath = resolve(args.receipt);
  let fileObj;
  try {
    const fd = openSync(receiptPath, 'r');
    try {
      const stat = fstatSync(fd);
      if (!stat.isFile() || stat.size > MAX_RECEIPT_FILE_BYTES) return toolError('Receipt exceeds the bounded file limit.');
      const bytes = Buffer.alloc(stat.size + 1);
      let read = 0;
      while (read < bytes.length) {
        const count = readSync(fd, bytes, read, bytes.length - read, null);
        if (!count) break;
        read += count;
      }
      if (read !== stat.size) return toolError('Receipt size changed during inspection.');
      fileObj = JSON.parse(bytes.subarray(0, read).toString('utf8'));
    } finally { closeSync(fd); }
  } catch (error) {
    return toolError(`receipt is not valid JSON: ${error.message}`);
  }
  let publicKeyPem = null;
  if (args.publicKey !== undefined) {
    const keyPath = resolve(args.publicKey);
    if (!existsSync(keyPath)) return toolError(`publicKey file does not exist: ${args.publicKey}`);
    publicKeyPem = readFileSync(keyPath, 'utf8');
  }
  let trustedApproverKeyPem = null;
  if (args.approvalTrustedKey) {
    try { trustedApproverKeyPem = readFileSync(resolve(args.approvalTrustedKey), 'utf8'); }
    catch { return toolError('Cannot read approvalTrustedKey file.'); }
  }
  const info = inspectReceiptForReport(fileObj, publicKeyPem, { trustedApproverKeyPem });
  const mutation = info.mutation && typeof info.mutation === 'object' ? info.mutation : null;
  const summary = {
    receiptPath,
    axes: {
      schemaValidity: info.schemaStatus,
      schemaLabel: info.schemaLabel,
      signatureValidity: info.signatureStatus,
      signatureIntegrity: info.signatureIntegrity,
      signatureReason: info.signatureReason,
      verificationOutcome: info.outcome,
      isPass: info.isPass,
      signerTrust: info.signerTrust,
      publicKeyFingerprint: info.publicKeyFingerprint
    },
    predicateType: info.predicateType,
    approvalAuthority: info.approvalAuthority,
    approvalApplicable: info.approvalApplicable,
    approvalBinding: info.approvalBinding,
    underlyingBehavioralOutcome: info.underlyingBehavioralOutcome,
    hasRequiredEvidence: info.hasRequiredEvidence,
    divergence: {
      changedFiles: info.changedFiles,
      changedFileCount: info.changedFiles.length,
      weakenedAssertionHits: info.weakenedHits,
      weakenedAssertionHitCount: info.weakenedHits.length,
      protectedFilesTampered: info.protectedTampered,
      mutationScore: mutation?.mutationScore ?? null,
      mutantsRun: mutation?.mutantsRun ?? null,
      mutantsKilled: mutation?.mutantsKilled ?? null,
      mutationNote: mutation?.note ?? mutation?.skipReason ?? null,
      collectionErrors: mutation?.collectionErrors ?? null,
      infraErrors: mutation?.infraErrors ?? null
    },
    execution: info.execution,
    isolation: info.isolation,
    policyApplied: info.policyApplied,
    baseCommit: info.baseCommit,
    headCommit: info.headCommit,
    comparisonMode: info.comparisonMode,
    subjects: info.subjects,
    evidenceDetail: info.evidenceDetail ?? null,
    sizeLimits: { browserMaxBytes: 2 * 1024 * 1024, mcpMaxBytes: MAX_RECEIPT_FILE_BYTES, cliMaxBytes: null },
    error: info.error
  };
  return textResult(summary);
}

export function callTool(name, args, deps = {}) {
  if (typeof name !== 'string' || !MCP_TOOLS.some(t => t.name === name)) {
    return toolError(`Unknown tool "${String(name)}". Available: ${MCP_TOOLS.map(t => t.name).join(', ')}.`);
  }
  const invalid = validateToolArguments(name, args ?? {});
  if (invalid) return toolError(`Invalid arguments for ${name}: ${invalid}`);
  if (name === 'dfc_verify_change') return runVerifyChange(args, deps);
  return runDeltaInspect(args);
}

/** Synchronous JSON-RPC 2.0 dispatcher. Returns a response object, or null for notifications. */
export function handleJsonRpcMessage(msg) {
  if (!isPlainObject(msg)) {
    return { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'Invalid Request: expected a JSON object.' } };
  }
  const hasId = Object.prototype.hasOwnProperty.call(msg, 'id');
  const id = hasId ? msg.id : null;
  if (msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    if (!hasId) return null;
    return { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request.' } };
  }
  if (!hasId) return null; // notification — never respond

  switch (msg.method) {
    case 'initialize': {
      const requested = msg.params?.protocolVersion;
      const protocolVersion = PROTOCOL_VERSIONS.includes(requested) ? requested : PROTOCOL_VERSIONS[0];
      return {
        jsonrpc: '2.0', id,
        result: {
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: SERVER_INFO
        }
      };
    }
    case 'ping':
      return { jsonrpc: '2.0', id, result: {} };
    case 'tools/list':
      return { jsonrpc: '2.0', id, result: { tools: MCP_TOOLS } };
    case 'tools/call': {
      const params = msg.params;
      if (!isPlainObject(params) || typeof params.name !== 'string') {
        return { jsonrpc: '2.0', id, error: { code: -32602, message: 'Invalid params: tools/call requires name.' } };
      }
      const result = callTool(params.name, isPlainObject(params.arguments) ? params.arguments : {});
      return { jsonrpc: '2.0', id, result };
    }
    default:
      return { jsonrpc: '2.0', id, error: { code: -32601, message: `Method not found: ${msg.method}` } };
  }
}

export function main() {
  let buffer = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', chunk => {
    buffer += chunk;
    let nl;
    while ((nl = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        process.stdout.write(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error.' } }) + '\n');
        continue;
      }
      const response = handleJsonRpcMessage(msg);
      if (response) process.stdout.write(JSON.stringify(response) + '\n');
    }
  });
  process.stdin.on('end', () => process.exit(0));
}

if (process.argv[1] && existsSync(process.argv[1]) && pathToFileURL(realpathSync(process.argv[1])).href === import.meta.url) {
  const args = process.argv.slice(2);
  if (args.includes('--help') || args.includes('-h')) {
    console.log('Usage: dfc-mcp [--help | --version]\nWithout flags, start the stdio JSON-RPC server.\n' +
      'dfc_verify_change runs a trusted verification command. dfc_delta_inspect reads a local receipt.');
  } else if (args.includes('--version')) {
    console.log(`${SERVER_INFO.name} ${SERVER_INFO.version}`);
  } else {
    main();
  }
}
