import { cpSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, rmdirSync, statSync, symlinkSync, unlinkSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { buildReporterWrappedCommand, parseJsonReporterFile, parseTapFile, scrubVerifierEnv } from '../../../../scripts/factory-core.mjs';
import { detectPythonInterpreter, isPythonVerifyCommand } from '../../../../scripts/python-env.mjs';
import { parseJunitXml } from '../../../../scripts/junit-parser.mjs';

const PY_MUTATE_SCRIPT = fileURLToPath(new URL('../../../../scripts/py-mutate.py', import.meta.url));

export function isPythonTestFile(filePath) {
  const norm = String(filePath || '').replace(/\\/g, '/');
  return /(?:^|\/)(?:test_[^/]+\.py|[^/]+_test\.py|conftest\.py)$/i.test(norm);
}

export function isJsTsTestFile(filePath) {
  const norm = String(filePath || '').replace(/\\/g, '/');
  if (!/\.[cm]?[jt]sx?$/i.test(norm)) return false;
  return /(?:^|\/)__tests__\/|(?:^|\/)tests?\//i.test(norm) || /\.(?:test|spec)\.[cm]?[jt]sx?$/i.test(norm);
}

function expandRangesToLines(ranges) {
  const lines = new Set();
  for (const r of ranges) {
    const start = Number(r.start);
    const end = Number(r.end);
    if (!Number.isFinite(start) || !Number.isFinite(end)) continue;
    for (let n = start; n <= end; n++) lines.add(n);
  }
  return [...lines].sort((a, b) => a - b);
}

function generatePythonMutants({ absPath, filePath, ranges, maxMutants, pythonInfo }) {
  if (!pythonInfo?.found || !pythonInfo.command) return [];
  const lineNumbers = expandRangesToLines(ranges);
  if (!lineNumbers.length) return [];
  const res = spawnSync(
    pythonInfo.command,
    [...pythonInfo.argsPrefix, PY_MUTATE_SCRIPT, '--file', absPath, '--lines', JSON.stringify(lineNumbers), '--max', String(maxMutants)],
    { encoding: 'utf8', windowsHide: true, timeout: 15000, maxBuffer: 16 * 1024 * 1024 }
  );
  if (res.error || res.status !== 0 || !res.stdout?.trim()) return [];
  try {
    const items = JSON.parse(res.stdout);
    if (!Array.isArray(items)) return [];
    return items.map((m, idx) => ({
      file: filePath,
      line: m.line,
      kind: m.kind || 'py-ast',
      priority: idx,
      before: m.before,
      after: m.after,
      mutatedSource: m.mutatedSource
    }));
  } catch {
    return [];
  }
}

const MUTATION_EXCLUDES = new Set(['.git', 'node_modules', 'legacy', 'freeai-backup', 'dist', '.local']);
const MAX_REPO_BYTES = 500 * 1024 * 1024;

const BINARY_MUTATIONS = {
  [ts.SyntaxKind.AmpersandAmpersandToken]: { after: '||', kind: 'boolean-logic', priority: 1 },
  [ts.SyntaxKind.BarBarToken]: { after: '&&', kind: 'boolean-logic', priority: 1 },
  [ts.SyntaxKind.EqualsEqualsEqualsToken]: { after: '!==', kind: 'comparison-flip', priority: 2 },
  [ts.SyntaxKind.ExclamationEqualsEqualsToken]: { after: '===', kind: 'comparison-flip', priority: 2 },
  [ts.SyntaxKind.GreaterThanEqualsToken]: { after: '>', kind: 'boundary', priority: 3 },
  [ts.SyntaxKind.GreaterThanToken]: { after: '>=', kind: 'boundary', priority: 3 },
  [ts.SyntaxKind.LessThanEqualsToken]: { after: '<', kind: 'boundary', priority: 4 },
  [ts.SyntaxKind.LessThanToken]: { after: '<=', kind: 'boundary', priority: 4 }
};

function scriptKindFor(filePath) {
  if (/\.tsx$/i.test(filePath)) return ts.ScriptKind.TSX;
  if (/\.ts$/i.test(filePath)) return ts.ScriptKind.TS;
  return ts.ScriptKind.JS;
}

function unquoteGitPath(raw) {
  const s = String(raw || '').trim();
  if (!(s.startsWith('"') && s.endsWith('"'))) return s;
  const inner = s.slice(1, -1);
  const bytes = [];
  for (let i = 0; i < inner.length; i++) {
    if (inner[i] !== '\\') {
      bytes.push(...Buffer.from(inner[i], 'utf8'));
      continue;
    }
    const next = inner[++i];
    if (next === undefined) break;
    if (next >= '0' && next <= '7' && i + 2 < inner.length &&
        inner[i + 1] >= '0' && inner[i + 1] <= '7' &&
        inner[i + 2] >= '0' && inner[i + 2] <= '7') {
      bytes.push(parseInt(inner.slice(i, i + 3), 8));
      i += 2;
    } else if (next === 'n') bytes.push(0x0a);
    else if (next === 't') bytes.push(0x09);
    else if (next === 'r') bytes.push(0x0d);
    else if (next === 'b') bytes.push(0x08);
    else if (next === 'f') bytes.push(0x0c);
    else if (next === 'a') bytes.push(0x07);
    else if (next === 'v') bytes.push(0x0b);
    else bytes.push(...Buffer.from(next, 'utf8'));
  }
  return Buffer.from(bytes).toString('utf8');
}

export function parseDiffHunks(diffText) {
  if (typeof diffText !== 'string' || !diffText.trim()) return [];
  const byFile = new Map();
  let currentFile = null;
  const entryFor = file => {
    if (!byFile.has(file)) byFile.set(file, { file, ranges: [] });
    return byFile.get(file);
  };
  for (const line of diffText.split(/\r?\n/)) {
    // git appends a trailing TAB after unquoted paths containing spaces
    // (`+++ b/my dir/f.mjs\t`); strip it so spaced paths resolve to real files.
    const cleanPath = p => String(p).replace(/[\t\r]+$/, '');
    const plusQuoted = line.match(/^\+\+\+\s+"b\/((?:\\.|[^"\\])+)"[ \t]*$/);
    if (plusQuoted) { currentFile = unquoteGitPath('"' + plusQuoted[1] + '"'); continue; }
    const plus = line.match(/^\+\+\+\s+b\/(.+)$/);
    if (plus) { currentFile = cleanPath(plus[1]); continue; }
    if (/^\+\+\+\s+\/dev\/null/.test(line)) { currentFile = null; continue; }
    const gitHeadQuoted = line.match(/^diff --git\s+(?:"a\/(?:\\.|[^"\\])*"|a\/\S+)\s+"b\/((?:\\.|[^"\\])+)"[ \t]*$/);
    if (gitHeadQuoted && currentFile === null) { currentFile = unquoteGitPath('"' + gitHeadQuoted[1] + '"'); continue; }
    const gitHead = line.match(/^diff --git\s+a\/.+?\s+b\/(.+)$/);
    if (gitHead && currentFile === null) { currentFile = cleanPath(gitHead[1]); continue; }
    const hunk = line.match(/^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@/);
    if (!hunk || currentFile === null) continue;
    const newStart = Number(hunk[3]);
    const newCount = hunk[4] === undefined ? 1 : Number(hunk[4]);
    if (newCount === 0) continue;
    entryFor(currentFile).ranges.push({ start: newStart, end: newStart + newCount - 1 });
  }
  return [...byFile.values()].filter(e => e.ranges.length > 0);
}

function inRanges(line, ranges) {
  return ranges.some(r => line >= r.start && line <= r.end);
}

function isSkippedSubtree(node) {
  if (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) return true;
  if (ts.isCallExpression(node)) {
    const expr = node.expression;
    if ((ts.isIdentifier(expr) && expr.text === 'require') || expr.kind === ts.SyntaxKind.ImportKeyword) return true;
  }
  if (ts.isStringLiteral(node) || node.kind === ts.SyntaxKind.NoSubstitutionTemplateLiteral) return true;
  return false;
}

export function findMutableNodes(source, filePath, ranges) {
  if (typeof source !== 'string' || !source || !Array.isArray(ranges) || ranges.length === 0) return [];
  const sourceFile = ts.createSourceFile(filePath, source, ts.ScriptTarget.Latest, true, scriptKindFor(filePath));
  const candidates = [];
  const lineOf = pos => ts.getLineAndCharacterOfPosition(sourceFile, pos).line + 1;
  const inRange = pos => inRanges(lineOf(pos), ranges);
  const push = (node, kind, priority, after) => {
    const startOffset = node.getStart(sourceFile);
    candidates.push({
      file: filePath,
      line: lineOf(startOffset),
      startOffset,
      endOffset: node.getEnd(),
      kind,
      priority,
      before: source.slice(startOffset, node.getEnd()),
      after
    });
  };
  const visit = node => {
    if (isSkippedSubtree(node)) return;
    // Never mutate TypeScript type-only positions (type aliases, interfaces,
    // literal/object type annotations on vars/params/returns/casts).
    if (ts.isTypeNode(node) ||
        ts.isTypeAliasDeclaration(node) ||
        ts.isInterfaceDeclaration(node) ||
        ts.isTypeParameterDeclaration(node) ||
        ts.isTypeQueryNode(node)) {
      return;
    }
    if (ts.isBinaryExpression(node) && node.operatorToken && inRange(node.operatorToken.getStart(sourceFile))) {
      const mutation = BINARY_MUTATIONS[node.operatorToken.kind];
      if (mutation) push(node.operatorToken, mutation.kind, mutation.priority, mutation.after);
    } else if (ts.isNumericLiteral(node) && /^\d+$/.test(node.text) && inRange(node.getStart(sourceFile))) {
      const value = Number(node.text);
      if (value === 0 || value === 1) push(node, 'literal-int', 7, value === 0 ? '1' : '0');
      else push(node, 'off-by-one', 5, String(value + 1));
    } else if ((node.kind === ts.SyntaxKind.TrueKeyword || node.kind === ts.SyntaxKind.FalseKeyword) && inRange(node.getStart(sourceFile))) {
      push(node, 'literal-bool', 6, node.kind === ts.SyntaxKind.TrueKeyword ? 'false' : 'true');
    }
    ts.forEachChild(node, visit);
  };
  visit(sourceFile);
  return candidates;
}

export function generateMutants({ source, filePath, ranges, maxMutants = 15 } = {}) {
  const found = findMutableNodes(source, filePath, ranges);
  found.sort((a, b) => a.priority - b.priority);
  return {
    mutants: found.slice(0, maxMutants),
    totalCandidates: found.length,
    capped: found.length > maxMutants,
    cappedFrom: found.length
  };
}

// cpSync filter: any path segment matching MUTATION_EXCLUDES prunes that
// subtree, so excluded dirs are never copied into the per-mutant workspace.
export function mutationCopyFilter(repoRoot) {
  const root = resolve(repoRoot);
  return src => {
    const rel = relative(root, src);
    if (!rel || rel.startsWith('..')) return true;
    return !rel.split(sep).some(segment => {
      const name = segment.toLowerCase();
      return MUTATION_EXCLUDES.has(name) || name.startsWith('freeai-backup');
    });
  };
}

function repoSizeBytes(root) {
  let total = 0;
  const walk = dir => {
    let entries;
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const entry of entries) {
      if (MUTATION_EXCLUDES.has(entry.name)) continue;
      const abs = join(dir, entry.name);
      try {
        if (entry.isDirectory()) walk(abs);
        else if (entry.isFile()) total += statSync(abs).size;
      } catch { /* unreadable entry: skip */ }
    }
  };
  walk(root);
  return total;
}

function runVerifyCommand(cmd, cwd, timeoutMs) {
  return new Promise(done => {
    const started = Date.now();
    let settled = false;
    const finish = result => { if (!settled) { settled = true; clearTimeout(timer); done(result); } };
    let child;
    try {
      child = spawn(cmd, { cwd, shell: true, windowsHide: true, env: scrubVerifierEnv() });
    } catch (error) {
      finish({ status: null, error: error.message, elapsedMs: Date.now() - started });
      return;
    }
    let stdout = '';
    let stderr = '';
    if (child.stdout) child.stdout.on('data', chunk => { if (stdout.length < 262144) stdout += String(chunk); });
    if (child.stderr) child.stderr.on('data', chunk => { if (stderr.length < 262144) stderr += String(chunk); });
    const timer = setTimeout(() => {
      if (process.platform === 'win32' && child.pid) {
        // shell:true spawns cmd.exe; kill the whole tree while it is still
        // alive — killing only the shell orphans the real child on Windows.
        try { spawnSync('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true, timeout: 5000 }); } catch { /* best effort */ }
        try { child.kill(); } catch { /* already exited */ }
      } else {
        try { child.kill(); } catch { /* already exited */ }
      }
      finish({ status: null, timedOut: true, stdout, stderr, elapsedMs: Date.now() - started });
    }, timeoutMs);
    child.on('error', error => finish({ status: null, error: error.message, stdout, stderr, elapsedMs: Date.now() - started }));
    child.on('close', (code, signal) => finish({ status: code, signal, stdout, stderr, elapsedMs: Date.now() - started }));
  });
}

// Link (never copy) the repo's node_modules trees into a mutant workspace so
// verify commands resolve pinned local dependencies offline. Junctions on
// Windows, dir symlinks elsewhere; rmSync on the temp dir removes the link
// itself without touching the original node_modules contents.
export function linkNodeModulesIntoWorkspace(repoRoot, tempDir) {
  const root = resolve(repoRoot);
  const candidates = [join(root, 'node_modules')];
  try {
    for (const ent of readdirSync(root, { withFileTypes: true })) {
      if (!ent.isDirectory() || MUTATION_EXCLUDES.has(ent.name)) continue;
      const sub = join(root, ent.name);
      let subs;
      try { subs = readdirSync(sub, { withFileTypes: true }); } catch { continue; }
      for (const w of subs) {
        if (w.isDirectory()) candidates.push(join(sub, w.name, 'node_modules'));
      }
    }
  } catch { /* unreadable root: root node_modules candidate already queued */ }
  const linked = [];
  for (const src of candidates) {
    if (!existsSync(src)) continue;
    const rel = relative(root, src);
    if (!rel || rel.startsWith('..')) continue;
    const dst = join(tempDir, rel);
    try {
      mkdirSync(dirname(dst), { recursive: true });
      symlinkSync(src, dst, process.platform === 'win32' ? 'junction' : 'dir');
      linked.push(rel);
    } catch { /* link failed: verify will surface as infra error, fail closed */ }
  }
  return linked;
}

// Conservative full-text scan retained ONLY for unstructured runners
// (reporterKind 'none'). Structured runners (TAP/JSON/JUnit) classify infra
// failures from diagnostic fields — never from raw test titles or messages.
const MUTANT_INFRA_RE = /Cannot find module|ERR_MODULE_NOT_FOUND|ERR_UNSUPPORTED_ESM_URL_SCHEME|is not recognized as an internal or external command|command not found|npm error|npx error|ENOENT:|ENOENT.*node_modules|SyntaxError:/i;

// Module/syntax/import load failures. Matched only inside structured
// diagnostic payloads (TAP YAML blocks, reporter failureMessages, JUnit
// <failure>/<error> bodies) — never against TAP titles or stdout text.
const MODULE_LOAD_RE = /SyntaxError|ERR_MODULE_NOT_FOUND|ERR_UNSUPPORTED_ESM_URL_SCHEME|ERR_PACKAGE_PATH_NOT_EXPORTED|Cannot find module|Cannot find package|Failed to load url|ModuleNotFoundError|ImportError|Transform failed|Parse error/i;
const ENOENT_RE = /ENOENT/;
const LOAD_CONTEXT_RE = /import|require|module|node_modules|loader|\.mjs|\.cjs|\.js\b/i;

function isModuleLoadInfra(text) {
  const s = String(text || '');
  if (MODULE_LOAD_RE.test(s)) return true;
  return ENOENT_RE.test(s) && LOAD_CONTEXT_RE.test(s);
}

// Parse top-level YAML keys at baseIndent while treating block-scalar bodies
// (`|`, `|-`, `|+`, `>`, `>-`, `>+`, optional indent digit) as opaque strings.
// This ensures `error: |-` containing `  name: 'AssertionError'` cannot spoof
// a genuine top-level `name: 'SyntaxError'`. Non-scalar nested maps (such as
// `cause:`) are still scanned for wrapped infra errors.
const YAML_BLOCK_SCALAR_RE = /^(\s*)([A-Za-z_][\w.-]*):\s*[|>](?:[+-]\d*|\d+[+-]?)?\s*(?:#.*)?$/;
const YAML_KV_RE = /^(\s*)([A-Za-z_][\w.-]*):\s*(.*)$/;

function stripYamlScalarQuotes(val) {
  const s = String(val || '').trim();
  if ((s.startsWith("'") && s.endsWith("'")) || (s.startsWith('"') && s.endsWith('"'))) {
    return s.slice(1, -1).trim();
  }
  return s;
}

function tapYamlHasInfraFailure(yamlText) {
  const lines = String(yamlText || '').split(/\r?\n/);
  const firstNonBlank = lines.find(l => l.trim().length > 0);
  if (!firstNonBlank) return false;
  const baseIndent = firstNonBlank.match(/^(\s*)/)[1].length;
  const topFields = new Map();
  let scalarKeyIndent = null;
  let inCauseMap = false;
  let causeIndent = null;
  const causeLines = [];

  for (const line of lines) {
    if (!line.trim()) {
      if (inCauseMap) causeLines.push(line);
      continue;
    }
    const indent = line.match(/^(\s*)/)[1].length;
    if (scalarKeyIndent !== null) {
      if (indent > scalarKeyIndent) continue;
      scalarKeyIndent = null;
    }
    if (inCauseMap) {
      if (indent <= causeIndent) {
        inCauseMap = false;
        causeIndent = null;
      } else {
        causeLines.push(line);
      }
    }
    const scalarMatch = line.match(YAML_BLOCK_SCALAR_RE);
    if (scalarMatch) {
      const kIndent = scalarMatch[1].length;
      const key = scalarMatch[2];
      if (kIndent === baseIndent) {
        topFields.set(key, '');
        inCauseMap = false;
      }
      scalarKeyIndent = kIndent;
      continue;
    }
    const kv = line.match(YAML_KV_RE);
    if (kv) {
      const kIndent = kv[1].length;
      const key = kv[2];
      const val = stripYamlScalarQuotes(kv[3]);
      if (kIndent === baseIndent) {
        topFields.set(key, val);
        if (key === 'cause' && !val) {
          inCauseMap = true;
          causeIndent = kIndent;
        }
      }
    }
  }

  const code = topFields.get('code') || '';
  const name = topFields.get('name') || '';
  if (code === 'ERR_ASSERTION' || name === 'AssertionError') return false;
  if (causeLines.length > 0 && isModuleLoadInfra(causeLines.join('\n'))) return true;
  return isModuleLoadInfra(yamlText);
}

// Extract per-failure TAP YAML blocks at ANY indentation level (top-level
// test(), nested describe()/it(), and t.test()). Sibling/parent blocks stay
// isolated via indentation matching. Test titles are NEVER scanned.
export function tapInfraFailurePresent(tapText) {
  const lines = String(tapText || '').split(/\r?\n/);
  const blocks = [];
  let awaitingYamlIndent = null;
  let inYaml = false;
  let yamlIndent = null;
  let currentYaml = [];
  for (const line of lines) {
    if (inYaml) {
      const endMatch = line.match(/^(\s*)\.\.\.\s*$/);
      if (endMatch && endMatch[1].length === yamlIndent) {
        blocks.push(currentYaml.join('\n'));
        inYaml = false;
        yamlIndent = null;
        currentYaml = [];
        continue;
      }
      currentYaml.push(line);
      continue;
    }
    const notOk = line.match(/^(\s*)not ok\s+\d+\b/);
    if (notOk) {
      awaitingYamlIndent = notOk[1].length;
      continue;
    }
    if (awaitingYamlIndent !== null) {
      if (!line.trim()) continue;
      const startMatch = line.match(/^(\s*)---\s*$/);
      if (startMatch && startMatch[1].length > awaitingYamlIndent) {
        inYaml = true;
        yamlIndent = startMatch[1].length;
        currentYaml = [];
        awaitingYamlIndent = null;
        continue;
      }
      awaitingYamlIndent = null;
    }
  }
  if (inYaml && currentYaml.length > 0) blocks.push(currentYaml.join('\n'));
  return blocks.some(b => tapYamlHasInfraFailure(b));
}

// Balanced-paren matcher for Jest/Vitest `expect(...)` chains (including
// `.not.`, `.resolves.`, `.rejects.`) so nested calls like
// `expect(calc(1)).toBe('Cannot find module')` are recognized as assertions.
function hasExpectAssertionChain(text) {
  const s = String(text || '');
  const re = /\bexpect(?:\.[A-Za-z_]\w*)?\s*\(/g;
  let m;
  while ((m = re.exec(s)) !== null) {
    let i = m.index + m[0].length;
    let depth = 1;
    let quote = null;
    while (i < s.length && depth > 0) {
      const ch = s[i];
      if (quote) {
        if (ch === '\\') { i += 2; continue; }
        if (ch === quote) quote = null;
      } else if (ch === "'" || ch === '"' || ch === '`') {
        quote = ch;
      } else if (ch === '(') {
        depth++;
      } else if (ch === ')') {
        depth--;
      }
      i++;
    }
    if (depth === 0 && /^\s*(?:\.\s*(?:not|resolves|rejects))*\s*\.\s*to[A-Z]/.test(s.slice(i))) {
      return true;
    }
  }
  return false;
}

// Vitest/Jest JSON reporter: inspect suite `message` and per-assertion
// `failureMessages` — genuine assertion failures are excluded first.
const ASSERTION_FAILURE_RE = /\bAssertionError\b|\bERR_ASSERTION\b|\bassert\.(?:strict\.)?(?:equal|ok|match|throws)\b/;

function isAssertionFailureMessage(text) {
  const s = String(text || '');
  return ASSERTION_FAILURE_RE.test(s) || hasExpectAssertionChain(s);
}

export function jsonReportInfraFailure(data) {
  const texts = [];
  const visit = node => {
    if (Array.isArray(node)) { for (const item of node) visit(item); return; }
    if (!node || typeof node !== 'object') return;
    if (typeof node.message === 'string' && node.message.trim()) texts.push(node.message);
    if (Array.isArray(node.failureMessages)) {
      for (const fm of node.failureMessages) if (typeof fm === 'string' && fm.trim()) texts.push(fm);
    }
    for (const value of Object.values(node)) if (value && typeof value === 'object') visit(value);
  };
  visit(data);
  return texts.some(t => !isAssertionFailureMessage(t) && isModuleLoadInfra(t));
}

// pytest JUnit XML: <error> nodes are setup/collection-phase problems;
// <failure> nodes carry the test traceback. Matches Python infra exception
// names both with colons in unwrapped tracebacks and colonless in XML `type`
// attributes, while explicitly excluding AssertionError and DID NOT RAISE
// (pytest.raises) assertion failures.
const PY_INFRA_TYPE_RE = /^(?:[\w.]+\.)?(?:ModuleNotFoundError|ImportError|SyntaxError|IndentationError|NameError)$/;
const PY_INFRA_EXC_RE = /(?:^|\n)\s*E\s+[\w.]*(?:ModuleNotFoundError|ImportError|SyntaxError|IndentationError|NameError)\s*:|(?:^|\n)\s*(?:[\w.]+\.)?(?:ModuleNotFoundError|ImportError|SyntaxError|IndentationError|NameError)\s*:/;
const PY_ASSERT_RE = /\bAssertionError\b|\bDID NOT RAISE\b|^\s*E\s+assert\b/im;

export function junitXmlInfraFailure(parsed) {
  if (!parsed || parsed.valid !== true || !Array.isArray(parsed.tests)) return false;
  for (const tc of parsed.tests) {
    for (const detail of [tc.error, tc.failure]) {
      if (!detail) continue;
      const typeStr = String(detail.type || '').trim();
      const blob = `${typeStr}\n${detail.message || ''}\n${detail.text || ''}`;
      if (PY_ASSERT_RE.test(blob)) continue;
      if (PY_INFRA_TYPE_RE.test(typeStr) || PY_INFRA_EXC_RE.test(blob)) return true;
    }
  }
  return false;
}

function sleepSync(ms) {
  try { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, ms); } catch { /* best effort */ }
}

// node_modules entries inside a mutant workspace are junctions/symlinks into
// the REAL repo — remove the links themselves first so rm -rf can never
// traverse into (or be blocked by handles on) the original tree.
function unlinkWorkspaceModuleLinks(dir) {
  const candidates = [join(dir, 'node_modules')];
  try {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      if (ent.isDirectory()) candidates.push(join(dir, ent.name, 'node_modules'));
    }
  } catch { /* unreadable dir: top-level candidate already queued */ }
  for (const p of candidates) {
    try {
      const st = lstatSync(p, { throwIfNoEntry: false });
      if (st && st.isSymbolicLink()) {
        try { rmdirSync(p); } catch { try { unlinkSync(p); } catch { /* next candidate */ } }
      }
    } catch { /* ignore */ }
  }
}

const CLEANUP_RETRYABLE = new Set(['EPERM', 'EBUSY', 'ENOTEMPTY', 'EACCES']);

// Windows releases directory handles a few ms after taskkill /T /F; retry
// briefly, then record a non-fatal warning — cleanup must NEVER crash the
// CLI or swallow the structured JSON receipt.
function safeRemoveTempDir(dir) {
  for (let attempt = 0; attempt < 15; attempt++) {
    try {
      unlinkWorkspaceModuleLinks(dir);
      rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 });
      return null;
    } catch (error) {
      const code = error?.code || 'unknown';
      if (!CLEANUP_RETRYABLE.has(code) || attempt === 14) {
        return `cleanup-failed:${code}:${String(error?.message || error).slice(0, 120)}`;
      }
      sleepSync(120);
    }
  }
  return 'cleanup-failed:unknown';
}

async function runOneMutant({ repoRoot, verifyCmd, mutant, source, perMutantTimeoutMs, baselineTestCount = null }) {
  const baseTmp = typeof realpathSync.native === 'function' ? realpathSync.native(tmpdir()) : realpathSync(tmpdir());
  const tempDir = mkdtempSync(join(baseTmp, 'dfc-mut-'));
  const started = Date.now();
  let outcome = null;
  try {
    cpSync(repoRoot, tempDir, { recursive: true, filter: mutationCopyFilter(repoRoot) });
    linkNodeModulesIntoWorkspace(repoRoot, tempDir);
    const target = join(tempDir, mutant.file);
    const mutated = typeof mutant.mutatedSource === 'string'
      ? mutant.mutatedSource
      : source.slice(0, mutant.startOffset) + mutant.after + source.slice(mutant.endOffset);
    writeFileSync(target, mutated, 'utf8');
    const wrapped = buildReporterWrappedCommand(verifyCmd, tempDir);
    const res = await runVerifyCommand(wrapped.wrappedCmd, tempDir, perMutantTimeoutMs);

    const combined = `${res.stdout || ''}\n${res.stderr || ''}`;
    let collectionError = false;
    let infraError = res.timedOut === true || res.status === null || res.status === undefined ||
      [126, 127, 9009].includes(res.status) || Boolean(res.error);
    if (wrapped.reporterKind === 'junit' || /\.py$/i.test(mutant.file)) {
      // Structured JUnit inspection takes precedence when valid so assertion
      // messages mentioning "SyntaxError:" or "IndentationError:" are never
      // falsely marked as collection errors. Exit 2 always remains collection.
      let junitValid = false;
      if (!infraError && wrapped.tapFile && existsSync(wrapped.tapFile)) {
        try {
          const xmlText = readFileSync(wrapped.tapFile, 'utf8');
          const parsed = parseJunitXml(xmlText);
          if (parsed.valid) {
            junitValid = true;
            if (junitXmlInfraFailure(parsed)) infraError = true;
            else if (baselineTestCount !== null && baselineTestCount > 0 && parsed.total < baselineTestCount) {
              collectionError = true;
            }
          }
        } catch { /* ignore unreadable junit */ }
      }
      if (res.status === 2) {
        collectionError = true;
      } else if (!junitValid && /ERROR collecting|CollectionError|SyntaxError:|IndentationError:/i.test(combined)) {
        collectionError = true;
      }
    } else if (wrapped.reporterKind === 'tap') {
      // node --test redirects TAP output into wrapped.tapFile, leaving stdout/stderr empty.
      // Inspect structured YAML diagnostics — titles are never scanned — so
      // module-load crashes fail closed while assertion failures (including
      // titles/messages mentioning SyntaxError/ENOENT/Cannot find module)
      // still count as kills.
      if (!wrapped.tapFile || !existsSync(wrapped.tapFile)) {
        infraError = true;
      } else {
        let tapText = '';
        try { tapText = readFileSync(wrapped.tapFile, 'utf8'); }
        catch { infraError = true; }
        if (!infraError) {
          if (!tapText.trim()) {
            infraError = true;
          } else if (tapInfraFailurePresent(tapText)) {
            infraError = true;
          } else {
            const parsed = parseTapFile(wrapped.tapFile);
            if (!parsed.parsed || parsed.names.length === 0) {
              infraError = true;
            } else if (baselineTestCount !== null && baselineTestCount > 0 && parsed.names.length < baselineTestCount) {
              collectionError = true;
            }
          }
        }
      }
    } else if (wrapped.reporterKind === 'json') {
      // Vitest/Jest JSON reporter: missing or shrunken reports mean the run
      // never executed the baseline suite — infra/collection error, not a kill.
      // failureMessages are inspected for module/syntax crashes while genuine
      // assertion failures are excluded.
      if (!wrapped.tapFile || !existsSync(wrapped.tapFile)) {
        infraError = true;
      } else {
        let reportData = null;
        try { reportData = JSON.parse(readFileSync(wrapped.tapFile, 'utf8')); }
        catch { infraError = true; }
        if (!infraError) {
          if (jsonReportInfraFailure(reportData)) {
            infraError = true;
          } else {
            const parsed = parseJsonReporterFile(wrapped.tapFile);
            if (!parsed.parsed) {
              infraError = true;
            } else if (baselineTestCount !== null && baselineTestCount > 0 && parsed.names.length < baselineTestCount) {
              collectionError = true;
            }
          }
        }
      }
    } else if (MUTANT_INFRA_RE.test(combined)) {
      // Unstructured runner: keep the conservative full-text scan.
      infraError = true;
    }

    outcome = {
      file: mutant.file, line: mutant.line, kind: mutant.kind,
      before: mutant.before, after: mutant.after,
      collectionError, infraError,
      killed: !collectionError && !infraError && res.status !== 0,
      exitCode: res.status ?? -1,
      elapsedMs: res.elapsedMs ?? (Date.now() - started),
      cleanupWarning: null
    };
  } finally {
    const warning = safeRemoveTempDir(tempDir);
    if (outcome) outcome.cleanupWarning = warning;
  }
  return outcome;
}

export async function runMutationTesting({
  repoRoot, verifyCmd, ranges = [], maxMutants = 15, concurrency = 2,
  perMutantTimeoutMs = 30000, baselineMs = null, allowDotenv = false,
  baselineTestCount = null
} = {}) {
  if (!Number.isSafeInteger(perMutantTimeoutMs) || perMutantTimeoutMs <= 0) {
    throw new TypeError('perMutantTimeoutMs must be a positive safe integer.');
  }
  const startedAt = Date.now();
  const done = extra => ({ durationMs: Date.now() - startedAt, ...extra });
  if (baselineMs !== null && baselineMs !== undefined && baselineMs > 60000) {
    return done({ skipped: true, skipReason: 'baseline-too-slow', baselineMs,
      mutantsRun: 0, mutantsKilled: 0, collectionErrors: 0, survived: [], mutationScore: null });
  }
  const root = resolve(repoRoot || '');
  if (repoSizeBytes(root) > MAX_REPO_BYTES) {
    return done({ skipped: true, skipReason: 'repo-too-large', baselineMs: baselineMs ?? null,
      mutantsRun: 0, mutantsKilled: 0, collectionErrors: 0, survived: [], mutationScore: null });
  }
  const hasPy = ranges.some(entry => typeof entry?.file === 'string' && /\.py$/i.test(entry.file) && !isPythonTestFile(entry.file));
  const pythonInfo = hasPy ? detectPythonInterpreter(root) : null;
  const sources = new Map();
  const all = [];
  let totalCandidates = 0;
  for (const entry of ranges) {
    if (!entry || typeof entry.file !== 'string' || !Array.isArray(entry.ranges) || entry.ranges.length === 0) continue;
    const abs = join(root, entry.file);
    if (!existsSync(abs)) continue;
    if (/\.py$/i.test(entry.file)) {
      if (isPythonTestFile(entry.file)) continue;
      const pyMutants = generatePythonMutants({
        absPath: abs, filePath: entry.file, ranges: entry.ranges, maxMutants, pythonInfo
      });
      totalCandidates += pyMutants.length;
      for (const mutant of pyMutants) all.push(mutant);
      continue;
    }
    if (isJsTsTestFile(entry.file)) continue;
    let source;
    try { source = readFileSync(abs, 'utf8'); } catch { continue; }
    sources.set(entry.file, source);
    const generated = generateMutants({ source, filePath: entry.file, ranges: entry.ranges, maxMutants });
    totalCandidates += generated.totalCandidates;
    for (const mutant of generated.mutants) all.push(mutant);
  }
  all.sort((a, b) => a.priority - b.priority);
  const mutants = all.slice(0, maxMutants);
  if (mutants.length === 0) {
    return done({ skipped: false, mutantsRun: 0, mutantsKilled: 0, collectionErrors: 0, survived: [],
      mutationScore: null, note: 'no-mutable-nodes', capped: totalCandidates > maxMutants, totalCandidates });
  }
  const workers = Math.max(1, Math.min(4, Math.floor(concurrency) || 1));
  const results = new Array(mutants.length);
  let cursor = 0;
  await Promise.all(Array.from({ length: workers }, async () => {
    while (cursor < mutants.length) {
      const index = cursor++;
      const mutant = mutants[index];
      results[index] = await runOneMutant({
        repoRoot: root, verifyCmd, mutant, source: sources.get(mutant.file),
        perMutantTimeoutMs, baselineTestCount
      });
    }
  }));
  const collectionErrors = results.filter(r => r.collectionError).length;
  const infraErrors = results.filter(r => r.infraError).length;
  const behavioral = results.filter(r => !r.collectionError && !r.infraError);
  const mutantsKilled = behavioral.filter(r => r.killed).length;
  const survived = behavioral.filter(r => !r.killed)
    .map(r => ({ file: r.file, line: r.line, kind: r.kind, before: r.before, after: r.after }));
  const cleanupWarnings = results.map(r => r.cleanupWarning).filter(Boolean);
  return done({
    skipped: false,
    mutantsRun: behavioral.length,
    mutantsKilled,
    collectionErrors,
    infraErrors,
    cleanupWarnings,
    perMutantTimeoutMs,
    // Infra- or collection-invalidated runs cannot produce a trustworthy score:
    // fail closed with null so requireMutationScore gates reject upstream.
    survived,
    mutationScore: (infraErrors > 0 || collectionErrors > 0) ? null : (behavioral.length > 0 ? mutantsKilled / behavioral.length : null),
    capped: totalCandidates > maxMutants,
    totalCandidates
  });
}
