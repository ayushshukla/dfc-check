// Zero-dependency JUnit XML parser and baseline comparator for pytest --junitxml.

function decodeXmlEntities(text) {
  return String(text ?? '')
    .replace(/&#x([0-9a-fA-F]+);/g, (_, hex) => String.fromCodePoint(parseInt(hex, 16)))
    .replace(/&#(\d+);/g, (_, dec) => String.fromCodePoint(parseInt(dec, 10)))
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&');
}

function parseAttributes(rawAttrs) {
  const attrs = {};
  const re = /([A-Za-z_:][A-Za-z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g;
  let m;
  while ((m = re.exec(rawAttrs)) !== null) {
    attrs[m[1]] = decodeXmlEntities(m[2] ?? m[3] ?? '');
  }
  return attrs;
}

function extractXmlText(raw) {
  const src = String(raw ?? '');
  let out = '';
  let last = 0;
  const cdataRe = /<!\[CDATA\[([\s\S]*?)\]\]>/g;
  let m;
  while ((m = cdataRe.exec(src)) !== null) {
    out += decodeXmlEntities(src.slice(last, m.index));
    out += m[1];
    last = m.index + m[0].length;
  }
  out += decodeXmlEntities(src.slice(last));
  return out;
}

function stripSystemStreams(xml) {
  return xml.replace(/<system-(?:out|err)\b[^>]*>[\s\S]*?<\/system-(?:out|err)>/gi, '');
}

export function parseJunitXml(xmlText) {
  const empty = { valid: false, total: 0, passed: 0, failed: 0, errors: 0, skipped: 0, tests: [] };
  if (typeof xmlText !== 'string' || !xmlText.trim()) return empty;
  const text = xmlText.replace(/^\uFEFF/, '').trim();
  const hasSuiteOpen = /<testsuites?(?:\s|>|\/)/.test(text);
  const hasSuiteClose = /<\/testsuites?>/.test(text) || /<testsuites?\b[^>]*\/>/.test(text);
  if (!hasSuiteOpen || !hasSuiteClose) return empty;
  // Reject obvious non-XML garbage before/after root tag.
  if (!text.startsWith('<')) return empty;

  // Strip <system-out>/<system-err> before scanning <testcase> tags so test
  // stdout mentioning "<testcase" can never break parsing or spoof counts.
  const scanText = stripSystemStreams(text);

  const tests = [];
  let passed = 0;
  let failed = 0;
  let errors = 0;
  let skipped = 0;

  // Match self-closing <testcase .../> or paired <testcase ...>...</testcase>.
  const re = /<testcase\b([^>]*?)(?:\/>|>([\s\S]*?)<\/testcase>)/g;
  let m;
  while ((m = re.exec(scanText)) !== null) {
    const attrs = parseAttributes(m[1] || '');
    const body = m[2] || '';
    const classname = (attrs.classname || '').trim();
    const name = (attrs.name || '').trim();
    const id = classname ? `${classname}::${name}` : name;

    let status = 'passed';
    let failure = null;
    let error = null;
    const problemDetail = (tag) => {
      const m = body.match(new RegExp(`<${tag}\\b([^>]*?)(?:\\/>|>([\\s\\S]*?)<\\/${tag}>)`));
      if (!m) return null;
      const attrs = parseAttributes(m[1] || '');
      return {
        type: attrs.type ?? null,
        message: attrs.message ?? null,
        text: extractXmlText(m[2] || '')
      };
    };
    failure = problemDetail('failure');
    error = problemDetail('error');
    if (failure) {
      status = 'failed';
      failed++;
    } else if (error) {
      status = 'error';
      errors++;
    } else if (/<skipped(?:\s|>|\/)/.test(body)) {
      status = 'skipped';
      skipped++;
    } else {
      passed++;
    }
    tests.push({ id, classname, name, status, failure, error });
  }

  // If the file claimed a <testcase but didn't close it, treat as malformed.
  const openCount = (scanText.match(/<testcase\b/g) || []).length;
  if (openCount !== tests.length) return empty;

  return {
    valid: true,
    total: tests.length,
    passed,
    failed,
    errors,
    skipped,
    tests
  };
}

export function compareJunitBaseline(baselineParsed, currentParsed) {
  const baselineTests = Array.isArray(baselineParsed?.tests) ? baselineParsed.tests : [];
  const currentTests = Array.isArray(currentParsed?.tests) ? currentParsed.tests : [];
  const currentMap = new Map(currentTests.map(t => [t.id, t]));

  const missingTests = [];
  const newlySkippedTests = [];

  for (const base of baselineTests) {
    const cur = currentMap.get(base.id);
    if (!cur) {
      missingTests.push(base.id);
    } else if (base.status !== 'skipped' && cur.status === 'skipped') {
      newlySkippedTests.push(base.id);
    }
  }

  return {
    ok: missingTests.length === 0 && newlySkippedTests.length === 0,
    missingTests,
    newlySkippedTests,
    baselineCount: baselineTests.length,
    currentCount: currentMap.size
  };
}
