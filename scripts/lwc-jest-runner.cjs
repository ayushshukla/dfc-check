// Declarative LWC Jest observation runner (promoted in SF-003R3).
// Executed ONLY through the target repository's own sfdx-lwc-jest transformer
// and simulated DOM environment. Zero component-specific expected answers.
import { createElement } from '@lwc/engine-dom';
import { writeFileSync } from 'node:fs';

async function flush(ticks) {
  const n = Number.isInteger(ticks) && ticks > 0 ? Math.min(ticks, 20) : 3;
  for (let i = 0; i < n; i++) await Promise.resolve();
}

function safeStyleValue(el, prop) {
  if (!el || !el.style) return null;
  if (el.style._values && prop in el.style._values) return el.style._values[prop];
  if (typeof el.style.getPropertyValue === 'function') {
    const v = el.style.getPropertyValue(prop);
    if (v) return v;
  }
  return el.style[prop] || null;
}

function readSnapshot(element, observe) {
  const root = element.shadowRoot;
  const out = {};
  if (Array.isArray(observe.text)) {
    out.text = {};
    for (const sel of observe.text) {
      out.text[sel] = Array.from(root.querySelectorAll(sel)).map((n) => n.textContent ?? '');
    }
  }
  if (Array.isArray(observe.counts)) {
    out.counts = {};
    for (const sel of observe.counts) {
      out.counts[sel] = root.querySelectorAll(sel).length;
    }
  }
  if (Array.isArray(observe.styles)) {
    out.styles = {};
    for (const s of observe.styles) {
      const node = root.querySelector(s.selector);
      out.styles[`${s.selector}:${s.prop}`] = safeStyleValue(node, s.prop);
    }
  }
  if (Array.isArray(observe.attributes)) {
    out.attributes = {};
    for (const a of observe.attributes) {
      const node = root.querySelector(a.selector);
      out.attributes[`${a.selector}:${a.attr}`] = node ? node.getAttribute(a.attr) : null;
    }
  }
  if (Array.isArray(observe.publicProps)) {
    out.publicProps = {};
    for (const p of observe.publicProps) {
      out.publicProps[p] = element[p];
    }
  }
  return out;
}

function selectOne(root, step) {
  const matches = Array.from(root.querySelectorAll(step.selector));
  if (matches.length === 0) {
    throw new Error(`Selector not found: ${step.selector}`);
  }
  if (step.matchProp !== undefined) {
    if (!step.matchProp || typeof step.matchProp !== 'object' || typeof step.matchProp.name !== 'string') {
      throw new Error(`Invalid matchProp for selector "${step.selector}": expected { name, value }`);
    }
    const filtered = matches.filter((node) => node[step.matchProp.name] === step.matchProp.value);
    if (filtered.length === 0) {
      throw new Error(`Selector "${step.selector}" matched ${matches.length} element(s), but none with ${step.matchProp.name}=${JSON.stringify(step.matchProp.value)}`);
    }
    if (filtered.length > 1) {
      throw new Error(`AMBIGUOUS_SELECTOR: "${step.selector}" with ${step.matchProp.name}=${JSON.stringify(step.matchProp.value)} matched ${filtered.length} elements`);
    }
    return filtered[0];
  }
  if (step.index !== undefined) {
    if (!Number.isInteger(step.index) || step.index < 0 || step.index >= matches.length) {
      throw new Error(`INVALID_SELECTOR_INDEX: index ${JSON.stringify(step.index)} out of bounds for "${step.selector}" (${matches.length} match(es))`);
    }
    return matches[step.index];
  }
  if (matches.length > 1) {
    throw new Error(`AMBIGUOUS_SELECTOR: "${step.selector}" matched ${matches.length} elements; specify explicit index or matchProp.`);
  }
  return matches[0];
}

it('captures one bounded declarative LWC observation', async () => {
  const input = JSON.parse(process.env.DFC_LWC_INPUT || '{}');
  const Ctor = globalThis.__DFC_LWC_CTOR__;
  if (typeof Ctor !== 'function') {
    throw new Error(`LWC component "${input.component}" did not export a constructor`);
  }

  const element = createElement(input.tag, { is: Ctor });
  const events = [];
  const listenNames = Array.isArray(input.events) ? input.events : [];
  for (const name of listenNames) {
    element.addEventListener(name, (ev) => {
      events.push({
        type: ev.type,
        detail: ev.detail,
        bubbles: Boolean(ev.bubbles),
        composed: Boolean(ev.composed)
      });
    });
  }

  if (input.props && typeof input.props === 'object') {
    for (const [k, v] of Object.entries(input.props)) {
      element[k] = v;
    }
  }

  document.body.appendChild(element);
  try {
    await flush(input.flushTicks);
    const observe = input.observe || {};
    const before = readSnapshot(element, observe);

    const steps = Array.isArray(input.steps) ? input.steps : [];
    for (const step of steps) {
      if (step.action === 'setProp') {
        element[step.name] = step.value;
      } else if (step.action === 'setValue') {
        const node = selectOne(element.shadowRoot, step);
        node.value = step.value;
        node.dispatchEvent(new CustomEvent(step.event || 'change'));
      } else if (step.action === 'setChecked') {
        const node = selectOne(element.shadowRoot, step);
        node.checked = Boolean(step.checked);
        node.dispatchEvent(new CustomEvent(step.event || 'change'));
      } else if (step.action === 'click') {
        const node = selectOne(element.shadowRoot, step);
        node.click();
      } else if (step.action === 'clickAll') {
        const nodes = element.shadowRoot.querySelectorAll(step.selector);
        for (const n of nodes) n.click();
      } else if (step.action === 'flush') {
        await flush(step.ticks);
      } else {
        throw new Error(`Unsupported LWC step action: ${step.action}`);
      }
      await flush(step.ticks || input.flushTicks);
    }

    const after = readSnapshot(element, observe);
    const snapshot = { before, after, events };
    const encode = globalThis.__DFC_LWC_ENCODE__;
    writeFileSync(
      process.env.DFC_LWC_OUTPUT,
      JSON.stringify(encode ? encode(snapshot) : snapshot),
      { flag: 'wx' }
    );
  } finally {
    if (element.parentNode) element.remove();
    while (document.body.firstChild) {
      document.body.removeChild(document.body.firstChild);
    }
  }
});
