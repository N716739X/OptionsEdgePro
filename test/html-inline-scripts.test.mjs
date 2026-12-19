import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';

const HTML_FILES = ['index.html', 'marketwatch-dev.html'];

/** @param {string} html */
function inlineScripts(html) {
  const scripts = [];
  const re = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = re.exec(html)) !== null) {
    const attrs = m[1] || '';
    if (/\bsrc\s*=/i.test(attrs)) continue;
    const code = m[2].trim();
    if (code) scripts.push({ attrs, code });
  }
  return scripts;
}

/** @param {string} code @param {string} attrs */
function checkScriptSyntax(code, attrs) {
  const isModule = /\btype\s*=\s*["']module["']/i.test(attrs);
  if (isModule) {
    // Wrap as a module body for parsing only.
    new vm.Script(code, { filename: 'inline-module.js' });
    return;
  }
  new vm.Script(code, { filename: 'inline-script.js' });
}

for (const file of HTML_FILES) {
  test(`${file}: every inline <script> parses without SyntaxError`, () => {
    const html = readFileSync(new URL(`../${file}`, import.meta.url), 'utf8');
    const scripts = inlineScripts(html);
    assert.ok(scripts.length > 0, 'expected at least one inline script');
    scripts.forEach((s, i) => {
      try {
        checkScriptSyntax(s.code, s.attrs);
      } catch (e) {
        assert.fail(`inline script #${i + 1} failed: ${e.message}`);
      }
    });
  });
}

test('holding alert display helpers are defined once in marketwatch-dev.html', () => {
  const html = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');
  const names = [
    'haSourceTag',
    'haAlertLabel',
    'haGroupPanel',
    'haUiContext',
    'haMrVal',
    'haEvaluate',
  ];
  for (const name of names) {
    const re = new RegExp(`function ${name}\\b`, 'g');
    const hits = [...html.matchAll(re)];
    assert.equal(hits.length, 1, `expected one definition of ${name}, found ${hits.length}`);
  }
});