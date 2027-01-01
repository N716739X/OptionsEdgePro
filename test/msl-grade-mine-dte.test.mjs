import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

const dev = readFileSync(new URL('../marketwatch-dev.html', import.meta.url), 'utf8');

test('mslComputeGrade derives LEAPS DTE flags from graded expiry', () => {
  const fn = dev.slice(dev.indexOf('function mslComputeGrade'), dev.indexOf('// IV-Rank resolver'));
  assert.match(fn, /m\.c4 = dteN != null \? dteN >= 365 : null/);
  assert.match(fn, /m\.c4Ideal = dteN != null \? dteN >= 540 : null/);
  assert.doesNotMatch(fn, /m\.c4 = null;/);
});

test('Grade Mine LEAPS warnings only when graded expiry DTE fails thresholds', () => {
  const fn = dev.slice(dev.indexOf('async function gradeMsl'), dev.indexOf('// ═══════════════════════════════════════════════════════\n// MSL DETAIL ANALYZER'));
  assert.match(fn, /if \(um\.c4 === false && dte != null\)/);
  assert.match(fn, /um\.c4 === true && um\.c4Ideal === false/);
  assert.doesNotMatch(fn, /if \(um\.c4 !== true\) sw\.push\('💡 <strong>Under 365 DTE/);
});

test('index.html stays byte-identical to marketwatch-dev.html', () => {
  const live = readFileSync(new URL('../index.html', import.meta.url));
  const devBuf = readFileSync(new URL('../marketwatch-dev.html', import.meta.url));
  assert.equal(Buffer.compare(devBuf, live), 0);
});