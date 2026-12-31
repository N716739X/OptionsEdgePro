#!/usr/bin/env node
/**
 * Live IA MR vs webhook calibration (runs on the Worker with MD_TOKEN + D1).
 *
 * Usage (after Worker deploy with /api/admin/mr-ia-calibrate):
 *   MR_IA_CALIB_JWT='<admin session jwt>' node scripts/mr-ia-calibrate.mjs
 * Optional: WORKER_URL, TICKERS=MU,TSLA,SPCX
 */
const base = (process.env.WORKER_URL || 'https://marketwatchpro.mattdavis-7f2.workers.dev').replace(/\/$/, '');
const jwt = process.env.MR_IA_CALIB_JWT || '';
const tickers = process.env.TICKERS || '';

if (!jwt) {
  console.error('Set MR_IA_CALIB_JWT to an admin account bearer token.');
  process.exit(1);
}

const q = tickers ? `?tickers=${encodeURIComponent(tickers)}` : '';
const res = await fetch(`${base}/api/admin/mr-ia-calibrate${q}`, {
  headers: { Authorization: `Bearer ${jwt}` },
});
const body = await res.json().catch(() => ({}));
if (!res.ok) {
  console.error('Calibration failed:', res.status, body);
  process.exit(1);
}
console.log(JSON.stringify(body, null, 2));
if (!body.summary || !body.summary.pass) {
  process.exit(2);
}