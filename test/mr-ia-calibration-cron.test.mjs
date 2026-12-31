import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  MR_IA_CALIBRATION_DDL,
  persistCalibrationRow,
  runIaMrCalibrationCron,
  selectWebhookSignalsForCalibration,
} from '../mr-ia-calibration-cron.mjs';
import { IA_MR_MIN_CLOSES } from '../ia-mean-reversion.mjs';
import { MR_4H_BAR_MS, nyLocalToUtcMs } from '../mr-4h-schedule.mjs';
import { calcMeanRev } from '../ia-mean-reversion.mjs';

function createCalibDb(mrSignals) {
  const cal = [];
  const signals = mrSignals || [
    { ticker: 'MU', mr_value: -1.2, bar_key: nyLocalToUtcMs(2026, 6, 2, 4, 0), updated_at: Date.now() },
    { ticker: 'NVDA', mr_value: 0.5, bar_key: nyLocalToUtcMs(2026, 6, 2, 8, 0), updated_at: Date.now() - 1000 },
  ];
  return {
    cal,
    prepare(sql) {
      const q = String(sql);
      const stmt = {
        args: [],
        bind(...a) {
          this.args = a;
          return this;
        },
        async run() {
          if (q.includes('CREATE TABLE')) return;
          if (q.includes('INTO mr_ia_calibration')) {
            const args = this.args;
            cal.push({
              ticker: args[0],
              bar_key: args[1],
              webhook_mr: args[2],
              computed_mr: args[3],
              abs_diff: args[4],
              computed_at: args[5],
            });
          }
        },
        async all() {
          if (q.includes('FROM mr_signals')) return { results: signals };
          if (q.includes('FROM user_mr_signals')) return { results: [] };
          return { results: [] };
        },
      };
      return stmt;
    },
  };
}

function syntheticFourHour(n, barOpen0) {
  const closes = [];
  let p = 100;
  for (let i = 0; i < n; i++) {
    closes.push(p);
    p += (i % 2 ? -0.4 : 0.6);
  }
  const t = closes.map((_, i) => Math.floor((barOpen0 + i * MR_4H_BAR_MS) / 1000));
  return { s: 'ok', t, h: closes, l: closes, c: closes, via: '4H' };
}

test('DDL documents mr_ia_calibration columns', () => {
  assert.match(MR_IA_CALIBRATION_DDL, /mr_ia_calibration/);
  assert.match(MR_IA_CALIBRATION_DDL, /webhook_mr/);
  assert.match(MR_IA_CALIBRATION_DDL, /computed_mr/);
  assert.match(MR_IA_CALIBRATION_DDL, /abs_diff/);
});

test('selectWebhookSignalsForCalibration prefers MU and caps at five', async () => {
  const db = createCalibDb();
  const rows = await selectWebhookSignalsForCalibration(db, 5);
  assert.ok(rows.some((r) => r.ticker === 'MU'));
  assert.ok(rows.length <= 5);
});

test('cron writes calibration rows using short countback fetch', async () => {
  const barOpen = nyLocalToUtcMs(2026, 6, 2, 4, 0);
  const n = IA_MR_MIN_CLOSES + 2;
  const fourHour = syntheticFourHour(n, barOpen);
  const webhook = calcMeanRev(fourHour.c);
  const lastBarOpen = barOpen + (n - 1) * MR_4H_BAR_MS;
  const db = createCalibDb([{
    ticker: 'MU', mr_value: webhook, bar_key: lastBarOpen, updated_at: Date.now(),
  }]);

  const out = await runIaMrCalibrationCron(
    { DB: db, MD_TOKEN: 'tok' },
    {
      initDB: async () => {},
      getJson: async (url) => {
        assert.match(url, /countback=32/);
        return fourHour;
      },
    },
  );
  assert.ok(out.written >= 1);
  assert.equal(db.cal.length, 1);
  assert.ok(Number.isFinite(db.cal[0].abs_diff));
  assert.ok(db.cal[0].abs_diff < 0.15, `abs_diff ${db.cal[0].abs_diff}`);
});

test('persistCalibrationRow stores all fields', async () => {
  const cal = [];
  const db = {
    prepare() {
      return {
        bind(ticker, bar_key, webhook_mr, computed_mr, abs_diff, computed_at) {
          cal.push({ ticker, bar_key, webhook_mr, computed_mr, abs_diff, computed_at });
          return { async run() {} };
        },
      };
    },
  };
  await persistCalibrationRow(db, {
    ticker: 'QQQ',
    barKey: 123,
    webhook: -1.5,
    computed: -1.48,
    absDiff: 0.02,
  }, 999);
  assert.equal(cal[0].ticker, 'QQQ');
  assert.equal(cal[0].abs_diff, 0.02);
});