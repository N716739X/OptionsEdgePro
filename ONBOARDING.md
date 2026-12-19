# OptionsEdge Pro — Onboarding & Handoff

An options-scoring web app that implements the **Options Goddess (Laura OG) / InvestAnswers-James** trading methodology. This doc gets a new developer (or a new Claude account) fully up to speed.

---

## 1. Where everything lives (nothing is stored "in" Claude)

| Piece | Location | Notes |
|---|---|---|
| **Code** | GitHub `N716739X/OptionsEdgePro` | Single source of truth |
| **Frontend (live)** | Netlify — serves `index.html` | Auto-deploys on merge to `main` |
| **Backend (live)** | Cloudflare **Worker** (`worker.js`) | **Manual deploy** (paste in dashboard) |
| **Database** | Cloudflare **D1** (`env.DB`) | Tables: `users`, `chain_cache` |
| **Payments** | Stripe (via Worker) | Keys in Worker env |
| **Market data** | TwelveData + MarketData.app | Tokens in Worker env |

To move Claude accounts: just point the new account's Claude Code at the GitHub repo (add the GitHub user as a repo collaborator if it's a different person). The running app is untouched.

---

## 2. File layout & the golden rule

- **`marketwatch-dev.html`** — the **readable source** you edit.
- **`index.html`** — the **deployed** copy Netlify serves.
- 🔑 **GOLDEN RULE: keep them identical.** After editing dev, run `cp marketwatch-dev.html index.html` (or edit both) before committing. They must match.
- **`worker.js`** — the Cloudflare Worker (auth, D1, Stripe, API proxy, server scoring).
- **`functions/proxy.js`** — legacy Netlify MarketData proxy (the app now routes market data through the Worker `CF_PROXY`).

`CF_PROXY` (in the frontend) = the Worker URL: `https://marketwatchpro.mattdavis-7f2.workers.dev/`.

---

## 3. Deploy process

**Frontend (most changes):** merge to `main` → Netlify auto-deploys `index.html`. Nothing else needed.

**Worker (`worker.js` changes only):** **manual.**
1. Open `worker.js` from `main` (GitHub → Raw → copy).
2. Cloudflare → Workers & Pages → the Worker → **Edit Code**.
3. Select-all, paste, **Save and Deploy**.
4. Sanity check the pasted file contains the function you changed.
- No DB migration needed — `users` and `chain_cache` tables auto-create in `initDB`.
- Deploy order is safe either way: the frontend falls back gracefully if the Worker is older.

**Git workflow (important):** merges to `main` are **squash-merges**, so a feature branch diverges after each merge. The reliable loop:
```
git fetch origin main
git checkout -B <branch> origin/main
git cherry-pick <your commit>        # re-apply work onto fresh main
git push -u origin <branch> --force-with-lease
```
Then open a PR and squash-merge.

**Syntax checks before committing:**
- Worker: `node --check worker.js`
- Frontend: extract each inline `<script>` and `new Function(body)` it (the app is one big inline script).

---

## 4. The methodology (Laura OG / James)

**Weights and the MR gate.** Every scored pill is one Laura OG rule (**2 points**). App-only quality checks (premium floors, delta bands, % OTM, debit caps, spread-only pills) are not on the card and are not in the grade. Equal weights land on the letter cutoffs at whole-pill steps: four pills give 100% A, 75% B, 50% D, 25% F; five pills give 100% A, 80% B, 60% C, 40% D, 20% F. A failing MSL 3× test also caps the letter at B.

**MR is scored and it gates an A.** CSP, synthetic long, and MSL pass at MR ≤ −2. Covered calls pass at MR ≥ +2. CSP accumulation stays at MR ≤ −1 and that looser line is included in the score. Buy divergence and confluence are a chart note on the CSP MR tooltip, not a scored check. A live TradingView webhook or a manual reading counts, and saving or clearing a manual reading recomputes the letter immediately. If MR is unset or failing, the letter is capped at **B** even when the structure percentage would be an A. Badges stay **CONFIRM MR** (no reading), **WAIT FOR MR** (structure is Ideal, MR has not passed), or **ENTRY READY** (Ideal and MR passed). The Ideal/Watch/Wait pill is the **structure** (MR excluded, ≥70% Ideal, ≥40% Watch). The letter is the MR-aware grade. Ideal next to B and WAIT FOR MR means the setup is ready and the entry is not.

**Letter cutoffs** (dashboard and worker): A ≥85, B ≥70, C ≥55, D ≥40, else F.

**Income DTE is strict 30–45** for every expiration. There is no 27–50 grace window for 3rd-Friday monthlies.

**Pills:**
- **CSP (4):** MR ≤ −2; breakeven ≤ support or ≤ the daily 200 SMA; expires before earnings; 30–45 DTE. Support is the latest 2-bar swing low in the last 60 daily bars, or the 60-day low when no swing has confirmed. Price above the 200 SMA is not a CSP test.
- **Covered call (4):** MR ≥ +2; strike within 3% of resistance or above it; expires before earnings; 30–45 DTE. The strike chosen is the one nearest resistance. The daily 200 SMA at or above the strike is an unscored **Perfection** flag. Price above the 200 SMA is not a covered-call test. Resistance is the latest 2-bar swing high in 60 daily bars, or the 60-day high.
- **Synthetic long (4):** MR ≤ −2; furthest LEAPS with DTE > 365, preferring the expiry whose ATM strike has open interest ≥ 100 (otherwise the furthest available, scanning at most three expirations); same-strike ATM call and put; liquidity (OI ≥ 100 and bid-ask ≤ 15% of mid). No debit-percent cutoff and no standalone 540-day pill.
- **MSL (5):** MR ≤ −2; put-spread credit ≥ 42% of width AND width ≤ 20% of price; call intrinsic/extrinsic 40–60%; risk ≤ 50% of the same-strike ATM synthetic long AND breakeven within 10% of it; 3× test = call strike + 3 × net debit (a 240 call with a $75 debit targets 465). Failing the 3× test (target above the 52-week high) caps the letter at B. LEAPS longer than one year is a silent filter, not a pill. Net debit ≤ 45% and credit ≥ 6% of price are not scored.

**Mean Reversion (MR)** — the indicator (still displayed for reference, not scored). Wilder **RSI(14) → EMA(9) → (value − 50) / 12.5**, on the **4H** timeframe.
- **Data source = EXTENDED-hours (ETH) 4H bars, with an RTH fallback.** Laura & James read Mean-BT on the ETH chart, so the app prefers it. TwelveData only serves extended-hours data (`prepost=true`) at **≤30-min** intervals — *not* 4h — so we fetch **30-min ETH bars** (`interval=30min&prepost=true&timezone=America/New_York&outputsize=500`) and aggregate them into 4H buckets via `aggregate30mTo4h` before the RSI calc. 4H buckets anchor to the ET clock (…04:00/08:00/12:00/16:00/20:00 → four bars/day: 04–08, 08–12, 12–16, 16–20); each 4H close = the last 30-min close in its bucket.
  - ⚠️ **`prepost` requires the TwelveData Pro plan.** On Grow/lower the prepost request **errors**, so both `fetchMeanRev` (frontend) and `scoreTicker` (Worker) **fall back to regular-hours 4h bars** and latch a session flag (`_mrEthUnavailable` / `mrEthUnavailable`) so they don't retry prepost on every ticker. On RTH the app slightly under-reads MR magnitude on volatile days (e.g. TSLA app −0.78 vs ETH chart −1.55) — the known cost of not being on Pro. Upgrade TwelveData to Pro and ETH turns on automatically (no code change).
  - Mirrored in `worker.js` (`aggregate30mTo4h`, `mrSeriesStale`, the conditional MR fetch + RTH fallback in `scoreTicker`) — keep both sides in sync.
- `scale = 12.5` was calibrated from live IA-Mean-Reversion chart pairs (maps RSI to ±4; OB/OS ±2 bands at RSI 75/25). It is James's own 4H scale — do **not** rescale it to close a gap; a magnitude gap means the *input bars* differ (session/feed), not the scale.
- Zone labels (display only): ±0.5 = Overbought/Oversold, ±2 = Deeply OB/OS — matches James's IA-Mean-Reversion shading. Entry **triggers** stay at ±2 regardless (the labels don't gate anything).
- Data guard: rejects thin (<30 bars) or stale (>5 days) TwelveData series → shows `—`.
- ⚠️ It **cannot** tick-match James's private "Mean-BT" exactly — that's a data-feed/session (RTH vs ETH) difference. 12.5 is the pragmatic best-fit.

**Entry triggers (all MR-timed):**
| Strategy | Trigger | Notes |
|---|---|---|
| Cash-Secured Put (Income) | MR ≤ −2 | OTM ~0.20Δ (selection only, not a pill), strict 30–45 DTE, breakeven at or below support or the 200 SMA, buy back at 80–90% |
| Cash-Secured Put (Accumulation) | looser (MR ≤ −1) | ATM = **strike nearest the current price**, **60–90+ DTE**, same breakeven and earnings pills; effective buy = strike − credit |
| Covered Call | MR ≥ +2 | sell 1 call/100 shares at the strike nearest resistance, strict 30–45 DTE, buy back 80–90%, never naked |
| Synthetic Long | MR ≤ −2 | same-strike ATM call+put, furthest LEAPS past one year chosen by ATM open interest ≥ 100. **IV Rank is informational, not scored.** Breakeven = strike+debit; max loss = strike+debit **to zero**. Grade Mine uses the same four pills. |
| MSL | MR ≤ −2 | 3-leg LEAPS. Duration past one year is a filter. The 3× target is call strike + 3 × net debit. |

Dashboard **Ideal / Watch / Wait** is the structure badge (MR not included). The letter grade includes MR and cannot be an A until MR passes. The separate MR pill reads CONFIRM MR, WAIT FOR MR, or ENTRY READY.

**MSL (Modified Synthetic Long)** — 3 legs: buy deep-ITM call (~50/50 intrinsic/extrinsic), sell the **ATM** put, buy a lower put (ATM put credit spread). *(Rewritten from the old furthest-OTM "buffer-first" logic to ATM-anchored — every Course 301 MSL example sells the ATM put spread: PLTR $135/$105, AMD $210/$170, CPER $36/$30.)*
- Put-spread credit **≥42%** of width and width **≤20%** of price are one pill. LEAPS longer than one year is a silent filter, not a pill. Net debit ≤45% and credit ≥6% of price are not scored. MR caps the letter at B when it is unset or failing.
- **Risk and breakeven are one pill.** Max risk = net debit + put-spread width. It must be **≤ 50% of the same-strike ATM synthetic long** (strike + net debit), and the MSL breakeven must sit within **10%** of that synthetic's breakeven. The comparison is not against owning the stock and not against a synthetic built on the deep-ITM call.
- **3× test:** `runMsl`, `runMslPhase3`, and Worker `scoreMslChains` use **call strike + 3 × net debit**. Example: GOOG 240 call, $75 debit → 465. A fail (target above the 52-week high) is a scored pill and caps the letter at B. This replaced call strike + 4 × net debit.
- **Width cap:** selection hard max stays **30%** of price. The scored pill passes only when width is also **≤20%** of price (together with the 42% credit).
- **Put spread = ATM-anchored (Course 301).** The short put is the strike **nearest the current price** (ATM) — every course MSL example sells the ATM put spread. Selection (`mslPickPutSpread`, called by `runMsl` / `runMslPhase3` / Grade-Mine / Worker `scoreMslChains` — **one shared engine + a byte-identical Worker copy, keep in sync**): (1) find the short put closest to spot; (2) scan lower long puts with width in **[10%, 30%] of price**, target **20%** (MM60 "the widest I go is 20%"); (3) rank candidates — first prefer any that clear the **42% credit floor**, then **closest to the 20% target width**, then **highest credit**, then **highest OI**. Net result: an ATM short put + a lower long put ~20% below, ≥42% credit. The short-put %-vs-price is shown as a headline (≈0% since it's ATM). *(Cannot be validated live from the sandbox — spot-check the deployed app reproduces the PLTR $135/$105, AMD $210/$170, CPER $36/$30 course strikes.)*
- **Round strikes only.** `mslFilterRoundStrikes` (frontend + Worker) prunes the chain to round strikes before selection *and* the strike tables, so the MSL never picks/lists an off-round strike (e.g. GOOG 325/335 beside the 320/330/340 ladder). It picks the largest increment (10, then 5) that leaves ≥6 strikes and actually prunes some; cheap names with tight $1/$2.50 ladders are left untouched. Applied in `runMsl`, `runMslPhase3`, Grade-Mine (`mslPickCall`/`mslPickPutSpread` call site), and Worker `scoreMslChains` — **not** in `runMslAdjust` (the roll calc must look up arbitrary user strikes).
- **Call = 50/50 first, OI second.** Prefer higher OI only WITHIN the ideal **45–55% I/E band** (widen to 40–60% if empty; else closest-to-50/50). Laura will take a lower-OI strike to get the right 50/50 structure ("liquidity matters, but not more than the structure").
- **MSL Adjust (roll calculator):** roll ONLY on a bottom signal (−2 MR / buy divergence at 200 SMA). Two handles: roll long **call** down for a debit **≤30%** of width (up to ~33% high conviction); roll long **put** down for a credit **≥60%** of width (Laura's lessons cite 55–70% / ≥50%). Short put strike stays fixed. Widening the put spread raises margin.

**IV Rank (live, Barchart-seeded):** Laura reads *"Current IV%"* (IV percentile / rank) to decide LEAPS-vs-stock — buy leverage when IV is **low** in its own 1-yr range, buy stock when it's high. IV Rank = `(todayIV − 52wk_low) / (52wk_high − 52wk_low) × 100` (Barchart's/E*Trade's formula), which only needs the **52-week high & low**. Neither TwelveData (price-only) nor MarketData.app (**no historical IV** — confirmed: their historical chains return the `iv` array empty) can supply the year of IV needed to derive high/low ourselves, so we **seed the high/low per ticker from barchart.com** (`IV_SEED` map in the worker, user-provided from Barchart's Options Overview) and compute the rank **live** from today's ~30-day ATM IV (`atmIvFromChain` on the ~30-45 DTE put chain — matches Barchart's "nearest monthly ≥30d ATM" IV). **Forward-accumulation (self-maintaining):** `computeIvRank` records today's live IV into `iv_history` once per day and ranks against the trailing-365-day high/low the app has collected. While young it uses the **seed** (widened by any collected extreme) — `ivRankSource: 'seed'`; once it has ~a year of its own data (**≥60 samples spanning ≥300 days**) it switches to its **own** trailing range — `ivRankSource: 'accum'` — which ages out stale old extremes (auto-narrows, not just widens) and **retires the seed**, so it becomes fully self-maintaining with no manual refresh. Worker sets `synthCh.c2 = rank ≤ 50` (ideal ≤30) and returns `ivRankSource` (`'seed'` | `'accum'` | `'proxy'`); the frontend (`resolveIvRank`/`ivRankLabel`) shows a clean **"IVR N"** for `seed`/`accum` tickers, **"· est"** for any ticker on the proxy fallback. To reseed or add a ticker, edit `IV_SEED` with its Barchart IV High/Low. *(History: earlier attempts to backfill a true 52-wk series from MarketData's historical chains failed because MarketData doesn't serve historical IV; that dead code — `ivRankState`/`backfillIvHistory`/`/api/iv-seed`/client `autoSeedIvRank` — is retired. The original "IV Rank" was neither rank nor percentile — it was a skew-position proxy that never matched a broker.)* **Note:** Barchart also shows IV **Percentile** (Laura's literal metric, "% of days below current IV"); that needs the full distribution, so it's a possible future add via forward-accumulation — IV Rank is the live, high/low-only proxy we ship now.

**Watchlist:** 9 names (the old IA11 list minus SATS and NPPTF) → `['TSLA','NVDA','AMD','MRVL','PLTR','ALAB','AVGO','MU','GOOG']` (worker `IA11_TICKERS`, frontend `IA11`/`DEFAULT_TICKERS`); SATS is also filtered out of any saved `owp-tickers` on load. Trader tier adds up to 14 custom names (23 total). UI copy says "9 IA tickers" and "23 total", not "IA11" / "25 total".

**Liquidity guard (CSP/CC/Synth/MSL):** flags a wide bid-ask (>15% of mid) or thin OI (<100) on each MSL leg as well as CSP and covered calls, so users don't trust an unfillable mid. (`legLiquidity` in the page and `worker.js`.)

---

## 5. How scoring works (architecture)

- **Dashboard cards are server-scored** via `POST /api/scores` → Worker `scoreTicker`. This includes the LEAPS-chain criteria for MSL/Synth (server fetches the chains, computes P-CR / I/E / DEBIT / RISK, returns a `chainScored` flag).
- **Client phase-3** (`runMslPhase3` / `runSynthPhase3`, driven by `triggerPhase3`) is now a **fallback only** — it runs for tickers the server couldn't finish (`phase < 3`), with retries and a terminal "No chain data" state.
- **Analyzers** (`runPut`, `runCC`, `runSynth`, `runMsl`, `runMslAdjust`) are frontend; they fetch chains via `fetchMD`/`fetchChain` → `CF_PROXY`.
- Server MSL/Synth scoring in `worker.js` (`scoreMslChains` / `scoreSynthChains`) mirrors the frontend phase-3 logic **exactly** — keep them in sync if you change either.

---

## 6. 🔴 Open items / must-do

1. **ROTATE THE LEAKED API TOKENS.** `MD_TOKEN` (MarketData.app) and `TD_KEY` (TwelveData) appear in git history. Rotate both and set them as Cloudflare Worker secrets. The MarketData token is also single-IP-locked (only the Worker's egress IP can use it — sandbox testing can't).
2. MR calibration is pragmatic, not exact (see §4) — revisit only with extended-hours data if desired.
3. Possible future work: per-leg roll-to-strike in MSL Adjust; an RSI-vs-Mean-BT overlay for calibration.

---

## 7. SnapTrade brokerage (optional, feature-flagged)

Per-customer **read-only** brokerage holdings (E*TRADE, Schwab, Fidelity, Robinhood, etc.) via [SnapTrade](https://docs.snaptrade.com). Nothing is enabled until both Worker secrets are set.

### Turn it on (owner checklist)

1. Create a **SnapTrade Commercial** app at the SnapTrade dashboard; note **Client ID** and **Consumer Key**.
2. Set Worker secrets (never commit these):
   - `wrangler secret put SNAPTRADE_CLIENT_ID` / `SNAPTRADE_CONSUMER_KEY`, or Cloudflare dashboard → Worker → Settings → Variables.
3. In SnapTrade, set the Connection Portal **redirect URL** to your production app origin (same as `ALLOWED_ORIGINS`), e.g. `https://…/OptionsEdgePro/` or your Netlify URL.
4. Deploy the updated `worker.js` (and any `.mjs` modules if you upload a bundle).
5. Add a **Cron Trigger** on the Worker (e.g. every 15 minutes during market days) so `scheduled()` can evaluate holding alerts between **8:30 AM–3:00 PM CT**.
6. Open the app → Settings → **Brokerage** → **Connect brokerage** (tab **My Holdings** appears when enabled).

### API surface (Worker)

| Route | Purpose |
|---|---|
| `GET /api/brokerage/status` | `{ enabled: true/false }` — UI hidden when false |
| `POST /api/brokerage/connect` | Connection Portal `redirectURI` |
| `GET /api/brokerage/accounts` | Linked investment accounts |
| `GET /api/brokerage/holdings` | Normalized positions (`?refresh=1` manual, rate-limited) |
| `DELETE /api/brokerage/connection` | Disconnect + SnapTrade `deleteUser` |
| `GET/POST/PUT/DELETE /api/holding-alerts` | Alert CRUD |
| `POST /api/holding-alerts/events/read` | Mark inbox events read |

**Storage (D1):** `snaptrade_users`, `brokerage_holdings_cache`, `holding_alerts`, `holding_alert_events` (auto-created in `ensureBrokerageSchema`).

**Alerts:** Evaluated on the cron schedule during market hours; quotes from MarketData.app / TwelveData; MR from existing `user_mr_signals` / `mr_signals`. Triggered messages appear in the header **ALERTS** inbox; if the user enabled desktop notifications, holding alerts also use the same browser `Notification` API as A-grade alerts. There is **no email/push** outbound yet — add email via a future Worker integration (e.g. SendGrid) keyed off `holding_alert_events`.

**Modules:** `snaptrade.mjs` (request signing), `snaptrade-holdings.mjs`, `holding-alerts.mjs`, `brokerage.mjs`. Optional bundle: `npm run build:worker` (esbuild).

### My Holdings — Manage modal (guidance + Laura alerts)

Pure logic lives in **`holding-manage.mjs`** (unit-tested). The browser copy is generated into `marketwatch-dev.html` between `HOLDING_MANAGE_SYNC_START` / `END` via:

`node scripts/sync-holding-manage-front.mjs`

Each grouped strategy (SL, MSL, CC, CSP, Collar) opens **Manage** with a plain-English **What to do now** box and **Set Laura's alerts** (one click, skips duplicates already in `/api/holding-alerts`).

**My Holdings — auto Laura alerts (default on):** When holdings load or refresh, the app can create the same preset alerts automatically (`holding-laura-auto.mjs` → `HOLDING_LAURA_AUTO_SYNC` in HTML). Toggle **Laura alerts on automatically** in the holdings toolbar. Deletes are remembered by alert fingerprint in `localStorage` (`oep_laura_alert_dismissed_fps`) so a removed preset is not recreated.

| Strategy | Alert (API type) | Label | Laura rule vs safety |
|---|---|---|---|
| **MSL** | `mr_minus_2` | Ticker MR ≤ −2 (4H) | **Laura rule** — only roll trigger (ONBOARDING §MSL Adjust; `mslRollWindowState` in `worker.js`) |
| **MSL** | `option_near_strike_pct` (10%) | Short put near strike | **Safety net (app)** |
| **MSL** | `option_dte` (≤90d) | LEAPS expiry reminder | **Safety net (app)** — 90–120 DTE review is an app guideline, not a Laura roll rule |
| **CSP** | `mr_minus_2` | Ticker MR ≤ −2 (4H) | **Laura rule** — income entry trigger (ONBOARDING §Entry triggers) |
| **CSP** | `option_near_strike_pct` (10%) | Short put near strike | **Safety net (app)** |
| **CSP** | `option_dte` (≤21d) | Income leg DTE | **Safety net (app)** — roll/close window; Laura buy-back 80–90% is manual |
| **CC** | `mr_plus_2` | Ticker MR ≥ +2 (4H) | **Laura rule** — covered call entry (ONBOARDING §Entry triggers) |
| **CC** | `option_near_strike_pct` (8%) | Short call near strike | **Safety net (app)** |
| **CC** | `option_dte` (≤21d) | Short call DTE | **Safety net (app)** — income window; Laura buy-back 80–90% is manual |
| **Collar** | `price_above` (cap strike) | Price at/above cap | **Laura rule** — `collarStatus` through-cap → roll forward |
| **Collar** | `option_near_strike_pct` (5%) | Short call near strike | **Safety net (app)** |
| **Collar** | `option_dte` (≤21d) | Short-call leg DTE | **Safety net (app)** — Laura BTC 80–90% on call is manual (`collarStatus`) |
| **SL** | `option_dte` (≤90d) | LEAPS reminder | **Safety only** — no Laura SL roll trigger in repo; exit both legs if thesis breaks (ONBOARDING exit line) |

### My Holdings — trade health check

Pure scoring lives in **`holding-health.mjs`** (`scoreHoldingHealth`). Every threshold is in the exported **`HEALTH_RULES`** object (each field tagged `source: 'laura'` or `'app'`) so Laura OG numbers can be updated without changing logic. The browser copy is synced between `HOLDING_HEALTH_SYNC_START` / `END` via:

`node scripts/sync-holding-health-front.mjs`

| Area | Strategy | Source | Rule (tune in `HEALTH_RULES`) |
| --- | --- | --- | --- |
| Take profit | **CSP**, **CC** | `laura` | Short leg mark ≤20% of entry credit (≥80% of max captured) → watch: *Take profit: 80–90% of max (Laura)* |
| Take profit | **MSL** (short put) | `laura` | Sold put worth ≤10–20% of credit → watch: *Close short put… (Laura)* |
| Bottom / roll window | **MSL** | `laura` | 4H MR ≤ −2 or buy divergence → watch: roll long call down ≤30% width debit, long put down ≥55–60% credit, **short put fixed** |
| Bottom / roll | **SL** | `laura` | MR ≤ −2 or buy divergence → watch: *consider rolling the call down for ~30¢ on the dollar* — **no Laura DTE rule** (she goes as far out as possible) |
| Breakeven | **CC** | `laura` | Spot ≥ call strike + credit/share → act: roll if you don’t want assignment |
| MR context | **CC** | `laura` | MR ≥ +2 → informational *hold the short call* (no score penalty) |
| Cap | **Collar** | `laura` | Spot ≥ short call → act: *Through the cap — roll forward* |
| MR entry | **CSP** | — | MR ≤ −2 is **not** penalized (Laura entry signal) |
| Cushion % | **CSP, SL, MSL, Collar** | `app` | Near put/floor strike bands (15% / 5% / ITM) — **not** a Laura rule |
| Cushion % | **CC, Collar** | `app` | Near short-call distance bands — **not** a Laura rule |
| DTE | **CSP, CC, Collar** | `app` | ≤21 watch / ≤7 act income-leg reminders — **not** Laura’s 21 DTE stop |
| DTE | **MSL** | `app` | LEAPS ≤120 watch / ≤90 act |
| DTE | **SL** | `app` | ≤90 act only (Laura has no SL DTE roll) |
| P&amp;L / alerts | **most** | `app` | Loss vs cost basis; no alerts set |
| Score bands | **all** | `app` | 75+ good, 50–74 watch, &lt;50 act; no-alert −8 |

Reason strings on each card prefix **Laura rule** or **Safety net (app)** to match the Manage modal alert tags, and cite the **current underlying price** vs strikes/breakeven where spot is known. Each trade card header shows the same underlying quote (dashboard / broker fallback), day % change when available, and a muted **as of** timestamp. Cards sort act → watch → good within each section; toolbar summary supports **Show problems only** (`localStorage` key `oep_holdings_show_problems_only`).

---

## 8. Quick verification after any change

- Frontend: hard-refresh (Ctrl/Cmd+Shift+R) after Netlify redeploys (~1–2 min).
- Worker change: redeploy manually, then confirm the dashboard cards / login work.
- A dashboard card and its analyzer tab for the same ticker should agree (they run the same rules).
