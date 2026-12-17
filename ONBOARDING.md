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

**Weights and the MR gate.** A Laura OG rule is **2 points**. An app quality check is **1 point** (half an OG rule) and is labeled that way in the pill tooltip. MSL's two hard gates — put-spread credit ≥42% of width, and risk ≤50% of owning the stock — are **4 points** and also cap the letter (miss → D, risk near-miss ≤55% with credit passing → C). The 3× reward test is not a scored box; a fail caps the letter at B.

**MR is scored and it gates an A.** CSP, synthetic long, and MSL pass at MR ≤ −2. Covered calls pass at MR ≥ +2. CSP accumulation stays at MR ≤ −1 and that looser line is included in the score. A live TradingView webhook or a manual reading counts. If MR is unset or failing, the letter is capped at **B** even when the structure percentage would be an A. Badges stay **CONFIRM MR** (no reading), **WAIT FOR MR** (structure is Ideal, MR has not passed), or **ENTRY READY** (Ideal and MR passed). The Ideal/Watch/Wait pill is the **structure** (MR excluded, ≥70% Ideal, ≥40% Watch). The letter is the MR-aware grade. Ideal next to B and WAIT FOR MR means the setup is ready and the entry is not.

**Letter cutoffs** (dashboard and worker): A ≥85, B ≥70, C ≥55, D ≥40, else F.

**Quality checks (1 point, not Laura rules):** CSP and CC premium ≥2% of price; CSP delta 0.15–0.25; CC strike 5–12% OTM; synthetic-long net debit ≤8% and both spreads ≤10%; MSL net debit ≤45% of price and put-spread credit ≥6% of price.

**OG rules added or corrected:** Covered call passes when the daily 200 SMA is at or above the strike sold (Course 202), replacing price-above-SMA for that strategy. CSP income also scores breakeven (strike − premium) at or below the daily 200 SMA (Course 201) and still scores price above the 200 SMA. MSL scores long-put spread width ≤20% of price (MM60; selection may still use 30%) and MSL breakeven within 10% of the same-strike ATM synthetic (Course 301).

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
| Cash-Secured Put (Income) | MR ≤ −2 | OTM ~0.20Δ, 30–45 DTE, price above the 200 SMA, breakeven (strike − premium) at or below the 200 SMA, buy back at 80–90% |
| Cash-Secured Put (Accumulation) | looser (MR ≤ −1) | ATM = **strike nearest the current price** (~0.50Δ in normal IV; anchored to price, not delta, so high-IV names don't drift ITM), **60–90+ DTE**, bigger credit, want assignment; effective buy = strike − credit |
| Covered Call | MR ≥ +2 | sell 1 call/100 shares near resistance (~9% OTM), 30–45 DTE, buy back 80–90%, never naked |
| Synthetic Long | MR ≤ −2 | same-strike ATM call+put (Course 301 SL — sell ATM put + buy ATM call), furthest LEAPS; **3 scored criteria** — DTE ≥540, **net debit ≤8%** (course SLs run ~5.5–7.5%: CPER $2/$36=5.6%, MRVL $6/$80=7.5%), both spreads ≤10%. **IV Rank is INFORMATIONAL, not scored** (`c2 = null`, `ivInfoRow`): per Laura's message the SL is IV-neutral — the expensive put you sell funds the expensive call you buy (put-call parity → same-strike net debit is IV-independent), so high IV is NOT a disqualifier for an SL (it's the structure she *uses* in high IV; IV matters for straight LEAPs / MSLs, which is why the MSL captures it via debit/risk). IV Rank still displays for context. Breakeven = strike+debit; max loss = strike+debit **to zero**; margin = ½·strike·100 + debit. Prominent **margin-call risk** caution (leveraged margin play, not defined-risk). **Find Best / Grade Mine toggle** (mirrors MSL): Grade Mine takes your Buy Call + Sell Put strikes + expiry, grades on the same 3 criteria, and shows a side-by-side vs the app's same-strike ATM pick (`synthComputeGrade` / `synthBreakeven` / `synthAtmIdx` / `gradeSynth`). Different-strike entries (e.g. CRCL 50c/80p) are graded honestly but flagged as a **risk reversal**, not a pure synthetic. |
| MSL | MR ≤ −2 (+ 200 SMA / buy divergence) | 3-leg, LEAPS |

Dashboard **Ideal / Watch / Wait** is the structure badge (MR not included). The letter grade includes MR and cannot be an A until MR passes. The separate MR pill reads CONFIRM MR, WAIT FOR MR, or ENTRY READY.

**MSL (Modified Synthetic Long)** — 3 legs: buy deep-ITM call (~50/50 intrinsic/extrinsic), sell the **ATM** put, buy a lower put (ATM put credit spread). *(Rewritten from the old furthest-OTM "buffer-first" logic to ATM-anchored — every Course 301 MSL example sells the ATM put spread: PLTR $135/$105, AMD $210/$170, CPER $36/$30.)*
- Put-spread credit **≥42%** of width (target 50%, "LOVE credits above 50%"); net debit **≤45%** of price (sanity cap; ideal ≤33%) — course MSLs run **24–42%** (CPER 24%, PLTR 38.5%, AMD 40.5%), so the old ≤33% cap wrongly failed Laura's own examples; **put-spread credit ≥6% of the stock price** (`c9`, ideal ≥8% — *note: `c9` is NOT an explicit Course 301 MSL rule, kept as a liquidity/premium sanity check; flagged for possible removal*); LEAPS ≥365 DTE (prefer ≥540). MSL is scored on credit%width and risk (4-pt gates), I/E, DTE, width ≤20%, breakeven-within-10%, and MR (2-pt OG rules), plus net-debit ≤45% and premium ≥6% of price (1-pt quality checks). MR also caps the letter at B when it is unset or failing.
- **Breakeven within 10% of the SL (Course 301):** the MSL breakeven should sit within **10%** of a **same-strike ATM synthetic long** (the strike nearest spot that exists on both the call and the put chain — the same structure as the SL vs MSL tab). It is **not** compared to a synthetic built on the MSL's deep-ITM call. Surfaced as a scored 2-point OG rule (`c11`, `sameStrikeAtmSynthetic` / `breakevenWithin10` in `runMsl`, mirrored in `worker.js`).
- **Risk rule (MM60, `c8`):** max risk = **net debit + put-spread width**; it must be **≤ 50% of owning the stock** (price × 100) — "less than half of what the stock does." *Not* measured against a synthetic long (that framing was pre-MM60; the SL ratio is kept only as informational context). Marvell 124/196 = 63% → fail; Astera 66% → fail. High IV inflates the call → risk >50% → the app correctly fails it; Laura waits for lower price / lower IV (near the 200 SMA). Mirrored in `runMsl`, `runMslPhase3`, `mslPickPutSpread` metrics, and Worker `scoreMslChains`.
- **3× test (MM60, grade-capping):** the live formula in `runMsl`, `runMslPhase3`, and Worker `scoreMslChains` is **call strike + 4 × net debit** (the same as breakeven + 3 × net debit). A 3× *profit* on the cash paid needs the stock there, because one of the four multiples pays the debit back. The analyzer shows that target and the % move, and flags a **fail** when it sits above the **52-week high** (proxy for the all-time high — TwelveData gives no true ATH, so it's labeled). Not a scored box, but a failing 3× **caps the grade below IDEAL**: the analyzer summary reads "Strong structure, thin reward" and the dashboard badge reads **"REWARD THIN"**. **History, do not mix the two formulas:** an earlier MM60 note in this file said **call strike + 3 × risk** (risk = net debit + put-spread width), and `scoreMslChains` shipped that way. A later correction (`207853c`, "Laura's rule sheet: strike + 4× premium") changed the scorer to 4 × net debit and left this sentence behind. 3 × risk is a higher target and would flag more setups REWARD THIN. The app still computes **4 × net debit**. (`threeXFail`/`target3x`/`move3xPct`).
- **Width cap:** selection hard max stays **30%** of price (MM56, "widen for credit"). Scoring passes only at Laura's **20%** MM60 baseline ("the widest I go is 20%") — a 2-point OG rule (`c10`). Wider than 20% still warns.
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

## 7. Quick verification after any change

- Frontend: hard-refresh (Ctrl/Cmd+Shift+R) after Netlify redeploys (~1–2 min).
- Worker change: redeploy manually, then confirm the dashboard cards / login work.
- A dashboard card and its analyzer tab for the same ticker should agree (they run the same rules).
