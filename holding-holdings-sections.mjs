/**
 * My Holdings section order, empty hints, and strategy bucketing.
 */

export const HOLDINGS_EMPTY_HINTS = {
  CSP: 'sell cash-secured puts — short put, 30–45 DTE income window.',
  CC: 'own shares and sell covered calls — short call over stock.',
  Collar:
    '100 shares + long put + short call, same expiry. Laura rolls the collar forward when price runs through the cap.',
  SL: 'long call + short put (synthetic long) — Laura rolls the call down on a −2 MR bottom signal.',
  MSL: 'deep ITM call + bull put spread — Laura rolls only at −2 MR or buy divergence.',
  stock: 'plain share lots not tied to a strategy yet — use Group to classify legs.',
  other: 'legs that did not auto-match — select and Group as a strategy.',
};

/** Strategy sections always visible even at (0). */
export const HOLDINGS_ALWAYS_VISIBLE_KEYS = new Set([
  'CSP', 'CC', 'Collar', 'SL', 'MSL', 'stock',
]);

export const HOLDINGS_INCOME_STRATEGY_KEYS = ['CSP', 'CC', 'Collar', 'SL', 'MSL'];

/**
 * @param {object[]} groups
 */
export function bucketStrategyGroups(groups) {
  const byStrat = { CSP: [], CC: [], SL: [], MSL: [], Collar: [] };
  const customGroups = [];
  for (const g of groups || []) {
    if (byStrat[g.strategy]) byStrat[g.strategy].push(g);
    else if (g.strategy === 'Custom') customGroups.push(g);
    else customGroups.push(g);
  }
  return { byStrat, customGroups };
}

/** Plain inner HTML for an empty section (hints are static). */
export function holdingsEmptySectionInnerHtml(sectionKey) {
  const hint = HOLDINGS_EMPTY_HINTS[sectionKey];
  if (!hint) return '<p class="holdings-section-none">None</p>';
  return `<p class="holdings-section-none"><strong>None</strong> — ${hint}</p>`;
}

export function holdingsSectionAlwaysVisible(sectionKey) {
  return HOLDINGS_ALWAYS_VISIBLE_KEYS.has(sectionKey);
}