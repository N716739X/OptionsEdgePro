/**
 * Holdings grouped-card header actions (Plan a roll, Manage, More menu).
 */

export const HOLDINGS_GROUP_MANAGE_STRATEGIES = [
  'SL',
  'MSL',
  'CC',
  'CSP',
  'Collar',
  'Custom',
];

export function holdingsGroupCanManage(strategy) {
  return HOLDINGS_GROUP_MANAGE_STRATEGIES.includes(strategy);
}

export function holdingsGroupCanPlanRoll(strategy) {
  return strategy === 'SL' || strategy === 'MSL';
}

/** Secondary actions for the More menu (order matters). */
export function holdingsGroupMoreMenuItemKeys(group) {
  const keys = ['alert_underlying', 'ungroup'];
  if (group && group.manual) keys.push('reset_auto');
  return keys;
}

const MORE_LABELS = {
  alert_underlying: 'Add alert (underlying)',
  ungroup: 'Ungroup',
  reset_auto: 'Reset to auto',
};

/**
 * @param {object} opts
 * @param {string|null} opts.planRollOnclick
 * @param {boolean} [opts.planRollPrimary]
 * @param {string|null} opts.manageOnclick
 * @param {Array<{ key: string, onclick: string }>} opts.menuEntries
 */
export function buildHoldingsGroupCardActionsHtml(opts) {
  const o = opts || {};
  const menu = o.menuEntries || [];
  const rollBtnCls = o.planRollPrimary ? 'btn-primary' : 'btn-cancel';
  let html = '<div class="holdings-group-actions">';
  if (o.planRollOnclick) {
    html +=
      '<button type="button" class="' + rollBtnCls + ' holdings-card-plan-roll" style="padding:4px 10px;font-size:11px" onclick="' +
      o.planRollOnclick +
      '">Plan a roll</button>';
  }
  if (o.manageOnclick) {
    html +=
      '<button type="button" class="btn-primary holdings-card-manage" style="padding:4px 10px;font-size:11px" onclick="' +
      o.manageOnclick +
      '">Manage</button>';
  }
  if (menu.length) {
    html += '<div class="holdings-more-menu" data-holdings-more-menu>';
    html +=
      '<button type="button" class="btn-cancel holdings-more-btn" aria-haspopup="menu" aria-expanded="false" onclick="toggleHoldingsMoreMenu(event, this)">More &#9662;</button>';
    html += '<div class="holdings-more-drop" role="menu" hidden>';
    for (const entry of menu) {
      const label = MORE_LABELS[entry.key] || entry.key;
      html +=
        '<button type="button" class="holdings-more-item" role="menuitem" onclick="' +
        entry.onclick +
        '">' +
        label +
        '</button>';
    }
    html += '</div></div>';
  } else {
    html += '<span class="holdings-more-placeholder" aria-hidden="true"></span>';
  }
  html += '</div>';
  return html;
}