/**
 * Open MR is display-only and off until explicitly enabled (Worker env or front constant).
 */

export const OPEN_MR_DISPLAY_ENABLED_DEFAULT = false;

/** Cloudflare Worker var `OPEN_MR_DISPLAY_ENABLED` — true / 1 to show users Open MR. */
export function isOpenMrDisplayEnabled(env) {
  if (env && env.OPEN_MR_DISPLAY_ENABLED != null && env.OPEN_MR_DISPLAY_ENABLED !== '') {
    const v = env.OPEN_MR_DISPLAY_ENABLED;
    if (v === true || v === 1 || v === '1' || String(v).toLowerCase() === 'true') return true;
    if (v === false || v === 0 || v === '0' || String(v).toLowerCase() === 'false') return false;
  }
  return OPEN_MR_DISPLAY_ENABLED_DEFAULT;
}