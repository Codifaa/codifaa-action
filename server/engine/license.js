'use strict';

// License check, the CLI's side
//
// Before each scan, the CLI and the GitHub Action ask the site whether this
// license key can scan now (POST /api/scan-allowance). The site checks the key
// (with Stripe, see server/web/billing.js) and counts the scan in the key's
// scans for the day. Only the key is sent, never code, file names or repo
// names, and nothing goes anywhere else: the CLI never talks to Stripe.
//
// If the site doesn't answer, the CLI waits and asks again for a while
// (SITE_WAITS_S): a site on a free host sleeps after some time without visits
// and takes about a minute to wake up. If it still doesn't answer, nothing is
// scanned. There's no other way to check a key: a scan never runs unchecked.

const TIMEOUT_MS = 8000;
// seconds the CLI waits before each new try when the site doesn't answer
// (about two minutes in all, with each try's own time limit). Tests shorten it.
const SITE_WAITS_S = [5, 10, 15, 20, 25];

/**
 * CLI and GitHub Action, before each scan: asks the site if this key can scan
 * now.
 *
 * @param {string|undefined} licenseKey
 * @param {string} url the site's POST /api/scan-allowance
 * @returns {Promise<null | {ok: boolean, reason: string, plan: string, limit: number, remaining: number|null, resetsAt: string, retryAfter: number}>}
 *   null when the site can't answer (no network, asleep, outage, 5xx, a
 *   strange answer): the caller waits and asks again (SITE_WAITS_S), then
 *   stops without scanning. reason when ok is false: 'daily_limit',
 *   'rate_limited' (any other 429, too many checks from this network right
 *   now: the caller waits retryAfter seconds and asks again, never skipping
 *   the count), 'invalid', 'expired', 'disabled' or 'other-product'.
 */
async function checkScanAllowance(licenseKey, url, feature) {
  if (!licenseKey || !String(licenseKey).trim() || !url) return null;

  // for the DAST, only the word "dast" is added, never the site scanned
  const body = { key: String(licenseKey).trim() };
  if (feature === 'dast') body.feature = 'dast';

  let response;
  try {
    response = await fetch(url, {
      method: 'POST',
      // a plain name, so a proxy in front of the site (a Cloudflare zone's
      // browser check) sees a known tool, not an empty or generic agent
      headers: { 'Content-Type': 'application/json', Accept: 'application/json', 'User-Agent': 'Codifaa-CLI' },
      body: JSON.stringify(body),
      redirect: 'error', // the key goes to this address only
      signal: AbortSignal.timeout(TIMEOUT_MS)
    });
  } catch (err) {
    return null;
  }
  if (response.status !== 200 && response.status !== 429) return null;
  let data = null;
  try {
    data = await response.json();
  } catch (err) {
    data = null;
  }
  const answer = (fields) => Object.assign({ ok: false, reason: '', plan: '', limit: 0, remaining: null, resetsAt: '', retryAfter: 0 }, fields);
  // plan the key's scans count under, 'pro', 'max' or 'enterprise' (for the
  // line the CLI prints)
  const planOf = (value) => (['pro', 'max', 'enterprise'].includes(value) ? value : '');
  if (response.status === 429) {
    // "today's scans are used" is final. Any other 429 (too many checks from
    // this network just now, from the site or a proxy in front of it): wait
    // and ask again.
    if (data && typeof data === 'object' && data.ok === false && data.reason === 'daily_limit') {
      return answer({
        reason: 'daily_limit',
        limit: Number.isFinite(data.limit) ? data.limit : 0,
        resetsAt: typeof data.resetsAt === 'string' ? data.resetsAt : ''
      });
    }
    const header = Number(response.headers.get('retry-after'));
    const fromBody = data && typeof data === 'object' && Number.isFinite(data.retryAfter) ? data.retryAfter : NaN;
    const wait = Number.isFinite(fromBody) ? fromBody : header;
    return answer({ reason: 'rate_limited', retryAfter: Number.isFinite(wait) && wait > 0 ? wait : 5 });
  }
  if (!data || typeof data !== 'object' || typeof data.ok !== 'boolean') return null;
  return answer({
    ok: data.ok,
    reason: typeof data.reason === 'string' ? data.reason : '',
    plan: planOf(data.plan),
    limit: Number.isFinite(data.limit) ? data.limit : 0,
    remaining: Number.isFinite(data.remaining) ? data.remaining : null,
    resetsAt: typeof data.resetsAt === 'string' ? data.resetsAt : ''
  });
}

module.exports = { checkScanAllowance, SITE_WAITS_S, TIMEOUT_MS };