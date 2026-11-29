'use strict';

// `codifaa dast <url> --authorized`: the passive DAST of dast.js, part of Max
// and Enterprise. cli.js hands over to run() with its own file helpers, so a
// report file goes through the same checks as the SAST's (no symbolic link
// followed, inside the repository in the GitHub Action).
//
// Order. Nothing is sent to a site before the license says Max or
// Enterprise, so a key that isn't one of them (or no key at all) can't make
// this tool send anything anywhere:
//   1. the arguments, the attestation (--authorized) and the report path;
//   2. the host, resolved once: a refused address stops everything. Only a
//      DNS question so far, so a typo or a refused address costs no scan;
//   3. the license: one of the day's scans, Max or Enterprise only;
//   4. the first of the host's addresses that accepts a connection (IPv4
//      first), then ownership: the verification file on the site;
//   5. the scan, at the address chosen in step 4.
// When the URL names this machine (localhost), step 4's connection test
// comes before the license (nothing leaves the machine), so a local server
// that isn't started costs no scan, and there is no file to publish.
//
// Sent to codifaa.com: the license key and the word "dast", nothing else.
// The site scanned, its address and the findings stay on this machine.

const fs = require('fs');
const license = require('./license');
const dast = require('./dast');
const { CWE_NOTICE } = require('./compliance');

const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const PLANS = ['max', 'enterprise'];
const VALUED = ['license', 'output', 'format', 'fail-on', 'lang'];
const FLAGS = ['--authorized', '--print-token'];

/**
 * "codifaa dast ..." is this command, unless it is the SAST scanning a file
 * or folder named dast (the GitHub Action with path: dast, or codifaa dast
 * in a project that has one): no address, none of this command's own flags,
 * and such a file or folder exists.
 * @param {string[]} args what follows "dast" on the command line
 */
function isDastCommand(args) {
  if (args.some((a) => !a.startsWith('-') || a === '--help' || a === '-h' || FLAGS.includes(a))) return true;
  return !fs.existsSync('dast');
}

function usage(h) {
  return `Codifaa ${h.version}: passive DAST (dynamic scan of a web site you control)

Part of Max (CA$29.99/month, plus taxes) and Enterprise: ${h.pricingUrl}
Each run that passes the license check counts as one of the key's scans
for the day.

Usage:
  codifaa dast <url> --authorized [options]
  codifaa dast <url> --print-token

What it does: reads what the site shows any visitor (security headers,
cookies, TLS certificate, CORS, security.txt) with at most ${dast.MAX_REQUESTS} ordinary
requests, one at a time. No attack, no fuzzing, no crawling, no login.

Before the first scan of a site, prove that you control it: run
codifaa dast <url> --print-token, then publish the line it gives at
<site>${dast.VERIFICATION_PATH}. Not needed for localhost.
The license is checked first: nothing is sent to a site without an active
Max or Enterprise key (for localhost, the command first checks that
something answers, without sending anything).

Options:
  --authorized                   Required. Confirms that you own this site, or have
                                  its owner's written permission to test it.
  --print-token                  Print the verification line for this site and key, then stop
                                  (nothing is sent, no scan is counted).
  --fail-on=critical|high|medium|low
                                 Minimum severity that fails the build (default: high)
  --format=text|json|markdown    Output format (default: text)
  --output=<file>                Write the report to a file instead of stdout
  --lang=en|fr                   Language of the findings (default: en)
  --license=<key>                The license key, if you cannot use CODIFAA_LICENSE_KEY

Exit codes: 0 ok, 1 findings at or above --fail-on, 2 bad usage, refused
address, site not reachable, ownership not verified or scan stopped,
3 license missing, refused, not Max or Enterprise, or not checked
(codifaa.com did not answer).

Sent to codifaa.com: your license key and the word "dast", to check the key
and count the scan. Never the site's address or the findings: they stay on
this machine. A folder named dast is scanned with: codifaa ./dast
`;
}

// Markdown for the GitHub step summary. Text that comes from the scanned site
// or the workflow goes in code spans, without backticks or line breaks.
function codeSpan(value, max = 200) {
  const text = String(value).replace(/[`\r\n]/g, "'").slice(0, max);
  return `\`${text || ' '}\``;
}

const LABELS = {
  en: {
    ownership: { verified: 'ownership verified', 'this machine': 'this machine' },
    evidence: 'Evidence', fix: 'Fix', summary: 'Summary', notes: 'Note', colon: ':',
    severity: { critical: 'CRITICAL', high: 'HIGH', medium: 'MEDIUM', low: 'LOW' },
    counts: (s) => `${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low.`,
    requests: (n) => `${n} request(s)`,
    none: 'No finding.',
    scope: 'This passive scan reads what any visitor of the page sees. It does not test sign-in, forms or APIs, and it does not see the code: no scan finds everything.'
  },
  fr: {
    ownership: { verified: 'propriété vérifiée', 'this machine': 'cette machine' },
    evidence: 'Preuve', fix: 'Correction', summary: 'Résumé', notes: 'Note', colon: '\u00A0:',
    severity: { critical: 'CRITIQUE', high: 'ÉLEVÉE', medium: 'MOYENNE', low: 'FAIBLE' },
    counts: (s) => `${s.critical} critique(s), ${s.high} élevée(s), ${s.medium} moyenne(s), ${s.low} faible(s).`,
    requests: (n) => `${n} requête(s)`,
    none: 'Aucune constatation.',
    scope: 'Cette analyse passive lit ce que voit n’importe quel visiteur de la page. Elle ne teste ni la connexion, ni les formulaires, ni les API, et ne voit pas le code\u00A0: aucune analyse ne trouve tout.'
  }
};

function formatText(report, lang, printable) {
  const L = LABELS[lang];
  const lines = [`\nCodifaa DAST: ${printable(report.scanned)} (${printable(report.address)}), ${L.ownership[report.ownership]}, ${L.requests(report.requests)}.\n`];
  for (const f of report.findings) {
    lines.push(`[${L.severity[f.severity]}] ${f.ruleId}  ${f.title}${f.cwe ? ` [${f.cwe}]` : ''}`);
    if (f.evidence) lines.push(`       ${L.evidence}${L.colon} ${printable(f.evidence)}`);
    lines.push(`       ${L.fix}${L.colon} ${f.remediation}`);
  }
  if (!report.findings.length) lines.push(L.none);
  lines.push(`\n${L.summary}${L.colon} ${L.counts(report.summary)}`);
  for (const note of report.notes) lines.push(`${L.notes}${L.colon} ${printable(note)}`);
  lines.push(L.scope, '');
  return lines.join('\n');
}

function formatMarkdown(report, lang) {
  const L = LABELS[lang];
  const lines = [
    '## Codifaa DAST',
    '',
    `${codeSpan(report.scanned)} · ${L.ownership[report.ownership]} · ${L.requests(report.requests)}`,
    '',
    `**${L.summary}${L.colon}** ${L.counts(report.summary)}`,
    ''
  ];
  for (const f of report.findings) {
    lines.push(`- **${L.severity[f.severity]}** · ${f.title}${f.cwe ? ` · ${f.cwe}` : ''}`);
    if (f.evidence) lines.push(`  - ${L.evidence}${L.colon} ${codeSpan(f.evidence)}`);
    lines.push(`  - ${L.fix}${L.colon} ${f.remediation}`);
  }
  if (!report.findings.length) lines.push(L.none);
  for (const note of report.notes) lines.push('', `${L.notes}${L.colon} ${codeSpan(note, 400)}`);
  lines.push('', `_${L.scope}_`, '');
  return lines.join('\n');
}

/**
 * @param {string[]} args what follows "dast" on the command line
 * @param {object} h cli.js's helpers and settings: version, printable,
 *   toJson, prepareReportPath, writeReportFile, realLocation, reportLocation,
 *   isInside, workspace, allowanceUrl, pricingUrl, supportEmail
 */
async function run(args, h) {
  // Until a step below says otherwise, this run has failed. If the process
  // ever ended before the last line, it could not pass for a clean scan.
  process.exitCode = 2;
  const stop = (code, ...messages) => {
    for (const message of messages) console.error(message);
    process.exitCode = code;
  };
  if (args.includes('--help') || args.includes('-h')) {
    console.log(usage(h));
    process.exitCode = 0;
    return;
  }
  const option = (name) => {
    const arg = args.find((a) => a.startsWith(`--${name}=`));
    return arg === undefined ? null : arg.slice(name.length + 3);
  };
  const bare = args.find((a) => VALUED.map((n) => `--${n}`).includes(a));
  if (bare) return stop(2, `${bare} needs its value after "=": ${bare}=<value>`);
  const unknown = args.find((a) => a.startsWith('-') && !FLAGS.includes(a) && !VALUED.some((n) => a.startsWith(`--${n}=`)));
  if (unknown) return stop(2, `Unknown option for codifaa dast: ${h.printable(unknown)} (codifaa dast --help lists them)`);
  const positional = args.filter((a) => !a.startsWith('-'));
  if (positional.length !== 1) {
    return stop(2, 'codifaa dast needs exactly one address: codifaa dast https://your-site.example --authorized',
      'To scan a folder named dast with the code scanner instead: codifaa ./dast');
  }

  const format = option('format') || 'text';
  const failOn = option('fail-on') || 'high';
  const lang = option('lang') || 'en';
  if (!['text', 'json', 'markdown'].includes(format)) return stop(2, `Unknown --format: ${h.printable(format)} (expected text, json or markdown)`);
  if (!SEVERITY_RANK[failOn]) return stop(2, `Unknown --fail-on: ${h.printable(failOn)} (expected critical, high, medium or low)`);
  if (!LABELS[lang]) return stop(2, `Unknown --lang: ${h.printable(lang)} (expected en or fr)`);

  let target;
  try {
    target = dast.parseTarget(positional[0]);
  } catch (err) {
    return stop(2, `Not scanned: ${err.message}`);
  }

  const licenseKey = option('license') || process.env.CODIFAA_LICENSE_KEY;
  if (option('license')) console.error('Note: a key given with --license can be seen in the process list and in CI logs. Set the CODIFAA_LICENSE_KEY environment variable instead.');
  if (!licenseKey || !String(licenseKey).trim()) {
    return stop(3, 'The DAST is part of Max and Enterprise: set your license key in the CODIFAA_LICENSE_KEY environment variable.', `Plans: ${h.pricingUrl}`);
  }

  if (args.includes('--print-token')) {
    console.log(`Publish this line at ${dast.verificationUrl(target)}\n(a plain text file, alone or with the lines of your other keys):\n\n${dast.verificationLine(licenseKey, target.host)}\n`);
    console.log('It proves that you control the server behind this address, for this license key only. It reveals nothing about the key.');
    console.log('Not needed for localhost. Nothing was sent and no scan was counted.');
    process.exitCode = 0;
    return;
  }

  if (!args.includes('--authorized')) {
    return stop(2,
      'Not scanned: confirm first that you own this site, or have its owner\'s written permission to test it. Add --authorized (in the GitHub Action: dast-authorized: \'true\').',
      'The scan only sends ordinary requests, but testing a site without permission can be illegal, and it is forbidden by the Codifaa terms.');
  }

  // the report path, before anything goes on the network
  let outputPath = option('output');
  const shown = outputPath;
  if (outputPath) {
    if (h.workspace) {
      const root = h.realLocation(h.workspace);
      const location = h.reportLocation(outputPath);
      if (!root || !location || location === root || !h.isInside(location, root)) {
        return stop(2, `Not written: ${h.printable(shown)} (--output) is outside the repository. In the GitHub Action, every report must be a file inside it.`);
      }
      let old = null;
      try { old = fs.lstatSync(location); } catch { old = null; }
      if (old && old.isDirectory()) return stop(2, `Not written: ${h.printable(shown)} (--output) is a folder.`);
      if (old) fs.unlinkSync(location);
      outputPath = location;
    }
    h.prepareReportPath(outputPath, '--output', shown);
  }

  // 2. The host, resolved once. Only a DNS question: nothing reaches the site.
  let candidates;
  try {
    candidates = await dast.resolveTarget(target);
  } catch (err) {
    return stop(2, `Not scanned: ${h.printable(err.message)}`);
  }
  const nothingAnswers = (counted) => stop(2,
    `Not scanned: nothing answers at ${h.printable(target.origin)} (${candidates.map((c) => c.address).join(', ')}). ${counted ? 'This run counted as one of today\'s scans.' : 'No scan was counted.'}`,
    ...(target.protocol === 'http:' ? ['If the site only answers in HTTPS, scan its https:// address.'] : []));
  // This machine itself: is the site running? Asked before the license,
  // since nothing leaves the machine. Every request then goes to the address
  // that answered.
  let pinned = null;
  if (candidates.every((c) => c.local)) {
    pinned = await dast.pickReachable(candidates, target.port);
    if (!pinned) return nothingAnswers(false);
  }

  // 3. License: one of the day's scans, Max or Enterprise only. The site
  // checks the key and counts the scan, and its answer is final: nothing
  // reaches the site without its yes. When it doesn't answer (asleep, waking
  // up, down), ask again for a while, as the code scanner does, then stop.
  const ask = () => license.checkScanAllowance(licenseKey, h.allowanceUrl, 'dast');
  const cannotCheck = () => stop(3,
    'codifaa.com could not check your license key: it did not answer, or could not check keys right now. Nothing was sent to the site and no scan was counted: try again in a few minutes.',
    `If it keeps happening, check this environment's network access to codifaa.com, or write to ${h.supportEmail}.`);
  let allowance = await ask();
  // no answer: the site may be waking up (about a minute on a free host)
  const waits = Array.isArray(license.SITE_WAITS_S) ? license.SITE_WAITS_S : [];
  for (let tries = 0; allowance === null && tries < waits.length; tries++) {
    const wait = Math.max(0, Number(waits[tries]) || 0);
    console.error(`codifaa.com does not answer the license check yet (it may be waking up): asking again in ${wait} s.`);
    await new Promise((resolve) => setTimeout(resolve, wait * 1000));
    allowance = await ask();
  }
  if (allowance === null) return cannotCheck();
  // too many checks from this network right now: wait and ask again, about a
  // minute at most. Never a scan without the count.
  for (let tries = 0; !allowance.ok && allowance.reason === 'rate_limited' && tries < 5; tries++) {
    const wait = Math.min(Math.max(Math.ceil(allowance.retryAfter) || 5, 1), 15);
    console.error(`The license check is busy for this network: asking again in ${wait} s.`);
    await new Promise((resolve) => setTimeout(resolve, wait * 1000));
    allowance = await ask();
    if (allowance === null) return cannotCheck();
  }
  if (!allowance.ok && allowance.reason === 'rate_limited') {
    return stop(3, 'The license check is still busy for this network (too many checks from one address). Nothing was sent to the site and no scan was counted: try again in a minute.',
      `If it keeps happening, write to ${h.supportEmail}.`);
  }
  if (!allowance.ok && allowance.reason === 'daily_limit') {
    const back = /^\d{4}-\d{2}-\d{2}T(\d{2}:\d{2})/.exec(allowance.resetsAt);
    return stop(3, `This license key has used its ${allowance.limit} scans for today (the site, the CLI and the GitHub Action together). They come back at ${back ? `${back[1]} UTC` : 'midnight UTC'}. Nothing was sent to the site.`);
  }
  if (!allowance.ok && allowance.reason === 'plan_required') {
    return stop(3, 'The DAST is part of Max and Enterprise, and this key is for Pro. Nothing was sent to the site and no scan was counted.', `Plans: ${h.pricingUrl}`);
  }
  // any other no (invalid, expired, paused, another product)
  if (!allowance.ok) {
    const reasonText = {
      invalid: 'that license key is not valid (check that it was copied whole, starting with CDF)',
      'other-product': 'that license key is for another product',
      expired: 'that license key has expired (the subscription ended)',
      disabled: 'that license key is paused (the subscription is paused)'
    }[allowance.reason] || 'the license could not be verified';
    return stop(3, `The DAST needs an active Max or Enterprise license: ${reasonText}. Nothing was sent to the site.`, `Plans: ${h.pricingUrl}, help: ${h.supportEmail}`);
  }
  // the site said yes: only Max and Enterprise go on all the same
  const plan = allowance.plan;
  if (!PLANS.includes(plan)) {
    return stop(3, 'The DAST is part of Max and Enterprise, and this key is not. Nothing was sent to the site.', `Plans: ${h.pricingUrl}`);
  }
  // the yes counted this run as one of the key's scans for today
  const counted = true;
  if (allowance.limit > 0 && allowance.remaining !== null) {
    console.error(`${plan === 'max' ? 'Max' : 'Enterprise'}: ${allowance.remaining} of ${allowance.limit} scans left today on this key.`);
  }

  // 4 and 5. The site: one address, ownership, then the scan.
  let report;
  try {
    if (!pinned) {
      pinned = await dast.pickReachable(candidates, target.port);
      if (!pinned) return nothingAnswers(counted);
    }
    const requester = dast.createRequester(target, pinned, { version: h.version });
    if (!pinned.local) {
      const proof = await dast.verifyOwnership(target, requester, licenseKey);
      if (!proof.ok) {
        return stop(2,
          `Not scanned: ownership not verified (${h.printable(proof.reason)}).${counted ? ' This run counted as one of today\'s scans.' : ''}`,
          `Publish this line at ${dast.verificationUrl(target)} (a plain text file, UTF-8):`,
          `  ${dast.verificationLine(licenseKey, target.host)}`,
          'If the site redirects http:// to https://, scan its https:// address.');
      }
    }
    report = await dast.scanSite(target, pinned, requester, { lang, local: pinned.local });
  } catch (err) {
    return stop(2, `DAST stopped: ${h.printable(err && err.message)}`);
  }

  const content = format === 'json'
    ? h.toJson(Object.assign({ cweNotice: CWE_NOTICE }, report))
    : format === 'markdown' ? formatMarkdown(report, lang) : formatText(report, lang, h.printable);
  if (outputPath) {
    h.writeReportFile(outputPath, content);
    const s = report.summary;
    console.log(`Report written to ${h.printable(shown)}`);
    console.log(`Summary: ${s.critical} critical, ${s.high} high, ${s.medium} medium, ${s.low} low.`);
  } else {
    console.log(content);
  }
  const threshold = SEVERITY_RANK[failOn];
  process.exitCode = report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold) ? 1 : 0;
}

module.exports = { run, usage, isDastCommand, formatText, formatMarkdown };