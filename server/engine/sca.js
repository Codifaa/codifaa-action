'use strict';

// SCA (software composition analysis)
//
// Checks a project's dependencies against OSV.dev (Open Source
// Vulnerabilities), a free public vulnerability database with no API key,
// covering npm, PyPI, RubyGems, Packagist, Go and more.
//
// This is the one part of a scan that goes over the network, so it's its own
// flag (--sca) and never runs as part of a normal scan. It only sends package
// names and versions (public info, what npm list would print), never source code.
//
// Two steps, as OSV.dev's docs describe them (getting this wrong would silently
// report nothing):
//   1. POST /v1/querybatch: many packages in one request, but it only
//      returns matching vulnerability IDs, no details
//   2. GET /v1/vulns/{id} for each distinct id from step 1, to get the full
//      record (summary, severity) for a real finding. A vulnerability shared
//      by many dependencies is only fetched once.

const BATCH_URL = 'https://api.osv.dev/v1/querybatch';
const VULN_URL = 'https://api.osv.dev/v1/vulns/';
const BATCH_SIZE = 1000; // OSV.dev's documented per-request maximum

// OSV records don't all carry severity the same way. database_specific.severity
// is a plain string (common on GHSA entries) and wins when present. Otherwise
// the highest CVSS v3 base score the record gives, worked out from its vector.
// With neither (or no record at all, OSV.dev didn't answer for it) the
// severity is unknown: the finding is marked high and says so, so the default
// --fail-on=high stops on it instead of letting a critical one through as
// medium.
const OSV_SEVERITY_MAP = { CRITICAL: 'critical', HIGH: 'high', MODERATE: 'medium', MEDIUM: 'medium', LOW: 'low' };

// CVSS v3.0 and v3.1 base score from a vector, with the formula and the
// Roundup of the FIRST specification. null if the vector isn't one.
const CVSS3 = {
  AV: { N: 0.85, A: 0.62, L: 0.55, P: 0.2 },
  AC: { L: 0.77, H: 0.44 },
  UI: { N: 0.85, R: 0.62 },
  CIA: { H: 0.56, L: 0.22, N: 0 },
  PR: { U: { N: 0.85, L: 0.62, H: 0.27 }, C: { N: 0.85, L: 0.68, H: 0.5 } }
};
function cvss3Score(vector) {
  const m = /^CVSS:3\.[01]\/([A-Z]{1,3}:[A-Z](?:\/[A-Z]{1,3}:[A-Z])*)$/.exec(String(vector || '').trim());
  if (!m) return null;
  const v = {};
  for (const part of m[1].split('/')) v[part.split(':')[0]] = part.split(':')[1];
  const pr = CVSS3.PR[v.S];
  const values = [CVSS3.AV[v.AV], CVSS3.AC[v.AC], pr && pr[v.PR], CVSS3.UI[v.UI], CVSS3.CIA[v.C], CVSS3.CIA[v.I], CVSS3.CIA[v.A]];
  if (values.some((x) => x === undefined)) return null;
  const [av, ac, p, ui, c, i, a] = values;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const impact = v.S === 'U' ? 6.42 * iss : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * av * ac * p * ui;
  const raw = Math.min((v.S === 'U' ? 1 : 1.08) * (impact + exploitability), 10);
  const n = Math.round(raw * 100000);
  return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10;
}

// 'critical', 'high', 'medium' or 'low', or null when the record doesn't say
function severityFromOsvRecord(record) {
  const raw = record.database_specific && record.database_specific.severity;
  if (raw && OSV_SEVERITY_MAP[String(raw).toUpperCase()]) return OSV_SEVERITY_MAP[String(raw).toUpperCase()];
  let best = null;
  for (const s of Array.isArray(record.severity) ? record.severity : []) {
    const score = s && s.type === 'CVSS_V3' ? cvss3Score(s.score) : null;
    if (score !== null && (best === null || score > best)) best = score;
  }
  if (best === null) return null;
  return best >= 9 ? 'critical' : best >= 7 ? 'high' : best >= 4 ? 'medium' : 'low';
}

function chunk(array, size) {
  const out = [];
  for (let i = 0; i < array.length; i += size) out.push(array.slice(i, i + size));
  return out;
}

// A hung or misbehaving answer must not hang the CI job or fill its memory:
// every request has a timeout, the whole check a deadline, and an answer is
// read up to a size cap (counted after decompression).
const REQUEST_TIMEOUT_MS = 30000;
const DEADLINE_MS = 180000;
const MAX_BATCH_BYTES = 32 * 1024 * 1024;
const MAX_RECORD_BYTES = 4 * 1024 * 1024;
const DETAIL_CONCURRENCY = 8;
// what an OSV id looks like (GHSA-..., PYSEC-2021-1, RHSA-2021:1234...)
const OSV_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

async function fetchJson(url, init, { maxBytes, deadline, timeoutMs }) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), Math.max(1, Math.min(timeoutMs, deadline - Date.now())));
  try {
    const res = await fetch(url, Object.assign({}, init, { redirect: 'error', signal: controller.signal }));
    if (!res.ok || !res.body) {
      if (res.body && typeof res.body.cancel === 'function') res.body.cancel().catch(() => {});
      return { status: res.status, data: null };
    }
    const reader = res.body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > maxBytes) {
        reader.cancel().catch(() => {});
        throw new Error(`answer over ${Math.round(maxBytes / 1048576)} MB`);
      }
      chunks.push(Buffer.from(value.buffer, value.byteOffset, value.byteLength));
    }
    return { status: res.status, data: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
  } finally {
    clearTimeout(timer);
  }
}

/**
 * @param {Array<{name, version, ecosystem, manifestFile}>} dependencies
 * @param {{timeoutMs?: number, deadlineMs?: number, maxBatchBytes?: number, maxRecordBytes?: number}} [options]
 *   the limits above (the tests make them small)
 * @returns {Promise<Array>} findings shaped like analyzeFile()'s, so the
 *   text/json/sarif formatters handle them as is
 */
async function scanDependencies(dependencies, options = {}) {
  if (dependencies.length === 0) return [];
  const timeoutMs = options.timeoutMs || REQUEST_TIMEOUT_MS;
  const deadline = Date.now() + (options.deadlineMs || DEADLINE_MS);
  const maxBatchBytes = options.maxBatchBytes || MAX_BATCH_BYTES;
  const maxRecordBytes = options.maxRecordBytes || MAX_RECORD_BYTES;

  // step 1: batch lookup, which dependencies have any known vuln?
  const idsByDepIndex = new Map();
  let first = 0;
  for (const batch of chunk(dependencies, BATCH_SIZE)) {
    const body = {
      queries: batch.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version }))
    };
    let answer;
    try {
      answer = await fetchJson(BATCH_URL, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body)
      }, { maxBytes: maxBatchBytes, deadline, timeoutMs });
    } catch (err) {
      if (err && err.name === 'AbortError') throw new Error('OSV.dev did not answer in time.');
      if (/^answer over/.test(err && err.message)) throw new Error(`OSV.dev's answer was not read (${err.message}).`);
      throw new Error(`Could not reach OSV.dev (${err && err.message}). SCA needs network access, the code scan doesn't.`);
    }
    if (!answer.data) throw new Error(`OSV.dev returned HTTP ${answer.status} for the batch query.`);
    const results = Array.isArray(answer.data.results) ? answer.data.results : [];
    results.slice(0, batch.length).forEach((result, i) => {
      const ids = (result && Array.isArray(result.vulns) ? result.vulns : [])
        .map((v) => (v && typeof v.id === 'string' ? v.id : ''))
        .filter((id) => OSV_ID.test(id));
      if (ids.length > 0) idsByDepIndex.set(first + i, [...new Set(ids)]);
    });
    first += batch.length;
  }

  if (idsByDepIndex.size === 0) return [];

  // step 2: full details for each distinct vuln id, once, a few at a time
  const uniqueIds = new Set();
  idsByDepIndex.forEach((ids) => ids.forEach((id) => uniqueIds.add(id)));

  const recordsById = new Map();
  const queue = [...uniqueIds];
  const worker = async () => {
    while (queue.length > 0 && Date.now() < deadline) {
      const id = queue.shift();
      try {
        const answer = await fetchJson(VULN_URL + encodeURIComponent(id), { method: 'GET' }, { maxBytes: maxRecordBytes, deadline, timeoutMs });
        if (answer.data && typeof answer.data === 'object') recordsById.set(id, answer.data);
      } catch (err) {
        // one failed detail lookup shouldn't kill the whole scan, that
        // dependency just gets a generic message
      }
    }
  };
  await Promise.all(Array.from({ length: Math.min(DETAIL_CONCURRENCY, queue.length) }, worker));

  // step 3: one finding per (dependency, vulnerability) pair.
  // The advisory text belongs to its source (the GitHub Advisory Database is CC
  // BY 4.0, which asks anyone sharing it to say so), so each finding credits
  // OSV.dev, names the advisory and its license, links to its record, and says
  // when the text was shortened.
  const findings = [];
  idsByDepIndex.forEach((ids, depIndex) => {
    const dep = dependencies[depIndex];
    // "package.json (approximate, no lockfile found)": the file is package.json,
    // and the version came from a range
    const manifest = String(dep.manifestFile || '');
    const approximate = /\(approximate\b/.test(manifest);
    for (const id of ids) {
      const record = recordsById.get(id);
      const severity = record ? severityFromOsvRecord(record) : null;
      const text = record ? String(record.summary || record.details || '').trim() : '';
      const shortened = text.length > 440;
      const summary = text
        ? `${shortened ? `${text.slice(0, 440).trimEnd()}…` : text} (Source: OSV.dev advisory ${id}, under its source’s license (often CC BY 4.0)${shortened ? ', shortened' : ''}.)`
        : `See https://osv.dev/vulnerability/${encodeURIComponent(id)} for details.`;
      findings.push({
        ruleId: `sca-osv-${id}`,
        title: `${dep.name}@${dep.version}: ${id}${severity ? '' : ' (severity unknown)'}`,
        category: 'Vulnerable Dependency',
        owasp: 'A06:2021 – Vulnerable and Outdated Components',
        cwe: null,
        severity: severity || 'high',
        severityUnknown: !severity,
        confidence: 'high', // a direct database match on name+version, not a heuristic
        file: manifest.replace(/ \(.*\)$/, ''),
        line: 1,
        snippet: `${dep.name}@${dep.version}`,
        description: summary.slice(0, 560), // room for the whole credit after 440 characters of text
        remediation: `${severity ? '' : `${record ? 'The advisory gives no severity this scanner reads' : 'OSV.dev did not send this advisory in time'}, so it is marked high until you check it. `}${approximate ? `The version comes from a range in package.json (no lockfile found), check the one installed. ` : ''}Upgrade ${dep.name} to a version not affected by ${id}. Full advisory: https://osv.dev/vulnerability/${encodeURIComponent(id)}`
      });
    }
  });

  return findings;
}

module.exports = { scanDependencies, _internals: { cvss3Score, severityFromOsvRecord } };
