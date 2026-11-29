'use strict';

// Package check: does each package exist on npm or PyPI?
//
// Asks the public registries about the names package-refs.js found and turns
// the problems into findings:
//   not found  the registry has no package by that name. An AI assistant may
//              have made it up, and attackers register such names with
//              malware inside ("slopsquatting"). A private package with no
//              public twin is open to dependency confusion the same way.
//   removed    npm replaced it with its security placeholder (0.0.1-security,
//              after malware), it was unpublished, or PyPI quarantined it or
//              has no file left to install
//   recent     first published less than RECENT_DAYS days ago
//
// What's sent: only the package name, in the URL of one GET per name
// (https://registry.npmjs.org/<name>, https://pypi.org/simple/<name>/), plus a
// User-Agent header. Never code, file names or anything else.
//
// Bounded on purpose: a response is read up to MAX_BODY bytes (a longer one
// means lots of releases, so an established package), each request has a
// timeout, the whole check has a deadline, and requests run a few at a time. A
// name the registry couldn't answer for in time is "unknown" and gives no finding.
//
// The cache (VerdictCache) only keeps "found" answers. A name that doesn't
// exist could be a private package and is never kept.

const { normalizePypi, validNpmName, validPypiName, keyOfName } = require('./package-refs');

const RECENT_DAYS = 90;
const MAX_BODY = 512 * 1024;
const USER_AGENT = 'codifaa-package-check/2.0 (+https://codifaa.com)';
const DAY_MS = 24 * 60 * 60 * 1000;

// registry base URLs (CODIFAA_NPM_REGISTRY and CODIFAA_PYPI_INDEX point to
// a mirror)
function registries(env = process.env) {
  const pick = (value, fallback) => {
    const v = String(value || '').trim().replace(/\/+$/, '');
    return /^https:\/\/[^\s/]+|^http:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/.test(v) ? v : fallback;
  };
  return {
    npm: pick(env.CODIFAA_NPM_REGISTRY, 'https://registry.npmjs.org'),
    pypi: pick(env.CODIFAA_PYPI_INDEX, 'https://pypi.org/simple')
  };
}
const REGISTRIES = registries();
const REGISTRY_NAMES = { npm: 'npm', pypi: 'PyPI' };

/** The key two references to the same package share. */
function keyOf(ref) {
  return keyOfName(ref.ecosystem, ref.name);
}

/** "found" answers only, for a while (see the header). */
class VerdictCache {
  constructor({ max = 20000, ttlMs = 6 * 60 * 60 * 1000, now = Date.now } = {}) {
    this.max = max;
    this.ttlMs = ttlMs;
    this.now = now;
    this.map = new Map();
  }

  get(key) {
    const hit = this.map.get(key);
    if (!hit) return null;
    if (this.now() - hit.at > this.ttlMs) {
      this.map.delete(key);
      return null;
    }
    return hit.verdict;
  }

  set(key, verdict) {
    if (!verdict || verdict.status !== 'found') return;
    if (this.map.has(key)) this.map.delete(key);
    else if (this.map.size >= this.max) this.map.delete(this.map.keys().next().value);
    this.map.set(key, { verdict, at: this.now() });
  }

  get size() {
    return this.map.size;
  }
}

// GET url, reading at most MAX_BODY bytes. Returns { status, body, capped },
// throws on a network error or timeout.
async function fetchCapped(url, { accept, timeoutMs, deadline, fetchImpl }) {
  const controller = new AbortController();
  const left = Math.max(1, Math.min(timeoutMs, deadline - Date.now()));
  const timer = setTimeout(() => controller.abort(), left);
  try {
    const res = await fetchImpl(url, {
      method: 'GET',
      headers: { Accept: accept, 'User-Agent': USER_AGENT },
      redirect: 'follow',
      signal: controller.signal
    });
    if (res.status !== 200 || !res.body) {
      // don't need the body, let the connection go
      if (res.body && typeof res.body.cancel === 'function') res.body.cancel().catch(() => {});
      return { status: res.status, body: null, capped: false };
    }
    const declared = Number(res.headers && res.headers.get && res.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > MAX_BODY) {
      res.body.cancel().catch(() => {});
      return { status: 200, body: null, capped: true };
    }
    const reader = res.body.getReader();
    const chunks = [];
    let size = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_BODY) {
        reader.cancel().catch(() => {});
        return { status: 200, body: null, capped: true };
      }
      chunks.push(value);
    }
    return { status: 200, body: Buffer.concat(chunks.map((c) => Buffer.from(c.buffer, c.byteOffset, c.byteLength))).toString('utf8'), capped: false };
  } finally {
    clearTimeout(timer);
  }
}

function ageVerdict(createdMs, now, extra = {}) {
  if (!Number.isFinite(createdMs)) return { status: 'found', ...extra };
  const ageDays = Math.max(0, Math.floor((now - createdMs) / DAY_MS));
  const createdAt = new Date(createdMs).toISOString().slice(0, 10);
  return ageDays < RECENT_DAYS ? { status: 'recent', ageDays, createdAt, ...extra } : { status: 'found', ageDays, createdAt, ...extra };
}

/** npm: the full packument (its `time` gives the creation date). */
async function lookupNpm(name, opts) {
  const url = `${opts.registries.npm}/${name.replace('/', '%2f')}`;
  const res = await fetchCapped(url, { accept: 'application/json', ...opts });
  if (res.status === 404) return { status: 'not_found' };
  if (res.status !== 200) return { status: 'unknown', httpStatus: res.status };
  if (res.capped) return { status: 'found', established: true };
  let doc;
  try {
    doc = JSON.parse(res.body);
  } catch {
    return { status: 'unknown' };
  }
  if (!doc || typeof doc !== 'object') return { status: 'unknown' };
  const time = doc.time && typeof doc.time === 'object' ? doc.time : {};
  const latest = doc['dist-tags'] && doc['dist-tags'].latest;
  if (latest === '0.0.1-security') return { status: 'removed', reason: 'security' };
  const versions = doc.versions && typeof doc.versions === 'object' ? Object.keys(doc.versions) : [];
  if (time.unpublished || !versions.length) return { status: 'removed', reason: 'unpublished' };
  return ageVerdict(Date.parse(time.created), opts.now());
}

/** PyPI: the JSON form of the simple index (PEP 691), with upload times (PEP 700) and project status (PEP 792). */
async function lookupPypi(name, opts) {
  const url = `${opts.registries.pypi}/${normalizePypi(name)}/`;
  const res = await fetchCapped(url, { accept: 'application/vnd.pypi.simple.v1+json', ...opts });
  if (res.status === 404) return { status: 'not_found' };
  if (res.status !== 200) return { status: 'unknown', httpStatus: res.status };
  if (res.capped) return { status: 'found', established: true };
  let doc;
  try {
    doc = JSON.parse(res.body);
  } catch {
    return { status: 'unknown' };
  }
  if (!doc || typeof doc !== 'object') return { status: 'unknown' };
  const projectStatus = doc['project-status'] && doc['project-status'].status;
  if (projectStatus === 'quarantined') return { status: 'removed', reason: 'quarantined' };
  const files = Array.isArray(doc.files) ? doc.files : [];
  if (!files.length) return { status: 'removed', reason: 'no-files' };
  let first = Infinity;
  for (const f of files) {
    const t = Date.parse(f && f['upload-time']);
    if (Number.isFinite(t) && t < first) first = t;
  }
  return ageVerdict(first, opts.now(), projectStatus && projectStatus !== 'active' ? { projectStatus } : {});
}

/**
 * Checks each distinct package in refs on its registry.
 *   options: { concurrency (8), timeoutMs (10 s), deadlineMs (60 s), cache,
 *              fetch (global fetch), registries, now }
 * Returns a Map keyOf(ref) -> verdict { status: found | not_found | removed |
 * recent | unknown | invalid, ... }.
 */
async function checkPackages(refs, options = {}) {
  const opts = {
    concurrency: Math.max(1, Math.min(16, options.concurrency || 8)),
    timeoutMs: options.timeoutMs || 10000,
    deadline: Date.now() + (options.deadlineMs || 60000),
    fetchImpl: options.fetch || globalThis.fetch,
    registries: options.registries || REGISTRIES,
    now: options.now || Date.now,
    cache: options.cache || null,
    // gate(ref) -> false means no request for this name now, its verdict
    // is "unknown"
    gate: options.gate || null
  };
  const verdicts = new Map();
  const todo = [];
  const seen = new Set();
  for (const ref of refs) {
    if (!ref || (ref.ecosystem !== 'npm' && ref.ecosystem !== 'pypi')) continue;
    const key = keyOf(ref);
    if (seen.has(key)) continue;
    seen.add(key);
    const valid = ref.ecosystem === 'npm' ? validNpmName(ref.name) : validPypiName(ref.name);
    if (!valid) {
      verdicts.set(key, { status: 'invalid' });
      continue;
    }
    const cached = opts.cache && opts.cache.get(key);
    if (cached) verdicts.set(key, cached);
    else todo.push({ key, ref });
  }
  let next = 0;
  const worker = async () => {
    while (next < todo.length) {
      const { key, ref } = todo[next++];
      if (Date.now() >= opts.deadline) {
        verdicts.set(key, { status: 'unknown', reason: 'deadline' });
        continue;
      }
      if (opts.gate && !opts.gate(ref)) {
        verdicts.set(key, { status: 'unknown', reason: 'busy' });
        continue;
      }
      let verdict;
      try {
        verdict = ref.ecosystem === 'npm' ? await lookupNpm(ref.name, opts) : await lookupPypi(ref.name, opts);
      } catch {
        verdict = { status: 'unknown' };
      }
      verdicts.set(key, verdict);
      if (opts.cache) opts.cache.set(key, verdict);
    }
  };
  await Promise.all(Array.from({ length: Math.min(opts.concurrency, todo.length) }, worker));
  return verdicts;
}

const RULE_TITLES = {
  not_found: (registry) => `Package not found on ${registry}`,
  removed: (registry) => `Package removed from ${registry}`,
  recent: (registry) => `Package created recently on ${registry}`
};

// finding for one reference + verdict, in the engine's finding shape, or null
// if there's nothing to report
function packageFinding(ref, verdict) {
  if (!ref || !verdict || !RULE_TITLES[verdict.status]) return null;
  const registry = REGISTRY_NAMES[ref.ecosystem];
  if (!registry) return null;
  const name = ref.name;
  const where = ref.kind === 'manifest' ? 'listed in this manifest' : ref.kind === 'install' ? 'installed by this command' : 'imported here';
  const base = {
    ruleId: `pkg-${ref.ecosystem}-${verdict.status.replace('_', '-')}`,
    ruleTitle: RULE_TITLES[verdict.status](registry),
    category: 'Software Supply Chain',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    file: ref.file || 'snippet',
    line: ref.line || 1,
    snippet: name,
    package: { ecosystem: ref.ecosystem, name, kind: ref.kind, status: verdict.status }
  };
  if (verdict.status === 'not_found') {
    const imported = ref.kind === 'import';
    const scoped = ref.ecosystem === 'npm' && name.startsWith('@');
    return {
      ...base,
      title: `Package not found on ${registry}: ${name}`,
      cwe: 'CWE-829',
      cweName: 'CWE-829: Inclusion of Functionality from Untrusted Control Sphere',
      severity: imported ? 'medium' : 'high',
      confidence: imported ? 'low' : 'high',
      description: `${registry} has no package named “${name}”, ${where}. ${imported ? `If ${name} is a module of your own project, this finding does not apply. Otherwise the` : 'The'} name may have been invented, for example by an AI assistant: attackers register such names with malware inside (“slopsquatting”), and an install would then run their code. ${scoped ? `If it is a private package, make sure the scope ${name.split('/')[0]} belongs to you on npm, or that your installer only uses your own registry for it.` : `If it is a private package, a public package registered under the same name could replace it (dependency confusion): make your installer use only your own registry for it.`}`,
      remediation: `Look up the library you meant on ${registry} and use its exact name; never install a name you cannot verify. For a private package, pin its source to your own registry${ref.ecosystem === 'npm' ? ' (a scope you own on npm, with its registry set in .npmrc)' : ' (pip --index-url, not --extra-index-url, or a tool that pins the index per package)'}.`
    };
  }
  if (verdict.status === 'removed') {
    const why = {
      security: 'npm replaced it with its security placeholder (version 0.0.1-security), which it does after finding malicious code in a package',
      unpublished: 'it was unpublished from npm: installs fail, and anyone can now publish a new package under this name',
      quarantined: 'PyPI quarantined it, which it does while it investigates reports of malware: its files cannot be installed',
      'no-files': 'the project exists on PyPI but has no file left to install: its releases were deleted, and its owner can upload anything under this name'
    }[verdict.reason] || `${registry} no longer serves it`;
    return {
      ...base,
      title: `Package removed from ${registry}: ${name}`,
      cwe: 'CWE-829',
      cweName: 'CWE-829: Inclusion of Functionality from Untrusted Control Sphere',
      severity: 'high',
      confidence: 'high',
      description: `“${name}”, ${where}, was removed: ${why}.${verdict.reason === 'security' || verdict.reason === 'quarantined' ? ' A machine that installed it earlier may have run that code.' : ''}`,
      remediation: `Remove ${name} and use a maintained alternative.${verdict.reason === 'security' || verdict.reason === 'quarantined' ? ' On every machine and CI runner that installed it, rotate the secrets it could read (tokens, keys, passwords) and look for changes it may have made.' : ''}`
    };
  }
  // recent
  const days = verdict.ageDays === 0 ? 'today' : verdict.ageDays === 1 ? '1 day ago' : `${verdict.ageDays} days ago`;
  return {
    ...base,
    title: `Package created ${days} on ${registry}: ${name}`,
    cwe: 'CWE-1357',
    cweName: 'CWE-1357: Reliance on Insufficiently Trustworthy Component',
    severity: 'medium',
    confidence: 'medium',
    description: `“${name}”, ${where}, was first published on ${registry} ${days}${verdict.createdAt ? ` (${verdict.createdAt})` : ''}. New packages are where malicious ones hide, and a name an AI assistant suggested that was registered only recently is a classic sign of slopsquatting.`,
    remediation: `Before using ${name}, check its author, its source repository, its download count and its code, and pin the exact version you reviewed.`
  };
}

module.exports = {
  checkPackages,
  packageFinding,
  VerdictCache,
  keyOf,
  RECENT_DAYS,
  MAX_BODY,
  USER_AGENT,
  REGISTRIES,
  _internals: { fetchCapped, lookupNpm, lookupPypi, registries, ageVerdict }
};
