'use strict';

// Rule registry.
//
// Loads every rule, fills in defaults, validates the whole set once at startup
// and indexes it by language.
//
// Three sources:
//   1. the original rule files in this folder (xss.js, sqli.js...), loaded in
//      a fixed order so findings stay in a stable order
//   2. every file in rules/packs/ (one pack per language or family, like
//      packs/python-core.js or packs/secrets.js), loaded in name order. Adding
//      a pack is just dropping a file there.
//   3. the taint sink groups (taint-sinks.js). Each group + language pair
//      becomes a rule of kind 'taint' (id taint-<group>-<lang>) so it's listed
//      in the Rules tab, counted and tested like any other rule. The static
//      pass doesn't run taint rules line by line, analyzer.js runs them
//      through the variable tracing pass. The model output groups
//      (model-sinks.js) are registered the same way as llm-<group>-<lang>.
//
// Every rule can carry its own proof: tests: { bad: [...], good: [...] }. bad
// samples must produce a finding with this rule's id, good ones must not.
// test/rule-tests.js runs all of them (plus timing checks for catastrophic
// backtracking) and fails the build on any miss.

const fs = require('fs');
const path = require('path');
const { LANGUAGES } = require('../languages');
const { TAINT_SINK_GROUPS } = require('./taint-sinks');
const { MODEL_SINK_GROUPS } = require('./model-sinks');
const { requiredWords } = require('../required-words');

const LEGACY_FILES = [
  'xss', 'sqli', 'command-injection', 'misc', 'injection-extra', 'memory-safety',
  'client-side', 'auth-session', 'sql', 'rust', 'swift', 'shell', 'scala'
];
const PACKS_DIR = path.join(__dirname, 'packs');

function listPackFiles() {
  if (!fs.existsSync(PACKS_DIR)) return [];
  // dev helper: CODIFAA_ONLY_PACKS=python-core.js,go.js loads only those packs
  // (test/rule-tests.js --file=... uses it, so an unfinished pack elsewhere
  // doesn't block work on this one)
  const only = (process.env.CODIFAA_ONLY_PACKS || '').split(',').map((s) => s.trim()).filter(Boolean);
  const all = fs.readdirSync(PACKS_DIR).filter((f) => f.endsWith('.js') && !f.startsWith('_'));
  const kept = all.filter((f) => only.length === 0 || only.includes(f)).sort();
  // never silent: set on a CI runner by mistake, it would turn most rules off
  if (only.length) console.error(`CODIFAA_ONLY_PACKS is set: ${kept.length} of ${all.length} rule packs loaded, the others are off. Unset it to scan with every rule.`);
  return kept;
}

// Default confidence. A rule can set its own (high / medium / low) when it's
// known to be noisy or very reliable. Otherwise:
// - injection categories (SQLi, XSS, command injection, path traversal,
//   LDAP/XPath/NoSQL injection, CRLF injection, SSTI, insecure deserialization)
//   need a dangerous sink and untrusted input or string building together, so
//   they default to high
// - everything else (hardcoded secrets, weak crypto, misconfig, memory-safety
//   smells...) is a real risk signal but depends more on context, so medium
const HIGH_CONFIDENCE_CATEGORIES = new Set([
  'SQL Injection',
  'XSS',
  'XSS / SSTI',
  'XSS / Code Injection',
  'Command Injection',
  'Path Traversal',
  'Path Traversal / LFI',
  'Zip Slip / Archive Path Traversal',
  'LDAP Injection',
  'XPath Injection',
  'NoSQL Injection',
  'CRLF / Header Injection',
  'Server-Side Template Injection',
  'Insecure Deserialization'
]);

function computeDefaultConfidence(rule) {
  return HIGH_CONFIDENCE_CATEGORIES.has(rule.category) ? 'high' : 'medium';
}

function loadFile(relPath) {
  const exported = require(path.join(__dirname, relPath));
  const list = Array.isArray(exported) ? exported : exported && exported.rules;
  if (!Array.isArray(list)) throw new Error(`Rule file ${relPath} must export an array of rules (or { rules: [...] }).`);
  return list.map((rule) => ({ ...rule, source: relPath }));
}

function buildTaintRules() {
  const rules = [];
  for (const group of [...TAINT_SINK_GROUPS, ...MODEL_SINK_GROUPS]) {
    const langs = new Set([...Object.keys(group.sinks || {}), ...Object.keys(group.directSinks || {})]);
    for (const lang of langs) {
      const pattern = (group.directSinks && group.directSinks[lang]) || group.sinks[lang];
      rules.push({
        id: `${group.ruleIdPrefix || 'taint'}-${group.key}-${lang}`,
        kind: 'taint',
        title: group.title,
        category: group.category,
        owasp: group.owasp,
        cwe: group.cwe,
        severity: group.severity,
        confidence: group.confidence || 'high',
        languages: [lang],
        pattern,
        description: group.description,
        remediation: group.remediation,
        tests: group.tests ? group.tests[lang] : undefined,
        source: group.ruleIdPrefix === 'llm' ? 'model-sinks.js' : 'taint-sinks.js'
      });
    }
  }
  return rules;
}

const RAW_RULES = [
  ...LEGACY_FILES.flatMap((name) => loadFile(`${name}.js`)),
  ...listPackFiles().flatMap((file) => loadFile(`packs/${file}`)),
  ...buildTaintRules()
];

const ALL_RULES = RAW_RULES.map((rule) => ({
  ...rule,
  kind: rule.kind || 'static',
  confidence: rule.confidence || computeDefaultConfidence(rule)
}));

// ---- Load-time validation (fails fast) --------------------------------
// Cheap structural checks only, test/rule-tests.js does the deep ones (CWE
// names, samples, regex timing).
const LANGUAGE_IDS = new Set(LANGUAGES.map((l) => l.id));
const SEVERITIES = new Set(['critical', 'high', 'medium', 'low']);
const CONFIDENCES = new Set(['high', 'medium', 'low']);
const seenIds = new Set();
for (const rule of ALL_RULES) {
  const where = `${rule.id || '(no id)'} in ${rule.source}`;
  if (!rule.id || typeof rule.id !== 'string') throw new Error(`Rule without an id in ${rule.source}`);
  if (!/^[a-z0-9][a-z0-9_-]*$/.test(rule.id)) throw new Error(`Rule id must be lowercase letters, digits, - or _: ${where}`);
  if (seenIds.has(rule.id)) throw new Error(`Duplicate rule id detected: ${where}`);
  seenIds.add(rule.id);
  if (!(rule.pattern instanceof RegExp)) throw new Error(`Invalid rule (missing pattern): ${where}`);
  if (/[gy]/.test(rule.pattern.flags)) throw new Error(`Rule pattern must not use the g or y flag (it would keep state between lines): ${where}`);
  if (!Array.isArray(rule.languages) || rule.languages.length === 0) throw new Error(`Invalid rule (missing or empty languages array): ${where}`);
  for (const lang of rule.languages) {
    if (!LANGUAGE_IDS.has(lang)) throw new Error(`Unknown language "${lang}": ${where}`);
  }
  if (!SEVERITIES.has(rule.severity)) throw new Error(`Invalid severity "${rule.severity}": ${where}`);
  if (!CONFIDENCES.has(rule.confidence)) throw new Error(`Invalid confidence "${rule.confidence}": ${where}`);
  if (!/^CWE-\d+$/.test(rule.cwe || '')) throw new Error(`Invalid CWE "${rule.cwe}": ${where}`);
  // optional: file paths (forward slashes) where the rule doesn't apply, like
  // dev-only settings in config/environments/development.rb
  if (rule.excludePaths !== undefined && (!(rule.excludePaths instanceof RegExp) || /[gy]/.test(rule.excludePaths.flags))) {
    throw new Error(`excludePaths must be a RegExp without the g or y flag: ${where}`);
  }
  // optional: evidence anywhere in the file (comments removed) that it's
  // handled, for "missing protection" rules (a global rate limiter registered
  // far from the login route)
  if (rule.skipIfFileMatches !== undefined && (!(rule.skipIfFileMatches instanceof RegExp) || /[gy]/.test(rule.skipIfFileMatches.flags))) {
    throw new Error(`skipIfFileMatches must be a RegExp without the g or y flag: ${where}`);
  }
  // optional: only files that match (a MyBatis mapper, a Solidity file
  // declaring a contract)
  if (rule.requireFileMatches !== undefined && (!(rule.requireFileMatches instanceof RegExp) || /[gy]/.test(rule.requireFileMatches.flags))) {
    throw new Error(`requireFileMatches must be a RegExp without the g or y flag: ${where}`);
  }
  // optional: a cheap test (usually a keyword) the line or window has to pass
  // before the full pattern runs, for expensive multi-line patterns
  if (rule.prefilter !== undefined && (!(rule.prefilter instanceof RegExp) || /[gy]/.test(rule.prefilter.flags))) {
    throw new Error(`prefilter must be a RegExp without the g or y flag: ${where}`);
  }
  // optional: only report the first match in a file (review-style rules like
  // "inline assembly is used here" where every occurrence is the same note)
  if (rule.oncePerFile !== undefined && typeof rule.oncePerFile !== 'boolean') {
    throw new Error(`oncePerFile must be a boolean: ${where}`);
  }
  // optional: the day the rule shipped (YYYY-MM-DD). The Rules tab lists
  // recent ones first with a NEW badge.
  if (rule.added !== undefined && !(typeof rule.added === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(rule.added) && !Number.isNaN(Date.parse(rule.added + 'T00:00:00Z')))) {
    throw new Error(`added must be a date written YYYY-MM-DD: ${where}`);
  }
  for (const field of ['title', 'category', 'owasp', 'description', 'remediation']) {
    if (typeof rule[field] !== 'string' || !rule[field].trim()) throw new Error(`Missing ${field}: ${where}`);
  }
}

// ---- Required words -----------------------------------------------------
// Words every match of a static rule's pattern contains (see
// required-words.js). A file with none of them isn't scanned for that rule.
for (const rule of ALL_RULES) {
  if (rule.kind === 'taint' || !rule.pattern) continue;
  Object.defineProperty(rule, 'requiredWords', { value: requiredWords(rule.pattern), enumerable: false });
}

// ---- Indexes ------------------------------------------------------------
const RULES_BY_ID = new Map(ALL_RULES.map((r) => [r.id, r]));
const STATIC_BY_LANGUAGE = new Map();
const ALL_BY_LANGUAGE = new Map();
for (const lang of LANGUAGE_IDS) {
  const forLang = ALL_RULES.filter((r) => r.languages.includes(lang));
  ALL_BY_LANGUAGE.set(lang, forLang);
  STATIC_BY_LANGUAGE.set(lang, forLang.filter((r) => r.kind !== 'taint'));
}

// every rule (static and taint) for a language
function getRulesForLanguage(languageId) {
  return ALL_BY_LANGUAGE.get(languageId) || [];
}

/** Only the rules the static (per-line / window) pass runs. */
function getStaticRulesForLanguage(languageId) {
  return STATIC_BY_LANGUAGE.get(languageId) || [];
}

module.exports = { ALL_RULES, RULES_BY_ID, getRulesForLanguage, getStaticRulesForLanguage, HIGH_CONFIDENCE_CATEGORIES };
