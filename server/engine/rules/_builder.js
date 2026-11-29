'use strict';

// Rule builder. Lets a family of related rules be written as short entries
// instead of repeating category / OWASP / languages on every one:
//
//   makeRuleSet(
//     { category: 'Memory Safety', owasp: '...', languages: ['c_cpp'] },
//     [
//       { id: 'x', title: '...', cwe: '...', severity: 'high',
//         pattern: /.../, description: '...', remediation: '...' },
//       // more entries
//     ]
//   )
//
// A field set on an entry overrides the shared default for that rule only.
//
// confidence (optional, 'high' | 'medium' | 'low') can be set here too, shared
// or per rule. If it's not set at all, rules/index.js picks a default from the
// rule's category (see computeDefaultConfidence there). Override it when a
// pattern is noisier or more reliable than its category's default.
function makeRuleSet(defaults, entries) {
  return entries.map((entry) => ({ ...defaults, ...entry }));
}

// positional form for the bigger packs, so a rule and its proof fit in a
// few lines:
//   r(id, title, cwe, severity, confidence, pattern, description, remediation,
//     bad, good, extra)
// bad and good become the rule's tests, extra holds any other field
// (spansLines, windowSize, languages, category, owasp...).
function r(id, title, cwe, severity, confidence, pattern, description, remediation, bad, good, extra = {}) {
  return { id, title, cwe, severity, confidence, pattern, description, remediation, tests: { bad, good }, ...extra };
}

module.exports = { makeRuleSet, r };
