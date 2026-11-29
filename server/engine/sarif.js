'use strict';

// SARIF 2.1.0 builder.
//
// SARIF is the OASIS standard format for static analysis results. GitHub's
// upload-sarif action reads it and turns it into annotations on the changed
// lines of a pull request and alerts in the repo's Security > Code scanning
// tab. --format=json is still there for anything that wants the raw report (a
// dashboard, a Slack bot...).
//
// Only the fields GitHub's viewer actually uses are filled in. SARIF has lots
// more optional fields, but a small correct document beats a big fragile one.

// SARIF only has error / warning / note, so critical and high both map to error
// (both should block a PR), medium to warning, low to note
const SEVERITY_TO_SARIF_LEVEL = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note'
};

// GitHub's code scanning UI reads security-severity (a 0.0 to 10.0 CVSS-like
// score) to decide how prominent a result is. This maps our four levels onto it.
const SEVERITY_TO_SCORE = {
  critical: '9.5',
  high: '8.0',
  medium: '5.0',
  low: '2.0'
};

/**
 * @param {object} report   the object returned by analyzeProject()
 * @param {Array}  allRules ALL_RULES from rules/index.js (for the tool's rule catalog)
 * @param {string} toolVersion  e.g. from package.json
 * @returns {object} a SARIF 2.1.0 log, ready for JSON.stringify()
 */
function buildSarifReport(report, allRules, toolVersion) {
  const rulesById = new Map(allRules.map((r) => [r.id, r]));
  // only declare rules that produced a finding in this run instead of dumping
  // all ~2,500 into every report. Keeps the file small and doesn't imply every
  // rule ran on every file.
  const usedRuleIds = new Set(report.findings.map((f) => f.ruleId));

  const sarifRules = [...usedRuleIds].map((id) => {
    const rule = rulesById.get(id);
    // some findings have ids that aren't in the rule catalog (sca-osv-*,
    // pkg-*), so fall back to what the finding carries to keep the rule entry
    // well-formed. A finding whose title names one package ("Package not found
    // on npm: x") has the rule's own title in ruleTitle.
    const sample = rule || report.findings.find((f) => f.ruleId === id);
    const title = sample.ruleTitle || sample.title || id;
    return {
      id,
      name: title.replace(/[^a-zA-Z0-9]/g, ''),
      shortDescription: { text: title },
      fullDescription: { text: sample.ruleTitle ? title : sample.description || title },
      helpUri: sample.cwe
        ? `https://cwe.mitre.org/data/definitions/${sample.cwe.replace('CWE-', '')}.html`
        : sample.ruleId && sample.ruleId.startsWith('sca-osv-')
          ? `https://osv.dev/vulnerability/${sample.ruleId.replace('sca-osv-', '')}`
          : 'https://osv.dev/',
      defaultConfiguration: { level: SEVERITY_TO_SARIF_LEVEL[sample.severity] || 'warning' },
      properties: {
        tags: ['security', sample.category, sample.cwe].filter(Boolean),
        'security-severity': SEVERITY_TO_SCORE[sample.severity] || '5.0'
      }
    };
  });

  const results = report.findings.map((f) => ({
    ruleId: f.ruleId,
    level: SEVERITY_TO_SARIF_LEVEL[f.severity] || 'warning',
    message: { text: `${f.description} (confidence: ${f.confidence})` },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: f.file.replace(/\\/g, '/') },
          region: { startLine: Math.max(1, f.line) }
        }
      }
    ]
  }));

  return {
    $schema: 'https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'Codifaa',
            informationUri: 'https://codifaa.com/',
            version: toolVersion || '0.0.0',
            rules: sarifRules
          }
        },
        results
      }
    ]
  };
}

module.exports = { buildSarifReport };
