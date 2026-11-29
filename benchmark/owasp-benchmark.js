#!/usr/bin/env node
'use strict';

// OWASP Benchmark scorecard (optional, not part of npm test)
//
// Scores the engine against the OWASP Benchmark for Java v1.2, a public suite
// of 2,740 small servlets where every test case is labelled as a real
// vulnerability or a false-positive trap. The Benchmark isn't bundled (it's a
// separate, big project), clone it first:
//
//   git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git
//   node benchmark/owasp-benchmark.js path/to/BenchmarkJava [--details=sqli] [--json]
//
// Scoring, the Benchmark's own method: per category TPR = TP / (TP + FN) and
// FPR = FP / (FP + TN), the category score is TPR - FPR (Youden index), and the
// overall score is the plain average of the 11 category scores. A tool that
// reports everything, or nothing, scores 0%, and random guessing about 0% too.
//
// A test case counts as reported when the engine produces at least one finding
// in that file whose CWE belongs to the test's category. The engine reports a
// few CWEs that are close relatives of the expected ones (CWE-338 for a weak
// random generator where the Benchmark expects CWE-330, say), so each category
// accepts the small set of equivalent CWEs in CATEGORY_CWES below. The
// Benchmark's own result readers do the same kind of translation for other tools.

const fs = require('fs');
const path = require('path');
const { analyzeFile, collectSourceMethods } = require('../server/engine/analyzer');

const CATEGORY_CWES = {
  cmdi: ['CWE-78', 'CWE-77'],
  crypto: ['CWE-327', 'CWE-326'],
  hash: ['CWE-328'],
  ldapi: ['CWE-90'],
  pathtraver: ['CWE-22', 'CWE-23', 'CWE-36', 'CWE-73'],
  securecookie: ['CWE-614'],
  sqli: ['CWE-89', 'CWE-564'],
  trustbound: ['CWE-501'],
  weakrand: ['CWE-330', 'CWE-338'],
  xpathi: ['CWE-643'],
  xss: ['CWE-79', 'CWE-80']
};

function parseArgs(argv) {
  const args = { root: null, details: null, json: false };
  for (const a of argv) {
    if (a.startsWith('--details=')) args.details = a.slice(10);
    else if (a === '--json') args.json = true;
    else if (!a.startsWith('--')) args.root = a;
  }
  return args;
}

function main() {
  const args = parseArgs(process.argv.slice(2));
  if (!args.root) {
    console.error('Usage: node benchmark/owasp-benchmark.js <path-to-BenchmarkJava> [--details=<category>] [--json]');
    process.exit(2);
  }
  const csv = fs.readdirSync(args.root).find((f) => /^expectedresults-.*\.csv$/.test(f));
  if (!csv) {
    console.error(`No expectedresults-*.csv found in ${args.root}`);
    process.exit(2);
  }
  const testDir = path.join(args.root, 'src/main/java/org/owasp/benchmark/testcode');
  const rows = fs
    .readFileSync(path.join(args.root, csv), 'utf8')
    .split(/\r?\n/)
    .filter((l) => l && !l.startsWith('#'))
    .map((l) => {
      const [name, category, real, cwe] = l.split(',');
      return { name, category, real: real === 'true', cwe: `CWE-${cwe}` };
    });

  // same as a project scan: the Benchmark's helper classes (src/main/java/...)
  // are read first so request values returned by a helper get traced
  const javaFiles = [];
  const walk = (dir) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const full = path.join(dir, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name.endsWith('.java')) javaFiles.push({ name: full, content: fs.readFileSync(full, 'utf8'), language: 'java' });
    }
  };
  const started = Date.now();
  walk(path.join(args.root, 'src/main/java'));
  const extraSourceMethods = collectSourceMethods(javaFiles);

  const stats = {};
  const details = [];
  let lines = 0;
  for (const row of rows) {
    const file = path.join(testDir, `${row.name}.java`);
    const code = fs.readFileSync(file, 'utf8');
    lines += code.split('\n').length;
    const result = analyzeFile(code, { filename: `${row.name}.java`, extraSourceMethods });
    const accepted = CATEGORY_CWES[row.category] || [row.cwe];
    const hits = result.findings.filter((f) => accepted.includes(f.cwe));
    const reported = hits.length > 0;
    const s = (stats[row.category] = stats[row.category] || { tp: 0, fn: 0, fp: 0, tn: 0 });
    if (row.real && reported) s.tp++;
    else if (row.real) s.fn++;
    else if (reported) s.fp++;
    else s.tn++;
    if (args.details === row.category && reported !== row.real) {
      details.push({
        test: row.name,
        outcome: row.real ? 'missed (FN)' : 'false positive (FP)',
        rules: [...new Set(hits.map((h) => `${h.ruleId}:${h.line}`))].join(' ')
      });
    }
  }

  const categories = Object.keys(stats).sort();
  const table = categories.map((c) => {
    const s = stats[c];
    const tpr = s.tp / (s.tp + s.fn || 1);
    const fpr = s.fp / (s.fp + s.tn || 1);
    return { category: c, ...s, tpr, fpr, score: tpr - fpr };
  });
  const overall = {
    tpr: table.reduce((a, r) => a + r.tpr, 0) / table.length,
    fpr: table.reduce((a, r) => a + r.fpr, 0) / table.length,
    score: table.reduce((a, r) => a + r.score, 0) / table.length
  };

  if (args.json) {
    console.log(JSON.stringify({ tests: rows.length, lines, ms: Date.now() - started, table, overall, details }, null, 2));
    return;
  }
  const pct = (x) => `${(x * 100).toFixed(1)}%`.padStart(7);
  console.log(`OWASP Benchmark (${csv}): ${rows.length} test cases, ${lines} lines, ${Date.now() - started} ms`);
  console.log(`Helper methods traced as request sources: ${(extraSourceMethods.jvm || []).join(', ') || 'none'}\n`);
  console.log('category       TP    FN    FP    TN     TPR     FPR   score');
  for (const r of table) {
    console.log(
      `${r.category.padEnd(12)} ${String(r.tp).padStart(4)}  ${String(r.fn).padStart(4)}  ${String(r.fp).padStart(4)}  ${String(r.tn).padStart(4)} ${pct(r.tpr)} ${pct(r.fpr)} ${pct(r.score)}`
    );
  }
  console.log(`${'average'.padEnd(36)} ${pct(overall.tpr)} ${pct(overall.fpr)} ${pct(overall.score)}`);
  if (details.length) {
    console.log(`\n${args.details}: ${details.length} wrong outcome(s)`);
    for (const d of details) console.log(`  ${d.test}  ${d.outcome}  ${d.rules}`);
  }
}

main();
