#!/usr/bin/env node
'use strict';

// Codifaa CLI (Pro and Max)
//
// The command-line scanner. The GitHub Action (action.yml) runs this same file.
// The engine in server/engine is plain Node, no npm packages.
//
// Every scan needs a license key (CODIFAA_LICENSE_KEY), checked by the site
// (codifaa.com), which counts the scan. --help and --version don't. The free
// way to try the engine is the web scanner on the site.
//
//   codifaa <path> [options]      (options: see USAGE below)
//
// Exit codes: 0 ok, 1 findings at or above --fail-on (any --format), 2 bad
// usage or path, or --sca / --check-packages couldn't run (the report is still
// written), 3 license missing or refused.

const fs = require('fs');
const path = require('path');
const { analyzeProject, buildSummary } = require('./server/engine/analyzer');
const { detectFromExtension } = require('./server/engine/languages');
const { ALL_RULES } = require('./server/engine/rules/index');
const { buildSarifReport } = require('./server/engine/sarif');
const license = require('./server/engine/license');
const { findDependencies } = require('./server/engine/dependency-scan');
const { scanDependencies } = require('./server/engine/sca');
const { findPackageRefs, isManifestName } = require('./server/engine/package-refs');
const { checkPackages, packageFinding, keyOf } = require('./server/engine/package-check');
const { buildSbom } = require('./server/engine/sbom');
const { buildCompliance, renderComplianceHtml, CWE_NOTICE } = require('./server/engine/compliance');
const dastCli = require('./server/engine/dast-cli');
const { version } = require('./package.json');

const { LANGUAGES } = require('./server/engine/languages');

const RULE_COUNT = ALL_RULES.length.toLocaleString('en-US');
const LANGUAGE_COUNT = LANGUAGES.length;
// pricing page and the free web scanner
const PRICING_URL = 'https://codifaa.com/#pricing';
const SCANNER_URL = PRICING_URL.replace('#pricing', '#scanner');
const SUPPORT_EMAIL = 'support@codifaa.com';
// license check + daily scan count. Hardcoded on purpose, no env override:
// whatever answers here is trusted as the license check. Tests stub the
// check itself.
const ALLOWANCE_URL = `${PRICING_URL.replace(/\/?#pricing$/, '')}/api/scan-allowance`;
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };
const IGNORED_DIRS = new Set(['node_modules', '.git', 'dist', 'build', '.next', 'vendor', 'target']);
// Set by action.yml to the repo folder. When set, the scan target and every
// report file have to resolve (links included) inside it, so a workflow input
// can't read, overwrite or delete anything else on the runner. Unset on your
// own machine, where the CLI goes wherever you point it.
const WORKSPACE = process.env.CODIFAA_WORKSPACE || '';

const USAGE = `Codifaa ${version}: static application security testing

Part of Pro (CA$24.99/month, 50 scans a day) and Max (CA$29.99/month, 100 scans
a day), plus taxes: ${PRICING_URL}. Every scan needs your license key in
the CODIFAA_LICENSE_KEY environment variable, and counts in the key's daily
scans. Try the engine for free, without installing anything, on
${SCANNER_URL}

Usage:
  codifaa <path> [options]

  codifaa dast <url> --authorized      Max and Enterprise: passive DAST of a site you control
                                        (codifaa dast --help explains it)

Options:
  --fail-on=critical|high|medium|low   Minimum severity that fails the build (default: high)
  --format=text|json|sarif             Output format (default: text)
  --output=<file>                      Write the report to a file instead of stdout
  --include-tests                      Also scan test code (skipped by default: test/, tests/,
                                        __tests__/, spec/, fixtures/, mocks/, *_test.go,
                                        test_*.py, *.test.js, *.spec.ts, *Test.java...)
  --sca                                Also check dependencies (package-lock.json, requirements.txt,
                                        Gemfile.lock, composer.lock, go.mod) against OSV.dev for known
                                        vulnerabilities. Requires network access; sends only package
                                        names and versions, never source code.
  --check-packages                     Also check that the npm and PyPI packages the code imports,
                                        installs or lists in its manifests exist: names an AI assistant
                                        invented, packages removed for malware, packages created in the
                                        last 90 days. Asks registry.npmjs.org and pypi.org directly from
                                        this machine; sends only package names, never source code.
  --sbom=<file>                        Write a CycloneDX SBOM (software bill of materials) of every
                                        detected dependency to this file. No network needed.
  --compliance=<file>                  Write a compliance mapping report: the findings mapped to
                                        ISO/IEC 27001 and 27002, NIST SSDF and SP 800-53, the 2025
                                        CWE Top 25, SOC 2 and SOC 3, and PCI DSS 4.0.1. HTML, or
                                        JSON when the file name ends in .json. Indicative, not a
                                        certification. Contains no source code.
  --lang=en|fr                         Language of the compliance report (default: en)
  --license=<key>                      The license key, if you cannot use CODIFAA_LICENSE_KEY.
                                        Avoid it: a key typed on the command line can show in the
                                        process list and in CI logs
  --version                            Print the installed version and exit
  --help                               Print this usage text and exit

The engine: ${LANGUAGE_COUNT} languages and formats, ${RULE_COUNT} rules. Your code is scanned on this
machine and never sent anywhere. The license key is sent to codifaa.com, which checks
it and counts the scan. When codifaa.com does not answer (it may be waking up), or says
too many checks come from this network, the CLI waits and asks again, then stops without
scanning (exit 3). Only when you ask for them, package names go to OSV.dev with their
versions (--sca), and to npm and PyPI (--check-packages).

Examples (with CODIFAA_LICENSE_KEY set):
  codifaa .
  codifaa ./src --fail-on=critical
  codifaa . --sca --sbom=sbom.json
  codifaa . --check-packages
  codifaa . --compliance=compliance.html --lang=fr
  codifaa . --format=sarif --output=results.sarif
  (in CI, set CODIFAA_LICENSE_KEY from a secret, as the GitHub Action does)

In CI, CODIFAA_WORKSPACE=<folder> (the GitHub Action sets it to the repository)
keeps the scan inside that folder: a path to scan or a report file that leads
out of it, symbolic links resolved, is refused (exit 2). File names in the
reports then start from that folder, as GitHub reads them in a SARIF file.
`;

// bigger files are almost always generated (bundles, data dumps)
const MAX_FILE_BYTES = 2 * 1024 * 1024;
// cap for one --check-packages run, manifests and install commands go first
const MAX_PACKAGES = 1000;

// test code is skipped unless --include-tests, it's full of fake credentials
// and unsafe calls on purpose
const TEST_DIRS = new Set(['test', 'tests', '__tests__', '__mocks__', 'spec', 'specs', 'testdata', 'fixtures', 'mocks']);
const TEST_FILE = /(?:^|[\\/])(?:test_[^\\/]*\.(?:py|ml|[rR])|test-[^\\/]*\.[rR]|conftest\.py|[^\\/]*_test\.(?:py|go|rb|exs?|ml)|[^\\/]*\.(?:test|spec)\.[cm]?[jt]sx?|[^\\/]*_spec\.rb|[^\\/]*(?:Test|Tests|IT|Spec)\.(?:java|kt|scala|groovy|cs|fs|cfc)|[^\\/]*\.t\.sol|[^\\/]*_(?:SUITE|tests)\.erl|[^\\/]*\.testclasses\.abap|Specs?_[^\\/]*\.(?:bas|cls))$/;

// Files under root the scanner can read, by extension or by name (Dockerfile,
// .env.example, nginx.conf...). Links under root aren't followed (no loops,
// nothing outside the project), root itself can be one. Skips minified bundles
// and huge files. With `manifests`, requirements.txt and Pipfile (which the
// engine doesn't analyze) also go in results.manifests for the package check.
// Names are relative to base (root unless given).
//
// Folder entries are read as bytes. A name that isn't valid UTF-8 would come
// back as text with replacement characters, lead nowhere, and its code would
// be skipped without a word. The files are opened by their real bytes, only
// the names we show are decoded. A file we can't read is counted in
// results.unreadable.
const SEP = Buffer.from(path.sep);

function collectFiles(root, { includeTests = false, manifests = false, base = root } = {}) {
  const results = [];
  const extra = [];
  let skippedTests = 0;
  let unreadable = 0;
  const top = Buffer.from(root);
  const stack = [top];
  while (stack.length > 0) {
    const current = stack.pop();
    const name = current.toString();
    let stat;
    try {
      stat = current === top ? fs.statSync(current) : fs.lstatSync(current);
    } catch {
      unreadable += 1;
      continue;
    }
    if (stat.isSymbolicLink()) continue;
    if (stat.isDirectory()) {
      if (current !== top && IGNORED_DIRS.has(path.basename(name))) continue;
      if (current !== top && !includeTests && TEST_DIRS.has(path.basename(name).toLowerCase())) {
        skippedTests += countFiles(current);
        continue;
      }
      let entries = [];
      try {
        entries = fs.readdirSync(current, { encoding: 'buffer' });
      } catch {
        unreadable += 1;
        continue;
      }
      for (const entry of entries) stack.push(Buffer.concat([current, SEP, entry]));
    } else if (stat.isFile()) {
      if (stat.size > MAX_FILE_BYTES || /\.min\.(?:js|css)$/i.test(name)) continue;
      const analyzable = Boolean(detectFromExtension(name));
      if (!analyzable && !(manifests && isManifestName(name))) continue;
      if (!includeTests && TEST_FILE.test(name)) {
        skippedTests += 1;
        continue;
      }
      try {
        (analyzable ? results : extra).push({ name: path.relative(base, name), content: fs.readFileSync(current, 'utf8') });
      } catch {
        unreadable += 1;
      }
    }
  }
  results.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  results.skippedTests = skippedTests;
  results.unreadable = unreadable;
  results.manifests = extra;
  return results;
}

// how many scannable files a skipped folder had, for the summary line
function countFiles(dir) {
  let n = 0;
  const stack = [dir];
  while (stack.length > 0) {
    const current = stack.pop();
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch {
      continue;
    }
    if (stat.isSymbolicLink()) continue;
    if (stat.isDirectory()) {
      if (IGNORED_DIRS.has(path.basename(current.toString()))) continue;
      try {
        for (const entry of fs.readdirSync(current, { encoding: 'buffer' })) stack.push(Buffer.concat([current, SEP, entry]));
      } catch {
        // unreadable directory
      }
    } else if (stat.isFile() && detectFromExtension(current.toString())) n += 1;
  }
  return n;
}

// control chars, line separators, bidi controls and marks, and zero-width
// characters get printed as \uXXXX
const range = (from, to) => String.fromCharCode(from) + '-' + String.fromCharCode(to);
const UNPRINTABLE = new RegExp('[' + range(0x00, 0x1f) + range(0x7f, 0x9f) + '\u00ad\u061c\u180e' + range(0x200b, 0x200f) + range(0x2028, 0x2029) +
  range(0x202a, 0x202e) + range(0x2060, 0x2064) + range(0x2066, 0x2069) + '\ufeff' + range(0xfff9, 0xfffb) + ']', 'g');

// Escapes text that comes from the scanned repo (file names, package names)
// before we print it. A file name with a line break could start its own line in
// a CI log, and GitHub Actions treats lines like "::error ..." or
// "::stop-commands::" as commands. The old "##[command]" form works anywhere in
// a line, so its second # is escaped too.
function printable(value) {
  return String(value)
    .replace(UNPRINTABLE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`)
    .replace(/##\[/g, '#\\u0023[');
}

function formatText(report) {
  const lines = [`\nCodifaa: analyzed ${report.totalFiles} file(s), ${report.totalLines} lines.\n`];
  for (const finding of report.findings) {
    const cwePart = finding.cwe ? ` [${printable(finding.cwe)}]` : '';
    lines.push(`[${String(finding.severity).toUpperCase()}] (${finding.confidence}) ${printable(finding.file)}:${finding.line}  ${printable(finding.title)}${cwePart}`);
  }
  lines.push(
    `\nSummary: ${report.summary.critical} critical, ${report.summary.high} high, ${report.summary.medium} medium, ${report.summary.low} low.`
  );
  if (report.skippedTestFiles) {
    lines.push(`${report.skippedTestFiles} test file(s) skipped (run with --include-tests to scan them).`);
  }
  lines.push('');
  return lines.join('\n');
}

// Writes a report without following a symlink at that path. In CI the scanned
// repo could ship results.sarif pointing to ../../somewhere and get a file
// outside it overwritten.
function writeReportFile(file, content) {
  const target = path.resolve(file);
  let existing = null;
  try {
    existing = fs.lstatSync(target);
  } catch (err) {
    if (err.code !== 'ENOENT') throw err;
  }
  if (existing && existing.isSymbolicLink()) {
    console.error(`Not written: ${printable(file)} is a symbolic link. Delete it or choose another file name.`);
    process.exit(2);
  }
  // a folder that isn't there yet (checked before the scan, prepareReportPath)
  fs.mkdirSync(path.dirname(target), { recursive: true });
  // O_NOFOLLOW (where the OS has it) also catches a link swapped in after
  // the check
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_TRUNC | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(target, flags, 0o644);
  try {
    fs.writeFileSync(fd, content);
  } finally {
    fs.closeSync(fd);
  }
}

// Absolute path with the symlinks resolved for the part that exists, the rest
// appended as written. null if that part can't be resolved (dangling link).
function realLocation(file) {
  let existing = path.resolve(file);
  const rest = [];
  for (;;) {
    try {
      fs.lstatSync(existing);
      break;
    } catch (err) {
      if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err;
    }
    const up = path.dirname(existing);
    if (up === existing) break;
    rest.unshift(path.basename(existing));
    existing = up;
  }
  try {
    return path.join(fs.realpathSync(existing), ...rest);
  } catch {
    return null;
  }
}

// real folder, file name as given (a link at the file itself is never
// followed anyway)
function reportLocation(file) {
  const absolute = path.resolve(file);
  const folder = realLocation(path.dirname(absolute));
  return folder === null ? null : path.join(folder, path.basename(absolute));
}

// true if real is root itself or somewhere under it (both already resolved)
function isInside(real, root) {
  const rel = path.relative(root, real);
  return rel === '' || (rel !== '..' && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel));
}

// A report path that can't be written stops us here, before the license check,
// so it doesn't cost one of the day's scans: a link, a folder, a file in the
// way of its folder, no permission. A missing folder is fine, it's created
// when the report is written (writeReportFile).
function prepareReportPath(file, flag, shown) {
  const target = path.resolve(file);
  const refuse = (why) => {
    console.error(`Not written: ${printable(shown)} (${flag})${why}.`);
    process.exit(2);
  };
  let existing = null;
  try {
    existing = fs.lstatSync(target);
  } catch (err) {
    if (err.code !== 'ENOENT' && err.code !== 'ENOTDIR') throw err;
  }
  if (existing && existing.isSymbolicLink()) {
    console.error(`Not written: ${printable(shown)} is a symbolic link. Delete it or choose another file name.`);
    process.exit(2);
  }
  if (existing && existing.isDirectory()) refuse(' is a folder');
  // a file that's there (an old report, /dev/null) only has to be writable
  // itself, its folder doesn't
  if (existing) {
    try {
      fs.accessSync(target, fs.constants.W_OK);
    } catch {
      refuse(': no permission to write there');
    }
    return;
  }
  // otherwise the closest folder that exists has to be one we can write in
  let folder = path.dirname(target);
  let stat = null;
  for (;;) {
    try {
      stat = fs.statSync(folder);
      break;
    } catch (err) {
      if (err.code !== 'ENOENT') refuse(err.code === 'ENOTDIR' ? ': part of its folder path is a file' : `: ${printable(err.message)}`);
      // missing, or a link that leads nowhere (mkdir would fail on it later)
      let link = false;
      try { link = fs.lstatSync(folder).isSymbolicLink(); } catch { link = false; }
      if (link) refuse(': part of its folder path is a broken symbolic link');
      const up = path.dirname(folder);
      if (up === folder) refuse(': its folder cannot be found');
      folder = up;
    }
  }
  if (!stat.isDirectory()) refuse(': part of its folder path is a file');
  try {
    fs.accessSync(folder, fs.constants.W_OK);
  } catch {
    refuse(': no permission to write there');
  }
}

function writeOutput(content, outputPath, shown) {
  if (outputPath) {
    writeReportFile(outputPath, content);
    console.log(`Report written to ${printable(shown)}`);
  } else {
    console.log(content);
  }
}

// JSON for a report. "##[" (the old GitHub Actions command form, read
// anywhere in a line) only ever sits inside a string here, so writing its
// second # as \u0023 keeps the same value and the same valid JSON, and a log
// that shows the report can't run it.
function toJson(value) {
  return JSON.stringify(value, null, 2).replace(/##\[/g, '#\\u0023[');
}

function renderReport(report, format) {
  if (format === 'sarif') return toJson(buildSarifReport(report, ALL_RULES, version));
  // MITRE's notice first since the report has CWE names
  if (format === 'json') return toJson(Object.assign({ cweNotice: CWE_NOTICE }, report));
  return formatText(report);
}

async function main() {
  const args = process.argv.slice(2);

  // codifaa dast <url>: the passive DAST (Max and Enterprise), in
  // server/engine/dast-cli.js, with this file's safe report writing (a file
  // or folder named dast is still scanned as code: isDastCommand)
  if (args[0] === 'dast' && dastCli.isDastCommand(args.slice(1))) {
    await dastCli.run(args.slice(1), {
      version, printable, toJson, prepareReportPath, writeReportFile, realLocation, reportLocation, isInside,
      workspace: WORKSPACE, allowanceUrl: ALLOWANCE_URL, pricingUrl: PRICING_URL, supportEmail: SUPPORT_EMAIL
    });
    return;
  }

  if (args.includes('--version') || args.includes('-v')) {
    console.log(version);
    process.exit(0);
  }
  if (args.includes('--help') || args.includes('-h')) {
    console.log(USAGE);
    process.exit(0);
  }

  // --name=value, split on the first = only, paths can contain =
  const option = (name) => {
    const arg = args.find((a) => a.startsWith(`--${name}=`));
    return arg === undefined ? null : arg.slice(name.length + 3);
  };
  // catch "--license KEY" with a space: the key would be taken as the path and
  // end up printed in "Path not found". Options with a value need the =.
  const bare = args.find((a) => ['--license', '--output', '--format', '--fail-on', '--sbom', '--compliance', '--lang'].includes(a));
  if (bare) {
    console.error(`${bare} needs its value after "=": ${bare}=<value>`);
    process.exit(2);
  }
  const target = args.find((a) => !a.startsWith('-')) || '.';
  const failOn = option('fail-on') || 'high';
  // --json still works, old alias for --format=json
  const format = option('format') || (args.includes('--json') ? 'json' : 'text');
  let outputPath = option('output');
  const licenseKey = option('license') || process.env.CODIFAA_LICENSE_KEY;
  if (option('license')) {
    console.error('Note: a key given with --license can be seen in the process list and in CI logs. Set the CODIFAA_LICENSE_KEY environment variable instead.');
  }
  const scaRequested = args.includes('--sca');
  const packagesRequested = args.includes('--check-packages');
  const includeTests = args.includes('--include-tests');
  let sbomPath = option('sbom');
  let compliancePath = option('compliance');
  const reportLang = option('lang') || 'en';

  if (!['text', 'json', 'sarif'].includes(format)) {
    console.error(`Unknown --format: ${printable(format)} (expected text, json, or sarif)`);
    process.exit(2);
  }
  if (!['critical', 'high', 'medium', 'low'].includes(failOn)) {
    console.error(`Unknown --fail-on: ${printable(failOn)} (expected critical, high, medium, or low)`);
    process.exit(2);
  }
  if (!['en', 'fr'].includes(reportLang)) {
    console.error(`Unknown --lang: ${printable(reportLang)} (expected en or fr)`);
    process.exit(2);
  }

  // typo in the path or nothing to scan: stop before the license check so it
  // doesn't cost one of the day's scans
  let resolvedTarget = path.resolve(target);
  if (!fs.existsSync(resolvedTarget)) {
    console.error(`Path not found: ${printable(resolvedTarget)}`);
    process.exit(2);
  }
  // the reports, with the name as typed for our messages
  const reports = [['--output', outputPath], ['--sbom', sbomPath], ['--compliance', compliancePath]]
    .filter(([, file]) => file)
    .map(([flag, file]) => ({ flag, file, shown: file }));
  // In the Action, the target and the reports have to be inside the repo (links
  // resolved) or nothing runs. A report left by an earlier run, or a link put
  // in its place, is deleted first so it's never followed or mistaken for
  // this run's report.
  let repoRoot = null;
  if (WORKSPACE) {
    repoRoot = realLocation(WORKSPACE);
    const real = realLocation(resolvedTarget);
    if (!repoRoot || !real || !isInside(real, repoRoot)) {
      console.error(`Not scanned: ${printable(target)} is outside the repository. In the GitHub Action, path must be a folder or a file inside it.`);
      process.exit(2);
    }
    resolvedTarget = real;
    for (const report of reports) {
      const location = reportLocation(report.file);
      if (!location || location === repoRoot || !isInside(location, repoRoot)) {
        console.error(`Not written: ${printable(report.shown)} (${report.flag}) is outside the repository. In the GitHub Action, every report must be a file inside it.`);
        process.exit(2);
      }
      let old = null;
      try { old = fs.lstatSync(location); } catch { old = null; }
      if (old && old.isDirectory()) {
        console.error(`Not written: ${printable(report.shown)} (${report.flag}) is a folder.`);
        process.exit(2);
      }
      if (old) fs.unlinkSync(location);
      report.file = location;
    }
  }
  for (const report of reports) prepareReportPath(report.file, report.flag, report.shown);
  const reportFile = (flag) => (reports.find((r) => r.flag === flag) || {}).file || null;
  const shownAs = (flag) => (reports.find((r) => r.flag === flag) || {}).shown || '';
  outputPath = reportFile('--output');
  sbomPath = reportFile('--sbom');
  compliancePath = reportFile('--compliance');

  const stat = fs.statSync(resolvedTarget);
  const scanDir = stat.isDirectory() ? resolvedTarget : path.dirname(resolvedTarget);
  // In the Action, names are relative to the repository, as GitHub reads them
  // in the SARIF file, even when path is a subfolder. Elsewhere, relative to
  // the folder scanned.
  const nameBase = repoRoot || scanDir;
  const files = stat.isDirectory()
    ? collectFiles(resolvedTarget, { includeTests, manifests: packagesRequested, base: nameBase })
    : [{ name: path.relative(nameBase, resolvedTarget), content: fs.readFileSync(resolvedTarget, 'utf8') }];
  const manifests = files.manifests || [];
  const skippedTests = files.skippedTests || 0;
  // status lines go to stderr when the JSON or SARIF report is on stdout,
  // keeps it valid
  const note = (message) => (!outputPath && format !== 'text' ? console.error(message) : console.log(message));

  // a folder with just a package.json is fine for --sca, --sbom or
  // --check-packages, so only bail when none of them applies. A JSON or SARIF
  // report, or one asked in a file, is still written (empty), so whatever
  // reads it next doesn't break.
  if (files.length === 0 && !scaRequested && !sbomPath && !(packagesRequested && manifests.length)) {
    if (format === 'text' && !outputPath) {
      console.log('No supported source files found.');
    } else {
      const empty = analyzeProject([]);
      empty.skippedTestFiles = skippedTests;
      writeOutput(renderReport(empty, format), outputPath, shownAs('--output'));
      note('No supported source files found.');
    }
    process.exitCode = 0;
    return;
  }

  // License check, every scan (only --help and --version skip it). The site
  // checks the key and counts the scan, and its answer is final: a scan never
  // runs unchecked. When the site doesn't answer (asleep, waking up, down),
  // the CLI waits and asks again, then stops without scanning.
  if (!licenseKey || !String(licenseKey).trim()) {
    console.error('The Codifaa CLI is part of Pro and Max, and needs an active license: no license key was provided (set the CODIFAA_LICENSE_KEY environment variable).');
    console.error(`Subscribe at ${PRICING_URL}, or try the engine for free on ${SCANNER_URL}`);
    process.exit(3);
  }
  const ask = () => license.checkScanAllowance(licenseKey, ALLOWANCE_URL);
  const cannotCheck = () => {
    console.error('codifaa.com could not check your license key: it did not answer, or could not check keys right now. Nothing was scanned and no scan was counted: try again in a few minutes.');
    console.error(`If it keeps happening, check this environment's network access to codifaa.com, or write to ${SUPPORT_EMAIL}.`);
    process.exit(3);
  };
  let allowance = await ask();
  // no answer: the site may be waking up (about a minute on a free host)
  const waits = Array.isArray(license.SITE_WAITS_S) ? license.SITE_WAITS_S : [];
  for (let tries = 0; allowance === null && tries < waits.length; tries++) {
    const wait = Math.max(0, Number(waits[tries]) || 0);
    console.error(`codifaa.com does not answer the license check yet (it may be waking up): asking again in ${wait} s.`);
    await new Promise((resolve) => setTimeout(resolve, wait * 1000));
    allowance = await ask();
  }
  if (allowance === null) cannotCheck();
  // rate limited (lots of builds behind one address): ask again for about a
  // minute max. Never runs the scan uncounted for this.
  for (let tries = 0; allowance && !allowance.ok && allowance.reason === 'rate_limited' && tries < 5; tries++) {
    const wait = Math.min(Math.max(Math.ceil(allowance.retryAfter) || 5, 1), 15);
    console.error(`The license check is busy for this network: asking again in ${wait} s.`);
    await new Promise((resolve) => setTimeout(resolve, wait * 1000));
    allowance = await ask();
  }
  // gone quiet while we waited
  if (allowance === null) cannotCheck();
  if (!allowance.ok && allowance.reason === 'rate_limited') {
    console.error('The license check is still busy for this network (too many checks from one address). Nothing was scanned and no scan was counted: try again in a minute.');
    console.error(`If it keeps happening, write to ${SUPPORT_EMAIL}.`);
    process.exit(3);
  }
  if (!allowance.ok && allowance.reason === 'daily_limit') {
    const back = /^\d{4}-\d{2}-\d{2}T(\d{2}:\d{2})/.exec(allowance.resetsAt);
    console.error(`This license key has used its ${allowance.limit} scans for today (the site, the CLI and the GitHub Action together). They come back at ${back ? `${back[1]} UTC` : 'midnight UTC'}.`);
    console.error(`This limit is applied automatically: write to ${SUPPORT_EMAIL} to have it reviewed, or for more scans with the Enterprise plan.`);
    process.exit(3);
  }
  // any other no from the site (invalid, expired, disabled, another product)
  if (!allowance.ok) {
    const reasonText = {
      invalid: 'that license key is not valid (check that it was copied whole, starting with CDF)',
      'other-product': 'that license key is for another product',
      expired: 'that license key has expired (the subscription ended)',
      disabled: 'that license key is paused (the subscription is paused)'
    }[allowance.reason] || 'the license could not be verified';
    console.error(`The Codifaa CLI is part of Pro and Max, and needs an active license: ${reasonText}.`);
    console.error(`Subscribe at ${PRICING_URL}, or try the engine for free on ${SCANNER_URL}`);
    process.exit(3);
  }
  // scans left today, count only and never on stdout (the report may be there)
  if (allowance.limit > 0 && allowance.remaining !== null) {
    const planName = { pro: 'Pro', max: 'Max', enterprise: 'Enterprise' }[allowance.plan] || 'Your plan';
    console.error(`${planName}: ${allowance.remaining} of ${allowance.limit} scans left today on this key.`);
  }

  const views = [];
  const report = analyzeProject(files, { views });
  report.skippedTestFiles = skippedTests;

  // files we found but couldn't open: said, never silent
  if (files.unreadable) note(`${files.unreadable} file(s) or folder(s) could not be read and were not scanned.`);

  // manifests found but not read (a link, not a regular file, over 64 MB)
  const skippedManifests = (dependencies) => {
    if (dependencies.skipped && dependencies.skipped.length) {
      note(`Not read: ${dependencies.skipped.map(printable).join(', ')} (a symbolic link, not a regular file, or over 64 MB).`);
    }
  };
  // In the Action, a dependency's manifest is named from the repository root,
  // like the code files
  const manifestPrefix = path.relative(nameBase, scanDir);
  const fromRoot = (file) => (manifestPrefix ? path.join(manifestPrefix, file) : file);

  // --sbom works offline, with or without a code scan
  if (sbomPath) {
    const dependencies = findDependencies(scanDir);
    skippedManifests(dependencies);
    const sbom = buildSbom(dependencies, { name: path.basename(scanDir) });
    writeReportFile(sbomPath, toJson(sbom));
    note(`SBOM written to ${printable(shownAs('--sbom'))} (${dependencies.length} component(s)).`);
  }

  // --sca findings go in the same report, in whatever --format was asked (SARIF
  // too), not a second report to merge by hand
  // an extra check that couldn't run (OSV.dev or the registries out of reach)
  // doesn't throw the code scan away: the report is still written, then exit 2
  let extraFailed = false;
  if (scaRequested) {
    const dependencies = findDependencies(scanDir);
    if (!sbomPath) skippedManifests(dependencies);
    if (dependencies.length === 0) {
      note('--sca: no recognized dependency manifest found (checked package-lock.json, requirements.txt, Gemfile.lock, composer.lock, go.mod).');
    } else {
      let scaFindings = [];
      try {
        scaFindings = await scanDependencies(dependencies);
      } catch (err) {
        console.error(`--sca failed: ${printable(err.message)} The report has the code scan's findings only.`);
        extraFailed = true;
      }
      for (const finding of scaFindings) finding.file = fromRoot(finding.file);
      const unknown = scaFindings.filter((f) => f.severityUnknown).length;
      if (unknown) note(`--sca: ${unknown} finding(s) have no severity this scanner could read (or OSV.dev didn't send the advisory in time), so they are marked high: check them on osv.dev.`);
      report.findings.push(...scaFindings);
      report.findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
      report.summary = buildSummary(report.findings);
    }
  }

  // --check-packages: looks up the packages the code uses on npm and PyPI from
  // this machine (names only). Problems go in the same report.
  if (packagesRequested) {
    const refs = findPackageRefs([
      ...files.map((f, i) => ({ name: f.name, content: f.content, language: report.files[i].language, structure: views[i] && views[i].structure })),
      ...manifests.map((f) => ({ name: f.name, content: f.content }))
    ], { max: MAX_PACKAGES }).refs;
    if (refs.length === 0) {
      note('--check-packages: no npm or PyPI package found in the code, its install commands or its manifests.');
    } else {
      const verdicts = await checkPackages(refs, { concurrency: 8, timeoutMs: 10000, deadlineMs: 180000 });
      const counts = { not_found: 0, removed: 0, recent: 0, found: 0, unknown: 0, invalid: 0 };
      const added = [];
      for (const ref of refs) {
        const verdict = verdicts.get(keyOf(ref)) || { status: 'unknown' };
        counts[verdict.status] = (counts[verdict.status] || 0) + 1;
        const finding = packageFinding(ref, verdict);
        if (finding) added.push(finding);
      }
      if (counts.unknown === refs.length) {
        console.error(`--check-packages failed: neither npm nor PyPI answered (check network access to registry.npmjs.org and pypi.org). Nothing was sent but package names. The report has no package findings.`);
        extraFailed = true;
      } else {
        report.findings.push(...added);
        report.findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity]);
        report.summary = buildSummary(report.findings);
        const parts = [`${counts.not_found} not found`, `${counts.removed} removed`, `${counts.recent} created in the last 90 days`];
        note(`Package check: ${refs.length} package(s) checked on npm and PyPI: ${parts.join(', ')}.${counts.unknown ? ` ${counts.unknown} could not be checked (no answer in time).` : ''}`);
      }
    }
  }

  writeOutput(renderReport(report, format), outputPath, shownAs('--output'));
  // report is in a file: the log only gets counts. No file names or details, CI
  // logs of a public repo are public.
  if (outputPath) {
    const s = report.summary;
    console.log(`Summary: ${s.critical || 0} critical, ${s.high || 0} high, ${s.medium || 0} medium, ${s.low || 0} low.`);
  }

  // compliance report: same findings grouped under each framework's controls,
  // no code in it
  if (compliancePath) {
    const compliance = buildCompliance(report, {
      version,
      ruleCount: ALL_RULES.length,
      target: path.basename(resolvedTarget),
      files: report.totalFiles,
      lines: report.totalLines,
      sbom: Boolean(sbomPath),
      sca: scaRequested
    });
    const asJson = /\.json$/i.test(compliancePath);
    writeReportFile(compliancePath, asJson
      ? toJson(Object.assign({ cweNotice: CWE_NOTICE, findings: report.findings.map(({ snippet, ...rest }) => rest) }, compliance))
      : renderComplianceHtml(compliance, report, reportLang));
    note(`Compliance report written to ${printable(shownAs('--compliance'))}`);
  }

  const threshold = SEVERITY_RANK[failOn] || SEVERITY_RANK.high;
  const shouldFail = report.findings.some((f) => SEVERITY_RANK[f.severity] >= threshold);
  // exitCode instead of process.exit(), which can cut off a report piped from
  // stdout (codifaa . --format=json | jq)
  process.exitCode = extraFailed ? 2 : shouldFail ? 1 : 0;
}

main().catch((err) => {
  console.error(`Unexpected error: ${printable(err && err.message)}`);
  process.exit(2);
});