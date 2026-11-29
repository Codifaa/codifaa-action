'use strict';

// Dependency manifest parser.
//
// Reads a project's dependency manifests and returns one normalized list:
//   [{ name, version, ecosystem, manifestFile }]
//
// Shared base for the tools that start from "what does this project depend on,
// at what exact version":
//   SCA (sca.js)     are any of these versions known to be vulnerable?
//   SBOM (sbom.js)   a standard machine-readable inventory
//
// Ecosystem names match OSV.dev's exactly (case-sensitive) since that's what
// sca.js queries: npm, PyPI, RubyGems, Packagist, Go.
//
// A lockfile (exact resolved version) always wins over a manifest with version
// ranges (package.json's "^1.2.3", an unpinned requirements line...), because a
// range can't be checked precisely: "^1.2.3" could resolve to 50 versions
// depending on when npm install ran, and only one is actually on disk. When
// only a range exists, that dependency is skipped instead of guessed.

const fs = require('fs');
const path = require('path');

// A manifest is read only if it's a regular file of a sane size. A link could
// lead anywhere on the machine (outside the repo, or /dev/zero), so links are
// never followed, even one swapped in after the check (O_NOFOLLOW). One that
// exists but isn't read goes in skipped, so the CLI can say so.
const MAX_MANIFEST_BYTES = 64 * 1024 * 1024;

function readIfExists(filePath, skipped = []) {
  let stat;
  try {
    stat = fs.lstatSync(filePath);
  } catch (err) {
    return null;
  }
  if (!stat.isFile() || stat.size > MAX_MANIFEST_BYTES) {
    skipped.push(path.basename(filePath));
    return null;
  }
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0));
    const opened = fs.fstatSync(fd);
    if (!opened.isFile() || opened.size > MAX_MANIFEST_BYTES) {
      skipped.push(path.basename(filePath));
      return null;
    }
    return fs.readFileSync(fd, 'utf8');
  } catch (err) {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

// npm: package-lock.json (exact versions) over package.json (semver ranges
// only). Handles the lockfile v2/v3 "packages" format (npm 7+, keyed by
// "node_modules/<name>"). The older v1 nested "dependencies" format isn't read.
function parseNpm(dir, skipped = []) {
  const deps = [];
  const lockPath = path.join(dir, 'package-lock.json');
  const lockContent = readIfExists(lockPath, skipped);

  if (lockContent) {
    try {
      const lock = JSON.parse(lockContent);
      if (lock.packages && typeof lock.packages === 'object') {
        for (const [pkgPath, info] of Object.entries(lock.packages)) {
          if (!pkgPath.startsWith('node_modules/') || !info.version) continue;
          const name = pkgPath.replace(/^.*node_modules\//, '');
          deps.push({ name, version: info.version, ecosystem: 'npm', manifestFile: 'package-lock.json' });
        }
        if (deps.length > 0) return deps; // v2/v3 parsed fine
      }
    } catch (err) {
      // fall through to package.json below
    }
  }

  // fallback: package.json ranges with ^ ~ >= etc. stripped. Best effort, not
  // the exact resolved version, and the manifestFile name says so, so callers
  // can treat it differently.
  const pkgContent = readIfExists(path.join(dir, 'package.json'), skipped);
  if (pkgContent) {
    try {
      const pkg = JSON.parse(pkgContent);
      const all = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) };
      for (const [name, rangeRaw] of Object.entries(all)) {
        const version = String(rangeRaw).replace(/^[\^~>=<\s]+/, '').trim();
        if (/^\d/.test(version)) {
          deps.push({ name, version, ecosystem: 'npm', manifestFile: 'package.json (approximate, no lockfile found)' });
        }
      }
    } catch (err) {
      // broken package.json, skip it (best effort)
    }
  }
  return deps;
}

// Python: only exact == pins, ranges are skipped (see the header)
function parsePython(dir, skipped = []) {
  const deps = [];
  const content = readIfExists(path.join(dir, 'requirements.txt'), skipped);
  if (!content) return deps;

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.split('#')[0].trim();
    if (!line) continue;
    const match = line.match(/^([A-Za-z0-9._-]+)\s*==\s*([A-Za-z0-9.+_-]+)/);
    if (match) deps.push({ name: match[1], version: match[2], ecosystem: 'PyPI', manifestFile: 'requirements.txt' });
  }
  return deps;
}

/** Ruby: Gemfile.lock's "specs:" section lists exact resolved versions. */
function parseRuby(dir, skipped = []) {
  const deps = [];
  const content = readIfExists(path.join(dir, 'Gemfile.lock'), skipped);
  if (!content) return deps;

  const specsMatch = content.match(/^\s{4}specs:\n([\s\S]*?)(?=\n\S|\n\s{2}\w|$)/m);
  const specsBlock = specsMatch ? specsMatch[1] : content; // fall back to scanning the whole file
  const lineRe = /^\s{4,6}([A-Za-z0-9._-]+)\s+\(([\d][\w.+-]*)\)/gm;
  let m;
  while ((m = lineRe.exec(specsBlock)) !== null) {
    deps.push({ name: m[1], version: m[2], ecosystem: 'RubyGems', manifestFile: 'Gemfile.lock' });
  }
  return deps;
}

/** PHP: composer.lock's "packages" array has exact resolved versions. */
function parsePhp(dir, skipped = []) {
  const deps = [];
  const content = readIfExists(path.join(dir, 'composer.lock'), skipped);
  if (!content) return deps;

  try {
    const lock = JSON.parse(content);
    const all = [...(lock.packages || []), ...(lock['packages-dev'] || [])];
    for (const pkg of all) {
      if (pkg.name && pkg.version) {
        deps.push({ name: pkg.name, version: String(pkg.version).replace(/^v/, ''), ecosystem: 'Packagist', manifestFile: 'composer.lock' });
      }
    }
  } catch (err) {
    // broken composer.lock, skip it
  }
  return deps;
}

/** Go: go.mod's require directives already state exact versions (Go modules don't use ranges). */
function parseGo(dir, skipped = []) {
  const deps = [];
  const content = readIfExists(path.join(dir, 'go.mod'), skipped);
  if (!content) return deps;

  // Line by line, split on spaces (a single regex over the file used to take
  // minutes on a crafted one): "require x v1.2.3" and the lines of a
  // "require (...)" block. replace, exclude and retract blocks aren't
  // dependencies.
  const add = (words) => {
    const [name, version] = words;
    const v = /^v\d[\w.+-]*/.exec(version || '');
    if (v && /^[\w./-]+$/.test(name) && /\.[a-z]{2}/.test(name)) {
      deps.push({ name, version: v[0], ecosystem: 'Go', manifestFile: 'go.mod' });
    }
  };
  let block = '';
  for (const raw of content.split('\n')) {
    const comment = raw.indexOf('//');
    const line = (comment < 0 ? raw : raw.slice(0, comment)).trim();
    if (!line) continue;
    if (block) {
      if (line === ')') block = '';
      else if (block === 'require') add(line.split(/\s+/));
      continue;
    }
    const opens = /^(\w+)\s*\($/.exec(line);
    if (opens) block = opens[1];
    else {
      const words = line.split(/\s+/);
      if (words[0] === 'require') add(words.slice(1));
    }
  }
  return deps;
}

/**
 * @param {string} dir  a project root directory to scan for manifests
 * @returns {Array<{name, version, ecosystem, manifestFile}>}
 */
function findDependencies(dir) {
  const skipped = [];
  const deps = [...parseNpm(dir, skipped), ...parsePython(dir, skipped), ...parseRuby(dir, skipped), ...parsePhp(dir, skipped), ...parseGo(dir, skipped)];
  // manifests found but not read: a link, not a regular file, or over 64 MB
  deps.skipped = [...new Set(skipped)];
  return deps;
}

module.exports = { findDependencies, parseNpm, parsePython, parseRuby, parsePhp, parseGo };
