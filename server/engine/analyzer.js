'use strict';

const { getStaticRulesForLanguage } = require('./rules/index');
const { detectLanguage, isSupported } = require('./languages');
const { stripComments, structureOf } = require('./sanitizer');
const { buildLogicalLines, joinRange, lineOfOffset, supportsLogicalLines } = require('./logical-lines');
const { wordTester } = require('./required-words');
const { findTaintedVariables, taintView, sinkWrapping, isMergedIntoString, variableMentionPattern, codeOnly, inlineSourceUse, TAINT_SOURCES } = require('./taint');
const { TAINT_SINK_GROUPS } = require('./rules/taint-sinks');
const { MODEL_LANGUAGES, MODEL_SOURCES, MODEL_STRONG, MODEL_FILE_HINT, MODEL_PARAM_SOURCES, MODEL_SINK_GROUPS } = require('./rules/model-sinks');
const { formatCwe } = require('./cwe-names');

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1 };
const CONFIDENCE_ORDER = { high: 3, medium: 2, low: 1 };

// only the first 4000 chars of longer lines (minified bundles, embedded data)
// get checked. Keeps rules linear in practice so one 2 MB line can't stall a scan.
const MAX_LINE_LENGTH = 4000;

// A lone CR (old Mac files) ends a line for editors, Python and JavaScript, so
// it does here too. Same length, so every offset stays right. Without this a
// whole file was one line, cut at 4000 characters, and the rest went unread.
function normalizeLineBreaks(text) {
  return text.indexOf('\r') < 0 ? text : text.replace(/\r(?!\n)/g, '\n');
}
// how many extra lines the taint pass follows a call whose args continue below
const MAX_CALL_CONTINUATION = 6;

/**
 * Analyzes one file or snippet:
 *   1. comment stripping (sanitizer.js) so dangerous-looking words in
 *      comments don't fire. Strings are left alone.
 *   2. static rules (rules/*.js, rules/packs/*.js): each rule's regex runs on
 *      every line, or on a sliding window of lines for `spansLines` rules
 *   3. taint (taint.js + rules/taint-sinks.js): a request value that goes
 *      through variables before hitting a sink, which stage 2 can't see
 *      line by line
 *   4. the same sinks with a language model's output as the source
 *
 * @param {string} code
 * @param {object} opts { filename, language } (language forced or 'auto')
 * @returns {{language:string, filename:string, linesAnalyzed:number, findings:Array, summary:object}}
 */
function analyzeFile(code, opts = {}) {
  const { filename = 'snippet', language: forced, extraSourceMethods } = opts;
  const source = typeof code === 'string' ? normalizeLineBreaks(code) : '';
  const language =
    forced && forced !== 'auto' && isSupported(forced) ? forced : detectLanguage(source, filename);

  const rules = getStaticRulesForLanguage(language);

  // Two views of the same file, line for line:
  // - lines: the original, what the report shows
  // - maskedLines: comments blanked and long lines capped, what the rules test,
  //   so a keyword that's only in a comment never fires
  // Same length (the sanitizer never adds or removes lines), so an index
  // works in both.
  const lines = source.split(/\r?\n/);
  // string literal ranges, for the structure view in logical-lines.js
  const stringRanges = [];
  const stripped = stripComments(source, language, { ranges: stringRanges });
  // Python docstrings are docs, blank them like comments (see blankDocstrings)
  const maskedText = language === 'python' ? blankDocstrings(stripped, stringRanges) : stripped;
  const maskedLines = maskedText
    .split(/\r?\n/)
    .map((l) => (l.length > MAX_LINE_LENGTH ? l.slice(0, MAX_LINE_LENGTH) : l));
  // views: stuff a caller can reuse after the scan (the package check does),
  // the language and the code with comments and strings blanked
  if (opts.views && typeof opts.views === 'object') {
    opts.views.language = language;
    opts.views.structure = () => structureOf(maskedText, stringRanges);
  }

  const findings = [];
  const windowCache = new Map();
  const normalizedPath = String(filename).replace(/\\/g, '/');
  // a rule can't match if none of its required words are in the file
  const hasRequiredWord = wordTester(maskedText);
  // multi-line statements, tested as one line by the single-line rules (see
  // logical-lines.js). Built lazily.
  let logical = null;
  const getLogical = () => {
    if (!logical) logical = buildLogical(maskedText, stringRanges, language, maskedLines);
    return logical;
  };
  let logicalView = null;
  const getLogicalView = () => {
    if (!logicalView) logicalView = buildLogicalView(maskedLines, getLogical());
    return logicalView;
  };

  // ---- Stage 2: static rule matching --------------------------------
  for (const rule of rules) {
    // some settings are expected in some files (dev-only config)
    if (rule.excludePaths && rule.excludePaths.test(normalizedPath)) continue;
    if (rule.skipIfFileMatches && rule.skipIfFileMatches.test(maskedText)) continue;
    if (rule.requireFileMatches && !rule.requireFileMatches.test(maskedText)) continue;
    // prefilter keyword not in the file, nothing to test
    if (rule.prefilter && !rule.prefilter.test(maskedText)) continue;
    if (rule.requiredWords && !hasRequiredWord(rule.requiredWords)) continue;
    const prefilter = rule.prefilter;
    const before = findings.length;
    const pattern = rule.pattern; // validated at load: never global/sticky, so stateless

    if (rule.spansLines) {
      // Multi-line patterns (a value built on one line and used a few lines
      // later, say) run on a sliding window of lines joined with \n. The report
      // still points at the line where the match starts. Windows are built once
      // per size and shared by all rules.
      const windowSize = rule.windowSize || 8;
      // the window only counts lines of code: blank and comment-only lines are
      // skipped and a multi-line statement counts as one (see logical-lines.js)
      const view = getLogicalView();
      const viewLines = view.texts;
      // each line owns the matches that start on it, so a pattern checking for
      // something missing after the match (a server literal with no
      // ReadHeaderTimeout) always sees the full window below
      if (!/\(\?<[=!]/.test(pattern.source)) {
        const windows = getWindows(windowCache, viewLines, windowSize);
        for (let start = 0; start < windows.length; start++) {
          const windowText = windows[start];
          if (prefilter && !prefilter.test(windowText)) continue;
          const match = pattern.exec(windowText);
          if (!match || countNewlines(windowText, match.index) > 0) continue;
          findings.push(buildStaticFinding(rule, filename, view.physical(start, match.index), lines));
        }
      } else {
        // A lookbehind also reads the lines above the match (inside an unclosed
        // <cfquery>, no @secure() decorator on the line before), so each line
        // gets up to windowSize - 1 lines of context above and below. Lines go
        // in blocks of windowSize and each block is searched once, in a region
        // padded with windowSize - 1 lines on both sides.
        const offsets = getLineOffsets(windowCache, viewLines);
        const scanner = globalCopy(pattern);
        const total = viewLines.length;
        for (let block = 0; block < total; block += windowSize) {
          const first = Math.max(0, block - windowSize + 1);
          const last = Math.min(total, block + 2 * windowSize - 1);
          const blockEnd = Math.min(total, block + windowSize);
          const regionText = viewLines.slice(first, last).join('\n');
          if (prefilter && !prefilter.test(regionText)) continue;
          scanner.lastIndex = offsets[block] - offsets[first];
          for (;;) {
            const match = scanner.exec(regionText);
            if (!match) break;
            // line where the match starts (offsets are absolute)
            const absolute = offsets[first] + match.index;
            let line = block;
            while (line + 1 < total && offsets[line + 1] <= absolute) line++;
            if (line >= blockEnd) break;
            findings.push(buildStaticFinding(rule, filename, view.physical(line, absolute - offsets[line]), lines));
            // next search starts on the next line, so a multi-line match can't
            // hide one starting there
            if (line + 1 >= blockEnd) break;
            scanner.lastIndex = offsets[line + 1] - offsets[first];
          }
        }
      }
    } else {
      const { units, unitOf } = getLogical();
      const scanner = unitOf ? globalCopy(pattern) : null;
      // a pattern that reads its line from the start (^(?!...escape)...)
      // matches from the start of the statement, so report the line where the
      // match ends, that's where the dangerous part is
      const atEnd = unitOf ? LINE_GUARD.test(pattern.source) : false;
      for (let idx = 0; idx < maskedLines.length; idx++) {
        const u = unitOf ? unitOf[idx] : -1;
        if (u < 0) {
          if (prefilter && !prefilter.test(maskedLines[idx])) continue;
          if (pattern.test(maskedLines[idx])) {
            findings.push(buildStaticFinding(rule, filename, idx, lines));
            if (rule.oncePerFile) break;
          }
          continue;
        }
        // a multi-line statement is tested once as one line, each match
        // reported on the line where it starts
        const unit = units[u];
        if (idx !== unit.first || (prefilter && !prefilter.test(unit.text))) continue;
        scanner.lastIndex = 0;
        for (;;) {
          const match = scanner.exec(unit.text);
          if (!match) break;
          const line = lineOfOffset(unit, atEnd ? match.index + Math.max(0, match[0].length - 1) : match.index);
          const f = buildStaticFinding(rule, filename, line, lines);
          f._text = unit.text;
          findings.push(f);
          const next = line - unit.first + 1;
          if (rule.oncePerFile || next >= unit.starts.length) break;
          scanner.lastIndex = unit.starts[next];
        }
        if (rule.oncePerFile && findings.length > before) break;
      }
    }
    if (rule.oncePerFile && findings.length > before + 1) findings.length = before + 1;
  }

  // ---- Stage 3: taint-tracked matching ------------------------------
  // Injection findings from + concatenation get re-checked against the data
  // flow: if every concatenated value is a literal at that line (a constant, or
  // a variable that can only hold one there), nothing from outside reaches the
  // string and the finding is dropped.
  const constantCandidates = findings.filter((f) => CONSTANT_AWARE_CATEGORIES.has(f.category) && hasConcatenation(f._text || maskedLines[f.line - 1]));
  // some languages are read through a line-for-line rewrite (LANGUAGE VIEWS in
  // taint.js), the taint pass and its sinks use that
  const view = taintView(maskedLines, language, lines);
  const taintLines = view.lines;
  const taintText = taintLines === maskedLines ? maskedText : taintLines.join('\n');
  const tainted = findTaintedVariables(taintText, language, {
    extraSourceMethods: extraSourceMethods && extraSourceMethods[sourceFamily(language)],
    alwaysRun: constantCandidates.length > 0
  });
  for (const f of constantCandidates) {
    if (onlyConstantsConcatenated(f._text || maskedLines[f.line - 1], f.line - 1, tainted)) findings.splice(findings.indexOf(f), 1);
  }
  for (const f of findings) delete f._text;
  let sinkLinesCache = null;
  const getSinkLines = () => sinkLinesCache || (sinkLinesCache = buildSinkLines(taintLines, language, getLogical()));
  if (tainted.names.size > 0 || tainted.sourcePattern) {
    const alreadyFlagged = new Set(findings.map((f) => `${f.line}:${f.category}`));
    const taintFindings = [];
    const sinkLines = getSinkLines();
    for (const group of TAINT_SINK_GROUPS) {
      taintFindings.push(...runTaintPass(group, language, taintLines, lines, tainted, alreadyFlagged, filename, sinkLines, taintText, view.views));
    }
    // a function in this file that passes a param to a sink (def run(cmd):
    // os.system(cmd)) makes every call to it a sink too, so run("ping " +
    // request.args["host"]) is reported at the call
    {
      for (const helper of helperSinks(tainted, language, taintLines, lines, filename, sinkLines, taintText, view.views)) {
        for (const f of runTaintPass(helper.group, language, taintLines, lines, tainted, alreadyFlagged, filename, sinkLines, taintText, view.views, { skip: helper.skip })) {
          f.description += ` The value is passed to ${helper.name}(), which uses it in the sink on line ${helper.sinkLine}.`;
          taintFindings.push(f);
        }
      }
    }
    // A string built from request data on one line and run on a later one is
    // one bug, not two. If a static rule flagged the building line ("SQL string
    // built from data") and the taint pass reports the sink, keep the sink
    // finding (it names both lines) and fold the static one into it.
    for (const tf of taintFindings) {
      if (!tf.builtOnLine) continue;
      for (let i = findings.length - 1; i >= 0; i--) {
        const f = findings[i];
        if (f.line === tf.builtOnLine && f.category === tf.category) {
          tf.alsoMatched = [...(tf.alsoMatched || []), f.ruleId];
          findings.splice(i, 1);
        }
      }
    }
    findings.push(...taintFindings);
  }

  // ---- Stage 4: what a language model writes ------------------------
  // A model's answer, and the args it picks for a tool, are untrusted since
  // text the model read can steer them (prompt injection). Same sinks, with the
  // model as the source (llm-* rules, see rules/model-sinks.js). A static rule
  // on the same line isn't skipped, both get merged below and the more
  // specific one wins.
  if (MODEL_LANGUAGES.includes(language) && (MODEL_FILE_HINT[language].test(taintText) || MODEL_STRONG[language].test(taintText))) {
    const fromModel = findTaintedVariables(taintText, language, { sources: MODEL_SOURCES[language], paramSources: MODEL_PARAM_SOURCES[language] });
    if (fromModel.names.size > 0 || fromModel.sourcePattern) {
      const flagged = new Set();
      const modelFindings = [];
      const sinkLines = getSinkLines();
      for (const group of MODEL_SINK_GROUPS) {
        modelFindings.push(...runTaintPass(group, language, taintLines, lines, fromModel, flagged, filename, sinkLines, taintText, view.views));
      }
      for (const helper of helperSinks(fromModel, language, taintLines, lines, filename, sinkLines, taintText, view.views, MODEL_SINK_GROUPS)) {
        for (const f of runTaintPass(helper.group, language, taintLines, lines, fromModel, flagged, filename, sinkLines, taintText, view.views, { skip: helper.skip })) {
          f.description += ` The value is passed to ${helper.name}(), which uses it in the sink on line ${helper.sinkLine}.`;
          modelFindings.push(f);
        }
      }
      // same as for the request: fold the line that built the text into
      // the sink finding
      for (const mf of modelFindings) {
        if (!mf.builtOnLine) continue;
        for (let i = findings.length - 1; i >= 0; i--) {
          const f = findings[i];
          if (f.line === mf.builtOnLine && f.category === mf.category && !f.ruleId.startsWith('taint-')) {
            mf.alsoMatched = [...(mf.alsoMatched || []), f.ruleId];
            findings.splice(i, 1);
          }
        }
      }
      findings.push(...modelFindings);
    }
  }

  const merged = mergeSameLineFindings(findings);
  merged.sort(
    (a, b) =>
      SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
      CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence] ||
      a.line - b.line
  );

  return {
    language,
    filename,
    linesAnalyzed: lines.length,
    findings: merged,
    summary: buildSummary(merged)
  };
}

// A pattern that starts by reading its whole line: ^(?!...), ^(?=...), ^[^\n]*, ^.*
const LINE_GUARD = /^\^(?:\(\?[=!]|\[\^\\n\]|\.[*{]|\[\\s\\S\])/;

// chars kept when blanking a docstring: line breaks, and the bidi controls a
// rule reports wherever they are (Trojan Source)
const BLANKED_TEXT = /[^\r\n\u202A-\u202E\u2066-\u2069]/g;

// Python docstrings. A triple-quoted string that's a statement on its own (top
// of a module, class or function, or any bare string) is documentation, so
// blank it like a comment and usage examples in it (os.system(cmd), eval(expr),
// a sample key) don't raise findings. A string that's part of an expression
// stays: after =, return, ( or a trailing backslash on the line before, or
// followed by .format(...) or %.
// ranges are the [start, end) offsets of string contents (from stripComments).
function blankDocstrings(masked, ranges) {
  let depthAt = null;
  let out = '';
  let prev = 0;
  for (let k = 0; k < ranges.length; k += 2) {
    const start = ranges[k];
    const end = ranges[k + 1];
    const quote = masked.slice(start - 3, start);
    if ((quote !== '"""' && quote !== "'''") || masked.slice(end, end + 3) !== quote) continue;
    const lineStart = masked.lastIndexOf('\n', start - 4) + 1;
    if (!/^[ \t]*[rRuUbBfF]{0,2}$/.test(masked.slice(lineStart, start - 3))) continue;
    const lineEnd = masked.indexOf('\n', end + 3);
    if (!/^[ \t]*;?[ \t]*$/.test(masked.slice(end + 3, lineEnd < 0 ? masked.length : lineEnd))) continue;
    // not inside brackets or after a line ending with a backslash
    if (!depthAt) depthAt = bracketDepthAtLineStarts(structureOf(masked, ranges));
    if (depthAt.get(lineStart) !== 0) continue;
    if (lineStart > 0 && /\\[ \t\r]*$/.test(masked.slice(masked.lastIndexOf('\n', lineStart - 2) + 1, lineStart - 1))) continue;
    out += masked.slice(prev, start) + masked.slice(start, end).replace(BLANKED_TEXT, ' ');
    prev = end;
  }
  return prev === 0 ? masked : out + masked.slice(prev);
}

// ( [ { depth at the start of each line (offset -> depth), on text with strings
// and comments blanked
function bracketDepthAtLineStarts(structure) {
  const depths = new Map([[0, 0]]);
  let depth = 0;
  for (let i = 0; i < structure.length; i++) {
    const c = structure.charCodeAt(i);
    if (c === 40 || c === 91 || c === 123) depth += 1;
    else if (c === 41 || c === 93 || c === 125) depth = Math.max(0, depth - 1);
    else if (c === 10) depths.set(i + 1, depth);
  }
  return depths;
}

// multi-line statements of the file, and for each line the index of its
// statement (-1 for a line tested on its own)
function buildLogical(maskedText, stringRanges, language, maskedLines) {
  if (!supportsLogicalLines(language)) return { units: [], unitOf: null };
  const structLines = structureOf(maskedText, stringRanges)
    .split(/\r?\n/)
    .map((l) => (l.length > MAX_LINE_LENGTH ? l.slice(0, MAX_LINE_LENGTH) : l));
  const units = buildLogicalLines(structLines, maskedLines, language);
  if (!units.length) return { units, unitOf: null };
  const unitOf = new Int32Array(maskedLines.length).fill(-1);
  units.forEach((u, k) => {
    for (let j = u.first; j <= u.last; j++) unitOf[j] = k;
  });
  return { units, unitOf };
}

// What the multi-line rules read: one entry per line of code (blank and
// comment-only lines skipped), a multi-line statement being one entry.
// physical(entry, offset) maps an offset in an entry back to the file line.
function buildLogicalView(maskedLines, logical) {
  const { units, unitOf } = logical;
  const texts = [];
  const lineOf = [];
  const unitIdx = [];
  for (let i = 0; i < maskedLines.length; i++) {
    const u = unitOf ? unitOf[i] : -1;
    if (u >= 0) {
      if (units[u].first !== i) continue;
      texts.push(units[u].text);
      lineOf.push(i);
      unitIdx.push(u);
    } else if (maskedLines[i].trim()) {
      texts.push(maskedLines[i]);
      lineOf.push(i);
      unitIdx.push(-1);
    }
  }
  return {
    texts,
    physical: (entry, offset) => (unitIdx[entry] >= 0 ? lineOfOffset(units[unitIdx[entry]], offset) : lineOf[entry])
  };
}

// categories where a string built only from literals can't be injected
const CONSTANT_AWARE_CATEGORIES = new Set(['SQL Injection', 'LDAP Injection', 'XPath Injection', 'Command Injection', 'Code Injection', 'Path Traversal', 'NoSQL Injection', 'Server-Side Template Injection', 'Expression Language Injection']);
const PLUS_OPERATOR = /(?<![+])\+(?![+=])/;

function hasConcatenation(line) {
  return !!line && PLUS_OPERATOR.test(line);
}

// true when every operand of the + concatenations on the line is a string
// literal, an UPPER_CASE constant, or a variable the data flow proves holds
// a literal there
function onlyConstantsConcatenated(line, idx, tainted) {
  const code = blankStringContents(line);
  let names = 0;
  for (let i = 0; i < code.length; i++) {
    if (code[i] !== '+' || code[i - 1] === '+' || code[i + 1] === '+' || code[i + 1] === '=') continue;
    for (const side of [operandBefore(code, i), operandAfter(code, i)]) {
      if (side === null) return false;
      if (side === '') continue; // a string literal
      if (/^(?:[A-Za-z_$][\w$]*\.)*[A-Z][A-Z0-9_]{2,}$/.test(side)) continue; // CONSTANT, Utils.BASE_DIR
      if (/^\d+$/.test(side)) continue;
      if (!/^[A-Za-z_$][\w$]*$/.test(side)) return false;
      // a literal, or computed here from literals and local objects only
      if (!tainted.isConstantAt(side.replace(/^\$/, ''), idx) && !tainted.isLocallyComputed(side, idx)) return false;
      names += 1;
    }
  }
  return names > 0;
}

// string contents -> spaces, quotes kept
function blankStringContents(line) {
  let out = '';
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') {
        out += '  ';
        i += 1;
        continue;
      }
      if (ch === quote) {
        quote = null;
        out += ch;
      } else out += ' ';
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    out += ch;
  }
  return out;
}

// operand right before i: '' for a string literal, the name/constant text, or
// null for anything else
function operandBefore(code, i) {
  let j = i - 1;
  while (j >= 0 && code[j] === ' ') j -= 1;
  if (j < 0) return null;
  if (code[j] === '"' || code[j] === "'" || code[j] === '`') return '';
  let k = j;
  while (k >= 0 && /[\w$.]/.test(code[k])) k -= 1;
  const token = code.slice(k + 1, j + 1);
  return token && !/[)\]]/.test(code[k] || '') ? token : null;
}

function operandAfter(code, i) {
  let j = i + 1;
  while (j < code.length && code[j] === ' ') j += 1;
  if (j >= code.length) return null;
  if (code[j] === '"' || code[j] === "'" || code[j] === '`') return '';
  let k = j;
  while (k < code.length && /[\w$.]/.test(code[k])) k += 1;
  const token = code.slice(j, k);
  let n = k;
  while (n < code.length && code[n] === ' ') n += 1;
  if (!token || code[n] === '(' || code[n] === '[') return null;
  return token;
}

// One finding per line and category. Several rules can catch the same problem
// on the same line (a language-specific one and a generic one, say) and showing
// it twice is just noise. Keep the highest severity, then highest confidence,
// then the most specific rule (fewest languages, longest pattern). The other
// rule ids go in alsoMatched.
function mergeSameLineFindings(findings) {
  const groups = new Map();
  for (const f of findings) {
    const key = `${f.line}\u0000${f.category}`;
    const list = groups.get(key);
    if (list) list.push(f);
    else groups.set(key, [f]);
  }
  const out = [];
  for (const list of groups.values()) {
    if (list.length > 1) {
      list.sort(
        (a, b) =>
          SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] ||
          CONFIDENCE_ORDER[b.confidence] - CONFIDENCE_ORDER[a.confidence] ||
          a._specificity[0] - b._specificity[0] ||
          b._specificity[1] - a._specificity[1]
      );
      list[0].alsoMatched = list.slice(1).map((f) => f.ruleId);
    }
    const kept = list[0];
    delete kept._specificity;
    out.push(kept);
  }
  return out;
}

function getWindows(cache, maskedLines, size) {
  let windows = cache.get(size);
  if (!windows) {
    windows = new Array(maskedLines.length);
    for (let start = 0; start < maskedLines.length; start++) {
      windows[start] = maskedLines.slice(start, Math.min(start + size, maskedLines.length)).join('\n');
    }
    cache.set(size, windows);
  }
  return windows;
}

// Offset of each line in the masked text joined with '\n' (cached per file).
function getLineOffsets(cache, maskedLines) {
  let offsets = cache.get('offsets');
  if (!offsets) {
    offsets = new Array(maskedLines.length + 1);
    offsets[0] = 0;
    for (let i = 0; i < maskedLines.length; i++) offsets[i + 1] = offsets[i] + maskedLines[i].length + 1;
    cache.set('offsets', offsets);
  }
  return offsets;
}

// global + multiline copy of a rule pattern: exec() starts at lastIndex (the
// line being tested), and ^ / $ still mean start / end of line now that the
// window has lines above it too
const GLOBAL_COPIES = new WeakMap();
function globalCopy(pattern) {
  let copy = GLOBAL_COPIES.get(pattern);
  if (!copy) {
    let flags = pattern.flags;
    if (!flags.includes('g')) flags += 'g';
    if (!flags.includes('m')) flags += 'm';
    copy = new RegExp(pattern.source, flags);
    GLOBAL_COPIES.set(pattern, copy);
  }
  return copy;
}

function countNewlines(text, end) {
  let n = 0;
  for (let i = 0; i < end; i++) if (text.charCodeAt(i) === 10) n++;
  return n;
}

// finding object for a static rule match
function buildStaticFinding(rule, filename, lineIdx, lines) {
  return {
    ruleId: rule.id,
    title: rule.title,
    category: rule.category,
    owasp: rule.owasp,
    cwe: rule.cwe,
    cweName: formatCwe(rule.cwe),
    severity: rule.severity,
    confidence: rule.confidence || 'high',
    _specificity: [rule.languages.length, rule.pattern.source.length],
    file: filename,
    line: lineIdx + 1,
    snippet: (lines[lineIdx] || '').trim().slice(0, 300), // the real line, not the masked one
    description: rule.description,
    remediation: rule.remediation
  };
}

/**
 * Scans several files and merges the results into one report.
 *
 * First, files that read request data are scanned once for helper methods that
 * return a request value, like String getTheParameter(String p) { return
 * request.getParameter(p); }. Calls to those helpers then count as request
 * sources in every file of the same language family, so data read through a
 * helper class in another file is still traced.
 * @param {Array<{name:string, content:string, language?:string}>} files
 */
function analyzeProject(files, options = {}) {
  const extraSourceMethods = collectSourceMethods(files);
  // options.views: array that gets each file's views, see analyzeFile
  const views = Array.isArray(options.views) ? options.views : null;
  const results = files.map((f, i) => analyzeFile(f.content, { filename: f.name, language: f.language, extraSourceMethods, views: views ? (views[i] = {}) : undefined }));
  const allFindings = results.flatMap((r) => r.findings);
  return {
    files: results,
    totalFiles: files.length,
    totalLines: results.reduce((sum, r) => sum + r.linesAnalyzed, 0),
    findings: allFindings,
    summary: buildSummary(allFindings)
  };
}

// Languages that call each other's methods.
const SOURCE_FAMILIES = { java: 'jvm', kotlin: 'jvm', scala: 'jvm', groovy: 'jvm', javascript: 'js', typescript: 'js', csharp: 'dotnet', vbnet: 'dotnet' };
function sourceFamily(language) {
  return SOURCE_FAMILIES[language] || language;
}

// helper methods returning a request value, per language family: { jvm:
// ['getTheParameter', ...], php: [...] }
function collectSourceMethods(files) {
  const byFamily = {};
  for (const f of files) {
    const content = typeof f.content === 'string' ? normalizeLineBreaks(f.content) : '';
    if (!content || content.length > 2000000) continue;
    const language = f.language && f.language !== 'auto' && isSupported(f.language) ? f.language : detectLanguage(content, f.name || '');
    const source = TAINT_SOURCES[language];
    if (!source || !source.test(content) || !/\breturn\b|\bdef\b|=>/.test(content)) continue;
    const masked = stripComments(content, language);
    const view = taintView(masked.split(/\r?\n/), language, content.split(/\r?\n/));
    const { sourceMethods } = findTaintedVariables(view.lines.join('\n'), language);
    if (!sourceMethods.length) continue;
    const family = sourceFamily(language);
    byFamily[family] = [...new Set([...(byFamily[family] || []), ...sourceMethods])];
  }
  return byFamily;
}

// Taint pass for one sink group. For each line matching one of the group's sink
// patterns, the statement around the sink (from the last ; { } before it to the
// end of the call, following the call onto the next lines while its parens are
// open) is checked for:
//   1. a "hot" variable (a string already built from request data earlier):
//      reported right away
//   2. a "raw" variable (the request value itself): reported if it's a direct
//      sink where the value alone is dangerous (URL, path, redirect target,
//      shell string), or if it's concatenated / interpolated / formatted
//      into the call
// Statements matching the group's sanitizer (escaping, basename...) are
// skipped, and a static rule that already reported the same line and category
// wins, no duplicates.
function runTaintPass(group, language, maskedLines, originalLines, tainted, alreadyFlagged, filename, sinkLines, maskedText, views, options = {}) {
  const { skip } = options;
  const candidates = sinkCandidates(group, language, maskedText);
  // Sinks read on another view of the file (CFML: the text a <cfoutput>
  // block writes to the page).
  const viewSink = group.viewSinks && group.viewSinks[language];
  // unless: the file declares non-HTML output, like JSON
  const viewLines = viewSink && views && !(viewSink.unless && viewSink.unless.test(maskedText)) && views[viewSink.view];
  if (!candidates.length && !viewLines) return [];
  const context = group.context instanceof RegExp ? group.context : group.context && group.context[language];
  const argSpec = group.argIndex && group.argIndex[language];
  const results = [];
  const skipStrings = STRING_SINK_LANGUAGES.has(language) && !TEMPLATE_FILE.test(filename);

  for (let idx = 0; idx < maskedLines.length; idx++) {
    const sl = sinkLines[idx];
    if (skip && skip.has(idx)) continue;
    const key = `${idx + 1}:${group.category}`;
    if (alreadyFlagged.has(key)) continue;
    // multi-line statement already reported on one of its lines
    if (sl && sl.last > idx && flaggedInRange(alreadyFlagged, idx + 2, sl.last + 1, group.category)) continue;

    let hit = null;
    // the sink's own line: in a multi-line statement, the line of the sink
    // call, not the statement start
    let sinkLine = idx;
    // null = continuation of a method chain started on an earlier line
    let slCode = null;
    for (const [sink, direct, ownContext] of sl ? candidates : []) {
      let match = sink.exec(sl.text);
      // a sink inside a string literal ("use new File(...) here" in a message
      // or code sample, "/v1/#{x}" in a URL) is text, keep looking. NoSQL sinks
      // are string contents on purpose (a "$where" key).
      const outside = skipStrings && group.key !== 'nosql-injection';
      if (match && outside) {
        if (slCode === null) slCode = codeOnly(sl.text, language);
        if (slCode !== sl.text) match = matchOutsideStrings(sink, sl.text, slCode, match);
      }
      // every sink call in the statement counts, not just the first:
      // Files.readAllBytes(Paths.get("/data", request.getParameter("f")))
      for (let n = 0; match && n < MAX_SINKS_PER_LINE; n++) {
        // a value only untrusted inside one function (a tool param) is read on
        // the sink's line, which can be below the statement start
        const stateIdx = tainted.scopedSeeds && sl.starts ? lineOfOffset({ first: idx, starts: sl.starts }, match.index) : idx;
        hit = checkSink(sl.text, match, direct, idx, sl.last, maskedLines, tainted, language, group, argSpec, ownContext || context, stateIdx);
        if (hit) break;
        const scanner = globalCopy(sink);
        scanner.lastIndex = match.index + 1;
        match = scanner.exec(sl.text);
        if (match && outside && slCode !== sl.text) match = matchOutsideStrings(sink, sl.text, slCode, match);
      }
      if (hit) {
        if (sl.starts) sinkLine = lineOfOffset({ first: idx, starts: sl.starts }, match.index);
        break;
      }
    }
    if (!hit && viewLines && viewLines[idx]) {
      const match = viewSink.directSinks.exec(viewLines[idx]);
      if (match) hit = checkSink(viewLines[idx], match, true, idx, idx, viewLines, tainted, language, group, undefined, context);
    }
    if (!hit) continue;
    if (sinkLine !== idx && alreadyFlagged.has(`${sinkLine + 1}:${group.category}`)) continue;

    alreadyFlagged.add(key);
    alreadyFlagged.add(`${sinkLine + 1}:${group.category}`);
    results.push({
      ruleId: `${group.ruleIdPrefix || 'taint'}-${group.key}-${language}`,
      title: group.title,
      category: group.category,
      owasp: group.owasp,
      cwe: group.cwe,
      cweName: formatCwe(group.cwe),
      severity: group.severity,
      confidence: hit.confidence,
      // a model output finding names the source, so it wins a tie on its line
      _specificity: group.ruleIdPrefix === 'llm' ? [0, 0] : [1, 0],
      file: filename,
      line: sinkLine + 1,
      snippet: (originalLines[sinkLine] || '').trim().slice(0, 300),
      description: `${group.description} Traced variable: \`${hit.variable}\`${hit.builtOnLine ? `, built on line ${hit.builtOnLine}` : ''}.`,
      builtOnLine: hit.builtOnLine,
      remediation: group.remediation
    });
  }
  return results;
}

const MAX_SINKS_PER_LINE = 8;

// Sinks inside local functions (see helperSinks).
const MAX_HELPER_FUNCTIONS = 60;
const RECEIVER_PARAMS = /^(?:self|cls|this)$/;

// Local functions that pass a param to a sink. Found by re-running the taint
// pass on each function alone with that param as the only untrusted value:
// first as the raw value (then any call passing a request value is dangerous),
// then as text already built from one (then only calls passing a built string
// are, like cursor.execute(sql)).
// Returns one sink group per (function, param, vulnerability), whose sink is a
// call to that function with the value at that arg.
function helperSinks(tainted, language, taintLines, lines, filename, sinkLines, taintText, views, sinkGroups = TAINT_SINK_GROUPS) {
  const fns = tainted.localFunctions();
  const out = [];
  if (!fns.size) return out;
  // call count per name (no receiver, or this/self). A function nobody calls
  // doesn't need a probe.
  const calls = new Map();
  for (const m of taintText.matchAll(HELPER_CALL)) calls.set(m[1], (calls.get(m[1]) || 0) + 1);
  const candidatesOf = new Map();
  const known = new Set();
  let probed = 0;
  // Round 1: functions with a sink in their body. Round 2: functions that
  // call one of those with a parameter (a helper of a helper).
  let groupsToFind = sinkGroups;
  for (let round = 0; round < 2 && groupsToFind.length; round++) {
    const found = [];
    for (const [name, defs] of fns) {
      // one definition only, with several we can't tell which one a call means
      if (defs.length !== 1 || NOT_A_HELPER.test(name) || (calls.get(name) || 0) < 2) continue;
      const def = defs[0];
      if (def.end <= def.line || !def.params.length || def.params.every((p) => RECEIVER_PARAMS.test(p))) continue;
      // The groups with a sink in the function's body.
      const groups = groupsToFind.filter((g) => {
        if (g.helper === name) return false; // (recursion)
        let cands = candidatesOf.get(g);
        if (!cands) candidatesOf.set(g, (cands = sinkCandidates(g, language, taintText)));
        for (let l = def.line + 1; l <= def.end; l++) {
          const sl = sinkLines[l];
          if (sl && cands.some(([re]) => re.test(sl.text))) return true;
        }
        return false;
      });
      if (!groups.length) continue;
      if (++probed > MAX_HELPER_FUNCTIONS) break;
      // just the function (its lines, numbered from its header)
      const at = def.line;
      const probeLines = taintLines.slice(at, def.end + 1);
      const probeText = probeLines.join('\n');
      const probeOriginal = lines.slice(at, def.end + 1);
      const probeSinkLines = sinkLines.slice(at, def.end + 1).map((sl, k) => (k === 0 || !sl ? null : { ...sl, last: Math.min(sl.last, def.end) - at }));
      const probeViews = views ? Object.fromEntries(Object.entries(views).map(([k, v]) => [k, v.slice(at, def.end + 1)])) : views;
      // Python methods: self isn't in the call's args
      const shift = language === 'python' && RECEIVER_PARAMS.test(def.params[0]) ? 1 : 0;
      def.params.forEach((param, i) => {
        if (RECEIVER_PARAMS.test(param)) return;
        let pending = groups;
        for (const hot of [false, true]) {
          if (!pending.length) break;
          const probe = findTaintedVariables(probeText, language, { probe: { seeds: [{ name: param, line: 0, hot }] } });
          const left = [];
          for (const g of pending) {
            const id = `${name}|${i}|${g.ruleIdPrefix || ''}${g.key}`;
            if (known.has(id)) continue;
            const hits = runTaintPass(g, language, probeLines, probeOriginal, probe, new Set(), filename, probeSinkLines, taintText, probeViews);
            if (!hits.length) {
              left.push(g);
              continue;
            }
            known.add(id);
            const helper = { name, sinkLine: g.helper ? g.sinkLine : hits[0].line + at, skip: new Set([def.line]), group: helperGroup(g, language, name, i - shift, !hot) };
            helper.group.sinkLine = helper.sinkLine;
            out.push(helper);
            found.push(helper.group);
          }
          pending = left;
        }
      });
    }
    groupsToFind = found;
  }
  return out;
}

const HELPER_CALL = /(?:(?<![\w$.@])|(?:\bthis|\bself|\$this)\s*(?:\.|->)\s*)([A-Za-z_]\w*[?!]?)\s*\(/g;

// not real helpers: constructors, and callbacks the framework calls itself
const NOT_A_HELPER = /^(?:constructor|__init__|__new__|initialize|main)$/;

// copy of group whose only sink is a call to name with the value as arg index
function helperGroup(group, language, name, index, direct) {
  const call = new RegExp(`(?:(?<![\\w$.@])|(?:\\bthis|\\bself|\\$this|\\bsuper)\\s*(?:\\.|->)\\s*)${name.replace(/[?!$]/g, '\\$&')}\\s*\\(`);
  return {
    key: group.key,
    ruleIdPrefix: group.ruleIdPrefix,
    category: group.category,
    owasp: group.owasp,
    cwe: group.cwe,
    severity: group.severity,
    confidence: group.confidence,
    directConfidence: group.directConfidence,
    title: group.title,
    description: group.description,
    remediation: group.remediation,
    sanitizers: group.sanitizers,
    safeBuild: group.safeBuild,
    [direct ? 'directSinks' : 'sinks']: { [language]: call },
    argIndex: { [language]: index },
    strictArgs: true,
    helper: name
  };
}

// Sink patterns of group for this file, as [pattern, direct, context]: the
// group's own, methods on local receivers (PrintWriter out =
// response.getWriter()), framework-specific ones when the file uses that
// framework (file), and sinks that only count with their own context
// (file_get_contents() of something that looks like a URL).
function sinkCandidates(group, language, maskedText) {
  const receivers = receiverSinks(group, language, maskedText);
  const out = [];
  for (const re of [group.directSinks && group.directSinks[language], receivers.direct]) if (re) out.push([re, true]);
  for (const re of [group.sinks && group.sinks[language], receivers.merge]) if (re) out.push([re, false]);
  for (const fsk of [].concat((group.fileSinks && group.fileSinks[language]) || [])) {
    if (fsk.file && !fsk.file.test(maskedText)) continue;
    if (fsk.directSinks) out.push([fsk.directSinks, true, fsk.context]);
    if (fsk.sinks) out.push([fsk.sinks, false, fsk.context]);
  }
  return out;
}

// languages whose files are code (not markup with code in attribute quotes), so
// sink names inside string literals get checked
const STRING_SINK_LANGUAGES = new Set(['java', 'kotlin', 'scala', 'groovy', 'csharp', 'go', 'rust', 'python', 'javascript', 'typescript', 'c_cpp', 'objc', 'swift', 'dart', 'apex', 'perl', 'lua', 'elixir', 'erlang', 'fsharp', 'ocaml', 'r', 'clojure', 'powershell', 'shell', 'vbnet', 'ruby']);
const TEMPLATE_FILE = /\.(?:erb|jsp|jspx|cshtml|razor|vbhtml|vue|svelte|php|phtml|asp|aspx|ascx|cfm|cfc|ejs|hbs|html?|gsp|ftl|twig|jinja2?|j2)$/i;

// first match of re in text that doesn't start inside a string literal (code =
// text with string contents blanked)
function matchOutsideStrings(re, text, code, first) {
  let match = first;
  if (!match || code[match.index] === text[match.index]) return match;
  const scanner = globalCopy(re);
  while (match && code[match.index] !== text[match.index]) {
    scanner.lastIndex = match.index + 1;
    match = scanner.exec(text);
  }
  return match;
}

function flaggedInRange(flagged, fromLine, toLine, category) {
  for (let l = fromLine; l <= toLine; l++) if (flagged.has(`${l}:${category}`)) return true;
  return false;
}

// languages where formatters put each call of a chain on its own line:
//   response.getWriter()
//       .println(bar);
const FLUENT_LANGUAGES = new Set(['java', 'kotlin', 'scala', 'groovy', 'csharp', 'javascript', 'typescript', 'dart', 'swift', 'php', 'rust', 'apex']);
const CHAIN_CONTINUATION = /^\s*(?:\.(?!\.)|\?\.|->)\s*[A-Za-z_$]/;

// Per line, the text sink patterns are tested on: the line plus the following
// lines that continue its method chain. Continuation lines get null, they were
// already tested with the line that starts the chain.
function buildSinkLines(maskedLines, language, logical) {
  const out = new Array(maskedLines.length);
  const fluent = FLUENT_LANGUAGES.has(language);
  const { units, unitOf } = logical || {};
  for (let idx = 0; idx < maskedLines.length; idx++) {
    // multi-line statements (logical-lines.js) are tested as one line
    const u = unitOf ? unitOf[idx] : -1;
    if (u >= 0 && units[u].first === idx && units[u].last < maskedLines.length) {
      const unit = units[u];
      const joined = joinRange(maskedLines, unit.first, unit.last, language);
      out[idx] = { text: joined.text, last: unit.last, starts: joined.starts };
      for (let j = idx + 1; j <= unit.last; j++) out[j] = null;
      idx = unit.last;
      continue;
    }
    let text = maskedLines[idx];
    let last = idx;
    if (fluent) {
      while (last + 1 < maskedLines.length && last - idx < 8 && CHAIN_CONTINUATION.test(maskedLines[last + 1])) {
        last += 1;
        text += maskedLines[last].trim();
      }
    }
    out[idx] = { text, last };
    for (let j = idx + 1; j <= last; j++) out[j] = null;
    idx = last;
  }
  return out;
}

// Declarations `Type name = init` and re-assignments `name = init`.
const RECEIVER_DECL = /(?:^|[\s;{(,])((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*(?:<[^;=\n]*?>)?)\s+([A-Za-z_]\w*)\s*(?:=(?!=)\s*([^;\n]*))?(?=[;\n,)]|$)/gm;
const RECEIVER_ASSIGN = /(?:^|[;{}])\s*([A-Za-z_]\w*)\s*=(?![=>])\s*([^;\n]*)/gm;
const RECEIVER_KEYWORDS = new Set(['return', 'new', 'else', 'case', 'throw', 'final', 'static', 'public', 'private', 'protected', 'if', 'for', 'while']);

// Sinks reached through a local variable: PrintWriter out =
// response.getWriter(); out.println(x), or Runtime r = Runtime.getRuntime();
// r.exec(cmd). Per language, a group lists the declared type and/or initializer
// that make a variable such a receiver, and which of its methods are sinks.
function receiverSinks(group, language, maskedText) {
  const specs = group.receivers && group.receivers[language];
  if (!specs) return { direct: null, merge: null };
  const direct = [];
  const merge = [];
  for (const spec of specs) {
    if (spec.init && !spec.init.test(maskedText) && !(spec.type && spec.typeHint && spec.typeHint.test(maskedText))) continue;
    const names = new Set();
    RECEIVER_DECL.lastIndex = 0;
    let m;
    while ((m = RECEIVER_DECL.exec(maskedText)) !== null) {
      const type = m[1];
      const name = m[2];
      if (RECEIVER_KEYWORDS.has(type) || RECEIVER_KEYWORDS.has(name)) continue;
      if ((spec.type && spec.type.test(type)) || (spec.init && m[3] && spec.init.test(m[3]))) names.add(name);
    }
    if (spec.init) {
      RECEIVER_ASSIGN.lastIndex = 0;
      while ((m = RECEIVER_ASSIGN.exec(maskedText)) !== null) if (spec.init.test(m[2])) names.add(m[1]);
    }
    if (!names.size) continue;
    const re = new RegExp(`(?<![\\w.$])(?:${[...names].join('|')})\\s*\\.\\s*(?:${spec.methods})\\s*\\(`);
    (spec.direct ? direct : merge).push(re.source);
  }
  return {
    direct: direct.length ? new RegExp(direct.join('|')) : null,
    merge: merge.length ? new RegExp(merge.join('|')) : null
  };
}

function checkSink(line, match, direct, idx, lastIdx, maskedLines, tainted, language, group, argSpec, context, stateIdx = idx) {
  const start = regionStart(line, match);
  let region = statementRegion(line, start, lastIdx, maskedLines, null, language);
  // only look for variable names in code: text in a plain string isn't a
  // reference ('$NAME' in a Groovy or shell string, a column called name in SQL
  // text). Same length, same offsets.
  let regionCode = statementRegion(codeOnly(line, language), start, lastIdx, maskedLines, language, language);
  const argIndex = argSpec === undefined ? -1 : typeof argSpec === 'function' ? argSpec(match[0], region.slice(match.index - start + match[0].length)) : argSpec;
  let argsNarrowed = false;
  // a sink that names a key or keyword arg ("content":, system=): only its
  // value counts, up to the next comma or closing bracket
  if (group.valueAfter) {
    const offset = match.index - start + match[0].length;
    const range = nthArgumentRange(region.slice(offset), 0);
    if (!range) return null;
    region = region.slice(offset).slice(range[0], range[1]);
    regionCode = regionCode.slice(offset).slice(range[0], range[1]);
    argsNarrowed = true;
  }
  // method whose receiver is the sink (path.read_text(), path.unlink()): the
  // receiver counts, not the args (the text written to the file)
  const receiverOnly = group.receiverOnly && group.receiverOnly[language];
  if (receiverOnly && match[0][0] === '.' && receiverOnly.test(match[0])) {
    const receiver = receiverOf(line, match.index);
    // an attribute like result.workspace.read_text(): the object isn't the
    // path, the attribute is just something it holds
    if (!receiver || /^[A-Za-z_$][\w$]*(?:\s*\.\s*[A-Za-z_$][\w$]*)+$/.test(receiver)) return null;
    // a plain variable only has these methods as a path object: built from the
    // value (Path(x), base / x) or a param declared as a path
    if (/^[A-Za-z_$][\w$]*$/.test(receiver) && tainted.definitionAt && !tainted.seededAt(receiver, stateIdx)) {
      const def = tainted.definitionAt(receiver, stateIdx);
      if (!def || !PATH_BUILT.test(def)) return null;
    }
    region = receiver;
    regionCode = codeOnly(receiver, language);
    argsNarrowed = true;
  }
  // a function can return -1, meaning every arg of that call counts
  if (!argsNarrowed && argIndex >= 0 && /\(\s*$/.test(match[0])) {
    argsNarrowed = true;
    const offset = match.index - start + match[0].length;
    const argsText = region.slice(offset);
    // fewer args than expected (pg_query($sql) without the optional
    // connection): the first one is what counts
    let range = nthArgumentRange(argsText, argIndex);
    if (!range && argIndex > 0 && !group.strictArgs) range = nthArgumentRange(argsText, 0);
    if (!range) return null;
    region = argsText.slice(range[0], range[1]);
    regionCode = regionCode.slice(offset).slice(range[0], range[1]);
  }
  // sink call: whatever follows its closing paren (a method on its result,
  // createObject("java", "x").parse(value)) isn't passed to it
  if (!argsNarrowed && /\(\s*$/.test(match[0])) {
    const close = closingParen(regionCode, match.index - start + match[0].length - 1);
    if (close > 0) {
      region = region.slice(0, close + 1);
      regionCode = regionCode.slice(0, close + 1);
    }
  }
  // a sanitizer anywhere on the sink line (a guard like `if
  // url_has_allowed_host_and_scheme(x): return redirect(x)`) or inside the
  // call counts
  const sanitizers = group.sanitizers && (CASE_INSENSITIVE_SINKS.has(language) ? caseInsensitive(group.sanitizers) : group.sanitizers);
  if (sanitizers && (sanitizers.test(region) || sanitizers.test(line))) return null;

  const groupConfidence = group.confidence || 'high';
  // context ("looks like an LDAP filter") has to hold on the sink statement or
  // on the text a hot variable was built from
  const contextOk = (text) => !context || context.test(text);
  // safeBuild: the value was built on a fixed prefix that pins what matters (a
  // URL with literal scheme, host and first "/"), so the request value only
  // reaches the path
  const safeBuild = group.safeBuild;
  const used = [];
  for (const name of tainted.names) {
    if (!variableMentionPattern(name, language).test(regionCode)) continue;
    const state = tainted.stateAt(name, stateIdx);
    // Already escaped for this kind of sink (HTML-escaped text in HTML output).
    if (!state || (state.safe && state.safe.includes(group.key))) continue;
    // converted or escaped right at the sink (Response.Write CLng(id),
    // Dream.html_escape name), LANG_CALLS languages
    const wrap = sinkWrapping(regionCode, name, language);
    if (wrap === 'clean' || (wrap === 'html' && group.key === 'xss')) continue;
    // passed through a function in this file that returns something else or
    // makes it safe for this sink (git_commit(open_repo(path)) where open_repo
    // checks the path)
    const local = tainted.localWrap ? tainted.localWrap(regionCode, name, stateIdx) : null;
    if (local === 'clean' || (Array.isArray(local) && local.includes(group.key))) continue;
    used.push([name, state]);
  }
  for (const [name, state] of used) {
    if (state.kind !== 'hot') continue;
    if (safeBuild && safeBuild.test(state.def || '')) continue;
    if (contextOk(region) || contextOk(state.def || '')) {
      const defLine = state.defLine;
      return { variable: name, confidence: groupConfidence, builtOnLine: defLine !== undefined && defLine !== idx ? defLine + 1 : undefined };
    }
  }
  if (!contextOk(region)) return null;
  // the sink's own args, without the receiver chain before it
  const fromSink = region.slice(Math.max(0, match.index - start));
  const fixedTarget = !!safeBuild && (safeBuild.test(region) || safeBuild.test(fromSink));
  for (const [name, state] of used) {
    if (state.kind !== 'raw') continue;
    // fixed target address (post("https://api.example.com/x", body)): the value
    // isn't the address
    if (fixedTarget) continue;
    if (isMergedIntoString(regionCode, name, language)) return { variable: name, confidence: groupConfidence };
    if (direct) return { variable: name, confidence: lowerOf(groupConfidence, group.directConfidence || groupConfidence) };
  }
  // request value read right in the sink, no variable in between:
  // res.send(req.query.q), exec("ping " + request.args["host"]), or the value a
  // sink method is called on (params[:cmd].execute())
  if (tainted.sourcePattern && !fixedTarget) {
    const matchStart = match.index - start;
    const args = sinkArguments(region, regionCode, matchStart, match[0], argsNarrowed);
    const head = argsNarrowed ? '' : regionCode.slice(0, Math.max(0, args ? args.start : 0));
    const inline = args && inlineSourceUse(args.code, args.text, language, tainted.sourcePattern, head);
    if (inline && inline.kind === 'hot') return { variable: inline.text, confidence: groupConfidence };
    const directConfidence = lowerOf(groupConfidence, group.directConfidence || groupConfidence);
    // a whole request object like res.send(req.query) is written as JSON
    const json = group.jsonObjects && group.jsonObjects[language];
    if (inline && inline.kind === 'raw' && direct && !(json && json.test(inline.text))) return { variable: inline.text, confidence: directConfidence };
    if (direct && !argsNarrowed && matchStart > 0 && match[0][0] === '.') {
      const receiver = inlineSourceUse(regionCode.slice(0, matchStart), region.slice(0, matchStart), language, tainted.sourcePattern);
      if (receiver && (receiver.kind === 'raw' || receiver.kind === 'hot')) return { variable: receiver.text, confidence: directConfidence };
    }
  }
  return null;
}

// A path object built from a value: Path(x), base / x, base.joinpath(x), x.resolve().
const PATH_BUILT = /\b(?:Pure|Posix|Windows)?Path\s*\(|\s\/\s|\.(?:joinpath|with_name|with_suffix|with_stem|resolve|expanduser|absolute)\s*\(|\bpathlib\./;

// receiver of the method called at dot (the . of .read_text(): p,
// target.resolve(), (BASE / name), Path(BASE, name), a.b
function receiverOf(line, dot) {
  let i = dot;
  for (let steps = 0; steps < 50; steps++) {
    while (i > 0 && /[\w$]/.test(line[i - 1])) i -= 1;
    const before = line[i - 1];
    if (before === ')' || before === ']') {
      const open = openingBracket(line, i - 1);
      if (open < 0) break;
      i = open;
      continue;
    }
    if (before === '.' && i > 1 && /[\w$)\]]/.test(line[i - 2])) {
      i -= 1;
      continue;
    }
    break;
  }
  return line.slice(i, dot).trim();
}

// index of the bracket matching the one closing at close (strings skipped), or -1
function openingBracket(text, close) {
  let depth = 0;
  for (let i = close; i >= 0; i--) {
    const ch = text[i];
    if (ch === '"' || ch === "'" || ch === '`') {
      let j = i - 1;
      while (j >= 0 && !(text[j] === ch && text[j - 1] !== '\\')) j--;
      i = j;
      continue;
    }
    if (ch === ')' || ch === ']' || ch === '}') depth += 1;
    else if (ch === '(' || ch === '[' || ch === '{') {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

// Args of the sink call in its region: from offset (end of the sink match) to
// the paren closing the call, or to the end of the statement for a sink that
// isn't a call (el.innerHTML = ..., echo). With whole, the region already
// is the argument.
function sinkArguments(region, regionCode, matchStart, matchText, whole) {
  if (whole) return { text: region, code: regionCode, start: 0 };
  if (matchStart < 0 || matchStart > regionCode.length) return null;
  // Assignment sink (Session("role") =, el.innerHTML =): the value assigned.
  // Otherwise the call the sink pattern opens, at its last (
  // (getWriter().println(), even when the pattern reads on into the args
  // (Content(... "text/html").
  // A pattern that stops at the method name (BinaryFormatter().Deserialize)
  // leaves the call to the text after it.
  let paren = -1;
  if (!/=\s*$/.test(matchText)) {
    const follow = /^\s*\(/.exec(regionCode.slice(matchStart + matchText.length, matchStart + matchText.length + 20));
    paren = follow ? matchText.length + follow[0].length - 1 : lastUnclosedParen(matchText);
  }
  if (paren >= 0) {
    const open = matchStart + paren + 1;
    let depth = 1;
    for (let i = open; i < regionCode.length; i++) {
      const ch = regionCode[i];
      if (ch === '(' || ch === '[' || ch === '{') depth++;
      else if (ch === ')' || ch === ']' || ch === '}') {
        depth--;
        if (depth === 0) return { text: region.slice(open, i), code: regionCode.slice(open, i), start: open };
      }
    }
    return { text: region.slice(open), code: regionCode.slice(open), start: open };
  }
  // a pattern ending on a sigil (new $) leaves it to the value. A sink that's a
  // string itself (a Ruby `...` command) is its own value.
  const offset = /^(?:`|%x)/.test(matchText) ? matchStart : matchStart + matchText.length - (/[$@]$/.test(matchText) ? 1 : 0);
  const stop = regionCode.indexOf(';', offset);
  const end = stop < 0 ? regionCode.length : stop;
  return { text: region.slice(offset, end), code: regionCode.slice(offset, end), start: offset };
}

// index of the ) closing the ( at open in code (string contents blanked), or -1
function closingParen(code, open) {
  if (code[open] !== '(') return -1;
  let depth = 0;
  for (let i = open; i < code.length; i++) {
    const ch = code[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      depth--;
      if (depth === 0) return ch === ')' ? i : -1;
    }
  }
  return -1;
}

// index of the last ( in text that text doesn't close, or -1
function lastUnclosedParen(text) {
  const open = [];
  for (let i = 0; i < text.length; i++) {
    if (text[i] === '(') open.push(i);
    else if (text[i] === ')') open.pop();
  }
  return open.length ? open[open.length - 1] : -1;
}

// Languages that ignore case: path.getfilename(x) is Path.GetFileName(x).
const CASE_INSENSITIVE_SINKS = new Set(['vbnet', 'vb6', 'abap', 'coldfusion']);
const CI_COPIES = new WeakMap();
function caseInsensitive(re) {
  if (re.flags.includes('i')) return re;
  let copy = CI_COPIES.get(re);
  if (!copy) {
    copy = new RegExp(re.source, re.flags + 'i');
    CI_COPIES.set(re, copy);
  }
  return copy;
}

function lowerOf(a, b) {
  return CONFIDENCE_ORDER[a] <= CONFIDENCE_ORDER[b] ? a : b;
}

// Where the sink statement starts: at the sink itself (the left side of text =
// File.ReadAllText(...) isn't part of the call), or at the receiver when the
// sink is a method called on a value (cmd.execute(), name.constantize).
function regionStart(line, match) {
  let start = match.index;
  if (line[start] === '.') {
    for (;;) {
      // A string literal the method is called on: "<p>#{x}</p>".html_safe
      const q = line[start - 1];
      if ((q === '"' || q === "'" || q === '`') && start > 1) {
        let k = start - 2;
        while (k >= 0 && !(line[k] === q && line[k - 1] !== '\\')) k--;
        if (k >= 0) {
          start = k;
          continue;
        }
      }
      while (start > 0 && /[\w$.)}"'`]/.test(line[start - 1])) start -= 1;
      // An index on the receiver: params[:q].constantize, args["q"].x
      if (start > 0 && line[start - 1] === ']') {
        let depth = 0;
        let p = start - 1;
        for (; p >= 0; p--) {
          if (line[p] === ']') depth++;
          else if (line[p] === '[' && --depth === 0) break;
        }
        if (p > 0 && /[\w$)\]]/.test(line[p - 1])) {
          start = p;
          continue;
        }
      }
      break;
    }
  }
  return start;
}

// Text of the sink call: from start to the end of the line, plus the next lines
// while the call's parens are still open. With language, those next lines come
// from their code view (see codeOnly).
function statementRegion(line, start, lastIdx, maskedLines, language, sourceLanguage) {
  let region = line.slice(start);
  let depth = parenDepth(region);
  let extra = 0;
  const limit = sourceLanguage === 'abap' ? 2 * MAX_CALL_CONTINUATION : MAX_CALL_CONTINUATION;
  while ((depth > 0 || statementGoesOn(region, sourceLanguage)) && extra < limit && lastIdx + extra + 1 < maskedLines.length) {
    extra += 1;
    const raw = maskedLines[lastIdx + extra];
    region += '\n' + (language ? codeOnly(raw, language) : raw);
    depth += parenDepth(raw);
  }
  return region;
}

// sink statement not finished at the end of its line: ABAP goes on until its
// "." (";" in the ABAP view), a CFML tag until its ">"
function statementGoesOn(region, language) {
  if (language === 'abap') return !blankStringContents(region).includes(';');
  if (language === 'coldfusion') return /^\s*<cf\w/i.test(region) && !blankStringContents(region).includes('>');
  return false;
}

function parenDepth(text) {
  let depth = 0;
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
  }
  return depth;
}

// [start, end) of arg n of a call whose opening paren was just consumed, or null
function nthArgumentRange(text, n) {
  let depth = 0;
  let quote = null;
  let current = 0;
  let startOfArg = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) return current === n ? [startOfArg, i] : null;
      depth -= 1;
    } else if (ch === ',' && depth === 0) {
      if (current === n) return [startOfArg, i];
      current += 1;
      startOfArg = i + 1;
    }
  }
  return current === n ? [startOfArg, text.length] : null;
}

function buildSummary(findings) {
  const summary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0, byCategory: {}, byConfidence: { high: 0, medium: 0, low: 0 } };
  for (const f of findings) {
    summary[f.severity] = (summary[f.severity] || 0) + 1;
    summary.byCategory[f.category] = (summary.byCategory[f.category] || 0) + 1;
    summary.byConfidence[f.confidence] = (summary.byConfidence[f.confidence] || 0) + 1;
  }
  return summary;
}

module.exports = { analyzeFile, analyzeProject, collectSourceMethods, buildSummary, normalizeLineBreaks, MAX_LINE_LENGTH };
