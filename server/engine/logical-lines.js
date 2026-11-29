'use strict';

// Logical lines.
//
// Formatters wrap long statements: prettier puts each arg of a long call on its
// own line, black does the same in Python, a SQL string gets continued with +
// on the next line, a shell command with \. A one-line rule then only sees part
// of the statement, so it misses the bug (the request value is two lines below
// the call) or flags a safe call (the Loader=SafeLoader or filter="data" arg is
// on a later line).
//
// This groups the lines of such a statement into one logical line. Single-line
// rules run on its text (lines joined with a space, or with nothing next to
// brackets and leading dots) and a match is reported on the physical line
// where it starts.
//
// A statement continues on the next line while:
// - a ( or [ opened on it is still open (brackets in strings and comments don't
//   count, the structure view from sanitizer.js blanks them)
// - the line ends with a binary operator still waiting for its right operand
//   (+, ||, &&, =, the language's string concat operator...), or the next line
//   starts with one that needs a left operand (.method(), + x, ? a : b)
// - an explicit continuation marker ends the line (\ in shell, Python, C macros
//   and Dockerfiles, " _" in VB, ` in PowerShell)
// - (ABAP, SQL) its terminator (. or ;) hasn't shown up yet
// Lines aren't joined when the statement opens a block ({ after ), =>, ->,
// else, a name... since a callback body holds several statements) or would span
// more than MAX_LINES lines or MAX_CHARS chars. Those lines get tested one by
// one like any other.
const MAX_LINES = 12;
const MAX_CHARS = 3000;

const C_TRAIL = String.raw`(?<![+])\+|\|\||&&|(?<![=!<>+\-*/%&|^~?:])=(?![=>])|=>`;
const C_LEAD = String.raw`\+(?![+=])|\|\||&&|\.(?![.\d])|\?\.|\?(?![?.])|:(?![:])`;
const DOT_LEAD = String.raw`\.(?![.\d])|\?\.`;

// trail / lead: regex alternatives tested at the end of a line / start of the
// next one (structure view, so no strings or comments)
const CONFIG = {
  javascript: { trail: C_TRAIL, lead: C_LEAD },
  typescript: { trail: C_TRAIL, lead: C_LEAD },
  java: { trail: C_TRAIL, lead: C_LEAD },
  csharp: { trail: C_TRAIL, lead: C_LEAD + String.raw`|\?\?` },
  c_cpp: { trail: C_TRAIL + '|<<', lead: C_LEAD + '|<<|->', backslash: true },
  objc: { trail: C_TRAIL, lead: C_LEAD, backslash: true },
  dart: { trail: C_TRAIL, lead: C_LEAD },
  apex: { trail: C_TRAIL, lead: C_LEAD },
  groovy: { trail: C_TRAIL, lead: C_LEAD },
  solidity: { trail: C_TRAIL, lead: C_LEAD },
  php: { trail: C_TRAIL + String.raw`|(?<![.\d])\.`, lead: C_LEAD + '|->' },
  kotlin: { trail: C_TRAIL, lead: DOT_LEAD + String.raw`|\?:|&&|\|\|` },
  swift: { trail: C_TRAIL, lead: DOT_LEAD },
  scala: { trail: C_TRAIL, lead: DOT_LEAD },
  rust: { trail: C_TRAIL, lead: DOT_LEAD },
  go: { trail: C_TRAIL + String.raw`|:=|(?<![.\d])\.` },
  python: { backslash: true },
  ruby: { trail: C_TRAIL + String.raw`|(?<![.\d])\.`, lead: String.raw`&?\.(?![.\d])`, backslash: true },
  perl: { trail: C_TRAIL + String.raw`|(?<![.\d])\.`, lead: String.raw`\.(?![.\d=])|\|\||&&|\+(?![+=])|->` },
  lua: { trail: String.raw`\.\.|\+|(?<![=~<>])=(?!=)|\band|\bor`, lead: String.raw`\.\.` },
  r: { trail: String.raw`\+|%>%|\|>|<-|(?<![=!<>])=(?!=)|&|\|` },
  elixir: { trail: String.raw`<>|\+\+|\+|(?<![=!<>])=(?![=>~])|\|>`, lead: String.raw`\|>|<>` },
  erlang: { trail: String.raw`\+\+|\+|(?<![=:<>/])=(?![=<>:])` },
  fsharp: { trail: String.raw`\^|\+|(?<![=!<>:])=(?!=)|\|>`, lead: String.raw`\|>|\^` },
  ocaml: { trail: String.raw`\^|\+|(?<![=!<>:])=(?!=)|\|>`, lead: String.raw`\|>|\^` },
  vbnet: { trail: String.raw`&|\+|(?<![<>])=|(?:^|\s)_`, lead: String.raw`\.(?![.\d])`, marker: /\s_\s*$/ },
  vb6: { trail: String.raw`(?:^|\s)_`, marker: /\s_\s*$/, brackets: false },
  powershell: { trail: String.raw`\x60|\||\+|(?<![=!<>])=(?!=)`, marker: /`\s*$/ },
  shell: { trail: String.raw`\\|\|\||&&|(?<![|])\|`, brackets: false },
  dockerfile: { trail: String.raw`\\`, brackets: false, blankInContinuation: true },
  coldfusion: { trail: C_TRAIL, lead: C_LEAD },
  clojure: { braces: true },
  abap: { terminator: /\.\s*$/, brackets: false },
  sql: { terminator: /;\s*$/, brackets: false }
};
// delimiters of strings that can span lines, while one is open at the end of a
// line the statement goes on
const MULTILINE_STRINGS = {
  javascript: ['`'], typescript: ['`'], go: ['`'],
  python: ['"""', "'''"], kotlin: ['"""'], java: ['"""'], csharp: ['"""'], scala: ['"""'], swift: ['"""'],
  groovy: ['"""', "'''"], dart: ['"""', "'''"], elixir: ['"""'], fsharp: ['"""']
};
for (const [lang, delims] of Object.entries(MULTILINE_STRINGS)) {
  CONFIG[lang].strings = delims;
  CONFIG[lang].stringChars = [...new Set(delims.map((d) => d[0]))].join('');
}
for (const c of Object.values(CONFIG)) {
  if (c.trail) c.trailRe = new RegExp(`(?:${c.trail})\\s*$`);
  if (c.lead) c.leadRe = new RegExp(`^\\s*(?:${c.lead})`);
  if (c.backslash) c.marker = /\\\s*$/;
  if (c.trail && /\\\\$|\\\\\|/.test(c.trail) && !c.marker) c.marker = /\\\s*$/;
}

// a line opening a block of statements: { after ), =>, ->, a keyword, a name, a
// closure's |args|, or alone on its line (not an object literal arg like `f(a, {`)
const BLOCK_OPENER = /(?:\)|=>|->|\b(?:else|try|do|finally|then)|[\w>\]|]|^\s*)\s*\{\s*$/;
// Blocks opened without a brace: lambda and clause arrows, do blocks, an ML
// function body after `let f x =`, a Kotlin/Swift/Scala lambda header.
const LANGUAGE_BLOCKS = {
  ocaml: /(?:->|\b(?:then|else|do|begin|struct|sig|object|function)|^\s*(?:let|and)\b[^=]*=)\s*$/,
  fsharp: /(?:->|\b(?:then|else|do|task|async|seq)\s*\{?|^\s*(?:let|and|member|override|default|static\s+member)\b[^=]*=)\s*$/,
  erlang: /(?:->|\b(?:begin|of|receive|try|after|catch|fun)\b)\s*$/,
  elixir: /(?:->|\b(?:do|fn)\b)\s*$/,
  ruby: /(?:\bdo\b(?:\s*\|[^|]*\|)?|\{\s*\|[^|]*\|)\s*$/,
  kotlin: /->\s*$/,
  swift: /\{[^{}]*\bin\s*$/,
  scala: /=>\s*$/,
  r: /\bfunction\s*\([^()]*\)\s*$/,
  lua: /\b(?:function\b[^)]*\)|then|do|else)\s*$/,
  python: /\blambda\b[^:]*:\s*$/
};

for (const [lang, re] of Object.entries(LANGUAGE_BLOCKS)) CONFIG[lang].block = re;

// chars a continuing operator can end (or start) with. A line ending with
// anything else can't continue (cheap check before the regexes). Lua's and/or
// end with a letter, so letters pass too.
const OPERATOR_END = new Set('+|&=>.\\_`^%:<-~*/?,'.split(''));
function endsWithOperator(s, cfg) {
  if (!cfg.trailRe) return false;
  let k = s.length - 1;
  while (k >= 0 && (s[k] === ' ' || s[k] === '\t' || s[k] === '\r')) k--;
  if (k < 0) return false;
  if (!OPERATOR_END.has(s[k]) && !/[a-z]/i.test(s[k])) return false;
  return cfg.trailRe.test(s);
}
function startsWithOperator(s) {
  let k = 0;
  while (k < s.length && (s[k] === ' ' || s[k] === '\t')) k++;
  return k < s.length && OPERATOR_END.has(s[k]);
}

function opensBlock(s, cfg) {
  let k = s.length - 1;
  while (k >= 0 && (s.charCodeAt(k) === 32 || s.charCodeAt(k) === 9 || s.charCodeAt(k) === 13)) k--;
  if (k < 0) return false;
  if (s.charCodeAt(k) === 123 && BLOCK_OPENER.test(s)) return true;
  return !!cfg.block && cfg.block.test(s);
}

function supportsLogicalLines(language) {
  return Object.prototype.hasOwnProperty.call(CONFIG, language);
}

/**
 * @param {string[]} structLines  the file in the structure view (comments and
 *                                string contents blanked), line for line
 * @param {string[]} maskedLines  the file as the rules see it (comments blanked)
 * @returns {Array<{first:number,last:number,text:string,starts:number[]}>}
 *          the logical lines that span more than one physical line
 */
function buildLogicalLines(structLines, maskedLines, language) {
  const cfg = CONFIG[language];
  const units = [];
  if (!cfg) return units;
  const n = structLines.length;
  const brackets = cfg.brackets !== false;
  let i = 0;
  while (i < n) {
    const res = extend(i);
    if (res.last > i) {
      units.push(joinUnit(i, res.last));
      i = res.last + 1;
    } else {
      i = Math.max(i + 1, res.skipTo || 0);
    }
  }
  return units;

  // next line of code after j (skipping blank lines) starts with an operator
  // that needs a left operand
  function startsNextWithOperator(j) {
    if (!cfg.leadRe) return false;
    for (let k = j + 1; k < n && k <= j + 3; k++) {
      const t = structLines[k];
      if (!t.trim()) continue;
      return startsWithOperator(t) && cfg.leadRe.test(t);
    }
    return false;
  }

  function extend(first) {
    let depth = 0;
    let last = first;
    let chars = 0;
    let openString = null;
    let lastCode = '';
    for (let j = first; j < n; j++) {
      const s = structLines[j];
      chars += s.length;
      if (j - first >= MAX_LINES || chars > MAX_CHARS) {
        // too long to be one statement, test the lines one by one. ABAP and SQL
        // skip to the end of that statement so none of its middle lines starts
        // a statement of its own.
        if (cfg.terminator) {
          let k = j;
          while (k < n && !cfg.terminator.test(structLines[k])) k++;
          return { last: first, skipTo: k + 1 };
        }
        return { last: first };
      }
      if (cfg.terminator) {
        if (!s.trim() && j === first) return { last: first };
        if (cfg.terminator.test(s)) return { last: j };
        continue;
      }
      if (cfg.strings && (openString !== null || hasAny(s, cfg.stringChars))) openString = stringStateAfter(openString, s, cfg.strings);
      if (brackets && (depth > 0 || hasAny(s, cfg.braces ? '([{' : '(['))) depth = applyBrackets(depth, openString === null ? s : s.slice(0, s.lastIndexOf(openString)), cfg.braces);
      last = j;
      // a block opens at the end of this line. Inside a call's args that's a
      // callback body, not one statement. Once the brackets are closed it ends
      // the statement's header (`if (a &&\n b) {`, `new Reader(\n in\n) {`).
      if (!cfg.braces && openString === null && opensBlock(s, cfg)) {
        return depth > 0 ? { last: first } : { last: j };
      }
      const next = j + 1 < n ? structLines[j + 1] : null;
      if (next === null) break;
      // blank and comment-only lines inside a statement continued by an
      // operator don't end it, the operator still needs its operand (or the
      // next code line starts with one). A continuation marker like \ only
      // joins the very next line, except in a Dockerfile where comment lines
      // inside an instruction are dropped.
      const blank = !s.trim();
      if (!blank) lastCode = s;
      let goesOn = openString !== null || depth > 0;
      if (!goesOn && !blank) goesOn = endsWithOperator(s, cfg) || startsNextWithOperator(j);
      else if (!goesOn && blank && j > first) {
        goesOn = cfg.marker && cfg.marker.test(lastCode) ? !!cfg.blankInContinuation : endsWithOperator(lastCode, cfg) || startsNextWithOperator(j);
      }
      if (!goesOn) break;
    }
    if (cfg.terminator) return { last: first };
    // brackets or a string still open at the end of the file: can't trust
    // that statement
    if (depth > 0 || openString !== null) return { last: first };
    return { last };
  }

  function joinUnit(first, last) {
    return { first, last, ...joinRange(maskedLines, first, last, language) };
  }
}

// lines first..last as one line: continuation markers removed, joined with a
// space (nothing next to brackets and leading dots), a trailing comma before
// the closing bracket dropped. starts[k] is where line first+k begins in the text.
function joinRange(lines, first, last, language) {
  const cfg = CONFIG[language] || {};
  let text = lines[first].replace(/\s+$/, '');
  const starts = [0];
  for (let j = first + 1; j <= last; j++) {
    if (cfg.marker && cfg.marker.test(text)) text = text.replace(cfg.marker, '');
    const seg = lines[j].trim();
    // f(\n a,\n b,\n) is f(a, b): the trailing comma is dropped.
    if (/^[)\]]/.test(seg)) text = text.replace(/,\s*$/, '');
    const prevEnd = text.slice(-1);
    const tight = /[([{.]/.test(prevEnd) || /^(?:[)\]},;]|\.(?!\.)|\?\.)/.test(seg) || !seg;
    text = tight ? text.replace(/\s+$/, '') : text.replace(/\s+$/, '') + ' ';
    starts.push(text.length);
    text += seg;
  }
  if (cfg.marker && cfg.marker.test(text)) text = text.replace(cfg.marker, '');
  return { text, starts };
}

function hasAny(s, chars) {
  for (let k = 0; k < chars.length; k++) if (s.indexOf(chars[k]) >= 0) return true;
  return false;
}

// ( [ (and { for Clojure) still open after a structure-view line, starting from
// depth. A closing bracket with nothing open belongs to an outer
// statement, ignore it.
function applyBrackets(depth, s, braces) {
  let d = depth;
  for (let k = 0; k < s.length; k++) {
    const c = s.charCodeAt(k);
    if (c === 40 || c === 91 || (braces && c === 123)) d++;
    else if ((c === 41 || c === 93 || (braces && c === 125)) && d > 0) d--;
  }
  return d;
}

// which multi-line string is still open after a structure-view line (contents
// are blank there, only delimiters remain). open = the one open before the
// line, or null.
function stringStateAfter(open, s, delims) {
  let cur = open;
  for (let k = 0; k < s.length; k++) {
    if (cur !== null) {
      if (s.startsWith(cur, k)) { k += cur.length - 1; cur = null; }
      continue;
    }
    for (const d of delims) {
      if (s.startsWith(d, k)) { cur = d; k += d.length - 1; break; }
    }
    // a one-line string of another kind: skip to its closing quote
    if (cur === null && (s[k] === '"' || s[k] === "'")) {
      const q = s[k];
      const end = s.indexOf(q, k + 1);
      if (end > k) k = end;
    }
  }
  return cur;
}

/** Physical line (0-based) of an offset in a logical line's text. */
function lineOfOffset(unit, offset) {
  const { starts } = unit;
  let k = starts.length - 1;
  while (k > 0 && starts[k] > offset) k--;
  return unit.first + k;
}

module.exports = { buildLogicalLines, joinRange, lineOfOffset, supportsLogicalLines, MAX_LINES };
