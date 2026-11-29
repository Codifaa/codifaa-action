'use strict';

// bidi embedding/override/isolate controls (U+202A-202E, U+2066-2069). Kept
// when comments get blanked so a rule can still report them.
const BIDI_CONTROL = /[\u202A-\u202E\u2066-\u2069]/;

// Comment sanitizer.
//
// Blanks comments before the rules look at the code, so a dangerous-looking
// call that's only mentioned in a comment ("// TODO: stop using eval()
// here") doesn't fire.
//
// String contents are left alone on purpose: several rules need to read inside
// strings (a hardcoded secret like password = "abc123", a SQL string like
// "SELECT * FROM ..." + id). It still has to track where strings start and end
// so a // inside one ("http://example.com") isn't taken for a comment.
//
// Lines and columns never move: every erased char becomes a space (never
// deleted) and newlines are copied as is, so line numbers in findings stay right.

// Per-language comment / string config:
//   line            line-comment markers ('//', '#')
//   block           [start, end] block-comment pairs. A delimiter starting
//                   with '\n' only matches at the start of a line (Ruby's
//                   =begin/=end, Perl's POD).
//   strings         string delimiters, either one delimiter that opens and
//                   closes ('"') or an [open, close] pair (Lua's [[ ... ]],
//                   PowerShell's @" ... "@). The longest opener wins at run
//                   time, so a triple quote beats a single one.
//   stringEscape    how a quote is escaped inside a string:
//                     'backslash' (default, \")
//                     'doubled'   (SQL's '' inside '...')
//                     'backtick'  (PowerShell's `" inside "...")
//   lineCommentBoundary  marker only counts at the start of a word (line
//                   start, or after whitespace or ; | & ( )). Shell, YAML and
//                   PowerShell work like that: $# or a#b isn't a comment.
//   lineCommentAtLineStart  marker only counts as the first non-blank thing
//                   on the line (Dockerfile, .properties, .env, .ini)
//   lineCommentNotAfter  a char that cancels a marker right after it (Perl's
//                   $#array is the last index, not a comment)
//   lineCommentNotBefore  a char that cancels a marker right before it
//                   (Ruby's #{...} interpolation, even in a regex literal)
//   stringsSpanLines  false: a newline closes any open one-char string. For
//                   formats where an apostrophe in plain text ("it's") isn't
//                   a string delimiter at all.
//   stringOpenAfter  regex the char before a quote has to match for the
//                   quote to open a string (YAML: a quoted scalar starts
//                   after "key: ", "- ", "[" or ",", so the apostrophe in
//                   `note: it's fine` is plain text)
//   columnComments  { column, chars }: the whole line is a comment when the
//                   char at that 0-based column is one of chars (ABAP's * in
//                   column 1, fixed-format COBOL's * or / in column 7)
//   regexLiterals   JavaScript's /.../ literals (see regexCanStart)
const C_LIKE = { line: ['//'], block: [['/*', '*/']], strings: ['"', "'"] };

const LANGUAGE_COMMENT_STYLES = {
  // regexLiterals: a /.../ where a value can start is a regex, skipped like a
  // string, so a quote or a // inside one (/['"]/, /^https?:\/\//) doesn't
  // open a string or a comment
  javascript: { line: ['//'], block: [['/*', '*/']], strings: ['"', "'", '`'], regexLiterals: true },
  typescript: { line: ['//'], block: [['/*', '*/']], strings: ['"', "'", '`'], regexLiterals: true },
  // Java 15+ text blocks and C# 11 raw strings use a triple quote.
  java:       { line: ['//'], block: [['/*', '*/']], strings: ['"""', '"', "'"] },
  csharp:     { line: ['//'], block: [['/*', '*/']], strings: ['"""', '"', "'"] },
  go:         { line: ['//'], block: [['/*', '*/']], strings: ['"', '`'] },
  c_cpp:      C_LIKE,
  kotlin:     { line: ['//'], block: [['/*', '*/']], strings: ['"""', '"', "'"] },
  php:        { line: ['//', '#'], block: [['/*', '*/']], strings: ['"', "'"] },
  // no block comments in Python, triple quotes are strings
  python:     { line: ['#'], block: [], strings: ['"""', "'''", '"', "'"] },
  // `#{` is interpolation (also inside regex literals like /#{x}/), not a comment.
  ruby:       { line: ['#'], block: [['\n=begin', '\n=end']], strings: ['"', "'", '`'], lineCommentNotBefore: '{' },
  // Swift has triple-quoted multi-line strings too. No single quote on purpose:
  // Swift doesn't use ' for strings or chars, and a stray apostrophe shouldn't
  // start a string.
  swift:      { line: ['//'], block: [['/*', '*/']], strings: ['"""', '"'] },
  // No ' for Rust: it's used for char literals ('a') and lifetimes (&'a str, fn
  // f<'a>), which are everywhere, and treating it as a quote would "enter a
  // string" on every lifetime and wreck everything after it. Raw strings
  // (r"...", r#"..."#) aren't handled either, known simplification.
  rust:       { line: ['//'], block: [['/*', '*/']], strings: ['"'] },
  // SQL: -- line comments, and quotes are escaped by doubling them ('it''s'),
  // not with a backslash
  sql:        { line: ['--'], block: [['/*', '*/']], strings: ["'", '"', '`'], stringEscape: 'doubled' },
  // shell: # only starts a comment at the start of a word, so $# (arg count)
  // and ${#array[@]} are left alone
  shell:      { line: ['#'], block: [], strings: ['"', "'"], lineCommentBoundary: true },
  // Scala: comments like Java/Kotlin, plus triple-quoted raw strings (no
  // escaping inside), tried before the plain quote
  scala:      { line: ['//'], block: [['/*', '*/']], strings: ['"""', '"'] },
  objc:       C_LIKE,
  dart:       { line: ['//'], block: [['/*', '*/']], strings: ['"""', "'''", '"', "'"] },
  // VB.NET: apostrophe comments, double-quoted strings with doubled
  // quotes ("say ""hi""")
  vbnet:      { line: ["'"], block: [], strings: ['"'], stringEscape: 'doubled' },
  groovy:     { line: ['//'], block: [['/*', '*/']], strings: ['"""', "'''", '"', "'"] },
  // Perl: # comments (but $#array is the last index, not a comment) and POD
  // blocks from =pod/=head/=begin to =cut
  perl:       { line: ['#'], block: [['\n=pod', '\n=cut'], ['\n=head', '\n=cut'], ['\n=begin', '\n=cut']], strings: ['"', "'"], lineCommentNotAfter: '$' },
  // Lua: --[[ block ]] has to win over the -- line comment (blocks are always
  // checked first), and [[ long strings ]] are raw
  lua:        { line: ['--'], block: [['--[[', ']]']], strings: [['[[', ']]'], '"', "'"] },
  elixir:     { line: ['#'], block: [], strings: ['"""', "'''", '"', "'"], lineCommentNotBefore: '{' },
  // PowerShell: <# block #>, # line comments at a word start, here-strings,
  // backtick escapes inside double quotes
  powershell: { line: ['#'], block: [['<#', '#>']], strings: [['@"', '"@'], ["@'", "'@"], '"', "'"], stringEscape: 'backtick', lineCommentBoundary: true },
  solidity:   C_LIKE,
  // Apex strings are single-quoted only.
  apex:       { line: ['//'], block: [['/*', '*/']], strings: ["'"] },
  // CFML: <!--- ---> comments (an HTML <!-- --> comment goes to the browser, so
  // it stays), // and /* */ in cfscript. Quotes escaped by doubling, a stray
  // apostrophe in page text ends at the line.
  coldfusion: { line: ['//'], block: [['<!---', '--->'], ['/*', '*/']], strings: ['"', "'"], stringEscape: 'doubled', stringsSpanLines: false },
  // ABAP: * in column 1 comments the whole line, " starts an end-of-line
  // comment. Strings are '...', `...` and |templates|.
  abap:       { line: ['"'], block: [], strings: ["'", '`', ['|', '|']], stringEscape: 'doubled', stringsSpanLines: false, columnComments: { column: 0, chars: '*' } },
  // COBOL: fixed format comments have * or / in column 7, free format uses *>.
  // Quotes escaped by doubling.
  cobol:      { line: ['*>'], block: [], strings: ['"', "'"], stringEscape: 'doubled', stringsSpanLines: false, columnComments: { column: 6, chars: '*/' } },
  // VB6, VBA and VBScript: apostrophe comments, "doubled ""quotes"" ".
  vb6:        { line: ["'"], block: [], strings: ['"'], stringEscape: 'doubled', stringsSpanLines: false },
  r:          { line: ['#'], block: [], strings: ['"', "'", '`'] },
  // Clojure: ; comments, ' is the quote reader macro, not a string
  clojure:    { line: [';'], block: [], strings: ['"'] },
  // Erlang: % comments, '...' is a quoted atom (tracked like a string)
  erlang:     { line: ['%'], block: [], strings: ['"', "'"] },
  // F# and OCaml: (* *) comments, ' starts a type variable ('T, 'a), not a string
  fsharp:     { line: ['//'], block: [['(*', '*)']], strings: ['"""', '"'] },
  ocaml:      { line: [], block: [['(*', '*)']], strings: [['{|', '|}'], '"'] },
  bicep:      { line: ['//'], block: [['/*', '*/']], strings: ["'''", "'"] },
  // Dockerfile: only a line starting with # is a comment. Quotes aren't
  // tracked, an apostrophe in an echo would swallow the rest of the file.
  dockerfile: { line: ['#'], block: [], strings: [], lineCommentAtLineStart: true },
  terraform:  { line: ['#', '//'], block: [['/*', '*/']], strings: ['"'] },
  yaml:       { line: ['#'], block: [], strings: ['"', "'"], lineCommentBoundary: true, stringsSpanLines: false, stringOpenAfter: /[\s[{,:]/ },
  // JSON has no comments, but JSONC/JSON5 files (tsconfig.json,
  // .vscode settings) allow // and /* */.
  json:       { line: ['//'], block: [['/*', '*/']], strings: ['"'] },
  xml:        { line: [], block: [['<!--', '-->']], strings: [] },
  html:       { line: [], block: [['<!--', '-->']], strings: [] },
  config:     { line: ['#', ';', '!'], block: [], strings: [], lineCommentAtLineStart: true }
};

const BOUNDARY_BEFORE_COMMENT = /[\s;|&()]/;

/**
 * @param {string} code      raw source
 * @param {string} language  language id ('php', 'python'...)
 * @param {object} [opts]    { strings: true } also blanks string contents
 *                           (delimiters kept), the "structure" view used to
 *                           count brackets and find operators (see
 *                           logical-lines.js). Rules never see it.
 *                           { ranges: [] } gets the [start, end) offsets of
 *                           every string's contents (see structureOf).
 * @returns {string} same code, same length, same line count, comment text
 *                   replaced by spaces. Unknown languages come back as is.
 */
function stripComments(code, language, opts) {
  const style = LANGUAGE_COMMENT_STYLES[language];
  if (!style || !code) return code;
  const blankStrings = !!(opts && opts.strings);
  const ranges = opts && opts.ranges;
  let contentStart = -1;

  const lineComments = style.line || [];
  const blockComments = style.block || [];
  const escapeStyle = style.stringEscape || 'backslash';
  const spanLines = style.stringsSpanLines !== false;
  // every delimiter as an [open, close] pair, longest opener first (""" before
  // ") so a triple quote is never read as a single one
  const stringDelims = (style.strings || [])
    .map((d) => (Array.isArray(d) ? d : [d, d]))
    .sort((a, b) => b[0].length - a[0].length);

  let out = '';
  let i = 0;
  let inString = null;       // closing delimiter of the currently-open string, or null
  let inBlockComment = null; // closing delimiter of the current block comment, or null
  // what came last in the code (comments skipped), to tell a regex literal
  // from a division (regexLiterals only)
  const last = { sig: null, at: -1, word: '', wordAfterDot: false, inWord: false };

  while (i < code.length) {
    // --- Inside a block comment: blank everything until it closes ---
    if (inBlockComment) {
      if (code.startsWith(inBlockComment, i)) {
        // A closer that begins with a newline (Ruby's \n=end, Perl's \n=cut)
        // keeps that newline so line numbers stay exact.
        for (const ch of inBlockComment) out += ch === '\n' ? '\n' : ' ';
        i += inBlockComment.length;
        inBlockComment = null;
      } else if (code[i] === '\n') {
        out += '\n'; // preserve line numbers
        i += 1;
      } else {
        // bidi controls stay visible to the rules (Trojan Source hides code in
        // comments with them)
        out += code[i] === '\r' ? '\r' : BIDI_CONTROL.test(code[i]) ? code[i] : ' ';
        i += 1;
      }
      continue;
    }

    // --- Inside a string literal: copy it through untouched ---
    if (inString) {
      if (code[i] === '\n' && !spanLines && inString.length === 1) {
        inString = null; // this format never continues a quote on the next line
        if (ranges) ranges.push(contentStart, i);
        out += '\n';
        i += 1;
        continue;
      }
      if (inString.length === 1 && i + 1 < code.length) {
        if ((escapeStyle === 'backslash' && code[i] === '\\') || (escapeStyle === 'backtick' && code[i] === '`')) {
          // copy the escaped char as-is, don't treat it as a closing quote
          out += blankStrings ? (code[i + 1] === '\n' ? ' \n' : '  ') : code[i] + code[i + 1];
          i += 2;
          continue;
        }
      }
      if (escapeStyle === 'doubled' && code.startsWith(inString + inString, i)) {
        out += blankStrings ? ' '.repeat(inString.length * 2) : inString + inString; // a doubled quote is an escaped literal quote, string stays open
        i += inString.length * 2;
        continue;
      }
      if (code.startsWith(inString, i)) {
        if (ranges) ranges.push(contentStart, i);
        out += inString; // the real closing delimiter
        i += inString.length;
        inString = null;
        continue;
      }
      out += blankStrings && code[i] !== '\n' && code[i] !== '\r' ? ' ' : code[i];
      i += 1;
      continue;
    }

    // --- Start of a line: a whole-line comment by column (ABAP, COBOL) ---
    if (style.columnComments && (i === 0 || code[i - 1] === '\n')) {
      const { column, chars } = style.columnComments;
      const at = i + column;
      let lineBreak = code.indexOf('\n', i);
      if (lineBreak < 0) lineBreak = code.length;
      if (at < lineBreak && chars.includes(code[at])) {
        for (let k = i; k < lineBreak; k++) out += code[k] === '\r' ? '\r' : BIDI_CONTROL.test(code[k]) ? code[k] : ' ';
        i = lineBreak;
        continue;
      }
    }

    // --- Plain code: look for a comment or string starting here ---
    const blockStart = findBlockStart(code, i, blockComments);
    if (blockStart) {
      for (const ch of blockStart.opener) out += ch === '\n' ? '\n' : ' ';
      i += blockStart.opener.length;
      inBlockComment = blockStart.closer;
      continue;
    }

    const lineStart = lineComments.find((marker) => code.startsWith(marker, i) && isLineCommentStart(code, i, style));
    if (lineStart) {
      let j = i;
      while (j < code.length && code[j] !== '\n' && code[j] !== '\r') j += 1;
      for (let k = i; k < j; k++) out += BIDI_CONTROL.test(code[k]) ? code[k] : ' ';
      i = j; // the newline itself gets copied on the next iteration
      continue;
    }

    if (style.regexLiterals && code[i] === '/' && regexCanStart(last, code)) {
      const end = regexLiteralEnd(code, i);
      if (end > i) {
        out += '/';
        for (let k = i + 1; k < end; k++) out += blankStrings ? ' ' : code[k];
        out += '/';
        if (ranges) ranges.push(i + 1, end);
        i = end + 1;
        Object.assign(last, { sig: '"', at: end, word: '', inWord: false });
        continue;
      }
    }

    const stringStart = stringDelims.find((pair) => code.startsWith(pair[0], i));
    if (stringStart && (!style.stringOpenAfter || i === 0 || style.stringOpenAfter.test(code[i - 1]))) {
      out += stringStart[0];
      i += stringStart[0].length;
      inString = stringStart[1];
      contentStart = i;
      // a string is a value: a / after it divides
      if (style.regexLiterals) Object.assign(last, { sig: '"', at: i - 1, word: '', inWord: false });
      continue;
    }

    if (style.regexLiterals) noteCodeChar(last, code[i], i);
    out += code[i];
    i += 1;
  }
  if (inString && ranges) ranges.push(contentStart, code.length);

  // C preprocessor messages (#warning "use snprintf() instead") are compiler
  // output text, not code, so blank them like comments
  if (language === 'c_cpp' || language === 'objc') {
    out = out.replace(/^([ \t]*#[ \t]*(?:warning|error|pragma[ \t]+message)\b)([^\n]*)/gm, (m, directive, rest) => directive + rest.replace(/[^\r]/g, ' '));
  }
  return out;
}

// --- regex literals (JavaScript, TypeScript) ---------------------------------
// A / starts a regex where a value can start: at the start of the file, after
// an operator or an opening bracket, or after a keyword like return. After a
// name, a number, a ) or a ], or a string, it divides. Not after } either (a
// JSX expression like {done}/{total}) nor < or > (JSX tags, generics).
const REGEX_AFTER_WORDS = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);
const REGEX_AFTER_CHARS = '(,=:[!&|?{;~^%*+-';
const WORD_CHAR = /[A-Za-z0-9_$]/;

function regexCanStart(last, code) {
  if (last.sig === null) return true;
  if (WORD_CHAR.test(last.sig)) return !last.wordAfterDot && REGEX_AFTER_WORDS.has(last.word);
  // a++ / 2 and a-- / 2 divide
  if ((last.sig === '+' || last.sig === '-') && last.at > 0 && code[last.at - 1] === last.sig) return false;
  return REGEX_AFTER_CHARS.includes(last.sig);
}

// the closing / of a regex literal opening at i, or -1 if there's none on the
// line (then it was a division after all). Escapes and [...] classes, where a /
// doesn't close it, are skipped.
function regexLiteralEnd(code, i) {
  let inClass = false;
  for (let j = i + 1; j < code.length; j++) {
    const c = code[j];
    if (c === '\n' || c === '\r') return -1;
    if (c === '\\') {
      if (j + 1 >= code.length || code[j + 1] === '\n' || code[j + 1] === '\r') return -1;
      j += 1;
      continue;
    }
    if (inClass) {
      if (c === ']') inClass = false;
      continue;
    }
    if (c === '[') inClass = true;
    else if (c === '/') return j;
  }
  return -1;
}

// a char of plain code went by: remember it if it isn't blank
function noteCodeChar(last, ch, at) {
  if (ch === ' ' || ch === '\t' || ch === '\n' || ch === '\r') {
    last.inWord = false;
    return;
  }
  if (WORD_CHAR.test(ch)) {
    if (last.inWord) last.word += ch;
    else Object.assign(last, { word: ch, wordAfterDot: last.sig === '.' });
    last.inWord = true;
  } else {
    last.word = '';
    last.inWord = false;
  }
  last.sig = ch;
  last.at = at;
}

// "structure" view of a stripComments() result: string contents (ranges from
// stripComments) blanked too, line breaks kept
function structureOf(masked, ranges) {
  if (!ranges.length) return masked;
  let out = '';
  let prev = 0;
  for (let k = 0; k < ranges.length; k += 2) {
    const start = ranges[k];
    const end = ranges[k + 1];
    out += masked.slice(prev, start) + masked.slice(start, end).replace(/[^\r\n]/g, ' ');
    prev = end;
  }
  return out + masked.slice(prev);
}

// block comment opening at i? Openers written with a leading '\n' (=begin,
// =pod...) have to be at the start of a line, so right after a newline or at
// the very start of the file.
function findBlockStart(code, i, blockComments) {
  for (const [open, close] of blockComments) {
    if (open[0] === '\n') {
      if (i === 0 && code.startsWith(open.slice(1), 0)) return { opener: open.slice(1), closer: close };
      if (code.startsWith(open, i)) return { opener: open, closer: close };
    } else if (code.startsWith(open, i)) {
      return { opener: open, closer: close };
    }
  }
  return null;
}

// does the line-comment marker at i really start a comment?
function isLineCommentStart(code, i, style) {
  const prev = i > 0 ? code[i - 1] : '\n';
  if (style.lineCommentNotAfter && prev === style.lineCommentNotAfter) return false;
  if (style.lineCommentNotBefore && code[i + 1] === style.lineCommentNotBefore) return false;
  if (style.lineCommentAtLineStart) {
    let k = i - 1;
    while (k >= 0 && (code[k] === ' ' || code[k] === '\t')) k -= 1;
    return k < 0 || code[k] === '\n';
  }
  if (style.lineCommentBoundary) {
    return prev === '\n' || BOUNDARY_BEFORE_COMMENT.test(prev);
  }
  return true;
}

module.exports = { stripComments, structureOf, LANGUAGE_COMMENT_STYLES };
