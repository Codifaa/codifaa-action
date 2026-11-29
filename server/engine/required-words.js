'use strict';

// Required words of a pattern.
//
// For a rule's regex, the words (runs of letters, digits and _) any match has
// to contain: every possible match has at least one word from the returned
// list. A file with none of them can't match, so the rule is skipped for that
// file without testing its lines.
//
// Only words, never punctuation or spaces: the engine also tests statements
// joined from several lines (logical-lines.js), where the chars around a line
// break change, but a word never spans two lines.
//
// Conservative: anything it doesn't fully understand (backreferences, unusual
// escapes, optional parts) returns null and the rule gets tested on every
// line like before.

const MIN_WORD = 3;

// required words of re as { words, ci }, or null when none can be proven
function requiredWords(re) {
  if (!(re instanceof RegExp) || re.flags.includes('u') || re.flags.includes('v')) return null;
  let parsed;
  try {
    parsed = parseAlternation(re.source, 0, false);
  } catch {
    return null;
  }
  if (!parsed || parsed.end !== re.source.length) return null;
  const words = requirement(parsed.node);
  if (!words || !words.length) return null;
  const ci = re.flags.includes('i');
  return { words: [...new Set(words.map((w) => (ci ? w.toLowerCase() : w)))], ci };
}

// --------------------------------------------------------------- parser
// Nodes: { type: 'alt', options: [seq] } | { type: 'seq', items: [item] }
// item: { type: 'char', ch } | { type: 'other' } | { type: 'group', node, look }
//       each item may carry { min } (minimum repetitions: 0 or 1+)

class Unsupported extends Error {}

function parseAlternation(src, i, inGroup) {
  const options = [];
  let seq = [];
  while (i < src.length) {
    const ch = src[i];
    if (ch === ')') {
      if (!inGroup) throw new Unsupported('unbalanced');
      break;
    }
    if (ch === '|') {
      options.push({ type: 'seq', items: seq });
      seq = [];
      i++;
      continue;
    }
    const atom = parseAtom(src, i);
    i = atom.end;
    const q = parseQuantifier(src, i);
    i = q.end;
    atom.item.min = q.min;
    atom.item.repeat = q.repeat;
    seq.push(atom.item);
  }
  options.push({ type: 'seq', items: seq });
  return { node: { type: 'alt', options }, end: i };
}

function parseAtom(src, i) {
  const ch = src[i];
  if (ch === '\\') {
    const next = src[i + 1];
    if (next === undefined) throw new Unsupported('trailing escape');
    // Escaped punctuation is that literal character.
    if (/[\\/.()[\]{}|?*+^$\-'":,;=!<>#&%@~`]/.test(next)) return { item: { type: 'char', ch: next }, end: i + 2 };
    // Classes and assertions: not a fixed character.
    if (/[sSwWdDbB]/.test(next)) return { item: { type: 'other', zero: next === 'b' || next === 'B' }, end: i + 2 };
    if (next === '0' && /\d/.test(src[i + 2] || '')) throw new Unsupported('octal escape');
    if (next === 'n' || next === 'r' || next === 't' || next === 'f' || next === 'v' || next === '0') return { item: { type: 'other' }, end: i + 2 };
    if (next === 'x') {
      if (!/^[0-9a-fA-F]{2}$/.test(src.slice(i + 2, i + 4))) throw new Unsupported('\\x');
      return { item: { type: 'other' }, end: i + 4 };
    }
    if (next === 'u') {
      if (!/^[0-9a-fA-F]{4}$/.test(src.slice(i + 2, i + 6))) throw new Unsupported('\\u');
      return { item: { type: 'other' }, end: i + 6 };
    }
    if (next === 'c') return { item: { type: 'other' }, end: i + 3 };
    // a backreference repeats earlier text, adds no word of its own
    if (/[1-9]/.test(next)) {
      let j = i + 2;
      while (/\d/.test(src[j] || '')) j++;
      return { item: { type: 'other' }, end: j };
    }
    if (next === 'k' && src[i + 2] === '<') {
      const close = src.indexOf('>', i + 3);
      if (close < 0) throw new Unsupported('\\k');
      return { item: { type: 'other' }, end: close + 1 };
    }
    if (next === 'p' || next === 'P') throw new Unsupported('property');
    // Any other escaped letter: unknown meaning, give up.
    throw new Unsupported(`escape \\${next}`);
  }
  if (ch === '[') {
    let j = i + 1;
    if (src[j] === '^') j++;
    // ([] and [^] mean "nothing" and "anything" in JavaScript)
    if (src[j] === ']') throw new Unsupported('empty class');
    while (j < src.length && src[j] !== ']') j += src[j] === '\\' ? 2 : 1;
    if (j >= src.length) throw new Unsupported('class');
    return { item: { type: 'other' }, end: j + 1 };
  }
  if (ch === '(') {
    let j = i + 1;
    let look = null;
    if (src[j] === '?') {
      if (src[j + 1] === ':') j += 2;
      else if (src[j + 1] === '=' || src[j + 1] === '!') {
        look = src[j + 1];
        j += 2;
      } else if (src[j + 1] === '<' && (src[j + 2] === '=' || src[j + 2] === '!')) {
        look = '<' + src[j + 2];
        j += 3;
      } else if (src[j + 1] === '<') {
        const close = src.indexOf('>', j);
        if (close < 0) throw new Unsupported('named group');
        j = close + 1;
      } else throw new Unsupported('group flag');
    }
    const inner = parseAlternation(src, j, true);
    if (src[inner.end] !== ')') throw new Unsupported('unclosed group');
    return { item: { type: 'group', node: inner.node, look }, end: inner.end + 1 };
  }
  if (ch === '.' || ch === '^' || ch === '$') return { item: { type: 'other', zero: ch !== '.' }, end: i + 1 };
  if (ch === '*' || ch === '+' || ch === '?' || ch === '{' && /^\{\d/.test(src.slice(i))) throw new Unsupported('dangling quantifier');
  return { item: { type: 'char', ch }, end: i + 1 };
}

function parseQuantifier(src, i) {
  const ch = src[i];
  let min = 1;
  let repeat = false;
  let end = i;
  if (ch === '*' || ch === '?') {
    min = 0;
    repeat = ch === '*';
    end = i + 1;
  } else if (ch === '+') {
    repeat = true;
    end = i + 1;
  } else if (ch === '{') {
    const m = /^\{(\d+)(?:(,)(\d*))?\}/.exec(src.slice(i));
    if (m) {
      min = Number(m[1]) > 0 ? 1 : 0;
      repeat = Number(m[1]) > 1 || (m[2] === ',' && (m[3] === '' || Number(m[3]) > 1));
      end = i + m[0].length;
    }
  }
  if (end > i && src[end] === '?') end++; // lazy
  return { min, repeat, end };
}

// ---------------------------------------------------------- requirement
// for a node: a list of words where every match of the node has at least one of
// them (null if there's no such list)

function requirement(node) {
  if (node.type === 'alt') {
    const all = [];
    for (const opt of node.options) {
      const r = requirement(opt);
      if (!r) return null;
      all.push(...r);
    }
    return all;
  }
  // sequence: the best of its required parts (a word written in it, or a
  // required group where every option requires a word)
  const candidates = [];
  let word = '';
  let wordRequired = true;
  const flush = () => {
    if (word.length >= MIN_WORD && wordRequired) candidates.push([word]);
    word = '';
    wordRequired = true;
  };
  for (const item of node.items) {
    if (item.type === 'char' && /\w/.test(item.ch)) {
      if (item.min === 0) {
        // an optional letter cuts the word in two
        flush();
        continue;
      }
      word += item.ch;
      // (a repeated letter ends the word: "ab+c" matches "abbc")
      if (item.repeat) flush();
      continue;
    }
    if (item.type === 'other' && item.zero && item.min !== 0) {
      // \b, ^, $ are zero-width, they don't end a word in a match
      flush();
      continue;
    }
    flush();
    if (item.type === 'group' && !item.look && item.min !== 0) {
      const r = requirement(item.node);
      if (r && r.length) candidates.push(r);
    }
  }
  flush();
  if (!candidates.length) return null;
  // The most selective: the fewest alternatives, then the longest shortest word.
  candidates.sort((a, b) => a.length - b.length || Math.min(...b.map((w) => w.length)) - Math.min(...a.map((w) => w.length)));
  return candidates[0];
}

// per-file test: does the file contain one of a rule's required words? Each
// word is looked up once per file.
function wordTester(text) {
  let lower = null;
  const seen = new Map();
  const seenLower = new Map();
  const has = (word, ci) => {
    const cache = ci ? seenLower : seen;
    let found = cache.get(word);
    if (found === undefined) {
      if (ci && lower === null) lower = text.toLowerCase();
      found = (ci ? lower : text).includes(word);
      cache.set(word, found);
    }
    return found;
  };
  return (req) => {
    for (const w of req.words) if (has(w, req.ci)) return true;
    return false;
  };
}

module.exports = { requiredWords, wordTester };
