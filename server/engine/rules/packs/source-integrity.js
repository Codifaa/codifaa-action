'use strict';

/**
 * Source-level integrity checks that apply to every language: invisible or
 * direction-changing Unicode characters that make code read differently
 * from how it compiles ("Trojan Source", CVE-2021-42574, SWC-130).
 * The characters are written as \u escapes so this file contains none.
 */
const { LANGUAGES } = require('../../languages');
const { r } = require('../_builder');

const ALL = LANGUAGES.map((l) => l.id);
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const RLO = '\u202E';
const LRI = '\u2066';
const PDI = '\u2069';
const ZWSP = '\u200B';

module.exports = [
  r('trojan-source-bidi-control', 'Bidirectional control character in source code', 'CWE-451', 'high', 'high',
    /[\u202A-\u202E\u2066-\u2069]/,
    'Unicode direction overrides (U+202A-202E, U+2066-2069) change how code is displayed: a reviewer sees one thing, the compiler another (Trojan Source, CVE-2021-42574). They are also detected inside comments.',
    'Remove the characters (or escape them as \\u202E in strings) and block them in CI and code review tools.',
    [
      { lang: 'javascript', code: 'if (accessLevel != "user' + RLO + ' ' + LRI + '// Check if admin' + PDI + ' ' + LRI + '") {' },
      { lang: 'python', code: 'access_level = "user"\nif access_level != "none' + RLO + LRI + '": # Check if admin' + PDI + LRI },
      { lang: 'c_cpp', code: '/*' + RLO + ' } ' + LRI + 'if (isAdmin)' + PDI + ' ' + LRI + ' begin admins only */' },
      { lang: 'solidity', code: 'string memory label = "abc' + RLO + 'def";' }
    ],
    [
      { lang: 'javascript', code: 'const label = "\\u202E is escaped here";' },
      { lang: 'python', code: 'name = "\u0645\u0631\u062D\u0628\u0627"  # Arabic text without control characters' }
    ],
    { languages: ALL, category: 'Software Supply Chain', owasp: INTEG }),
  r('invisible-identifier-character', 'Zero-width character inside an identifier', 'CWE-451', 'medium', 'medium',
    /(?<![\w$\u200B-\u200D\u2060\uFEFF])[A-Za-z_$][\w$]*[\u200B-\u200D\u2060\uFEFF][\w$]*\s*(?:=|\(|:)/,
    'Zero-width characters make two different identifiers look identical, which can hide a shadowed variable or a look-alike function.',
    'Remove zero-width characters from identifiers and enable lint rules that reject them.',
    [{ lang: 'javascript', code: 'const is' + ZWSP + 'Admin = true;' }, { lang: 'python', code: 'is' + ZWSP + 'admin = check(user)' }],
    [{ lang: 'javascript', code: 'const isAdmin = true;' }],
    { languages: ALL, category: 'Software Supply Chain', owasp: INTEG })
];
