'use strict';

const { makeRuleSet } = require('./_builder');

// A NULL check (or a hand-off to the caller) on the pointer captured in group
// 1: `p == NULL`, `NULL != p`, `!p`, `if (p)`, `return p;`, `assert(p)`,
// `CHECK_ALLOC(p)`...
const NULL_CHECK =
  '(?:\\b\\1\\s*[!=]=\\s*(?:\\w*NULL|nullptr|0)\\b' +
  '|\\b(?:\\w*NULL|nullptr)\\s*[!=]=\\s*[\\w.>-]*\\b\\1\\b' +
  '|!\\s*\\(?\\s*[\\w.>-]*\\b\\1\\b(?!\\s*(?:->|\\.|\\[|\\())' +
  '|\\bif\\s*\\(\\s*[\\w.>-]*\\b\\1\\s*\\)' +
  '|\\breturn\\s+[\\w.>-]*\\b\\1\\s*;' +
  '|\\b(?:assert|[A-Z_]*(?:CHECK|ASSERT|ENSURE)[A-Z_]*)\\s*\\(\\s*[\\w.>-]*\\b\\1\\b)';

// `ptr = alloc(...);` with no NULL check (== NULL, == Z_NULL...) on the same
// line or the next six (several buffers often get allocated first and checked
// together). Used with spansLines / windowSize 7. The trailing lookahead needs
// two more lines inside the window, so a window that ends on the allocation
// line never reports it.
function allocWithoutCheck(fns) {
  return new RegExp(
    '\\b(\\w+)\\s*=\\s*(?:\\([\\w\\s*]{1,40}\\)\\s*)?(?:' + fns + ')\\s*\\((?:[^()\\n]|\\([^()\\n]*\\)){0,200}\\)\\s*;' +
    '(?!(?:[^\\n]{0,300}\\n){0,6}[^\\n]{0,300}?' + NULL_CHECK + ')' +
    '(?=[^\\n]*\\n[^\\n]*\\n)'
  );
}

// printf-family arg that's a variable instead of a literal format (ALL_CAPS
// names are macros holding a literal, skipped)
const FMT_ARG = '(?![A-Z_][A-Z0-9_]*\\s*\\))[\\w.>\\[\\]-]+\\s*\\)';

// Operands of a malloc size multiplication.
const VAR = '(?!sizeof\\b)(?![A-Z0-9_]+\\b)[A-Za-z_]\\w*(?:(?:->|\\.)\\w+){0,2}';
const DYN = '(?:' + VAR + '|\\(\\s*' + VAR + '\\s*[-+*]\\s*(?:' + VAR + '|\\d+)\\s*\\))';
const SIZ = '(?:sizeof\\s*\\(\\s*[^()\\n]{1,60}\\)|sizeof\\s+\\*?\\w+)';
const FACTOR = '(?:' + SIZ + '|' + DYN + '|\\d+)';

// all C/C++, where manual memory management makes these functions dangerous.
// critical/high because an overflow in C/C++ often means arbitrary code
// execution, not just a crash.
module.exports = makeRuleSet(
  { category: 'Memory Safety', owasp: 'A06:2021 – Vulnerable and Outdated Components', languages: ['c_cpp'] },
  [
    {
      id: 'mem-strcpy',
      title: 'strcpy() with no size check',
      cwe: 'CWE-120',
      severity: 'high',
      // copying a short string literal isn't reported, its length is known when
      // the code is written
      pattern: /\b(?:strcpy|wcscpy|_tcscpy|_mbscpy|lstrcpy[AW]?|stpcpy)\s*\((?!(?:[^,()]|\([^()]*\))+,\s*L?"(?:[^"\\\n]|\\.){0,64}"\s*\))/,
      description: '`strcpy` (and its wide/TCHAR variants) does not check the destination buffer size: a source longer than expected causes a buffer overflow, potentially exploitable for arbitrary code execution.',
      remediation: 'Use a bounded copy that always terminates (`strlcpy`, `strcpy_s`, `snprintf(dst, sizeof dst, "%s", src)`) or a C++ `std::string`.'
    },
    {
      id: 'mem-strcat',
      title: 'strcat() with no size check',
      cwe: 'CWE-120',
      severity: 'high',
      pattern: /\b(?:strcat|wcscat|_tcscat|_mbscat|lstrcat[AW]?)\s*\((?!(?:[^,()]|\([^()]*\))+,\s*L?"(?:[^"\\\n]|\\.){0,64}"\s*\))/,
      description: '`strcat` concatenates without checking available space in the destination buffer, exposing a buffer overflow.',
      remediation: 'Use `strlcat(dst, src, sizeof dst)`, `strcat_s` or `std::string::append`; with `strncat`, pass the remaining space (`sizeof dst - strlen(dst) - 1`), not the buffer size.'
    },
    {
      id: 'mem-gets',
      title: 'Use of gets()',
      cwe: 'CWE-242',
      severity: 'critical',
      pattern: /\b(?:gets|_getws)\s*\(/,
      description: '`gets()` is officially removed from C11 because it CANNOT limit the size of the input read: a buffer overflow is almost guaranteed against attacker-controlled input.',
      remediation: 'Use `fgets(buf, sizeof(buf), stdin)`, which accepts a maximum size (or `gets_s`).'
    },
    {
      id: 'mem-sprintf',
      title: 'sprintf() with no size limit',
      cwe: 'CWE-120',
      severity: 'high',
      pattern: /(?<!fmt::)\bsprintf\s*\(/,
      description: '`sprintf` writes to the destination buffer without knowing its size: a formatted string longer than expected overflows the buffer.',
      remediation: 'Use `snprintf(buf, sizeof(buf), ...)`, which explicitly bounds the size written.'
    },
    {
      id: 'mem-vsprintf',
      title: 'vsprintf() with no size limit',
      cwe: 'CWE-120',
      severity: 'high',
      pattern: /\bvsprintf\s*\(/,
      description: 'Same risk as `sprintf`: no control over the size written to the destination buffer.',
      remediation: 'Use `vsnprintf` with an explicit buffer size.'
    },
    {
      id: 'mem-format-string-printf',
      title: 'Non-literal format string passed to printf()',
      cwe: 'CWE-134',
      owasp: 'A03:2021 – Injection',
      severity: 'critical',
      pattern: new RegExp(
        '\\bprintf\\s*\\(\\s*' + FMT_ARG +
        '|\\b(?:fprintf|dprintf|sprintf)\\s*\\(\\s*[\\w.>\\[\\]-]+\\s*,\\s*' + FMT_ARG +
        '|\\bsnprintf\\s*\\(\\s*[\\w.>\\[\\]-]+\\s*,\\s*[^,;\\n]{1,60},\\s*' + FMT_ARG +
        '|\\bsyslog\\s*\\(\\s*[\\w|\\s]{1,60},\\s*' + FMT_ARG
      ),
      description: 'Passing a variable directly as the format string to `printf`/`fprintf`/`snprintf`/`syslog` (instead of a literal) allows a format-string attack (`%n`, `%s`, `%x`...) if that variable is user-controlled, leading to memory disclosure or code execution.',
      remediation: 'Always use a fixed literal format: `printf("%s", variable)` instead of `printf(variable)`.'
    },
    {
      id: 'mem-scanf-no-width',
      title: 'scanf("%s", ...) with no width limit',
      cwe: 'CWE-120',
      severity: 'high',
      pattern: /\b(?:scanf|wscanf)\s*\(\s*L?"[^"\n]*%(?:l?s|\[)|\b(?:fscanf|sscanf|fwscanf|swscanf)\s*\([^,\n]+,\s*L?"[^"\n]*%(?:l?s|\[)/,
      description: '`%s` or `%[...]` in the `scanf` family with no width limit (e.g. `%99s`) reads a string of arbitrary length into a fixed-size buffer, causing an overflow.',
      remediation: 'Always bound the conversion width: `scanf("%99s", buf)` with `buf` being 100 bytes (or read a line with `fgets` first).'
    },
    {
      id: 'mem-strncpy-no-null',
      title: 'strncpy() with no guaranteed NUL termination',
      cwe: 'CWE-170',
      severity: 'medium',
      spansLines: true,
      windowSize: 3,
      pattern: /\bstrncpy\s*\(\s*([\w.>-]{1,60}?)\s*,(?:[^;()\n]|\([^()\n]*\)){1,200}\)\s*;(?![\s\S]{0,400}?(?:\b\1\s*\[[^\]\n]{1,80}\]\s*=\s*(?:'\\0'|'\\x00'|0\b|NULL\b)|\*\s*\(\s*\1\s*\+[^)\n]{1,80}\)\s*=\s*(?:'\\0'|0\b)))(?=[^\n]*\n[^\n]*\n)/,
      description: '`strncpy` does NOT NUL-terminate the destination when the source is as long as the limit, and no explicit terminator is written on the next lines: subsequent functions reading the string may read past the buffer.',
      remediation: "Explicitly force termination right after the copy: `buf[sizeof(buf) - 1] = '\\0';`, or use `strlcpy`/`snprintf`, which always terminate."
    },
    {
      id: 'mem-alloca',
      title: 'alloca() with a non-constant size',
      cwe: 'CWE-789',
      severity: 'medium',
      pattern: /\balloca\s*\((?!\s*\d+\s*\)|\s*sizeof\s*\(?[\w\s*]+\)?\s*\))/,
      description: '`alloca()` allocates on the stack with no failure check: a size depending on external input can exhaust or jump over the stack (stack clash), crashing the process or corrupting memory.',
      remediation: 'Use `malloc`/`free` (heap) for any size depending on external input, with a verified maximum limit.'
    },
    {
      id: 'mem-malloc-no-check',
      title: 'malloc() result used without a NULL check',
      cwe: 'CWE-690',
      severity: 'low',
      spansLines: true,
      windowSize: 7,
      pattern: allocWithoutCheck('malloc|calloc'),
      description: '`malloc`/`calloc` return `NULL` on allocation failure, and no NULL check follows within the next six lines. Using the pointer without checking causes a null-pointer dereference (crash), potentially exploitable depending on context.',
      remediation: 'Check `if (ptr == NULL) { /* handle error */ }` immediately after `malloc`.'
    },
    {
      id: 'mem-free-no-null',
      title: 'Pointer used again after free()',
      cwe: 'CWE-416',
      severity: 'high',
      confidence: 'medium',
      spansLines: true,
      windowSize: 8,
      // free(p); ... then p read, written, passed on or freed again, before a
      // reset (p = ...), a return/goto/break or the end of the block.
      pattern: /\bfree\s*\(\s*(\w+(?:(?:->|\.)\w+){0,3})\s*\)\s*;(?:(?!\breturn\b|\bgoto\b|\bbreak\b|\bcontinue\b|\bexit\s*\(|\n[ \t]*\}|(?<![\w.>])\1\s*=(?!=))[\s\S]){0,400}?(?<![\w.>])\1(?!\w|\s*=(?!=))/,
      description: 'The pointer is freed, then used again in the same block (read, written, passed to a function or freed a second time) without being reset first: a use-after-free or double free, a frequently exploited vulnerability class.',
      remediation: 'Do not touch a pointer after free(). Follow `free(ptr);` with `ptr = NULL;` so an accidental reuse becomes a NULL dereference (and a second free a no-op) instead of a use-after-free.'
    },
    {
      id: 'mem-strtok-thread-unsafe',
      title: 'strtok() is not thread-safe',
      category: 'Race Condition',
      owasp: 'A04:2021 – Insecure Design',
      cwe: 'CWE-663',
      severity: 'low',
      confidence: 'low',
      pattern: /\bstrtok\s*\(/,
      description: '`strtok` keeps its position in hidden static state: in a multi-threaded program, two threads using it at the same time (or a nested tokenizing loop) corrupt each other\'s state.',
      remediation: 'Use `strtok_r` (POSIX) or `strtok_s` (C11/MSVC), which take an explicit state pointer, in any multi-threaded or re-entrant code.'
    },
    {
      id: 'mem-memcpy-user-size',
      title: 'memcpy() with a length taken from input data',
      cwe: 'CWE-120',
      severity: 'high',
      confidence: 'low',
      pattern: /\bmem(?:cpy|move)\s*\([^,\n]+,[^,\n]+,\s*(?:(?:ntoh[sl]|be(?:16|32|64)toh|le(?:16|32|64)toh|atoi|atol|strtou?ll?)\s*\(|[\w\][]+(?:->|\.)\w*(?:len|length|size|sz|count)\w*\s*\))/i,
      description: 'The copy length comes straight from a length field of a received structure/packet or from a converted string (`ntohs`, `atoi`...). Without a visible check against the destination size, an attacker who controls that length causes an overflow or over-read (Heartbleed-style).',
      remediation: 'Verify the length never exceeds the destination buffer (and the source data actually received) before any `memcpy`, e.g. `if (len > sizeof(dst)) return -1;`.'
    },
    {
      id: 'mem-system-format',
      title: 'Buffer formatted by sprintf then passed to system()',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'critical',
      spansLines: true,
      windowSize: 6,
      pattern: /\bsn?printf\s*\(\s*(\w+)\s*,[^;\n]{0,200}?"[^"\n]*%[-+ #0-9.]*s[^"\n]*"[^;\n]{0,200};(?:(?!\b\1\s*=(?!=))[\s\S]){0,300}?\b(?:system|popen)\s*\(\s*\1\s*[,)]/,
      description: 'A shell command is built with `sprintf`/`snprintf` from a `%s` string argument and then run with `system()`/`popen()`: shell metacharacters in that string (`;`, `|`, `$(...)`) inject additional commands.',
      remediation: 'Do not build shell commands dynamically; use `execve`/`execvp` (or `posix_spawn`) with separate arguments.'
    },
    {
      id: 'mem-realloc-self-assign',
      title: 'realloc() reassigned directly to the original pointer',
      cwe: 'CWE-401',
      severity: 'low',
      confidence: 'low',
      pattern: /(?<![\w>.-])(\w+(?:(?:->|\.)\w+){0,3})\s*=\s*(?:\([\w\s*]{1,40}\)\s*)?realloc\s*\(\s*\1\s*,/,
      description: 'If `realloc` fails it returns `NULL`, but the original memory block remains valid. Reassigning directly to the same pointer loses the only reference to that block on failure: a guaranteed memory leak on error.',
      remediation: 'Use a temporary pointer: `void *tmp = realloc(ptr, size); if (tmp) ptr = tmp;`.'
    },
    {
      id: 'mem-integer-overflow-malloc',
      title: 'Unchecked multiplication in a malloc() argument',
      category: 'Integer Overflow',
      cwe: 'CWE-680',
      severity: 'medium',
      pattern: new RegExp('\\bmalloc\\s*\\(\\s*(?:' + DYN + '\\s*\\*\\s*' + FACTOR + '|(?:' + SIZ + '|\\d+)\\s*\\*\\s*' + DYN + ')(?:\\s*\\*\\s*' + FACTOR + ')?\\s*\\)'),
      description: 'Multiplying a variable count inside `malloc(n * size)` can overflow if `n` is user-controlled, resulting in a smaller-than-expected allocation and a subsequent buffer overflow.',
      remediation: 'Use `calloc(n, size)`, which checks the multiplication for overflow, or validate `n <= SIZE_MAX / size` before multiplying.'
    },
    {
      id: 'mem-strcmp-timing',
      title: 'strcmp()/memcmp() used to compare a secret (timing attack)',
      category: 'Weak Cryptography',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-208',
      severity: 'low',
      pattern: /\b(?:strn?cmp|memcmp|strn?casecmp)\s*\((?:[^;"\n()]|"[^"\n]*"|\([^()\n]*\)){0,200}?\b\w*(?:password|passwd|secret|token|hmac|signature|digest|api_?key)\w*\b/i,
      description: '`strcmp`/`memcmp` stop at the first differing byte: response time varies with the number of correct leading characters, which can allow guessing a secret, token or MAC byte by byte (timing attack).',
      remediation: 'Use a constant-time comparison (OpenSSL `CRYPTO_memcmp`, libsodium `sodium_memcmp`, `timingsafe_bcmp`) to compare secrets.'
    },
    {
      id: 'mem-strdup-no-check',
      title: 'strdup() result used without a check',
      cwe: 'CWE-690',
      severity: 'low',
      spansLines: true,
      windowSize: 7,
      pattern: allocWithoutCheck('strn?dup|_strdup|wcsdup'),
      description: '`strdup` allocates memory internally and, like `malloc`, returns `NULL` on failure; no NULL check follows within the next six lines. Not checking this case leads to a null-pointer dereference.',
      remediation: 'Check `if (copy == NULL) { /* handle error */ }` after any call to `strdup`.'
    },
    {
      id: 'mem-array-index-user',
      title: 'Array indexing with an unbounded user-supplied index',
      cwe: 'CWE-129',
      severity: 'high',
      pattern: /\[\s*(?:atoi|atol|atoll|strtol|strtoul|strtoll|strtoull)\s*\([^)\n]*\)\s*\]/,
      description: 'Directly using the result of `atoi`/`strtol` (i.e. converted user input) as an array index, without checking it stays in bounds, allows an out-of-bounds read/write.',
      remediation: 'Convert into a variable first and validate that it falls within `[0, array_size)` before using it as an index.'
    },
    {
      id: 'mem-double-free-pattern',
      title: 'Same pointer freed twice in the function',
      cwe: 'CWE-415',
      severity: 'high',
      spansLines: true,
      windowSize: 15,
      pattern: /\bfree\s*\(\s*(\w+(?:(?:->|\.)\w+){0,3})\s*\)\s*;(?:(?!\b\1\s*=(?!=)|\breturn\b|\bgoto\b|\bbreak\b|\bcontinue\b|\belse\b|\bexit\s*\(|\babort\s*\(|\blongjmp\s*\()[\s\S]){0,300}?\bfree\s*\(\s*\1\s*\)\s*;/,
      description: 'The same pointer is freed twice with no reassignment, return or branch in between (double free): this corrupts the memory allocator and is a classic exploitation primitive, potentially leading to code execution.',
      remediation: 'Set the pointer to `NULL` after the first `free`: a subsequent `free(NULL)` is then a guaranteed no-op per the C standard.'
    },
    {
      id: 'mem-fixed-buffer-loop-copy',
      title: 'Character-by-character copy into a fixed-size buffer with no bound',
      cwe: 'CWE-787',
      severity: 'medium',
      confidence: 'low',
      spansLines: true,
      windowSize: 8,
      pattern: /\bfor\s*\(\s*(?:\w+\s+)?(\w+)\s*=[^;\n]{0,60};\s*\1\s*<\s*strlen\s*\(\s*(\w+)\s*\)\s*;[^)\n]{0,60}\)\s*\{?[^}]{0,200}?\b(?!\2\s*\[)\w+\s*\[\s*\1\s*\]\s*=(?!=)/,
      description: 'A loop that copies character by character into another buffer up to `strlen(source)`, without comparing the index to the destination buffer size, can write past that buffer if the source is longer than expected.',
      remediation: 'Bound the loop by the destination size as well (`i < strlen(src) && i < sizeof(dst) - 1`) and terminate the destination.'
    }
  ]
);
