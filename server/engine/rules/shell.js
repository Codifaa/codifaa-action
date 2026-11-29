'use strict';

const { makeRuleSet } = require('./_builder');

// one unit of a command substitution body: a plain char, an escape, a
// single-quoted string, or a double-quoted string that doesn't open a nested
// $(...) itself. A variable inside a quoted unit is never reported.
const SUBST_UNIT = '(?:[^()"\'`\\n\\\\]|\\\\.|"(?:[^"\\n$\\\\]|\\\\.|\\$(?!\\())*"|\'[^\'\\n]*\')';
const SUBST_UNIT_BT = '(?:[^`"\'\\n\\\\]|\\\\.|"(?:[^"\\n$\\\\`]|\\\\.|\\$(?!\\())*"|\'[^\'\\n]*\')';
const SHELL_VAR = '\\$\\{?(?:[A-Za-z_]\\w*|\\d)';

module.exports = makeRuleSet(
  { languages: ['shell'] },
  [
    {
      id: 'shell-curl-pipe-bash',
      title: 'curl | bash (remote script piped directly into a shell)',
      category: 'Software Supply Chain',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-494',
      severity: 'critical',
      pattern: /\b(?:curl|wget)\b[^|\n]{0,500}\|\s*(?:sudo(?:\s+-\S+)*\s+)?(?:env\s+\S+=\S*\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+(?:-\w+\s+)*["']?\$\(\s*(?:curl|wget)\b|\b(?:ba|z)?sh\s+<\(\s*(?:curl|wget)\b/,
      description: 'Piping a downloaded script straight into a shell (`curl | sh`, `sh -c "$(curl ...)"`, `bash <(curl ...)`) executes it with no review and no integrity check. If the remote server is compromised, redirected, or the connection is tampered with, this runs arbitrary code immediately.',
      remediation: 'Download the script first, verify a published checksum or signature, inspect it, then run it as a separate step.'
    },
    {
      id: 'shell-eval-variable',
      title: 'eval on a variable',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'critical',
      pattern: /\beval\s+(?:"?\$\{?\w+|"[^"\n]*\$\{?[A-Za-z_]\w*)/,
      description: '`eval` re-parses and executes its argument as shell code. If the variable it expands can be influenced by user input, environment variables, or file contents, this is arbitrary command execution.',
      remediation: 'Avoid `eval` entirely; use an array and call the command directly (`"${cmd[@]}"`), or a `case` statement for a fixed set of allowed actions.'
    },
    {
      id: 'shell-unquoted-var-dangerous-cmd',
      title: 'Unquoted variable expansion in rm/mv/cp',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-88',
      severity: 'high',
      confidence: 'medium',
      pattern: /\b(?:rm|mv|cp)\s+(?:-[\w-]*\s+){0,5}\$\{?\w+/,
      description: 'An unquoted variable passed to `rm`/`mv`/`cp` is subject to word-splitting and glob expansion by the shell. A value containing spaces, `*`, or a leading `-` turns a single intended argument into several unintended ones (argument injection), and an empty value can turn `rm -rf $DIR/` into `rm -rf /`.',
      remediation: 'Always quote variable expansions and end options with `--`: `rm -rf -- "${DIR:?}/"` instead of `rm -rf $DIR/`.'
    },
    {
      id: 'shell-command-substitution-unsanitized',
      title: 'Command substitution built from an unquoted variable',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'medium',
      confidence: 'medium',
      pattern: new RegExp(
        '\\$\\((?!\\()' + SUBST_UNIT + '{0,200}?' + SHELL_VAR +
        '|\\$\\(\\s*(?:eval|(?:ba|z|da)?sh\\s+(?:-\\w+\\s+)*-c)\\s+["\']?[^"\'\\n)]*' + SHELL_VAR +
        // a backtick that opens a substitution: not escaped, not inside '...',
        // and with an even number of backticks before it (so not the closing
        // one). (?=`) first so the parity lookbehinds only run on backticks,
        // and they're bounded so a long line can't make them quadratic.
        "|(?=`)(?<!\\\\)(?<=^(?:[^'\\n]{0,300}'[^'\\n]{0,300}'){0,8}[^'\\n]{0,300})(?<=^(?:[^`\\n]{0,300}`[^`\\n]{0,300}`){0,8}[^`\\n]{0,300})`" + SUBST_UNIT_BT + '{0,200}?' + SHELL_VAR
      ),
      description: 'A variable is expanded unquoted inside `$(...)` or backticks (or passed through `eval`/`sh -c` there): word splitting and globbing let its content inject extra arguments into the command, and a variable used as the command itself (`$($cmd)`) lets whoever controls it choose the program that runs.',
      remediation: 'Quote every expansion inside the substitution (`$(basename "$file")`), never run a variable as the command, and validate values against an allowlist before using them in commands.'
    },
    {
      id: 'shell-ssh-no-host-key-check',
      title: 'StrictHostKeyChecking disabled',
      category: 'Insecure TLS / Crypto Configuration',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-322',
      severity: 'high',
      pattern: /StrictHostKeyChecking(?:\s*=\s*|\s+)(?:no|off)\b/i,
      description: 'Disabling host key checking removes SSH/SCP protection against man-in-the-middle attacks: the client performs the key exchange with any server claiming to be the intended host, without authenticating it.',
      remediation: 'Leave host key checking enabled and manage known_hosts properly (provision it ahead of time in automation with `ssh-keyscan` output you verified, or use `StrictHostKeyChecking=accept-new`).'
    },
    {
      id: 'shell-curl-insecure-flag',
      title: 'curl/wget with TLS verification disabled',
      category: 'Insecure TLS / Crypto Configuration',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-295',
      severity: 'high',
      pattern: /\bcurl\b[^\n]*\s(?:-[a-zA-Z]*k[a-zA-Z]*|--insecure)(?=\s|$)|\bwget\b[^\n]*\s--no-check-certificate\b/,
      description: 'These flags (`-k`, `--insecure`, `--no-check-certificate`) disable TLS certificate validation for the request, exposing it to interception and tampering.',
      remediation: 'Remove the flag; if an internal/self-signed certificate is involved, point curl/wget at the correct CA bundle (`--cacert`, `--ca-certificate`) instead of disabling verification.'
    },
    {
      id: 'shell-world-writable-chmod',
      title: 'chmod granting write access to all users',
      category: 'Insecure File Permissions',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-732',
      severity: 'medium',
      pattern: /\bchmod\s+(?:-[a-zA-Z]+\s+)*(?:(?:0|[2460])?[0-7]{2}[2367]\b|[ugo]*[ao][ugo]*\+[rwxXst]*w)/,
      description: 'Granting write access to every user on the system (`777`, `666`, `o+w`...), including unrelated services and, on a shared or compromised host, an attacker, is almost never actually required.',
      remediation: 'Grant the minimum permissions the use case needs, typically 750 or 640 for files that only the owner and group should write to (1777 with the sticky bit for shared temp directories).'
    },
    {
      id: 'shell-hardcoded-secret',
      title: 'Hardcoded password / secret in a shell script',
      category: 'Hardcoded Secrets',
      owasp: 'A07:2021 – Identification and Authentication Failures',
      cwe: 'CWE-798',
      severity: 'high',
      pattern: /(?:^|[^\w$])[A-Za-z0-9_]{0,40}(?:PASSWORD|PASSWD|SECRET|API_?KEY|ACCESS_?KEY|TOKEN|PRIVATE_?KEY)(?![A-Za-z])\s*=\s*["']?(?![$`(]|(?:true|false|yes|no|null|none)\b)[^\s"'$`]{4,}/i,
      description: 'A credential embedded directly in a shell script will end up in the Git history and in every place the script is copied (including CI logs, if the script is ever echoed).',
      remediation: 'Read secrets from environment variables injected at runtime by the CI/CD platform or a secrets manager (`"${DB_PASSWORD:?}"`), never hardcoded in the script.'
    },
    {
      id: 'shell-mysql-inline-password',
      title: 'Database password passed inline on the command line',
      category: 'Sensitive Data Exposure',
      owasp: 'A07:2021 – Identification and Authentication Failures',
      cwe: 'CWE-214',
      severity: 'medium',
      pattern: /\b(?:mysql\w*|mariadb\w*)\b[^\n]*\s(?:-p['"]?[^\s'"-]|--password=['"]?[^\s'"])|\b(?:mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport)\b[^\n]*\s(?:-p|--password)[\s=]+['"]?[^\s'"-]|\bsshpass\s+-p\s*['"]?[^\s'"-]|\bpostgres(?:ql)?:\/\/[^:\s/@]+:[^@\s/]+@/,
      description: 'A password passed directly as a command-line argument (or inside a connection URI) is visible to any other user on the system via `ps`, and often ends up recorded in shell history and CI logs.',
      remediation: 'Use the tool\'s credentials-file option (MySQL `--defaults-extra-file`, `~/.pgpass`, mongosh config) or an environment variable (`MYSQL_PWD`, `PGPASSWORD`) instead of a command-line flag.'
    },
    {
      id: 'shell-sql-injection-inline',
      title: 'SQL command built from a shell variable',
      category: 'SQL Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-89',
      severity: 'critical',
      pattern: /\bmysql\w*\b[^\n]*\s-e\s*"[^"\n]*\$\{?\w|\bpsql\b[^\n]*\s(?:-c|--command(?:=|\s+))\s*"[^"\n]*\$\{?\w|\bsqlite3\b[^\n]*"[^"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|select|insert|update|delete)\b[^"\n]*\$\{?\w/,
      description: 'Interpolating a shell variable directly into a double-quoted SQL statement (`mysql -e`, `psql -c`, `sqlite3`) allows SQL injection exactly as it would in any application code, if that variable is influenced by external input.',
      remediation: 'Pass values as client-side variables (`psql -v id="$ID" -c \'... :id\'` via a script file), or strictly validate the variable (e.g. digits only) before interpolating it.'
    },
    {
      id: 'shell-insecure-temp-file',
      title: 'Predictable temp file path instead of mktemp',
      category: 'Insecure Temporary File',
      owasp: 'A01:2021 – Broken Access Control',
      cwe: 'CWE-377',
      severity: 'low',
      confidence: 'low',
      pattern: /(?:>>?|\btee\s+(?:-a\s+)?|=)\s*["']?\/tmp\/[\w.-]*\$(?:\$|RANDOM\b|\{RANDOM\})/,
      description: 'A temp file named from the process ID (`$$`) or `$RANDOM` is predictable: another local process can race to create the same path first (symlink attack) or read the file before it\'s cleaned up.',
      remediation: 'Use `mktemp` (or `mktemp -d`) to create temp files with an unpredictable, safely-created name.'
    },
    {
      id: 'shell-download-then-execute-no-verify',
      title: 'Downloaded file executed with no checksum verification',
      category: 'Software Supply Chain',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-494',
      severity: 'medium',
      spansLines: true,
      windowSize: 5,
      pattern: /\b(?:curl|wget)\b[^\n]*\s-(?:[a-zA-Z]*[oO]|-output(?:-document)?)[\s=]*["']?[\w./-]+\.(?:sh|bash|run|bin)\b["']?(?:(?!sha(?:1|256|512)?sum|shasum|gpg|cosign|minisign|openssl\s+dgst|b2sum|md5sum)[\s\S]){0,200}?(?:\bchmod\s+(?:[ugoa]*\+x|[0-7]?[1357][0-7]{2})\b|\b(?:ba|z)?sh\s+["']?(?:\.\/)?[\w./-]*\.(?:sh|bash)\b)/,
      description: 'A script or installer is downloaded and made executable (or run) without verifying its checksum or signature, trusting the download\'s integrity entirely to the network and the remote host.',
      remediation: 'Verify a published checksum (`sha256sum -c`) or GPG signature before making the downloaded file executable.'
    }
  ]
);
