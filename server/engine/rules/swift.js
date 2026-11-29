'use strict';

const { makeRuleSet } = require('./_builder');

// `/bin/sh -c <dynamic command>` pieces for Process.
const SHELL_URL = '(?:\\.executableURL\\s*=\\s*URL\\s*\\(\\s*fileURLWithPath:\\s*|\\.launchPath\\s*=\\s*)"\\/(?:usr\\/)?bin\\/(?:ba|z)?sh"';
const DYN_C_ARGS = '\\.arguments\\s*=\\s*\\[\\s*"-c"\\s*,\\s*(?:"[^"\\n]*\\\\\\(|"[^"\\n]*"\\s*\\+|[a-zA-Z_])';

module.exports = makeRuleSet(
  { languages: ['swift'] },
  [
    {
      id: 'swift-userdefaults-sensitive',
      title: 'Sensitive value stored in UserDefaults',
      category: 'Insecure Client Storage',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-312',
      severity: 'high',
      pattern: /\b(?:UserDefaults\.standard|defaults|userDefaults)\.set\s*\((?!\s*(?:true|false)\b)\s*[^,\n]{1,120},\s*forKey:\s*(?:"[^"\n]*|[\w.]*)(?<!device|push|fcm|apns)(?:password|token|secret|api_?key|credential)/i,
      description: '`UserDefaults` stores data in an unencrypted plist file on disk. It is not designed to hold credentials, tokens, or other secrets, which can be read by anyone with filesystem access to the device (e.g. on a jailbroken device, or via backup extraction).',
      remediation: 'Store credentials and tokens in the iOS Keychain (`Security` framework), which is encrypted and access-controlled, instead of `UserDefaults`.'
    },
    {
      id: 'swift-force-unwrap-network-response',
      title: 'Force-try (try!) on decoding network data',
      category: 'Improper Error Handling',
      owasp: 'A04:2021 – Insecure Design',
      cwe: 'CWE-248',
      severity: 'medium',
      pattern: /\btry!\s+(?:JSONDecoder\s*\(\s*\)|JSONSerialization|PropertyListDecoder\s*\(\s*\)|PropertyListSerialization|\w*[Dd]ecoder\b)/,
      description: 'Force-trying a decode call on network data crashes the app whenever the server (or an attacker performing a MITM/response-tampering attack) returns anything other than the exact expected shape: a client-side denial of service triggerable from the network.',
      remediation: 'Use `try?` with explicit `nil` handling, or a `do`/`catch` block, instead of `try!` on any data that came from the network.'
    },
    {
      id: 'swift-sqlite-exec-concat',
      title: 'sqlite3_exec with a concatenated/interpolated query',
      category: 'SQL Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-89',
      severity: 'critical',
      pattern: /\bsqlite3_(?:exec|prepare(?:_v2|_v3)?)\s*\(\s*\w+\s*,\s*(?:"[^"\n]*"\s*\+|"[^"\n]*\\\()/,
      description: 'Building the SQL text via concatenation or string interpolation before passing it to `sqlite3_exec`/`sqlite3_prepare_v2` allows SQL injection against the local database, exactly as it would against a server-side database.',
      remediation: 'Use `sqlite3_prepare_v2` with `?` placeholders and `sqlite3_bind_text`/`sqlite3_bind_int` bound parameters instead of building the SQL string manually.'
    },
    {
      id: 'swift-sqlite-var-then-exec',
      title: 'SQL string built via concatenation, executed a few lines later',
      category: 'SQL Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-89',
      severity: 'critical',
      spansLines: true,
      windowSize: 8,
      pattern: /\b(?:let|var)\s+(\w+)\s*=\s*"(?:[^"\n]*"\s*\+|[^"\n]*\\\()[\s\S]{0,300}?\bsqlite3_(?:exec|prepare(?:_v2|_v3)?)\s*\(\s*\w+\s*,\s*\1\b/,
      description: 'The query string is assembled by concatenation or interpolation into a variable first, then passed to `sqlite3_exec`/`sqlite3_prepare_v2` a few lines later. The dangerous concatenation is easy to miss when it isn\'t inline in the same call, but the risk is identical.',
      remediation: 'Use `sqlite3_prepare_v2` with bound parameters instead of concatenating the SQL string into a variable at all, however far from the execution call it happens.'
    },
    {
      id: 'swift-process-launch-shell',
      title: 'Process launched via /bin/sh -c with a dynamic command',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'critical',
      spansLines: true,
      windowSize: 8,
      pattern: new RegExp(
        SHELL_URL + '[\\s\\S]{0,300}?' + DYN_C_ARGS + '|' + DYN_C_ARGS + '[\\s\\S]{0,300}?' + SHELL_URL +
        '|launchPath:\\s*"\\/(?:usr\\/)?bin\\/(?:ba|z)?sh"\\s*,\\s*arguments:\\s*\\[\\s*"-c"\\s*,\\s*(?:"[^"\\n]*\\\\\\(|"[^"\\n]*"\\s*\\+|[a-zA-Z_])'
      ),
      description: 'Launching a shell (`/bin/sh -c`) with a command string built by concatenation, interpolation or from a variable reintroduces shell-metacharacter injection in a macOS/iOS Swift process.',
      remediation: 'Launch the target executable directly with its arguments passed as a plain array, without going through a shell interpreter.'
    },
    {
      id: 'swift-webview-hardcoded-http',
      title: 'WebView loading a hardcoded plain-HTTP URL',
      category: 'Insecure Transport',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-319',
      severity: 'medium',
      pattern: /\.(?:load|loadRequest)\s*\(\s*(?:URLRequest\s*\(\s*url:\s*)?URL\s*\(\s*string:\s*"http:\/\/(?!localhost\b|127\.0\.0\.1\b)/,
      description: 'Loading a hardcoded `http://` URL in a WKWebView/UIWebView sends that traffic unencrypted, exposing it to interception and manipulation (script injection into the page) on the network path.',
      remediation: 'Use `https://` for any URL loaded in a WebView; if a specific insecure domain is truly required, add a narrow, justified App Transport Security exception for that domain only.'
    },
    {
      id: 'swift-keychain-accessible-always',
      title: 'Keychain item stored with kSecAttrAccessibleAlways',
      category: 'Insecure Client Storage',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-922',
      severity: 'medium',
      pattern: /\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b/,
      description: 'These accessibility levels (deprecated by Apple) make the Keychain item readable even while the device is locked, and `kSecAttrAccessibleAlways` also lets it migrate through backups, weakening protection for the stored secret.',
      remediation: 'Use `kSecAttrAccessibleWhenUnlockedThisDeviceOnly` (or another `ThisDeviceOnly` variant appropriate to the use case) instead.'
    },
    {
      id: 'swift-basic-auth-http',
      title: 'HTTP Basic authentication header without enforced HTTPS',
      category: 'Broken Authentication',
      owasp: 'A07:2021 – Identification and Authentication Failures',
      cwe: 'CWE-522',
      severity: 'medium',
      confidence: 'low',
      pattern: /\b(?:setValue|addValue)\s*\(\s*"Basic\s|"Authorization"\s*:\s*"Basic\s/,
      description: 'HTTP Basic authentication only base64-encodes credentials (not encrypted). If the request is not guaranteed to go over HTTPS (ATS exception, `http://` URL), credentials can be intercepted in transit.',
      remediation: 'Ensure the request URL is always `https://`, or migrate to a token-based authentication scheme.'
    }
  ]
);
