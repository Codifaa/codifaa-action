'use strict';

const { makeRuleSet } = require('./_builder');

// inside a JSX/HTML tag: any char except '>', but an arrow function's '=>'
// doesn't end the tag
const TAG_CHAR = '(?:=>|[^>])';

// JS regex literal pieces: one unit (plain char, escape or char class), and a
// group nested one level inside another
const RX_UNIT = '(?:[^()\\n\\\\\\[\\/]|\\\\.|\\[(?:[^\\]\\n\\\\]|\\\\.)*\\])';
const RX_GROUP = '\\((?:\\?:)?' + RX_UNIT + '{0,60}\\)';

module.exports = makeRuleSet(
  { languages: ['javascript', 'typescript'] },
  [
    // ---------- Prototype Pollution ----------
    {
      id: 'proto-merge-user-input',
      title: 'Recursive merge/extend with a user-controlled object',
      category: 'Prototype Pollution',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-1321',
      severity: 'high',
      pattern: /\b(?:merge|mergeWith|extend|deepMerge|defaultsDeep|deepExtend|mergeDeep)\s*\(\s*(?:true\s*,\s*)?(?:\{\s*\}|[\w.]+)\s*,\s*req\.(?:body|query|params)\b|\b(?:_|lodash)\.(?:set|setWith)\s*\(\s*[\w.]+\s*,\s*req\.(?:body|query|params)\b/,
      description: 'Recursively merging a request object into an application object (or setting a request-supplied path with `_.set`) allows Prototype Pollution with hand-written merges and older lodash/jQuery/extend versions: an attacker injects `__proto__`/`constructor.prototype` keys to alter the application\'s global behavior.',
      remediation: 'Merge only an allowlist of expected fields, use a merge that blocks `__proto__`/`constructor`/`prototype` (lodash 4.17.21+), or merge into `Object.create(null)`.'
    },
    {
      id: 'proto-bracket-access-dynamic-key',
      title: 'Dynamic assignment obj[req.body.key] = value',
      category: 'Prototype Pollution',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-1321',
      severity: 'high',
      pattern: /\b\w+(?:\[[^\]\n]{1,80}\]){0,3}\[\s*req\.(?:body|query|params)\.\w+\s*\](?:\[[^\]\n]{1,80}\]){0,3}\s*=(?!=)/,
      description: 'Using a user-supplied key to index an object in an assignment allows writing to `__proto__` if the key is not filtered; with two levels (`obj[a][b] = v`) this pollutes the global Object prototype.',
      remediation: 'Validate the key against an allowlist, reject `__proto__`, `constructor` and `prototype`, or store user-keyed data in a `Map`.'
    },
    {
      id: 'proto-json-parse-then-merge',
      title: 'JSON.parse followed by a merge with no key validation',
      category: 'Prototype Pollution',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-1321',
      severity: 'medium',
      spansLines: true,
      windowSize: 4,
      pattern: /\b(?:const|let|var)\s+(\w+)\s*=\s*JSON\.parse\s*\((?!\s*JSON\.stringify)[^)\n]*\)[\s\S]{0,200}?\.(?:merge|mergeWith|defaultsDeep|assign|extend)\s*\([^)\n]*\b\1\b|\.(?:merge|mergeWith|defaultsDeep|assign|extend)\s*\([^;\n]*?\bJSON\.parse\s*\((?!\s*JSON\.stringify)/,
      description: 'Parsing external JSON and merging the result directly into an application object, with no filtering of dangerous keys, is a classic Prototype Pollution vector: `JSON.parse` creates a real `__proto__` key that deep merges (and even `Object.assign`) then apply.',
      remediation: 'Filter/validate the parsed JSON\'s keys before any merge (drop `__proto__`, `constructor`, `prototype`), or use `Object.create(null)` as the base.'
    },

    // ---------- ReDoS (Regular Expression Denial of Service) ----------
    {
      id: 'redos-nested-quantifiers',
      title: 'Regex with nested quantifiers (ReDoS risk)',
      category: 'ReDoS',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-1333',
      severity: 'medium',
      pattern: new RegExp(
        '(?:^|[=(,:!&|?{};[]|\\breturn)\\s*\\/(?![*\\/])(?:' + RX_UNIT + '|[()]){0,300}?' +
        '\\((?:\\?:)?(?:' + RX_UNIT + '|' + RX_GROUP + '){0,100}?[+*](?:' + RX_UNIT + '|' + RX_GROUP + '){0,100}\\)(?:[+*]|\\{\\d+,\\d*\\})'
      ),
      description: 'A regex literal contains a quantified group whose content is itself quantified, like `(a+)+` or `(\\w+\\s?)*`: a specially crafted input makes backtracking time explode (catastrophic backtracking, denial of service) even on a short string.',
      remediation: 'Rewrite the pattern so each character can be matched in only one way (no nested quantifiers), or validate untrusted input with a non-backtracking engine (RE2).'
    },
    {
      id: 'redos-user-input-in-regex',
      title: 'Regular expression built from user input',
      category: 'Regular Expression Injection (ReDoS)',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-1333',
      severity: 'medium',
      pattern: /\b(?:new\s+)?RegExp\s*\(\s*(?:req\.(?:query|body|params)|`[^`\n]*\$\{\s*req\.(?:query|body|params))/,
      description: 'Building a `RegExp` object directly from user input lets an attacker supply a pathological pattern causing a denial of service (ReDoS), on top of the pattern-injection risk.',
      remediation: 'Escape regex metacharacters in user input (`_.escapeRegExp`), or avoid building dynamic regexes from external input.'
    },

    // ---------- postMessage / origin ----------
    {
      id: 'postmessage-no-origin-check',
      title: 'Message listener with no event.origin check',
      category: 'Insecure postMessage',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-346',
      severity: 'medium',
      spansLines: true,
      windowSize: 8,
      pattern: /addEventListener\s*\(\s*['"]message['"]\s*,\s*(?:async\s+)?(?:function\b[^{\n]{0,60}\{|\(?[\w{},\s]{0,60}\)?\s*=>)(?!(?:[^\n]*\n){0,3}[^\n]*?(?:\borigin\b|\.source\b))(?=(?:[^\n]*\n){3})/,
      description: 'An inline `message` listener that does not check `event.origin` (or `event.source`) in its first lines accepts `postMessage` calls from ANY origin, including a malicious page or iframe, which can lead to data leakage or an unintended action.',
      remediation: 'Check `if (event.origin !== "https://expected-domain.com") return;` at the very start of the handler.'
    },
    {
      id: 'postmessage-wildcard-target',
      title: "postMessage sent with targetOrigin '*'",
      category: 'Insecure postMessage',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-346',
      severity: 'medium',
      pattern: /\.postMessage\s*\([^;\n]{0,300}?,\s*['"]\*['"]\s*(?:,[^)\n]*)?\)/,
      description: "Sending a message with `targetOrigin: '*'` lets any page (including a malicious one, if the target window has since navigated elsewhere) receive the data.",
      remediation: 'Specify the expected target origin explicitly instead of \'*\'.'
    },

    // ---------- JSONP ----------
    {
      id: 'jsonp-callback-injection',
      title: 'Unvalidated JSONP callback name',
      category: 'JSONP Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-79',
      severity: 'medium',
      spansLines: true,
      windowSize: 6,
      pattern: /req\.(?:query|params|body)\.(?:callback|cb|jsonp)\s*\+\s*['"`]\(|\$\{\s*req\.(?:query|params|body)\.(?:callback|cb|jsonp)\s*\}\(|\b(?:const|let|var)\s+(\w+)\s*=\s*req\.(?:query|params|body)\.(?:callback|cb|jsonp)\b(?:(?!\.test\s*\(|\.match\s*\(|\.replace\s*\(|saniti[sz]|valid)[\s\S]){0,300}?(?:\b\1\s*\+\s*['"`]\(|\$\{\s*\1\s*\}\()/,
      description: 'The request\'s `callback` parameter is written into the JSONP response without validating that it contains only identifier characters, which allows injecting arbitrary JavaScript into the response (XSS).',
      remediation: 'Use `res.jsonp()` (which sanitizes the callback), or validate the callback name with a strict regex (`/^[\\w$.]+$/`) before using it in the response.'
    },

    // ---------- target=_blank / window.opener ----------
    {
      id: 'target-blank-no-noopener',
      title: 'target="_blank" without rel="noopener"',
      category: 'Reverse Tabnabbing',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-1022',
      severity: 'low',
      confidence: 'low',
      spansLines: true,
      windowSize: 10,
      pattern: new RegExp(
        '<[A-Za-z][\\w.]*\\b(?=' + TAG_CHAR + '{0,600}?\\btarget\\s*=\\s*\\{?\\s*["\'`]_blank["\'`])' +
        '(?!' + TAG_CHAR + '{0,600}?\\brel\\s*=\\s*(?:\\{\\s*)?["\'`][^"\'`]*\\bno(?:opener|referrer)\\b|' + TAG_CHAR + '{0,600}?\\brel\\s*=\\s*\\{(?!\\s*["\'`]))' +
        TAG_CHAR + '{0,600}>'
      ),
      description: 'A `target="_blank"` link without `rel="noopener"` (or `noreferrer`) lets the opened page access `window.opener` in browsers that do not apply noopener by default: it can silently redirect the original tab to a phishing page (reverse tabnabbing).',
      remediation: 'Add `rel="noopener noreferrer"` to any `target="_blank"` link.'
    },

    // ---------- localStorage / sessionStorage of sensitive data ----------
    {
      id: 'storage-token-localstorage',
      title: 'Authentication token stored in localStorage',
      category: 'Insecure Client Storage',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-922',
      severity: 'medium',
      pattern: /\b(?:local|session)Storage\s*(?:\.setItem\s*\(\s*|\[\s*|\.)['"`]?[\w.-]{0,30}(?:token|jwt|bearer|credentials?|api[_-]?key|secret|password|session[_-]?id|sid|auth)['"`]?\s*(?:,|\]\s*=(?!=)|=(?!=))/i,
      description: '`localStorage`/`sessionStorage` are readable by any JavaScript running on the page, including via XSS. Storing an authentication token or secret there lets an XSS directly steal the user\'s session.',
      remediation: 'Store session tokens in an `HttpOnly`, `Secure` cookie (inaccessible from JavaScript) instead of Web Storage.'
    },

    // ---------- eval-like dynamics ----------
    {
      id: 'client-settimeout-string',
      title: 'setTimeout/setInterval with a dynamically built code string',
      category: 'Code Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-95',
      severity: 'high',
      confidence: 'high',
      pattern: /\bset(?:Timeout|Interval)\s*\(\s*(?:(["'])(?:(?!\1)[^\n])*\1\s*\+|`[^`\n]*\$\{)/,
      description: 'Passing a string to `setTimeout`/`setInterval` (instead of a function) evaluates it as code, exactly like `eval()`; building that string from data lets any attacker-influenced value run as JavaScript.',
      remediation: 'Always pass a function (`() => {...}`) rather than a string to `setTimeout`/`setInterval`.'
    },
    {
      id: 'client-function-constructor',
      title: 'new Function() to execute dynamic code',
      category: 'Code Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-95',
      severity: 'critical',
      confidence: 'medium',
      pattern: /(?<![\w.$])Function\s*\((?!\s*\)|\s*(?:(["'])(?:(?!\1)[^\n])*\1\s*,\s*)*(["'])(?:(?!\2)[^\n])*\2\s*\))/,
      description: 'The `Function` constructor compiles and executes a string as JavaScript, with the same risks as `eval()`: here its body is not a constant string, so any untrusted input in it becomes code.',
      remediation: 'Avoid dynamic code generation; use explicit logic or a sandboxed expression interpreter.'
    },

    // ---------- Client-side open redirect ----------
    {
      id: 'client-loose-url-validation',
      title: 'Client-side redirect to a URL taken from request parameters',
      category: 'Open Redirect',
      owasp: 'A01:2021 – Broken Access Control',
      cwe: 'CWE-601',
      severity: 'medium',
      pattern: /\blocation(?:\.href)?\s*=(?!=)\s*(?:req\.|params\.|query\.|searchParams\.get\s*\(|new\s+URLSearchParams\s*\([^)\n]*\)\.get\s*\(|this\.\$route\.query\.|router\.query\.|route\.query\.)|\blocation\.(?:assign|replace)\s*\(\s*(?:req\.|params\.|query\.|searchParams\.get\s*\(|new\s+URLSearchParams\s*\([^)\n]*\)\.get\s*\(|this\.\$route\.query\.|router\.query\.|route\.query\.)/,
      description: 'Assigning a URL parameter directly to `location`/`location.href` (or `location.assign`) allows a client-side Open Redirect, often used in phishing campaigns, and `javascript:` URLs turn it into XSS.',
      remediation: 'Validate the target against a list of allowed internal paths (relative, starting with a single `/`) before any redirect.'
    },

    // ---------- Client-side cookies without security attributes ----------
    {
      id: 'client-cookie-no-secure',
      title: 'document.cookie set without the Secure attribute',
      category: 'Insecure Cookie / Session',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-614',
      severity: 'low',
      pattern: /\bdocument\.cookie\s*=(?!=)(?![^\n]*(?:[Ss]ecure|1970|[Mm]ax-[Aa]ge=0|[Mm]ax-[Aa]ge=-))/,
      description: 'A cookie set without the `Secure` attribute may be transmitted in plaintext over an unencrypted HTTP connection, exposing its value to network interception.',
      remediation: 'Add `; Secure; SameSite=Strict` to any cookie holding sensitive data (and set session cookies server-side with `HttpOnly`).'
    },

    // ---------- Web Workers / unvalidated importScripts ----------
    {
      id: 'client-import-scripts-dynamic',
      title: 'importScripts with a non-literal URL',
      category: 'Code Injection',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-829',
      severity: 'medium',
      pattern: /\bimportScripts\s*\(\s*(?:`[^`\n]*\$\{|(?!['"`]|[A-Z][A-Z0-9_]*\s*[,)])[\w$])/,
      description: 'Dynamically loading a script in a Web Worker from a variable (instead of a literal URL) executes arbitrary code if that value is influenced by a message, the URL or other untrusted data.',
      remediation: 'Only use literal, trusted script URLs in `importScripts`, or map an identifier to a fixed URL through an allowlist.'
    },

    // ---------- innerHTML via template literal (variant) ----------
    {
      id: 'client-inserthtml-template-literal',
      title: 'insertAdjacentHTML with an interpolated or concatenated string',
      category: 'XSS',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-79',
      severity: 'high',
      pattern: /insertAdjacentHTML\s*\(\s*['"][^'"\n]+['"]\s*,\s*(?:`[^`\n]*\$\{|(["'])(?:(?!\1)[^\n])*\1\s*\+)(?![^\n]*(?:DOMPurify|saniti[sz]e|escape(?:Html|HTML)?\s*\())/,
      description: 'Interpolating or concatenating a variable into the HTML passed to `insertAdjacentHTML` inserts that content as-is into the DOM, allowing XSS if the variable contains untrusted HTML/JS.',
      remediation: 'Sanitize the variable with DOMPurify before interpolating it, or use `insertAdjacentText` / `textContent` for plain text.'
    },

    // ---------- Web SQL / IndexedDB with concatenated query ----------
    {
      id: 'client-websql-concat',
      title: 'Web SQL query built via concatenation',
      category: 'SQL Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-89',
      severity: 'medium',
      pattern: /\bexecuteSql\s*\(\s*(?:"[^"\n]*"\s*\+|'[^'\n]*'\s*\+|`[^`\n]*\$\{)/,
      description: 'Although deprecated, the Web SQL API remains present in some browsers and hybrid apps: a query built via concatenation or interpolation is vulnerable to SQL injection just like any other SQL database.',
      remediation: "Use the API's bound parameters (`executeSql('... WHERE id = ?', [id])`) instead of concatenation."
    },

    // ---------- Clipboard API on sensitive data ----------
    {
      id: 'client-clipboard-sensitive',
      title: 'Copy of a sensitive value to the clipboard',
      category: 'Sensitive Data Exposure',
      owasp: 'A04:2021 – Insecure Design',
      cwe: 'CWE-200',
      severity: 'low',
      confidence: 'low',
      pattern: /navigator\.clipboard\.writeText\s*\(\s*[\w$.]*?(?:password|passwd|token|secret|api_?key|private_?key|mnemonic|seed_?phrase)\w*\s*\)/i,
      description: 'Copying a password, token or key to the clipboard exposes it to every other application (and clipboard history/sync) with clipboard access. Check that the copy only happens on an explicit user action.',
      remediation: 'Only copy this kind of data on an explicit user request, with a clear indication of the action, and consider clearing it afterwards.'
    },

    // ---------- Missing iframe sandbox ----------
    {
      id: 'client-iframe-no-sandbox',
      title: 'Iframe loading a dynamic URL with no sandbox attribute',
      category: 'Security Misconfiguration',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-1021',
      severity: 'low',
      spansLines: true,
      windowSize: 10,
      pattern: new RegExp(
        '<iframe\\b(?=' + TAG_CHAR + '{0,600}?\\bsrc\\s*=\\s*(?:\\{|["\']?\\$\\{|["\'][\'"]\\s*\\+))' +
        '(?!' + TAG_CHAR + '{0,600}?\\bsandbox\\b)' + TAG_CHAR + '{0,600}>'
      ),
      description: 'An iframe loading a dynamic URL with no `sandbox` attribute gives the loaded content full access to browser capabilities (scripts, forms, popups, top navigation...), increasing the impact if that URL is compromised or attacker-chosen.',
      remediation: 'Add a restrictive `sandbox` attribute (e.g. `sandbox="allow-scripts"`) limiting the loaded content\'s permissions, and validate the URL.'
    }
  ]
);
