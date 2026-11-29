'use strict';
// JS / TS: Node.js runtime rules. Node core (child_process, vm, fs, Buffer),
// crypto, TLS, deserialization, XML, databases and ORMs, JWT, password hashing,
// outbound HTTP, logging. Browser and web framework rules are in
// javascript-web.js.
const { makeRuleSet } = require('../_builder');
const { sqlStatement, anyCaseWords } = require('../_sql');

const JS = ['javascript', 'typescript'];
const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A03 = 'A03:2021 – Injection';
const A04 = 'A04:2021 – Insecure Design';
const A05 = 'A05:2021 – Security Misconfiguration';
const A06 = 'A06:2021 – Vulnerable and Outdated Components';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';
const A09 = 'A09:2021 – Security Logging and Monitoring Failures';
const A10 = 'A10:2021 – Server-Side Request Forgery (SSRF)';

// one call arg: no top-level comma, one level of parens allowed
const ARG = String.raw`(?:[^,()\n]|\([^()\n]{0,120}\)){1,160}`;
// literal of 4+ chars (template literals without interpolation too)
const STR4 = String.raw`(?:['"][^'"\n]{4,}['"]|\`[^\`$\n]{4,}\`)`;
// key size under 2048 bits
const LT2048 = String.raw`(?:\d{1,3}|1\d{3}|20[0-3]\d|204[0-7])`;
const re = (src, flags) => new RegExp(src, flags);
// A request value in Express, Koa (ctx.request, ctx.query), Fastify or Nest.
const REQ_SRC = String.raw`(?:(?:req|request|ctx\.request)\.(?:query|body|params|headers)|ctx\.(?:query|params|headers))`;
// SQL text: an operator right before an interpolated or concatenated value
const SQL_OP = String.raw`(?:=|<>|!=|<=|>=|<|>|\b(?:LIKE|like|ILIKE|ilike|IN|in|VALUES|values)\b)`;
const SQL_SAFE = String.raw`(?![^}\n]{0,80}(?:\.map\s*\(|[pP]laceholder|[eE]scape|\.literal\s*\(|[qQ]uote|\bNumber\s*\(|\bparse(?:Int|Float)\s*\())`;
const CONCAT_SAFE = String.raw`(?!\s*[\w$.]{0,60}(?:[eE]scape|literal|[qQ]uote|Number|parseInt|parseFloat)\w{0,30}\s*\()`;
const NOT_IN_QUERY_CALL = String.raw`(?<!(?:\bquery|\bexecute|\.raw|Raw|Unsafe|literal)\s*\(\s*)`;
const SQL_START = String.raw`(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WITH)`;
const SQL_CLAUSE = String.raw`(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|WHERE|AND|OR|SET|HAVING|ON|VALUES)`;
// SQL that isn't upper case also has to look like SQL (see _sql.js): a
// statement start, or a clause keyword followed by a column and an operator
const sqlStartAny = (quote) => String.raw`(?:${SQL_START}\b|${sqlStatement(quote)})`;
const CLAUSE_ANY = anyCaseWords(['where', 'and', 'or', 'set', 'having', 'on']);
const sqlClauseAny = (quote) => String.raw`(?:${SQL_CLAUSE}\b|${sqlStatement(quote)}|${CLAUSE_ANY}\s+[\w.\x60"]+\s*${SQL_OP})`;
// Outbound HTTP client calls.
const HTTP_CALL = String.raw`\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.(?:get|post|put|patch|delete|stream))?|needle(?:\.(?:get|post|put|patch|delete|request))?|superagent\.(?:get|post|put|patch|delete)|https?\.(?:get|request)|request(?:\.(?:get|post|put|patch|delete))?|undici\.(?:request|fetch|stream)|ky(?:\.(?:get|post|put|patch|delete))?)`;

module.exports = [
  // ------------------------------------------------------------------
  // Command execution
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Command Injection' }, [
    {
      id: 'js-child-process-shell-built-command',
      title: 'Shell command built from data and run with shell: true',
      cwe: 'CWE-78', severity: 'critical', confidence: 'high',
      pattern: /\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)[^\n]{0,300}\bshell\s*:\s*true\b/,
      description: 'With shell: true the command string is handed to /bin/sh or cmd.exe. Interpolating a value into it lets anyone who controls that value append ; | $() or && and run arbitrary commands on the server.',
      remediation: 'Drop shell: true and pass the program and its arguments separately: spawn(\'convert\', [input, output]). Validate values against an allowlist.',
      tests: {
        bad: [
          'const child = spawn(`convert ${input} out.png`, { shell: true });',
          "spawnSync('git clone ' + repoUrl, { shell: true, stdio: 'inherit' });",
          'await execa(`ffmpeg -i ${file} -f mp3 out.mp3`, { shell: true });'
        ],
        good: [
          "const child = spawn('convert', [input, 'out.png']);",
          "spawnSync('git', ['clone', '--', repoUrl], { stdio: 'inherit' });",
          'const child = spawn(`${binDir}/tool`, args, { shell: false });'
        ]
      }
    },
    {
      id: 'js-child-process-shell-dynamic-args',
      title: 'Variable process arguments passed through a shell (shell: true)',
      cwe: 'CWE-78', severity: 'high', confidence: 'medium',
      pattern: /\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(\s*(?:'[^'\n]*'|"[^"\n]*"|[\w$.]+)\s*,\s*\[\s*(?:(?:'[^'\n]*'|"[^"\n]*")\s*,\s*){0,10}(?:[A-Za-z_$]|\.\.\.|`[^`\n]*\$\{)[^\]\n]{0,300}\][^\n]{0,200}\bshell\s*:\s*true\b/,
      description: 'When shell: true is set, Node joins the argument array with spaces and runs it through the shell without any quoting, so a variable argument containing ; or $(...) injects commands. Check whether any of these arguments can come from users.',
      remediation: 'Remove shell: true so the arguments reach the program verbatim. If a shell is unavoidable, quote each argument with a vetted escaping library.',
      tests: {
        bad: [
          "spawn('convert', [inputPath, 'out.png'], { shell: true });",
          "spawnSync('npm', ['install', pkgName], { shell: true, stdio: 'inherit' });"
        ],
        good: [
          "spawnSync('npm', ['install', pkgName], { stdio: 'inherit' });",
          "spawn('npm', ['run', 'build'], { shell: true });"
        ]
      }
    },
    {
      id: 'js-child-process-sh-c-built',
      title: 'Shell invoked with -c and a script built from data',
      cwe: 'CWE-78', severity: 'critical', confidence: 'high',
      pattern: /\b(?:spawn|spawnSync|execFile|execFileSync|execa|execaSync)\s*\(\s*(?:['"](?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh['"]\s*,\s*\[\s*['"]-[a-z]{0,3}c['"]|['"]cmd(?:\.exe)?['"]\s*,\s*\[\s*['"]\/[cCkK]['"]|['"](?:powershell|pwsh)(?:\.exe)?['"]\s*,\s*\[[^\]\n]{0,80}?['"]-(?:Command|c)['"])\s*,\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)/,
      description: 'Running sh -c, bash -c, cmd /c or powershell -Command with a script string assembled from values is the same as exec() with concatenation: shell metacharacters in the value execute extra commands.',
      remediation: 'Call the target program directly with an argument array (spawn(\'tar\', [\'-xzf\', archive])) instead of wrapping a built script in a shell.',
      tests: {
        bad: [
          "spawn('sh', ['-c', `tar -xzf ${archive} -C /tmp/out`]);",
          "execFileSync('/bin/bash', ['-c', 'grep ' + term + ' /var/log/app.log']);",
          "spawn('cmd.exe', ['/c', 'dir ' + folder]);"
        ],
        good: [
          "spawn('tar', ['-xzf', archive, '-C', '/tmp/out']);",
          "execFileSync('/bin/bash', ['-c', 'grep -r TODO src']);"
        ]
      }
    },
    {
      id: 'js-execa-command-string',
      title: 'execaCommand() command string built from data',
      cwe: 'CWE-88', severity: 'high', confidence: 'medium',
      pattern: /\bexeca(?:\.command(?:Sync)?|Command(?:Sync)?)\s*\(\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)/,
      description: 'execaCommand() splits its string on spaces, so a value containing spaces or leading dashes becomes extra arguments (for example --upload-pack or -o for git and curl), which often leads to file writes or code execution.',
      remediation: 'Use execa(file, [arg1, arg2]) with each value as its own array element, and put -- before user supplied operands.',
      tests: {
        bad: [
          'await execaCommand(`git log ${range} --oneline`);',
          "execa.commandSync('convert ' + src + ' out.png');"
        ],
        good: [
          "await execa('git', ['log', range, '--oneline']);",
          "await execaCommand('git status --porcelain');"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Code loading and evaluation
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Path Traversal' }, [
    {
      id: 'js-require-request-path',
      title: 'Module path in require() taken from the request',
      cwe: 'CWE-22', severity: 'high', confidence: 'high',
      pattern: /(?<![\w$.])require\s*\([^)\n]{0,150}\b(?:req|request|ctx\.request|ctx)\.(?:query|body|params|headers|cookies)\b/,
      description: 'require() loads and executes the file it is given. A module name from the request lets an attacker walk out of the intended folder with ../ and execute or read any .js, .json or .node file on disk, including uploaded ones.',
      remediation: 'Map request values to modules through a fixed lookup table (const handlers = { pdf: require(\'./pdf\') }) and reject unknown keys.',
      tests: {
        bad: [
          "const handler = require('./handlers/' + req.params.type);",
          'const messages = require(`../locales/${req.query.lang}.json`);'
        ],
        good: [
          "const handler = HANDLERS[type] || require('./handlers/default');",
          "const express = require('express');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Code Injection' }, [
    {
      id: 'js-vm-run-built-code',
      title: 'Code built from data executed with the vm module or an eval worker',
      cwe: 'CWE-94', severity: 'high', confidence: 'medium',
      pattern: /(?:\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)|\bnew\s+vm\.Script|\bnew\s+Script)\s*\(\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)|\bnew\s+Worker\s*\(\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)[^\n]{0,200}\beval\s*:\s*true\b/,
      description: 'The vm module is not a sandbox: code run in a new context reaches the host with this.constructor.constructor(\'return process\')(). Building that code from values that users can influence gives them full code execution on the server.',
      remediation: 'Never evaluate code assembled from input. Parse the data with a real parser (JSON, a math expression library) or run untrusted code in a separate process or isolate with no privileges.',
      tests: {
        bad: [
          'const result = vm.runInNewContext(`(${formula})`, sandbox);',
          "const value = new vm.Script('return ' + expression).runInContext(ctx);",
          "new Worker('module.exports = ' + userCode, { eval: true });"
        ],
        good: [
          "const script = new vm.Script(TEMPLATE_SOURCE, { filename: 'template.js' });",
          'const result = mathParser.evaluate(formula, scope);'
        ]
      }
    },
    {
      id: 'js-unmaintained-sandbox-library',
      title: 'Unmaintained JavaScript sandbox with known escapes (vm2, safe-eval, notevil)',
      cwe: 'CWE-1104', severity: 'high', confidence: 'high', owasp: A06,
      pattern: /(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*(?:\(\s*)?)['"](?:vm2|safe-eval|notevil)['"]/,
      description: 'vm2 was discontinued in 2023 with unpatched sandbox escapes (CVE-2023-37466, CVE-2023-37903), and safe-eval and notevil have public escapes too. Code run inside them can break out and execute commands on the host.',
      remediation: 'Remove the library. Run untrusted code in isolated-vm, a separate locked down process or container, or avoid running user code entirely.',
      tests: {
        bad: [
          "const { VM } = require('vm2');",
          "import safeEval from 'safe-eval';"
        ],
        good: [
          "const ivm = require('isolated-vm');",
          "import { VM } from './sandbox/vm';"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Ciphers, keys and IVs
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Weak Cryptography' }, [
    {
      id: 'js-crypto-createcipher-no-iv',
      title: 'crypto.createCipher() derives the key and IV from a password without salt',
      cwe: 'CWE-327', severity: 'high', confidence: 'high',
      pattern: /(?:\bcrypto\.|(?<![\w$.]|\bfunction\s+))create(?:Cipher|Decipher)\s*\((?![^)\n]*\)\s*\{)/,
      description: 'createCipher() and createDecipher() derive the key and the IV from the password with one round of MD5 and no salt, so the same password always yields the same IV: identical messages encrypt identically and CBC or CTR modes leak plaintext. The APIs were removed in Node 22.',
      remediation: 'Derive a key with crypto.scrypt() and a random salt, then use crypto.createCipheriv(\'aes-256-gcm\', key, crypto.randomBytes(12)) and store the IV and auth tag with the ciphertext.',
      tests: {
        bad: [
          "const cipher = crypto.createCipher('aes-256-cbc', password);",
          "const decipher = createDecipher('aes192', secret);"
        ],
        good: [
          "const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
          "const cipher = forge.cipher.createCipher('AES-GCM', keyBytes);",
          'function createCipher(key) {'
        ]
      }
    },
    {
      id: 'js-crypto-weak-block-cipher',
      title: 'Broken or 64-bit block cipher (DES, 3DES, RC4, RC2, Blowfish, CAST, IDEA)',
      cwe: 'CWE-327', severity: 'high', confidence: 'high',
      pattern: /(?:\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*|\b(?:algorithm|algo|cipher[\w$]{0,20}|ALGORITHM|ALGO|CIPHER[\w$]{0,20}|[\w$]{0,40}Algorithm)\s*[:=]\s*)['"](?:des(?:-ede3?)?(?:-(?:cbc|cfb|cfb1|cfb8|ofb|ecb))?|des3|desx(?:-cbc)?|rc4(?:-40|-hmac-md5)?|rc2(?:-40|-64)?(?:-(?:cbc|cfb|ofb|ecb))?|bf(?:-(?:cbc|cfb|ofb|ecb))?|blowfish|cast5?(?:-(?:cbc|cfb|ofb|ecb))?|idea(?:-(?:cbc|cfb|ofb|ecb))?|3DES(?:-(?:CBC|ECB))?|RC2(?:-(?:CBC|ECB))?)['"]|\bCryptoJS\.(?:TripleDES|RC4Drop)\b/i,
      description: 'DES has a 56-bit key that is brute forced in hours, RC4 has exploitable keystream biases, and 3DES, Blowfish, CAST5, RC2 and IDEA use 64-bit blocks that leak plaintext after a few gigabytes (Sweet32). Data encrypted this way cannot be considered confidential.',
      remediation: 'Use AES-256-GCM or ChaCha20-Poly1305 (crypto.createCipheriv(\'aes-256-gcm\', key, iv)) with a random 12-byte IV per message.',
      tests: {
        bad: [
          "const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);",
          "const ALGORITHM = 'bf-cbc';",
          "const decipher = crypto.createDecipheriv('rc4', key, null);",
          'const encrypted = CryptoJS.TripleDES.encrypt(message, passphrase);'
        ],
        good: [
          "const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);",
          "const ALGORITHM = 'chacha20-poly1305';"
        ]
      }
    },
    {
      id: 'js-crypto-ecb-mode',
      title: 'Block cipher used in ECB mode',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high',
      pattern: /(?:\bcreate(?:Cipher|Decipher)(?:iv)?\s*\(\s*|\b(?:algorithm|algo|cipher[\w$]{0,20}|ALGORITHM|ALGO|CIPHER[\w$]{0,20}|[\w$]{0,40}Algorithm)\s*[:=]\s*)['"](?:aes|aria|camellia|sm4)(?:-?(?:128|192|256))?-ecb['"]/i,
      description: 'ECB encrypts each block independently, so equal plaintext blocks give equal ciphertext blocks: patterns, repeated fields and record boundaries stay visible, and blocks can be cut and pasted between messages without detection.',
      remediation: 'Use an authenticated mode with a random IV: crypto.createCipheriv(\'aes-256-gcm\', key, crypto.randomBytes(12)).',
      tests: {
        bad: [
          "const cipher = crypto.createCipheriv('aes-128-ecb', key, null);",
          "const cipherAlgorithm = 'aes-256-ecb';"
        ],
        good: [
          "const cipher = crypto.createCipheriv('aes-128-gcm', key, iv);",
          "const cipherAlgorithm = 'aes-256-gcm';"
        ]
      }
    },
    {
      id: 'js-crypto-static-iv',
      title: 'createCipheriv() called with a constant or all-zero IV',
      cwe: 'CWE-1204', severity: 'high', confidence: 'high',
      pattern: re(String.raw`\bcreateCipheriv\s*\(\s*${ARG},\s*${ARG},\s*(?:Buffer\.alloc\s*\(\s*[\w$.]+\s*(?:,\s*0\s*)?\)|Buffer\.from\s*\(\s*(?:['"][^'"\n]*['"]|\[[^\]\n]*\])|new\s+Uint8Array\s*\(\s*(?:\d+|\[[^\]\n]*\])\s*\)|['"][^'"\n]*['"])\s*[,)]`),
      description: 'An IV that never changes (a literal, or Buffer.alloc(16) which is all zeros) makes CBC deterministic and, with GCM or CTR, reuses the keystream: XORing two ciphertexts reveals the plaintexts and GCM nonce reuse also lets attackers forge messages.',
      remediation: 'Generate a fresh IV for every encryption with crypto.randomBytes(12) for GCM (16 for CBC) and store it next to the ciphertext.',
      tests: {
        bad: [
          "const cipher = crypto.createCipheriv('aes-256-cbc', key, Buffer.alloc(16, 0));",
          "const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(secret, 'hex'), Buffer.from('a1b2c3d4e5f6a7b8'));",
          "const cipher = createCipheriv(ALGO, key, '0000000000000000');"
        ],
        good: [
          "const cipher = crypto.createCipheriv('aes-256-gcm', Buffer.from(secret, 'hex'), iv);",
          "const cipher = crypto.createCipheriv('aes-256-cbc', key, crypto.randomBytes(16));"
        ]
      }
    },
    {
      id: 'js-crypto-hardcoded-key',
      title: 'Hardcoded key passed to a crypto API',
      cwe: 'CWE-321', severity: 'high', confidence: 'high', category: 'Hardcoded Secrets',
      pattern: re(String.raw`\bcreate(?:Cipheriv|Decipheriv|Hmac)\s*\(\s*${ARG},\s*(?:Buffer\.from\s*\(\s*)?${STR4}|\b(?:pbkdf2|pbkdf2Sync|scrypt|scryptSync|createSecretKey)\s*\(\s*(?:Buffer\.from\s*\(\s*)?${STR4}`),
      description: 'A key or password written in the source is shared by every installation and readable by anyone with the code, a build artifact or the Git history. Anyone who has it can decrypt data or forge HMAC signatures, and it cannot be rotated without a release.',
      remediation: 'Load keys from a secret manager or environment variable (process.env.DATA_KEY), keep them out of the repository and rotate the exposed one.',
      tests: {
        bad: [
          "const hmac = crypto.createHmac('sha256', 'webhook-signing-" + "key-2024');",
          "const cipher = crypto.createCipheriv('aes-256-cbc', Buffer.from('0123456789abcdef" + "0123456789abcdef'), iv);",
          "const key = crypto.scryptSync('correct horse " + "battery', salt, 32);"
        ],
        good: [
          "const hmac = crypto.createHmac('sha256', process.env.WEBHOOK_SECRET);",
          'const key = crypto.scryptSync(passphrase, salt, 32);'
        ]
      }
    },
    {
      id: 'js-crypto-kdf-constant-salt',
      title: 'PBKDF2 or scrypt called with a constant salt',
      cwe: 'CWE-760', severity: 'medium', confidence: 'high',
      pattern: re(String.raw`\b(?:pbkdf2|pbkdf2Sync|scrypt|scryptSync)\s*\(\s*${ARG},\s*(?:Buffer\.from\s*\(\s*)?(?:['"][^'"\n]*['"]|\`[^\`$\n]*\`)\s*[,)]`),
      description: 'A salt written in the code is the same for every user and every installation, so identical passwords produce identical hashes and a single precomputed table cracks the whole database at once.',
      remediation: 'Generate a random salt per password with crypto.randomBytes(16) and store it with the derived hash.',
      tests: {
        bad: [
          "const hash = crypto.pbkdf2Sync(password, 'static-salt', 310000, 32, 'sha256');",
          "crypto.scrypt(password, '', 64, (err, key) => done(err, key));"
        ],
        good: [
          "const hash = crypto.pbkdf2Sync(password, salt, 310000, 32, 'sha256');",
          'crypto.scrypt(password, user.salt, 64, (err, key) => done(err, key));'
        ]
      }
    },
    {
      id: 'js-crypto-pbkdf2-low-iterations',
      title: 'PBKDF2 with a low iteration count',
      cwe: 'CWE-916', severity: 'medium', confidence: 'medium',
      pattern: re(String.raw`\bpbkdf2(?:Sync)?\s*\(\s*${ARG},\s*${ARG},\s*(?:\d{1,4}|\d{1,2}_?\d{3})\s*,|\bPBKDF2\s*\([^;\n]{0,200}\biterations\s*:\s*(?:\d{1,4}|\d{1,2}_?\d{3})\b`),
      description: 'PBKDF2 with fewer than 100,000 iterations is cheap to brute force on GPUs; current guidance is 600,000 iterations for HMAC-SHA256. Stolen hashes of ordinary passwords are cracked quickly.',
      remediation: 'Use at least 600000 iterations with SHA-256 (210000 with SHA-512), or switch to argon2id or scrypt for password storage.',
      tests: {
        bad: [
          "const hash = crypto.pbkdf2Sync(password, salt, 1000, 64, 'sha512');",
          "crypto.pbkdf2(password, salt, 10_000, 32, 'sha256', done);",
          'const key = CryptoJS.PBKDF2(password, salt, { keySize: 8, iterations: 1000 });'
        ],
        good: [
          "const hash = crypto.pbkdf2Sync(password, salt, 600000, 64, 'sha512');",
          "crypto.pbkdf2(password, salt, ITERATIONS, 32, 'sha256', done);"
        ]
      }
    },
    {
      id: 'js-crypto-weak-rsa-key',
      title: 'RSA or DSA key shorter than 2048 bits',
      cwe: 'CWE-326', severity: 'high', confidence: 'high',
      pattern: re(String.raw`\bmodulusLength\s*:\s*${LT2048}\b|\brsa\.generateKeyPair(?:Sync)?\s*\(\s*(?:\{[^}\n]{0,80}\bbits\s*:\s*)?${LT2048}\b|\bnew\s+NodeRSA\s*\(\s*\{\s*b\s*:\s*${LT2048}\b`),
      description: 'RSA keys below 2048 bits are within reach of factoring (512-bit keys are broken in hours, 1024-bit keys are deprecated by NIST), so signatures can be forged and encrypted data recovered.',
      remediation: 'Generate RSA keys of at least 3072 bits (modulusLength: 3072), or use Ed25519 or ECDSA P-256 keys.',
      tests: {
        bad: [
          "crypto.generateKeyPairSync('rsa', { modulusLength: 1024 });",
          'const keys = forge.pki.rsa.generateKeyPair({ bits: 1024, e: 0x10001 });',
          'const key = new NodeRSA({ b: 512 });'
        ],
        good: [
          "crypto.generateKeyPairSync('rsa', { modulusLength: 3072 });",
          'const keys = forge.pki.rsa.generateKeyPair({ bits: 4096, e: 0x10001 });'
        ]
      }
    },
    {
      id: 'js-crypto-weak-curve-or-dh-group',
      title: 'Weak elliptic curve or Diffie-Hellman group',
      cwe: 'CWE-326', severity: 'medium', confidence: 'high',
      pattern: re(String.raw`(?:\bcreateECDH\s*\(\s*|\bnamedCurve\s*:\s*|\bnew\s+(?:EC|ec|elliptic\.ec)\s*\(\s*)['"](?:secp(?:112|128|160|192)[rk][12]|prime192v[123]|sect(?:113|131|163|193)[rk][12]|c2pnb163v[123]|c2tnb191v[123]|brainpoolP(?:160|192)[rt]1|P-192|p192)['"]|\bcreateDiffieHellman\s*\(\s*${LT2048}\s*[,)]|\b(?:getDiffieHellman|createDiffieHellmanGroup)\s*\(\s*['"]modp(?:1|2|5)['"]`),
      description: 'Curves under 224 bits and Diffie-Hellman groups under 2048 bits (modp1, modp2, modp5) no longer provide adequate security: key exchanges can be broken by well funded attackers (Logjam) and recorded traffic decrypted later.',
      remediation: 'Use X25519 or P-256 (prime256v1) for ECDH and ECDSA, or a DH group of at least 2048 bits such as modp14.',
      tests: {
        bad: [
          "const ecdh = crypto.createECDH('secp192k1');",
          "crypto.generateKeyPairSync('ec', { namedCurve: 'prime192v1' });",
          "const dh = crypto.getDiffieHellman('modp2');",
          'const dh = crypto.createDiffieHellman(1024);'
        ],
        good: [
          "const ecdh = crypto.createECDH('prime256v1');",
          "const dh = crypto.getDiffieHellman('modp14');"
        ]
      }
    },
    {
      id: 'js-crypto-weak-signature-hash',
      title: 'Signature or digest using MD4, MD5 or SHA-1 with RSA or DSA',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high',
      pattern: /\b(?:create(?:Sign|Verify|Hash|Hmac)|crypto\.(?:sign|verify))\s*\(\s*['"](?!(?:md5|sha1)['"])(?:RSA-|DSA-|ecdsa-with-)?(?:md[245]|sha1)(?:WithRSAEncryption|-2)?['"]/i,
      description: 'MD4 and MD5 are broken and SHA-1 has practical chosen-prefix collisions, so two different documents can share a signature: an attacker gets a harmless document signed and swaps in a malicious one.',
      remediation: 'Sign and verify with SHA-256 or stronger (crypto.createSign(\'sha256\'), \'RSA-SHA256\') or use Ed25519 via crypto.sign(null, data, key).',
      tests: {
        bad: [
          "const signer = crypto.createSign('RSA-SHA1');",
          "const verifier = crypto.createVerify('sha1WithRSAEncryption');",
          "const digest = crypto.createHash('md4').update(data).digest('hex');"
        ],
        good: [
          "const signer = crypto.createSign('RSA-SHA256');",
          "const verifier = crypto.createVerify('sha256');"
        ]
      }
    },
    {
      id: 'js-rsa-pkcs1-encryption-padding',
      title: 'RSA encryption with PKCS#1 v1.5 padding or no padding',
      cwe: 'CWE-780', severity: 'medium', confidence: 'high',
      spansLines: true, windowSize: 6,
      pattern: /\b(?:publicEncrypt|privateDecrypt)\s*\(\s*\{[^}]{0,300}?\bRSA_(?:PKCS1|NO)_PADDING\b|\.encrypt\s*\([^)\n]{0,100}['"]RSAES-PKCS1-V1_5['"]|\bencryptionScheme\s*:\s*['"]pkcs1['"]/,
      description: 'RSA encryption with PKCS#1 v1.5 padding is vulnerable to Bleichenbacher padding oracle attacks (Marvin, CVE-2023-46809): an attacker who can submit ciphertexts and observe errors or timing decrypts messages. No padding at all is textbook RSA and is malleable.',
      remediation: 'Use OAEP padding (crypto.constants.RSA_PKCS1_OAEP_PADDING with oaepHash: \'sha256\') or move to hybrid encryption with an authenticated cipher.',
      tests: {
        bad: [
          { lang: 'javascript', code: 'const out = crypto.publicEncrypt({\n  key: publicKey,\n  padding: crypto.constants.RSA_PKCS1_PADDING,\n}, payload);', line: 1 },
          "const encrypted = publicKey.encrypt(bytes, 'RSAES-PKCS1-V1_5');",
          "key.setOptions({ encryptionScheme: 'pkcs1' });"
        ],
        good: [
          "const out = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, payload);",
          "const encrypted = publicKey.encrypt(bytes, 'RSA-OAEP');"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Randomness, password hashing and secret comparison
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure Randomness' }, [
    {
      id: 'js-crypto-pseudorandombytes',
      title: 'crypto.pseudoRandomBytes() used for random data',
      cwe: 'CWE-338', severity: 'medium', confidence: 'high',
      pattern: /\bcrypto\.(?:pseudoRandomBytes|prng)\s*\(|(?<![\w$.])pseudoRandomBytes\s*\(/,
      description: 'pseudoRandomBytes() and prng() are deprecated aliases that were never guaranteed to be cryptographically strong. Tokens, keys or IVs generated with them may be predictable.',
      remediation: 'Use crypto.randomBytes(), crypto.randomInt() or crypto.randomUUID(), which read from the operating system CSPRNG.',
      tests: {
        bad: [
          "const token = crypto.pseudoRandomBytes(32).toString('hex');",
          'const iv = pseudoRandomBytes(16);'
        ],
        good: [
          "const token = crypto.randomBytes(32).toString('hex');",
          'const iv = crypto.randomBytes(16);'
        ]
      }
    },
    {
      id: 'js-math-random-security-value',
      title: 'Math.random() used to generate a token, password or secret',
      cwe: 'CWE-338', severity: 'high', confidence: 'high',
      pattern: /\b[\w$]{0,30}(?:token|secret|password|passwd|nonce|salt|otp|sessionid|session_id|apikey|api_key|resetcode|reset_code|verificationcode|verification_code|csrf|xsrf)[\w$]{0,30}\s*[:=][^;\n]{0,120}\bMath\.random\s*\(/i,
      description: 'Math.random() is a fast non-cryptographic generator (xorshift128+ in V8) whose internal state can be recovered from a few outputs. Reset tokens, one-time codes, session ids or passwords made with it can be predicted by an attacker.',
      remediation: 'Use crypto.randomBytes(32).toString(\'hex\'), crypto.randomInt() for numeric codes, or crypto.randomUUID() (crypto.getRandomValues() in browsers).',
      tests: {
        bad: [
          'const resetToken = Math.random().toString(36).slice(2);',
          'user.otp = Math.floor(100000 + Math.random() * 900000);',
          "const sessionId = 'sess_' + Math.random().toString(16).substring(2);"
        ],
        good: [
          "const resetToken = crypto.randomBytes(32).toString('hex');",
          'user.otp = crypto.randomInt(100000, 1000000);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Weak Cryptography' }, [
    {
      id: 'js-password-fast-hash',
      title: 'Password hashed with a fast unsalted digest (createHash)',
      cwe: 'CWE-916', severity: 'high', confidence: 'medium',
      pattern: /\bcreateHash\s*\(\s*['"](?:sha(?:1|224|256|384|512)(?:-(?:224|256))?|sha3-(?:224|256|384|512)|md[45]|ripemd160|blake2b512|blake2s256)['"]\s*\)\s*\.update\s*\(\s*[^)\n]{0,80}?\b(?:password|passwd|passphrase|pwd|pass)\b/i,
      description: 'General purpose digests such as SHA-256 compute billions of hashes per second on a GPU, so a leaked table of password hashes is cracked almost entirely, and without a per-user salt identical passwords are visible at once.',
      remediation: 'Store passwords with a slow, salted password hash: argon2id (argon2 package), bcrypt with cost 12 or more, or crypto.scrypt with a random salt.',
      tests: {
        bad: [
          "const hash = crypto.createHash('sha256').update(password).digest('hex');",
          "user.passwordHash = createHash('sha512').update(salt + req.body.password).digest('base64');"
        ],
        good: [
          'const hash = await argon2.hash(password, { type: argon2.argon2id });',
          "const tokenHash = crypto.createHash('sha256').update(passwordResetToken).digest('hex');"
        ]
      }
    },
    {
      id: 'js-bcrypt-low-cost',
      title: 'bcrypt cost factor below 10',
      cwe: 'CWE-916', severity: 'medium', confidence: 'high',
      pattern: re(String.raw`\bbcrypt(?:js)?\.(?:hash(?:Sync)?\s*\(\s*${ARG},\s*|genSalt(?:Sync)?\s*\(\s*)[1-9]\s*[,)]`),
      description: 'Each bcrypt cost step doubles the work. A cost below 10 makes every guess hundreds of times cheaper than current guidance, so stolen hashes are cracked much faster.',
      remediation: 'Use a cost of at least 10, preferably 12 (bcrypt.hash(password, 12)), and re-hash existing passwords at next login.',
      tests: {
        bad: [
          'const hash = await bcrypt.hash(password, 8);',
          'const salt = bcrypt.genSaltSync(5);'
        ],
        good: [
          'const hash = await bcrypt.hash(password, 12);',
          'const hash = await bcrypt.hash(password, SALT_ROUNDS);'
        ]
      }
    },
    {
      id: 'js-scrypt-low-cost',
      title: 'scrypt cost parameter N below 16384',
      cwe: 'CWE-916', severity: 'medium', confidence: 'high',
      pattern: /\bscrypt(?:Sync)?\s*\([^;\n]{0,200}\b(?:N|cost)\s*:\s*(?:\d{1,4}|1[0-5]\d{3}|16[0-2]\d{2}|163[0-7]\d|1638[0-3])\b/,
      description: 'The scrypt cost N sets both CPU and memory work. Values below the Node default of 16384 make password guessing cheap on GPUs; current guidance for password storage is N = 131072.',
      remediation: 'Use N of at least 131072 with r = 8 and p = 1 (raise maxmem accordingly), or use argon2id.',
      tests: {
        bad: [
          'const key = crypto.scryptSync(password, salt, 64, { N: 1024 });',
          'crypto.scrypt(password, salt, 64, { cost: 4096, blockSize: 8 }, done);'
        ],
        good: [
          'const key = crypto.scryptSync(password, salt, 64, { N: 131072, maxmem: 256 * 1024 * 1024 });',
          'const key = crypto.scryptSync(password, salt, 64);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A07, category: 'Broken Authentication' }, [
    {
      id: 'js-timing-unsafe-secret-compare',
      title: 'Signature, HMAC or API key compared with === instead of a constant-time check',
      cwe: 'CWE-208', severity: 'medium', confidence: 'medium',
      pattern: /\.digest\s*\(\s*(?:['"][\w-]+['"])?\s*\)\s*[!=]==?\s*[\w$]|[\w$\])]\s*[!=]==?\s*[\w$.]{1,80}\.digest\s*\(|\b[\w$]{0,40}(?:[sS]ignature|[hH]mac|HMAC|[sS]ig)(?![a-z])\s*[!=]==?\s*(?!null\b|undefined\b|true\b|false\b)(?=[\w$])[\w$.]{0,80}(?:[sS]ignature|[hH]mac|HMAC|[sS]ig|[dD]igest|[eE]xpected|[cC]omputed)(?![a-z])|\bprocess\.env\.[A-Z0-9_]{0,40}(?:KEY|TOKEN|SECRET|PASSWORD)[A-Z0-9_]{0,40}\s*[!=]==?\s*(?!undefined\b|null\b|['"`])[\w$]|[\w$\])]\s*[!=]==?\s*process\.env\.[A-Z0-9_]{0,40}(?:KEY|TOKEN|SECRET|PASSWORD)\w*/,
      description: 'String equality stops at the first differing character, so the response time reveals how much of a guess is correct. An attacker can recover a valid webhook signature or API key byte by byte by measuring many requests.',
      remediation: 'Compare secrets with crypto.timingSafeEqual(Buffer.from(a), Buffer.from(b)) after checking that both buffers have the same length.',
      tests: {
        bad: [
          "if (crypto.createHmac('sha256', secret).update(body).digest('hex') !== signature) return res.sendStatus(401);",
          'if (signature !== expectedSignature) throw new Error(\'bad signature\');',
          "if (req.headers['x-api-key'] !== process.env.API_KEY) return res.sendStatus(403);"
        ],
        good: [
          'if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) throw new Error(\'bad signature\');',
          'if (signature === undefined) return res.sendStatus(400);',
          "if (process.env.API_KEY === undefined) throw new Error('API_KEY is not set');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure Randomness' }, [
    {
      id: 'js-uuid-v1-security-token',
      title: 'Time-based UUID (v1) used as a security token',
      cwe: 'CWE-330', severity: 'medium', confidence: 'high',
      pattern: /\b[\w$]{0,30}(?:token|secret|nonce|apikey|api_key|sessionid|session_id|csrf|otp|resetcode)[\w$]{0,30}\s*[:=]\s*(?:uuid\.)?(?:v1|uuidv1|uuid1)\s*\(/i,
      description: 'A version 1 UUID is made of a timestamp, a clock sequence and the host MAC address. Knowing roughly when a token was issued lets an attacker enumerate the few possible values and take over a reset link or session.',
      remediation: 'Generate tokens with crypto.randomBytes(32).toString(\'base64url\') or crypto.randomUUID() (version 4, 122 random bits).',
      tests: {
        bad: [
          'const resetToken = uuidv1();',
          'session.csrfToken = uuid.v1();'
        ],
        good: [
          'const resetToken = crypto.randomUUID();',
          'const requestId = uuidv1();'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // TLS and HTTP parsing
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure TLS / Crypto Configuration' }, [
    {
      id: 'js-tls-reject-unauthorized-env',
      title: 'NODE_TLS_REJECT_UNAUTHORIZED set to 0',
      cwe: 'CWE-295', severity: 'critical', confidence: 'high',
      pattern: /\bNODE_TLS_REJECT_UNAUTHORIZED['"]?(?:\s*\])?\s*[:=]\s*['"]?0(?!\d)/,
      description: 'Setting NODE_TLS_REJECT_UNAUTHORIZED to 0 turns off certificate validation for every HTTPS and TLS connection the process makes, so anyone on the network path can impersonate APIs, databases and identity providers and read or alter the traffic.',
      remediation: 'Remove the override. To trust a private CA, pass it with the ca option or NODE_EXTRA_CA_CERTS instead of disabling validation.',
      tests: {
        bad: [
          "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
          "process.env['NODE_TLS_REJECT_UNAUTHORIZED'] = 0;",
          "spawn('node', ['worker.js'], { env: { ...process.env, NODE_TLS_REJECT_UNAUTHORIZED: '0' } });"
        ],
        good: [
          "process.env.NODE_EXTRA_CA_CERTS = '/etc/ssl/internal-ca.pem';",
          "if (process.env.NODE_TLS_REJECT_UNAUTHORIZED === '0') logger.warn('TLS verification is disabled');"
        ]
      }
    },
    {
      id: 'js-tls-legacy-protocol',
      title: 'TLS 1.0, TLS 1.1 or SSLv3 allowed',
      cwe: 'CWE-327', severity: 'high', confidence: 'high',
      pattern: /\bsecureProtocol\s*:\s*['"](?:SSLv[23]|TLSv1(?:_1)?)_(?:client_|server_)?method['"]|\b(?:minVersion|maxVersion|DEFAULT_MIN_VERSION|DEFAULT_MAX_VERSION)\s*[:=]\s*['"](?:SSLv3|TLSv1(?:\.1)?)['"]/,
      description: 'SSLv3, TLS 1.0 and TLS 1.1 are deprecated (RFC 8996) and exposed to POODLE, BEAST and downgrade attacks. Allowing them lets an attacker force connections onto a protocol whose encryption can be broken.',
      remediation: 'Require TLS 1.2 or later: set minVersion: \'TLSv1.2\' (or \'TLSv1.3\') and remove secureProtocol overrides.',
      tests: {
        bad: [
          "https.createServer({ key, cert, secureProtocol: 'TLSv1_method' }, app);",
          "const socket = tls.connect(443, host, { minVersion: 'TLSv1' });",
          "tls.DEFAULT_MIN_VERSION = 'TLSv1.1';"
        ],
        good: [
          "const socket = tls.connect(443, host, { minVersion: 'TLSv1.2' });",
          "https.createServer({ key, cert, minVersion: 'TLSv1.3' }, app);"
        ]
      }
    },
    {
      id: 'js-tls-weak-cipher-suite',
      title: 'TLS cipher list enables NULL, export, anonymous or MD5 suites',
      cwe: 'CWE-327', severity: 'high', confidence: 'high',
      pattern: /\bciphers\s*:\s*['"`](?:[^'"`\n]{0,300}:)?(?:ALL|NULL|eNULL|aNULL|COMPLEMENTOFALL|LOW|EXPORT\w{0,10}|EXP-[\w-]{1,40}|ADH[\w-]{0,40}|AECDH[\w-]{0,40}|[\w-]{0,40}-NULL-[\w-]{0,40}|NULL-[\w-]{1,40}|[\w-]{0,40}-MD5)(?=[:'"`])|\bciphers\s*:\s*['"`][^'"`\n]{0,300}@SECLEVEL=0/,
      description: 'The cipher string turns on suites without encryption (NULL), without authentication (aNULL, ADH), with export-grade keys or with MD5, or lowers the OpenSSL security level to 0. A network attacker can negotiate one of them and read or modify traffic.',
      remediation: 'Leave ciphers at the Node default, or list only modern AEAD suites (TLS_AES_256_GCM_SHA384, ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-RSA-CHACHA20-POLY1305).',
      tests: {
        bad: [
          "tls.createServer({ key, cert, ciphers: 'ALL' });",
          "const agent = new https.Agent({ ciphers: 'ECDHE-RSA-AES128-GCM-SHA256:NULL-SHA256' });",
          "const agent = new https.Agent({ ciphers: 'DEFAULT:@SECLEVEL=0' });"
        ],
        good: [
          "tls.createServer({ key, cert, ciphers: 'TLS_AES_256_GCM_SHA384:ECDHE-RSA-AES256-GCM-SHA384' });",
          "const agent = new https.Agent({ ciphers: 'HIGH:!aNULL:!eNULL:!EXPORT:!MD5' });"
        ]
      }
    },
    {
      id: 'js-tls-checkserveridentity-noop',
      title: 'checkServerIdentity overridden with a function that accepts any host',
      cwe: 'CWE-297', severity: 'high', confidence: 'high',
      pattern: /\bcheckServerIdentity\s*(?::\s*(?:\(\s*[^)\n]{0,80}\)\s*=>\s*(?:undefined\b|null\b|void\s+0\b|\{\s*(?:return\s*(?:undefined|null)?\s*;?\s*)?\})|[\w$]+\s*=>\s*(?:undefined\b|null\b|\{\s*\})|function(?:\s+[\w$]+)?\s*\([^)\n]{0,80}\)\s*\{\s*(?:return\s*(?:undefined|null)?\s*;?\s*)?\})|\([^)\n]{0,80}\)\s*\{\s*(?:return\s*(?:undefined|null)?\s*;?\s*)?\})/,
      description: 'checkServerIdentity returning undefined tells Node the certificate matches whatever host was requested. Any valid certificate, for any domain, is then accepted, so an attacker with a certificate for their own domain can intercept the connection.',
      remediation: 'Remove the override, or call tls.checkServerIdentity(host, cert) first and only add extra checks such as certificate pinning on top of it.',
      tests: {
        bad: [
          'const req = https.request(url, { checkServerIdentity: () => undefined });',
          'tls.connect({ host, port, checkServerIdentity: function () { return null; } });',
          'const agent = new https.Agent({ checkServerIdentity: (host, cert) => {} });'
        ],
        good: [
          'tls.connect({ host, port, checkServerIdentity: (host, cert) => verifyPinnedCert(host, cert) });',
          'const req = https.request(url, { ca: internalCa });'
        ]
      }
    },
    {
      id: 'js-tls-client-validation-disabled',
      title: 'Certificate validation disabled in an HTTP or database client',
      cwe: 'CWE-295', severity: 'high', confidence: 'high',
      pattern: /\b(?:strictSSL|sslValidate)\s*:\s*false\b|\b(?:trustServerCertificate|tlsAllowInvalidCertificates|tlsAllowInvalidHostnames|tlsInsecure|sslAllowInvalidCertificates|sslAllowInvalidHostnames)\s*:\s*true\b|[?&;](?:tlsAllowInvalidCertificates|tlsAllowInvalidHostnames|tlsInsecure|trustServerCertificate|TrustServerCertificate)=true\b|[?&;]sslValidate=false\b/,
      description: 'Options such as strictSSL: false (request), trustServerCertificate: true (mssql, tedious) or tlsAllowInvalidCertificates (MongoDB) accept any certificate, so the connection is encrypted to whoever answers: an attacker on the network can capture credentials and data.',
      remediation: 'Keep validation on and trust the server\'s CA explicitly (ca, tlsCAFile or the driver\'s CA option) when it uses a private certificate authority.',
      tests: {
        bad: [
          'request({ url, strictSSL: false }, callback);',
          'const pool = await sql.connect({ server, options: { encrypt: true, trustServerCertificate: true } });',
          'await mongoose.connect(uri, { tls: true, tlsAllowInvalidCertificates: true });',
          "const client = new MongoClient('mongodb://db.internal:27017/app?tls=true&tlsInsecure=true');"
        ],
        good: [
          'request({ url, strictSSL: true }, callback);',
          'const pool = await sql.connect({ server, options: { encrypt: true, trustServerCertificate: false } });',
          "await mongoose.connect(uri, { tls: true, tlsCAFile: '/etc/ssl/mongo-ca.pem' });"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-http-insecure-parser',
      title: 'Lenient HTTP parser enabled (insecureHTTPParser: true)',
      cwe: 'CWE-444', severity: 'medium', confidence: 'high',
      pattern: /\binsecureHTTPParser\s*:\s*true\b/,
      description: 'insecureHTTPParser accepts malformed headers and invalid characters that a front proxy may interpret differently, which opens the door to HTTP request smuggling: requests hidden inside other requests bypass proxy access rules and poison caches.',
      remediation: 'Remove insecureHTTPParser and fix the peer that sends malformed HTTP instead of relaxing the parser.',
      tests: {
        bad: [
          'const server = http.createServer({ insecureHTTPParser: true }, app);',
          'http.get(url, { insecureHTTPParser: true }, onResponse);'
        ],
        good: [
          'const server = http.createServer({ maxHeaderSize: 16384 }, app);',
          'http.get(url, { insecureHTTPParser: false }, onResponse);'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // XML and XPath
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'XXE' }, [
    {
      id: 'js-xml-external-entities',
      title: 'libxmljs parser options enable entity substitution or DTD loading',
      cwe: 'CWE-611', severity: 'high', confidence: 'high',
      pattern: /\b(?:noent|dtdload|dtdvalid)\s*:\s*true\b/,
      description: 'noent: true expands entities and dtdload or dtdvalid fetch external DTDs, so a document containing <!ENTITY x SYSTEM "file:///etc/passwd"> reads local files, reaches internal URLs (SSRF) or exhausts memory with nested entities.',
      remediation: 'Parse with the libxmljs defaults (noent: false, dtdload: false) and nonet: true, or use a parser that never resolves entities (fast-xml-parser, xml2js).',
      tests: {
        bad: [
          'const doc = libxmljs.parseXml(xml, { noent: true });',
          'const doc = libxml.parseXmlString(body, { dtdload: true, dtdvalid: true });'
        ],
        good: [
          'const doc = libxmljs.parseXml(xml, { noent: false, nonet: true });',
          'const doc = libxmljs.parseXml(xml);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'XPath Injection' }, [
    {
      id: 'js-xpath-built-query',
      title: 'XPath expression built with string concatenation or interpolation',
      cwe: 'CWE-643', severity: 'high', confidence: 'high',
      pattern: /(?:\bxpath\.(?:select1?|evaluate|parse)|\b(?:document|doc|xmlDoc|dom)\.evaluate|(?<![\w$.])select1?)\s*\(\s*(?:`\s*\.{0,2}\/[^`\n]*\$\{|(?:"\s*\.{0,2}\/[^"\n]*"|'\s*\.{0,2}\/[^'\n]*')\s*\+)/,
      description: 'A value inserted into an XPath expression can close the quoted literal and add conditions such as \' or \'1\'=\'1, returning every node: authentication checks against XML user stores are bypassed and hidden data is read.',
      remediation: 'Use XPath variables instead of string building (xpath.parse(\'//user[@name=$name]\').select({ node: doc, variables: { name } })) or validate the value against a strict pattern.',
      tests: {
        bad: [
          "const nodes = xpath.select(`//user[@name='${name}']`, doc);",
          'const node = select("//account[@id=\'" + accountId + "\']", doc, true);',
          'const result = document.evaluate("//item[@sku=\'" + sku + "\']", document, null, XPathResult.ANY_TYPE, null);'
        ],
        good: [
          "const nodes = xpath.parse('//user[@name=$name]').select({ node: doc, variables: { name } });",
          "const nodes = xpath.select('//user[@active=\"true\"]', doc);"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Deserialization
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A08, category: 'Insecure Deserialization' }, [
    {
      id: 'js-deserialization-function-library',
      title: 'Serializer that revives functions (node-serialize, funcster, cryo)',
      cwe: 'CWE-502', severity: 'high', confidence: 'medium',
      pattern: /(?:\brequire\s*\(\s*|\bfrom\s+|\bimport\s*(?:\(\s*)?)['"](?:node-serialize|funcster|cryo)['"]/,
      description: 'These libraries rebuild functions from the serialized text with eval. node-serialize runs an immediately invoked function in the payload (CVE-2017-5941), so deserializing a cookie, request body or queue message that an attacker controls executes code on the server.',
      remediation: 'Exchange plain data with JSON.parse (or superjson or devalue for dates and maps) and never deserialize functions from data that crosses a trust boundary.',
      tests: {
        bad: [
          "const serialize = require('node-serialize');",
          "import cryo from 'cryo';"
        ],
        good: [
          "const superjson = require('superjson');",
          "import { stringify, parse } from 'devalue';"
        ]
      }
    },
    {
      id: 'js-yaml-full-schema',
      title: 'js-yaml loaded with the full schema or js types (!!js/function)',
      cwe: 'CWE-502', severity: 'high', confidence: 'high',
      pattern: /\bDEFAULT_FULL_SCHEMA\b|['"]js-yaml-js-types['"]/,
      description: 'DEFAULT_FULL_SCHEMA (js-yaml 3) and the js-yaml-js-types extension understand !!js/function and !!js/regexp tags, so a YAML document can define functions that run when the application uses the parsed value. Untrusted YAML becomes code execution.',
      remediation: 'Load YAML with the default safe schema (yaml.load(text) in js-yaml 4, yaml.safeLoad in version 3) or JSON_SCHEMA, and never register the js types for external input.',
      tests: {
        bad: [
          'const config = yaml.load(text, { schema: yaml.DEFAULT_FULL_SCHEMA });',
          "const types = require('js-yaml-js-types');"
        ],
        good: [
          'const config = yaml.load(text, { schema: yaml.JSON_SCHEMA });',
          'const config = yaml.load(text);'
        ]
      }
    },
    {
      id: 'js-bson-eval-functions',
      title: 'BSON deserialization with evalFunctions: true',
      cwe: 'CWE-502', severity: 'high', confidence: 'high',
      pattern: /\bevalFunctions\s*:\s*true\b/,
      description: 'With evalFunctions the BSON parser turns stored JavaScript Code values into live functions using eval. Anyone who can write a document to the database or send a BSON buffer gets code execution in the application.',
      remediation: 'Remove evalFunctions (it defaults to false) and store logic in the application, not in documents.',
      tests: {
        bad: [
          'const doc = BSON.deserialize(buffer, { evalFunctions: true });',
          'const client = new MongoClient(uri, { evalFunctions: true, cacheFunctions: true });'
        ],
        good: [
          'const doc = BSON.deserialize(buffer, { promoteValues: true });',
          'const doc = BSON.deserialize(buffer, { evalFunctions: false });'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Buffer
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A06, category: 'Memory Safety' }, [
    {
      id: 'js-buffer-deprecated-constructor',
      title: 'Deprecated Buffer() constructor',
      cwe: 'CWE-477', severity: 'low', confidence: 'high',
      pattern: /(?<![\w$.])(?:new\s+)?Buffer\s*\(/,
      description: 'new Buffer(value) behaves differently for numbers and strings: a number coming from JSON input allocates that many bytes instead of encoding text, which exhausts memory and, on Node versions before 8, returned uninitialized memory containing other requests\' data.',
      remediation: 'Use Buffer.from(value, encoding) for data and Buffer.alloc(size) for zero-filled buffers, and validate that sizes are numbers within a limit.',
      tests: {
        bad: [
          'const buf = new Buffer(req.body.data);',
          'const bytes = Buffer(size);'
        ],
        good: [
          "const buf = Buffer.from(req.body.data, 'utf8');",
          'const bytes = Buffer.alloc(size);',
          'const view = new ArrayBuffer(8);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A04, category: 'Denial of Service' }, [
    {
      id: 'js-buffer-size-from-request',
      title: 'Buffer size taken directly from the request',
      cwe: 'CWE-789', severity: 'medium', confidence: 'high',
      pattern: /\bBuffer\.(?:alloc|allocUnsafe|allocUnsafeSlow)\s*\((?!\s*Math\.min\b)[^)\n]{0,80}\b(?:req|request|ctx\.request|ctx)\.(?:body|query|params|headers)\b/,
      description: 'Allocating a buffer whose size comes from the request lets one call reserve gigabytes and crash the process. With allocUnsafe the unwritten part also contains old memory (tokens, other users\' data) that may be sent back.',
      remediation: 'Validate the size as an integer and clamp it (Math.min(size, MAX_BYTES)) before allocating, and prefer Buffer.alloc, which zero-fills.',
      tests: {
        bad: [
          'const buf = Buffer.allocUnsafe(req.body.length);',
          'const out = Buffer.alloc(parseInt(req.query.size, 10));'
        ],
        good: [
          'const buf = Buffer.alloc(Math.min(Number(req.query.size) || 0, MAX_SIZE));',
          'const buf = Buffer.alloc(16);'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // JWT
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A07, category: 'JWT Misconfiguration' }, [
    {
      id: 'js-jwt-ignore-expiration',
      title: 'JWT verification skips the expiry or not-before check',
      cwe: 'CWE-613', severity: 'high', confidence: 'high',
      pattern: /\bignore(?:Expiration|NotBefore)\s*:\s*true\b/,
      description: 'ignoreExpiration: true accepts tokens forever, so a token stolen from a log, a browser or a former employee keeps working after logout or expiry, and short token lifetimes no longer limit the damage.',
      remediation: 'Remove ignoreExpiration and ignoreNotBefore, keep token lifetimes short (expiresIn: \'15m\') and use refresh tokens for long sessions.',
      tests: {
        bad: [
          "const payload = jwt.verify(token, publicKey, { algorithms: ['RS256'], ignoreExpiration: true });",
          'passport.use(new JwtStrategy({ jwtFromRequest, secretOrKey: publicKey, ignoreExpiration: true }, verify));'
        ],
        good: [
          "const payload = jwt.verify(token, publicKey, { algorithms: ['RS256'], maxAge: '15m' });",
          'passport.use(new JwtStrategy({ jwtFromRequest, secretOrKey: publicKey, ignoreExpiration: false }, verify));'
        ]
      }
    },
    {
      id: 'js-jwt-sign-alg-none',
      title: 'JWT signed or built with the none algorithm',
      cwe: 'CWE-347', severity: 'critical', confidence: 'high',
      spansLines: true, windowSize: 6,
      pattern: /\b(?:jwt|jsonwebtoken)\.sign\s*\([^;]{0,300}?\balgorithm\s*:\s*['"]none['"]|\balg\s*:\s*['"]none['"]/i,
      description: 'A token with alg none carries no signature. Issuing such tokens means any client can edit the claims (user id, role) and the server has no way to tell, and verifiers configured to accept them are trivially bypassed.',
      remediation: 'Sign with a real algorithm (RS256, ES256 or HS256 with a strong secret) and pin the accepted algorithms when verifying.',
      tests: {
        bad: [
          "const token = jwt.sign(payload, '', { algorithm: 'none' });",
          "const header = { alg: 'none', typ: 'JWT' };"
        ],
        good: [
          "const token = jwt.sign(payload, privateKey, { algorithm: 'RS256', expiresIn: '15m' });",
          "if (decoded.header.alg === 'none') throw new Error('unsigned token');"
        ]
      }
    },
    {
      id: 'js-jwt-hardcoded-verify-key',
      title: 'Hardcoded JWT verification or signing key',
      cwe: 'CWE-798', severity: 'high', confidence: 'high',
      pattern: re(String.raw`\bjwt\.verify\s*\(\s*${ARG},\s*['"\`][^'"\`$\n]{2,}['"\`]|\bsecretOrKey\s*:\s*['"][^'"\n]{2,}['"]|\bjwtVerify\s*\(\s*${ARG},\s*new\s+TextEncoder\s*\(\s*\)\s*\.encode\s*\(\s*['"\`][^'"\`$\n]+['"\`]|\.sign\s*\(\s*new\s+TextEncoder\s*\(\s*\)\s*\.encode\s*\(\s*['"\`][^'"\`$\n]+['"\`]`),
      description: 'An HMAC secret written in the code is known to everyone who can read the repository or the bundle. With it an attacker signs their own tokens with any user id or role and the application accepts them.',
      remediation: 'Read the key from a secret store or environment variable (process.env.JWT_SECRET), use at least 256 random bits, and rotate the exposed value.',
      tests: {
        bad: [
          "const payload = jwt.verify(token, 'shh-" + "jwt-signing');",
          "passport.use(new JwtStrategy({ jwtFromRequest, secretOrKey: 'dev-" + "secret' }, verify));",
          "const { payload } = await jwtVerify(token, new TextEncoder().encode('jose-" + "secret-value'));",
          "const jws = await new SignJWT(claims).setProtectedHeader({ alg: 'HS256' }).sign(new TextEncoder().encode('jose-" + "secret-value'));"
        ],
        good: [
          "const payload = jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });",
          'passport.use(new JwtStrategy({ jwtFromRequest, secretOrKey: publicKey }, verify));',
          'const { payload } = await jwtVerify(token, new TextEncoder().encode(process.env.JWT_SECRET));'
        ]
      }
    },
    {
      id: 'js-jwt-mixed-algorithms',
      title: 'JWT verification accepts both HMAC and public-key algorithms',
      cwe: 'CWE-347', severity: 'medium', confidence: 'medium',
      pattern: /\balgorithms\s*:\s*\[[^\]\n]{0,120}['"]HS(?:256|384|512)['"][^\]\n]{0,120}['"](?:RS|ES|PS)(?:256|384|512)['"]|\balgorithms\s*:\s*\[[^\]\n]{0,120}['"](?:RS|ES|PS)(?:256|384|512)['"][^\]\n]{0,120}['"]HS(?:256|384|512)['"]/,
      description: 'Allowing HS* next to RS*, ES* or PS* enables algorithm confusion: an attacker signs a token with HS256 using the public key as the HMAC secret, and libraries that pass the same key material to both verifiers accept it.',
      remediation: 'Accept exactly the algorithm family your issuer uses (algorithms: [\'RS256\']) and keep HMAC secrets and public keys in separate verification paths.',
      tests: {
        bad: [
          "const payload = jwt.verify(token, key, { algorithms: ['HS256', 'RS256'] });",
          "const options = { algorithms: ['RS256', 'ES256', 'HS512'] };"
        ],
        good: [
          "const payload = jwt.verify(token, publicKey, { algorithms: ['RS256'] });",
          "const options = { algorithms: ['RS256', 'ES256'] };"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // SQL and NoSQL databases
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'SQL Injection' }, [
    {
      id: 'js-sql-raw-builder-interpolation',
      title: 'Raw SQL fragment (knex, Prisma, Sequelize, Drizzle) built from data',
      cwe: 'CWE-89', severity: 'critical', confidence: 'high',
      pattern: /(?:\.(?:raw|whereRaw|orWhereRaw|andWhereRaw|havingRaw|orHavingRaw|orderByRaw|groupByRaw|joinRaw|fromRaw|onRaw|\$queryRawUnsafe|\$executeRawUnsafe)|\b[sS]equelize\.literal)\s*\(\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+\s*['"`]|(?:req|request|ctx\.request|ctx)\.(?:query|body|params)\b)/,
      description: 'Raw query helpers (knex whereRaw, orderByRaw, raw, Prisma $queryRawUnsafe, Sequelize.literal, sql.raw) send their string to the database as SQL. Interpolating a value lets it close the literal and append clauses, so an attacker reads or modifies any table.',
      remediation: 'Pass values as bindings: knex.whereRaw(\'email = ?\', [email]), prisma.$queryRaw tagged templates or $queryRawUnsafe(sql, ...values), and map sort columns through an allowlist.',
      tests: {
        bad: [
          "const rows = await knex('users').whereRaw(`email = '${email}'`);",
          'const users = await prisma.$queryRawUnsafe("SELECT * FROM users WHERE name = \'" + name + "\'");',
          '  order: sequelize.literal(req.query.sort),',
          'const rows = await db.select().from(users).where(sql.raw(`id = ${id}`));'
        ],
        good: [
          "const rows = await knex('users').whereRaw('email = ?', [email]);",
          "const users = await prisma.$queryRawUnsafe('SELECT * FROM users WHERE name = $1', name);",
          'const users = await prisma.$queryRaw`SELECT * FROM users WHERE name = ${name}`;'
        ]
      }
    },
    {
      id: 'js-sql-string-built-from-data',
      title: 'SQL statement text built with interpolation or concatenation',
      cwe: 'CWE-89', severity: 'high', confidence: 'medium',
      pattern: re(String.raw`(?=${SQL_OP}\s*(?:\(\s*)?['"]?%?\$\{)(?<=${NOT_IN_QUERY_CALL}\`\s*${sqlStartAny('`')}[^\`\n]{0,400}?)${SQL_OP}\s*(?:\(\s*)?['"]?%?\$\{${SQL_SAFE}|^\s*${sqlClauseAny('`')}[^\`'"\n]{0,300}?${SQL_OP}\s*(?:\(\s*)?['"]?%?\$\{${SQL_SAFE}|(?=["'])${NOT_IN_QUERY_CALL}(?:"\s*${sqlClauseAny('"')}[^"\n]{0,400}?${SQL_OP}\s*(?:\(\s*)?'?%?"|'\s*${sqlClauseAny("'")}[^'\n]{0,400}?${SQL_OP}\s*(?:\(\s*)?"?%?')\s*\+${CONCAT_SAFE}`),
      description: 'A value is placed straight after a comparison or inside VALUES in SQL text that is assembled before being sent to the driver. If the value can come from a user, quotes and SQL keywords in it change the query: authentication bypass, data theft or data loss.',
      remediation: 'Keep the SQL text constant and pass values as parameters (WHERE email = $1 with [email] for pg, ? with an array for mysql2 and sqlite). Map identifiers such as sort columns through an allowlist.',
      tests: {
        bad: [
          "const sql = `SELECT * FROM users WHERE email = '${email}'`;",
          { lang: 'javascript', code: 'const sql = `\n  SELECT id, email\n  FROM users\n  WHERE org_id = ${orgId}\n`;', line: 4 },
          'let sql = "SELECT * FROM orders WHERE customer = \'" + customer + "\'";',
          'sql += " AND total > " + minTotal;'
        ],
        good: [
          "const sql = 'SELECT * FROM users WHERE email = $1';",
          'const sql = `SELECT * FROM ${TABLE} WHERE email = ?`;',
          "const sql = `SELECT * FROM users WHERE id IN (${ids.map(() => '?').join(', ')})`;",
          'const sql = `UPDATE users SET name = ${db.escape(name)} WHERE id = ?`;',
          "sql += ' AND total > ' + Number(minTotal);"
        ]
      }
    },
    {
      id: 'js-sql-format-string',
      title: 'SQL built with format() or sprintf() and a %s placeholder',
      cwe: 'CWE-89', severity: 'high', confidence: 'high',
      pattern: re(String.raw`\b(?:util\.format|format|sprintf|vsprintf)\s*\(\s*(?:\`\s*${sqlStartAny('`')}[^\`\n]{0,300}?|"\s*${sqlStartAny('"')}[^"\n]{0,300}?|'\s*${sqlStartAny("'")}[^'\n]{0,300}?)(?:=|<>|!=|\bLIKE|\bIN|\bVALUES)\s*(?:\(\s*)?['"]?%s`),
      description: '%s in util.format, sprintf-js or pg-format inserts the value without any escaping, so formatting SQL with it is plain string concatenation: a quote in the value ends the literal and the rest runs as SQL.',
      remediation: 'Use driver parameters ($1 or ?) or, with pg-format, %L for literals and %I for identifiers instead of %s.',
      tests: {
        bad: [
          'const sql = util.format("SELECT * FROM users WHERE name = \'%s\'", name);',
          "const sql = format('DELETE FROM sessions WHERE token = %s', token);"
        ],
        good: [
          "const sql = format('SELECT * FROM %I WHERE name = %L', table, name);",
          "const sql = util.format('SELECT * FROM users WHERE id = %d', id);"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-mysql-multiple-statements',
      title: 'MySQL connection allows multiple statements per query',
      cwe: 'CWE-89', severity: 'medium', confidence: 'high',
      pattern: /\bmultipleStatements\s*:\s*true\b/,
      description: 'multipleStatements lets one query() call run several SQL statements separated by semicolons. Any SQL injection elsewhere then becomes stacked queries: DROP TABLE, INSERT of admin users or writing files, instead of a read-only leak.',
      remediation: 'Remove multipleStatements (it defaults to false) and run migrations or batch scripts through a separate connection that is never used with request data.',
      tests: {
        bad: [
          'const connection = mysql.createConnection({ host, user, database, multipleStatements: true });',
          'const pool = mysql2.createPool({ uri: process.env.DATABASE_URL, multipleStatements: true });'
        ],
        good: [
          'const connection = mysql.createConnection({ host, user, database, multipleStatements: false });',
          'const pool = mysql2.createPool({ uri: process.env.DATABASE_URL });'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'NoSQL Injection' }, [
    {
      id: 'js-nosql-filter-from-request',
      title: 'MongoDB filter object taken from the request',
      cwe: 'CWE-943', severity: 'high', confidence: 'high',
      pattern: /\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|deleteOne|deleteMany|replaceOne|countDocuments|count|exists)\s*\(\s*(?:JSON\.parse\s*\(\s*(?:req|request|ctx\.request|ctx)\.|(?:req|request|ctx\.request|ctx)\.query\s*[,)]|(?:req|request|ctx\.request|ctx)\.(?:body|query)\.[\w$]+\s*[,)])|\.(?:findOneAndUpdate|findOneAndDelete|findOneAndReplace|updateOne|updateMany|replaceOne|countDocuments|count|exists)\s*\(\s*(?:req|request|ctx\.request)\.body\s*[,)]/,
      description: 'Express parses ?user[$ne]=x and JSON bodies into nested objects, so a filter taken from the request can carry operators such as $ne, $gt, $regex or $where: attackers match every document, bypass login checks or run server-side JavaScript.',
      remediation: 'Build the filter from individual, type-checked fields ({ status: String(req.query.status) }), validate with a schema, or strip keys starting with $ using mongo-sanitize or express-mongo-sanitize.',
      tests: {
        bad: [
          'const users = await User.find(req.query);',
          'const doc = await collection.findOne(JSON.parse(req.query.filter));',
          'const total = await Order.countDocuments(req.body.where);'
        ],
        good: [
          'const users = await User.find({ status: String(req.query.status) });',
          'const doc = await collection.findOne({ _id: new ObjectId(id) });'
        ]
      }
    },
    {
      id: 'js-nosql-regex-from-request',
      title: 'MongoDB $regex taken directly from the request',
      cwe: 'CWE-943', severity: 'medium', confidence: 'high',
      pattern: /\$regex\s*:\s*(?:req|request|ctx\.request|ctx)\.(?:query|body|params)\b/,
      description: 'A raw user pattern in $regex lets an attacker send .* to list every record, extract secret fields one character at a time with anchored patterns (^a, ^ab...) and submit catastrophic patterns that tie up the database (ReDoS).',
      remediation: 'Escape the value before building the pattern (escapeRegExp(String(q))), anchor it, and limit its length; prefer exact matches or a text index.',
      tests: {
        bad: [
          "const products = await Product.find({ name: { $regex: req.query.q, $options: 'i' } });",
          'const users = await User.find({ email: { $regex: req.body.email } });'
        ],
        good: [
          "const products = await Product.find({ name: { $regex: escapeRegExp(String(req.query.q)), $options: 'i' } });",
          "const users = await User.find({ email: { $regex: '^' + escapeRegExp(email) + '$' } });"
        ]
      }
    },
    {
      id: 'js-cypher-query-built',
      title: 'Neo4j Cypher query built with interpolation or concatenation',
      cwe: 'CWE-943', severity: 'high', confidence: 'high',
      pattern: /\.run\s*\(\s*(?:`[^`\n]{0,300}\b(?:MATCH|MERGE|CREATE|DETACH|UNWIND|CALL|RETURN)\b[^`\n]{0,300}\$\{|"[^"\n]{0,300}\b(?:MATCH|MERGE|CREATE|RETURN)\b[^"\n]{0,300}"\s*\+|'[^'\n]{0,300}\b(?:MATCH|MERGE|CREATE|RETURN)\b[^'\n]{0,300}'\s*\+)/,
      description: 'Values spliced into Cypher text can close a string and append clauses such as MATCH (n) DETACH DELETE n or LOAD CSV FROM an attacker URL, giving read and write access to the whole graph.',
      remediation: 'Use query parameters: session.run(\'MATCH (u:User {name: $name}) RETURN u\', { name }).',
      tests: {
        bad: [
          "const result = await session.run(`MATCH (u:User {name: '${name}'}) RETURN u`);",
          'await tx.run("MATCH (p:Product) WHERE p.sku = \'" + sku + "\' RETURN p");'
        ],
        good: [
          "const result = await session.run('MATCH (u:User {name: $name}) RETURN u', { name });",
          "await tx.run('MATCH (p:Product) WHERE p.sku = $sku RETURN p', { sku });"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Files and archives
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Path Traversal' }, [
    {
      id: 'js-fs-request-path',
      title: 'File system operation or download on a path from the request',
      cwe: 'CWE-22', severity: 'high', confidence: 'high',
      // the path is the first arg, except for rename, copy, move and symlink.
      // Request data written into a fixed file isn't a path.
      pattern: /(?:\b(?:fs\.promises|fsp|fse|fsExtra|fs)\.(?:rename|copyFile|move|copy|symlink)(?:Sync)?\s*\(|(?:\b(?:fs\.promises|fsp|fse|fsExtra)\.(?:readFile|writeFile|appendFile|unlink|rm|rmdir|open|readdir|mkdir|stat|access|remove|outputFile|readJson|createReadStream|createWriteStream)(?:Sync)?|\bfs\.(?:writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|rm|rmSync|rmdir|rmdirSync|createWriteStream|readdir|readdirSync|mkdir|mkdirSync|open|openSync|stat|statSync|access|accessSync)|\bres\.download)\s*\((?!(?:(?!\b(?:req|request|ctx)\.)[^,;()\n]|\((?:(?!\b(?:req|request|ctx)\.)[^()\n])*\))*,[^;\n]*\b(?:req|request|ctx\.request|ctx)\.(?:params|query|body|files?)\b))(?![^;\n]{0,160}\b(?:basename|sanitize\w*)\s*\()[^;\n]{0,160}\b(?:req|request|ctx\.request|ctx)\.(?:params|query|body|files?)\b/,
      description: 'A path segment from the request reaches a file operation without being reduced to a bare file name, so ../ sequences or absolute paths let an attacker read, overwrite or delete files outside the intended folder (configuration, keys, source code).',
      remediation: 'Reduce the value with path.basename(), resolve it against the base folder and check that the result still starts with that folder, or look files up by id in a database.',
      tests: {
        bad: [
          'fs.unlinkSync(path.join(UPLOAD_DIR, req.params.name));',
          "const report = await fs.promises.readFile(`./reports/${req.query.file}`, 'utf8');",
          "res.download(path.join(__dirname, 'files', req.query.file));",
          'fs.writeFileSync(path.join(UPLOAD_DIR, req.files.doc.name), req.files.doc.data);',
          'fs.renameSync(tmpPath, path.join(UPLOAD_DIR, req.body.name));'
        ],
        good: [
          'fs.unlinkSync(path.join(UPLOAD_DIR, path.basename(req.params.name)));',
          "res.download(path.join(__dirname, 'files', path.basename(req.query.file)));",
          "const report = await fs.promises.readFile(reportPath, 'utf8');",
          'fs.writeFileSync(OUTPUT_FILE, req.body.content);',
          "await fs.promises.writeFile(path.join(DATA_DIR, 'settings.json'), JSON.stringify(req.body));"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Zip Slip / Archive Path Traversal' }, [
    {
      id: 'js-archive-entry-path',
      title: 'Archive entry name used as an output path without validation',
      cwe: 'CWE-22', severity: 'high', confidence: 'medium',
      pattern: /\bpath\.(?:join|resolve)\s*\((?!\s*\w*[Dd]est\w*\s*,\s*\w*entry\.(?:fileName|entryName|name)\s*\))[^;\n]{0,120},\s*(?:(?:entry|zipEntry)\.(?:path|fileName|entryName)|header\.name|fileHeader\.(?:name|fileName))\s*\)|\bfs\.(?:createWriteStream|writeFileSync|writeFile|mkdirSync|mkdir)\s*\(\s*(?:(?:entry|zipEntry)\.(?:path|fileName|entryName)|header\.name)\b/,
      description: 'Entry names inside zip and tar files are chosen by whoever built the archive. Names such as ../../app/server.js or absolute paths make extraction write outside the target folder and overwrite code or configuration (Zip Slip).',
      remediation: 'Resolve each entry against the destination and skip it unless path.resolve(dest, name) starts with path.resolve(dest) + path.sep; also reject symlink entries.',
      tests: {
        bad: [
          'const target = path.join(outputDir, entry.path);',
          'const filePath = path.resolve(extractTo, header.name);',
          'entry.pipe(fs.createWriteStream(entry.path));'
        ],
        good: [
          'const target = safeJoin(outputDir, entry.path);',
          'const direntPath = path.join(dir, entry.name);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Insecure Temporary File' }, [
    {
      id: 'js-predictable-temp-file',
      title: 'File written to a fixed name in the shared temp directory',
      cwe: 'CWE-377', severity: 'low', confidence: 'medium',
      pattern: /\b(?:fs|fs\.promises|fsp)\.(?:writeFile|writeFileSync|createWriteStream|open|openSync|appendFile|appendFileSync)\s*\(\s*(?:['"`]\/(?:var\/)?tmp\/|path\.join\s*\(\s*(?:os\.tmpdir\s*\(\s*\)|['"`]\/(?:var\/)?tmp['"`])\s*,\s*['"`])(?![^\n]{0,200}['"]wx\+?['"])/,
      description: 'A predictable name in /tmp can be created in advance by another local user, for example as a symlink to a file the application can write, so the application overwrites that file or reads attacker-controlled content.',
      remediation: 'Create a private folder with fs.mkdtempSync(path.join(os.tmpdir(), \'app-\')) and write inside it, or open the file with flag \'wx\' and mode 0o600.',
      tests: {
        bad: [
          "fs.writeFileSync('/tmp/report.csv', csv);",
          "fs.writeFileSync(path.join(os.tmpdir(), 'app-cache.json'), data);",
          'const out = fs.createWriteStream(`/tmp/upload-${Date.now()}.bin`);'
        ],
        good: [
          "const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'app-'));",
          "fs.writeFileSync(path.join(dir, 'report.csv'), csv, { mode: 0o600 });",
          "fs.writeFileSync('/tmp/app.lock', String(process.pid), { flag: 'wx' });"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Insecure File Permissions' }, [
    {
      id: 'js-world-writable-permissions',
      title: 'World-writable file mode or umask(0)',
      cwe: 'CWE-732', severity: 'medium', confidence: 'high',
      pattern: /\b(?:chmod|chmodSync|fchmod|fchmodSync|lchmod|lchmodSync)\s*\([^;\n]{0,200}?,\s*(?:0o?[0-7]?[0-7][0-7][2367]|['"]0?[0-7]?[0-7][0-7][2367]['"]|511|438)\s*[,)]|\bmode\s*:\s*(?:0o?[0-7]?[0-7][0-7][2367]|511|438)\b|\bprocess\.umask\s*\(\s*(?:0o?)?0{1,4}\s*\)/,
      description: 'Modes such as 0o777 or 0o666, or process.umask(0), let every local account modify the file or folder. Another user or a compromised service can replace uploaded files, scripts or configuration that the application later trusts or executes.',
      remediation: 'Grant only what is needed: 0o600 or 0o640 for files, 0o700 or 0o750 for folders, and keep the default umask (0o022 or stricter).',
      tests: {
        bad: [
          'fs.chmodSync(uploadPath, 0o777);',
          'fs.mkdirSync(cacheDir, { recursive: true, mode: 0o777 });',
          'fs.writeFileSync(configPath, data, { mode: 0o666 });',
          'process.umask(0);'
        ],
        good: [
          'fs.chmodSync(uploadPath, 0o640);',
          'fs.mkdirSync(cacheDir, { recursive: true, mode: 0o750 });',
          'fs.writeFileSync(configPath, data, { mode: 0o600 });'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Secrets, logging and information exposure
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A07, category: 'Hardcoded Secrets' }, [
    {
      id: 'js-db-connection-string-password',
      title: 'Password embedded in a database or broker connection string',
      cwe: 'CWE-798', severity: 'high', confidence: 'high',
      pattern: /['"`](?:mongodb(?:\+srv)?|postgres(?:ql)?|mysql2?|mariadb|mssql|sqlserver|redis|rediss|amqps?|mqtt|oracle|cockroachdb):\/\/[^:\/'"`\s@$]{1,64}:(?!\$\{|\{\{|<|%|\*{3}|password@|pass@|changeme@|secret@|x+@)[^@\/'"`\s$]{3,}@(?!localhost\b|127\.0\.0\.1\b|\[::1\])/,
      description: 'The connection URI contains a literal password, so everyone with access to the repository, the built bundle or a log line that prints the URI can connect to the database or message broker directly.',
      remediation: 'Read the whole URI or its password from the environment or a secret manager (process.env.DATABASE_URL) and rotate the password that was committed.',
      tests: {
        bad: [
          "mongoose.connect('mongodb://app_user:" + "Tr0ub4dor" + "@db.prod.internal:27017/shop');",
          "const pool = new Pool({ connectionString: 'postgres://api:" + "hunter2hunter2" + "@pg.acme-corp.com:5432/api' });"
        ],
        good: [
          'mongoose.connect(process.env.MONGO_URL);',
          'const pool = new Pool({ connectionString: `postgres://api:${process.env.PGPASSWORD}@pg.acme-corp.com:5432/api` });',
          "const testUrl = 'postgres://postgres:postgres@localhost:5432/test';"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A09, category: 'Sensitive Data Exposure' }, [
    {
      id: 'js-log-sensitive-value',
      title: 'Password, token or secret written to the logs',
      cwe: 'CWE-532', severity: 'medium', confidence: 'medium',
      pattern: /\b(?:console|logger|log|winston|pino|bunyan)\.(?:log|info|warn|error|debug|trace|fatal)\s*\((?:[^;\n]{0,200}?(?:(?<!(?:[rR]edact|[mM]ask|[hH]ash|[sS]anitize|[oO]bfuscate|[cC]ensor|[sS]crub|Boolean)\w{0,20})[(,+{]|\$\{))?\s*(?:[\w$]+\.){0,4}(?:password|passwd|pwd|secret|clientSecret|client_secret|apiKey|api_key|accessToken|access_token|refreshToken|refresh_token|idToken|id_token|authToken|privateKey|private_key|creditCard|cardNumber|card_number|cvv|ssn|authorization|Authorization)\s*[),}+\]]/,
      description: 'The value logged here is a credential or payment secret. Logs are copied to files, log services and support tools that many people and systems can read, so the secret leaks far beyond the application and stays there.',
      remediation: 'Log an identifier or a masked form instead (last 4 characters, a hash prefix), and configure the logger to redact these fields (pino redact, winston format).',
      tests: {
        bad: [
          "console.log('Login attempt', email, password);",
          'logger.debug(`Refreshing session with ${refreshToken}`);',
          'console.log(req.headers.authorization);',
          'logger.info({ user: user.id, apiKey });'
        ],
        good: [
          "console.log('Login attempt', email);",
          "logger.info('Password reset email sent', { userId: user.id });",
          'logger.debug({ user: user.id, apiKey: redact(apiKey) });'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Sensitive Data Exposure' }, [
    {
      id: 'js-env-dump-response',
      title: 'Entire process.env returned in an HTTP response',
      cwe: 'CWE-497', severity: 'high', confidence: 'high',
      pattern: /\b(?:res|reply|response)(?:\.status\s*\(\s*\d{3}\s*\))?\.(?:json|send|jsonp|end|write)\s*\(\s*(?:\{\s*(?:\.\.\.|[\w$]+\s*:)\s*)?process\.env\s*[,)}]|\bctx\.body\s*=\s*(?:\{\s*(?:\.\.\.|[\w$]+\s*:)\s*)?process\.env\s*(?:[;,}]|$)/,
      description: 'process.env holds database URLs, API keys, signing secrets and cloud credentials. Sending the whole object to a client, even on a debug route, hands all of them to anyone who can reach the endpoint.',
      remediation: 'Return only the specific non-secret values the client needs (version, region), and remove debug endpoints from production builds.',
      tests: {
        bad: [
          "app.get('/debug/env', (req, res) => res.json(process.env));",
          'res.status(200).send({ env: process.env });',
          'ctx.body = { ...process.env };'
        ],
        good: [
          "app.get('/health', (req, res) => res.json({ status: 'ok', version: process.env.APP_VERSION }));",
          'ctx.body = { region: process.env.AWS_REGION };'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-inspector-exposed',
      title: 'Node inspector bound to all network interfaces',
      cwe: 'CWE-489', severity: 'high', confidence: 'high',
      pattern: /--inspect(?:-brk)?=0\.0\.0\.0|\binspector\.open\s*\([^)\n]{0,40}['"]0\.0\.0\.0['"]/,
      description: 'The inspector protocol has no authentication and can evaluate any JavaScript in the process. Listening on 0.0.0.0 lets anyone who can reach the port take full control of the server.',
      remediation: 'Bind the inspector to 127.0.0.1 and reach it through an SSH tunnel or kubectl port-forward, and never enable it in production images.',
      tests: {
        bad: [
          "cluster.setupPrimary({ execArgv: ['--inspect=0.0.0.0:9229'] });",
          "inspector.open(9229, '0.0.0.0');"
        ],
        good: [
          "cluster.setupPrimary({ execArgv: ['--inspect=127.0.0.1:9229'] });",
          "if (process.env.DEBUG_PORT) inspector.open(Number(process.env.DEBUG_PORT), '127.0.0.1');"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Outbound requests
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure Transport' }, [
    {
      id: 'js-http-cleartext-url',
      title: 'HTTP client call to a public http:// URL',
      cwe: 'CWE-319', severity: 'low', confidence: 'medium',
      pattern: /(?:\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.(?:get|post|put|patch|delete|stream))?|superagent\.(?:get|post|put|patch|delete)|needle(?:\.(?:get|post|put|patch|delete|request))?|ky(?:\.(?:get|post|put|patch|delete))?|request(?:\.(?:get|post|put|patch|delete))?|https?\.(?:get|request)|\$\.(?:ajax|get|post|getJSON))\s*\(\s*|\bbaseURL\s*:\s*)['"`]http:\/\/(?!localhost\b|127\.\d|0\.0\.0\.0|\[::1\]|10\.\d|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|[\w-]+(?:[:\/'"`]|$)|[\w.-]+\.(?:local|localhost|test|example|internal|invalid|lan|svc|home\.arpa)\b|(?:[\w-]{1,63}\.){0,10}example\.(?:com|org|net)\b)/,
      description: 'Requests to an http:// URL travel unencrypted: anyone on the network path (Wi-Fi, ISP, cloud neighbour) can read tokens and personal data in the request or response and modify the response the application trusts.',
      remediation: 'Use https:// for every external endpoint, and keep plain HTTP only for loopback or service-mesh traffic that is encrypted by other means.',
      tests: {
        bad: [
          "const res = await fetch('http://api.partner-payments.io/v1/charges', { method: 'POST', body });",
          "const client = axios.create({ baseURL: 'http://billing.acme-corp.com/api' });",
          "const { data } = await axios.post('http://auth.acme-corp.com/token', creds);"
        ],
        good: [
          "const res = await fetch('https://api.partner-payments.io/v1/charges', { method: 'POST', body });",
          "const res = await fetch('http://localhost:3000/health');",
          "const res = await axios.get('http://inventory-service:8080/items');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A10, category: 'Server-Side Request Forgery' }, [
    {
      id: 'js-ssrf-request-controlled-host',
      title: 'Outbound request whose host or full URL comes from the request',
      cwe: 'CWE-918', severity: 'high', confidence: 'high',
      pattern: re(String.raw`${HTTP_CALL}\s*\(\s*(?:\`(?:[a-z]+:\/\/)?[^\/\`$\n]{0,60}\$\{\s*${REQ_SRC}|(?:"(?:[a-z]+:\/\/)?[^\/"\n]{0,60}"|'(?:[a-z]+:\/\/)?[^\/'\n]{0,60}')\s*\+\s*${REQ_SRC})|\b(?:axios(?:\.(?:post|put|patch|delete|head|request))?|got(?:\.(?:get|post|put|patch|delete|stream))?|needle(?:\.(?:get|post|put|patch|delete|request))?|superagent\.(?:get|post|put|patch|delete)|https\.(?:get|request)|http\.request|undici\.(?:request|fetch|stream)|ky(?:\.(?:get|post|put|patch|delete))?)\s*\(\s*${REQ_SRC}\b`),
      description: 'The scheme or host of an outbound request is taken from the incoming request, so an attacker points the server at internal services (http://169.254.169.254 cloud metadata, admin panels, databases) and reads responses or triggers actions from inside the network.',
      remediation: 'Keep the scheme and host fixed or pick them from an allowlist, resolve the host and refuse private, loopback and link-local addresses, and disable redirects to other hosts.',
      tests: {
        bad: [
          'const { data } = await axios.get(`http://${req.query.host}/status`);',
          "const res = await fetch('https://' + req.body.domain + '/.well-known/openid-configuration');",
          'const img = await got(req.query.imageUrl).buffer();'
        ],
        good: [
          'const { data } = await axios.get(`https://api.example.com/users/${encodeURIComponent(req.params.id)}`);',
          'const img = await got(imageUrl).buffer();'
        ]
      }
    },
    {
      id: 'js-url-host-substring-check',
      title: 'URL host checked with a substring or suffix match',
      cwe: 'CWE-20', severity: 'medium', confidence: 'high',
      pattern: /\.(?:hostname|host)\s*\.\s*(?:endsWith|includes|indexOf|startsWith|search|match)\s*\(\s*['"`](?:https?:\/\/)?(?!\.)[\w-]+\.[\w.-]+['"`]\s*\)/,
      description: 'includes(\'example.com\') also accepts example.com.attacker.net and endsWith(\'example.com\') accepts attackerexample.com, so allowlists meant to restrict outbound requests or redirects are bypassed with a domain the attacker registers.',
      remediation: 'Compare the parsed hostname exactly against a Set of allowed hosts, or check hostname === \'example.com\' || hostname.endsWith(\'.example.com\') with the leading dot.',
      tests: {
        bad: [
          "if (!new URL(target).hostname.endsWith('example.com')) throw new Error('blocked');",
          "if (parsed.host.includes('trusted-partner.com')) return fetch(parsed);",
          "if (url.hostname.indexOf('example.com') !== -1) res.redirect(url.href);"
        ],
        good: [
          "if (!ALLOWED_HOSTS.has(new URL(target).hostname)) throw new Error('blocked');",
          "if (url.hostname === 'example.com' || url.hostname.endsWith('.example.com')) return fetch(url);"
        ]
      }
    }
  ])
];
