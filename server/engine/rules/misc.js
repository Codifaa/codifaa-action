'use strict';

const ALL = ['javascript', 'typescript', 'python', 'java', 'php', 'csharp', 'go', 'ruby', 'c_cpp', 'kotlin', 'swift', 'rust', 'sql'];
const SSRF_OWASP = 'A10:2021 – Server-Side Request Forgery (SSRF)';

module.exports = [
  // ---------- Path Traversal ----------
  {
    id: 'path-js-readfile-req',
    title: 'File access with a path taken from the request',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:fs|fsp|fsPromises|fs\.promises)\.(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|createWriteStream|unlink|unlinkSync|readdir|readdirSync|rm|rmSync)\s*\([^)\n]{0,200}?(?<!\b(?:basename|sanitize\w*)\s*\(\s*)\breq\.(?:params|query|body)\b|\bres\.(?:sendFile|download)\s*\((?![^\n]{0,300}\broot\s*:)[^)\n]{0,200}?(?<!\b(?:basename|sanitize\w*)\s*\(\s*)\breq\.(?:params|query|body)\b/,
    description: 'A file path built from `req.params`/`req.query`/`req.body` lets an attacker use `../` sequences (or an absolute path) to read, overwrite or delete files outside the intended directory.',
    remediation: 'Serve files with `res.sendFile(name, { root: baseDir })` (which rejects traversal), or resolve the path with `path.resolve(baseDir, name)` and verify it still starts with `baseDir + path.sep` before use.'
  },
  {
    id: 'path-python-open-request',
    title: 'open() / send_file() with a path derived from the request',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['python'],
    pattern: /(?:(?<![\w.])|\b(?:io|codecs|os|aiofiles)\.)open\s*\([^)\n]{0,200}?(?<!\b(?:secure_filename|basename)\s*\(\s*)\brequest\.(?:args|form|values|files|json|cookies|GET|POST)\b|\bsend_file\s*\([^)\n]{0,200}?(?<!\b(?:secure_filename|basename)\s*\(\s*)\brequest\.(?:args|form|values|json|cookies|GET|POST)\b/,
    description: 'Opening or sending a file whose path comes from request parameters (or an uploaded file\'s client-supplied name) allows directory traversal (`../../etc/passwd`) and arbitrary file read or overwrite.',
    remediation: 'Pass the name through `werkzeug.utils.secure_filename`, prefer `send_from_directory(base, name)`, and verify the resolved path stays within the allowed directory.'
  },
  {
    id: 'path-java-file-request',
    title: 'File or Path built from a request parameter',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['java'],
    pattern: /(?:\bnew\s+(?:File|FileInputStream|FileOutputStream|FileReader|FileWriter|RandomAccessFile)|\bPaths\.get|\bPath\.of)\s*\([^;\n]{0,200}?(?<!\b(?:getName|basename|sanitize\w*|normalize)\s*\(\s*)\b(?:req|request)\.getParameter\s*\(/,
    description: 'Building a `File`, stream or `Path` from an unvalidated HTTP parameter allows access to files outside the expected directory (`../` sequences or absolute paths).',
    remediation: 'Keep only the file name (`FilenameUtils.getName` / `Paths.get(name).getFileName()`), then check that the canonical path (`getCanonicalPath()` or `toRealPath()`) starts with the intended root directory.'
  },
  {
    id: 'path-csharp-file-request',
    title: 'File API called with a request parameter',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['csharp'],
    pattern: /(?:\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|Open|OpenRead|OpenWrite|OpenText|WriteAllText|WriteAllBytes|AppendAllText|Delete|Copy|Move)|\bnew\s+(?:FileStream|StreamReader|StreamWriter)|\bPhysicalFile)\s*\([^;\n]{0,200}?(?<!\bPath\.GetFileName\s*\(\s*)\b(?:HttpContext\.)?Request\.(?:QueryString|Form|Params|Query)\b/,
    description: 'Reading, writing or serving a file whose path comes directly from the HTTP request allows directory traversal (e.g. `../../web.config`).',
    remediation: 'Keep only the file name (`Path.GetFileName`), combine it with the base directory, and verify `Path.GetFullPath(result)` still starts with that base directory before use.'
  },
  {
    id: 'path-go-readfile-request',
    title: 'File opened or served from a request parameter (Go)',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['go'],
    pattern: /(?:\b(?:os|ioutil)\.(?:ReadFile|Open|OpenFile|Create|Remove|RemoveAll|WriteFile)\s*\(|\bhttp\.ServeFile\s*\(\s*\w+\s*,\s*\w+\s*,|\bc\.(?:File|FileAttachment)\s*\()[^;\n]{0,200}?(?<!\b(?:filepath|path)\.Base\s*\(\s*)(?:\br\.URL\.Query\(\)|\br\.(?:FormValue|PostFormValue)\s*\(|\bmux\.Vars\s*\(\s*r\s*\)|\bc\.(?:Query|Param|PostForm|DefaultQuery)\s*\()/,
    description: 'Opening, writing or serving a file whose path comes from the request (query string, form value, route variable) allows directory traversal outside the intended folder.',
    remediation: 'Use `filepath.Base` for plain names, or join with the base directory and verify the result with `filepath.Rel`/`strings.HasPrefix` (or `filepath.IsLocal` on Go 1.20+) before use.'
  },
  {
    id: 'path-ruby-file-request',
    title: 'File read or sent with a path from params',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['ruby'],
    pattern: /\b(?:File\.(?:read|open|write|readlines|binread|foreach|delete|new)|IO\.(?:read|readlines|binread)|send_file)\s*\(?\s*(?:params\[|"[^"\n]*#\{\s*params\[|(?:Rails\.root\.join|File\.join|File\.expand_path|Pathname\.new)\s*\([^)\n]{0,200}?(?<!\bbasename\s*\(\s*)\bparams\[)/,
    description: 'Reading, writing or sending a file whose path is built from request params allows directory traversal (`../`) and arbitrary file disclosure.',
    remediation: 'Keep only the base name (`File.basename`), validate it against an allowlist, and check that the expanded path (`File.expand_path`) stays within the intended directory.'
  },
  {
    id: 'path-php-include-request',
    title: 'include/require with a superglobal (file inclusion)',
    category: 'Path Traversal',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-98',
    severity: 'critical',
    languages: ['php'],
    pattern: /\b(?:include|include_once|require|require_once)\b[^;\n]{0,300}?(?<!\bbasename\s*\(\s*|\$\w+\s*\[\s*)\$_(?:GET|POST|REQUEST|COOKIE)\b/,
    description: 'Including a file whose name comes from user input allows Local/Remote File Inclusion (LFI/RFI): the included file is executed as PHP, which leads to source disclosure and code execution.',
    remediation: 'Never include a file based on user input; map the parameter to an allowlist of fixed view names (`$views = [\'home\' => \'home.php\']`).'
  },
  {
    id: 'path-rust-fs-read-user',
    title: 'std::fs call with a request-derived path',
    category: 'Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    confidence: 'medium',
    languages: ['rust'],
    pattern: /\b(?:fs::(?:read|read_to_string|write|remove_file|File::open|File::create)|File::(?:open|create))\s*\(\s*&?\s*(?:format!\s*\([^;\n]{0,200}?\b(?:req|request|query|params|form|info)\b|(?:req|request|query|params|form|info)\.|path\.(?:into_inner|as_str|to_string)\s*\(\s*\))/,
    description: 'A file is read, written or removed with a path built from request data (actix/axum extractors, query or form fields). An attacker can use `../` sequences to escape the intended directory.',
    remediation: 'Reject names containing path separators or `..`, join with the base directory, then `std::fs::canonicalize` the result and verify it starts with the base directory before use.'
  },

  // ---------- Insecure Deserialization ----------
  {
    id: 'deser-python-pickle-load',
    title: 'pickle.load / pickle.loads (check the data source)',
    category: 'Insecure Deserialization',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-502',
    severity: 'critical',
    confidence: 'medium',
    languages: ['python'],
    pattern: /\b(?:c?[pP]ickle|_pickle|dill)\.(?:loads?|Unpickler)\s*\(/,
    description: '`pickle` runs arbitrary code during deserialization (via `__reduce__`). Loading data that an attacker can influence (request bodies, cookies, caches, queues, uploaded files) is remote code execution; local files the application wrote itself are fine. Check where the bytes come from.',
    remediation: 'Use a data-only format (JSON, MessagePack) for anything crossing a trust boundary, or sign the payload with an HMAC and verify it before unpickling.'
  },
  {
    id: 'deser-java-object-input-stream',
    title: 'ObjectInputStream without a deserialization filter',
    category: 'Insecure Deserialization',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-502',
    severity: 'critical',
    confidence: 'medium',
    languages: ['java'],
    spansLines: true,
    windowSize: 6,
    // anchored on the window's first line, a subclass body or
    // setObjectInputFilter in the next lines counts as a filter
    pattern: /\bnew\s+ObjectInputStream\s*\((?:[^()\n]|\([^()\n]{0,100}\)){0,200}\)(?!\s*\{)(?![\s\S]{0,600}?\.setObjectInputFilter\s*\()/,
    description: 'Native Java deserialization (`ObjectInputStream.readObject`) on a stream from the network, a request or a file an attacker can write is a classic remote code execution vector (gadget chains). No class filter is applied to this stream.',
    remediation: 'Avoid native Java deserialization for external data (use JSON with a hardened mapper); otherwise set an allowlist filter with `ois.setObjectInputFilter(...)` (JEP 290) or override `resolveClass`.'
  },
  {
    id: 'deser-php-unserialize',
    title: 'unserialize() on user input',
    category: 'Insecure Deserialization',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-502',
    severity: 'critical',
    languages: ['php'],
    pattern: /\bunserialize\s*\([^;\n]{0,300}?\$_(?:GET|POST|REQUEST|COOKIE)\b(?![^;\n]{0,300}\ballowed_classes['"]?\s*=>\s*(?:false|\[))/,
    description: '`unserialize()` on request data enables PHP Object Injection: an attacker chooses the classes to instantiate and chains magic methods (POP chains), potentially leading to code execution.',
    remediation: 'Use `json_decode()` for data exchange, or pass `[\'allowed_classes\' => false]` to `unserialize()`.'
  },
  {
    id: 'deser-ruby-yaml-load',
    title: 'YAML.load on untrusted input',
    category: 'Insecure Deserialization',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-502',
    severity: 'high',
    confidence: 'medium',
    languages: ['ruby'],
    pattern: /\b(?:YAML|Psych)\.(?:load|unsafe_load)\s*\((?![^)\n]{0,200}\bpermitted_classes\b)(?!\s*(?:File|IO)\.read\s*\(\s*["'])/,
    description: 'Before Psych 4 (Ruby 3.1), `YAML.load` can instantiate arbitrary Ruby objects, and `unsafe_load` always can: deserializing attacker-controlled YAML leads to code execution. Loading a fixed local file is not reported.',
    remediation: 'Use `YAML.safe_load(data, permitted_classes: [...])` to deserialize untrusted data.'
  },
  {
    id: 'deser-python-yaml-load',
    title: 'yaml.load() without a safe Loader',
    category: 'Insecure Deserialization',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-502',
    severity: 'critical',
    languages: ['python'],
    pattern: /\byaml\.(?:load|load_all)\s*\((?![^)\n]{0,200}(?:Loader\s*=\s*|,\s*)(?:yaml\.)?C?(?:Safe|Base)Loader\b)|\byaml\.unsafe_load(?:_all)?\s*\(/,
    description: 'Without a safe Loader (`SafeLoader`/`BaseLoader`), PyYAML can construct arbitrary Python objects from the input (`!!python/object` tags, and known `FullLoader` bypasses in older versions): a code execution vector when the YAML comes from an untrusted source.',
    remediation: 'Use `yaml.safe_load(data)` instead, or explicitly pass `Loader=yaml.SafeLoader`.'
  },
  {
    id: 'deser-rust-bincode-untrusted',
    title: 'bincode deserialization without a size limit',
    category: 'Insecure Deserialization',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-502',
    severity: 'medium',
    confidence: 'low',
    languages: ['rust'],
    pattern: /\bbincode::(?:deserialize|deserialize_from)\s*\(/,
    description: 'The default `bincode::deserialize` applies no size limit: a malformed or malicious byte stream can declare huge lengths and exhaust memory (denial of service) even though memory safety is preserved. This matters when the bytes come from the network or another untrusted source.',
    remediation: 'Deserialize untrusted input with an explicit limit (`bincode::DefaultOptions::new().with_limit(max).deserialize(...)`) and validate its size first.'
  },

  // ---------- Hardcoded secrets ----------
  {
    id: 'secret-generic-password',
    title: 'Hardcoded password / secret',
    category: 'Hardcoded Secrets',
    owasp: 'A07:2021 – Identification and Authentication Failures',
    cwe: 'CWE-798',
    severity: 'high',
    languages: ALL,
    // key (any common casing) = "literal". Placeholders, env references,
    // labels, validation rules and paths are skipped.
    // Second branch: Password=... inside a connection string or URL query.
    pattern: /(?:[pP]ass(?:word|wd|phrase)|PASS(?:WORD|WD|PHRASE)|[pP]wd|PWD|[sS]ecret|SECRET|[aA]pi[_-]?[kK]ey|API[_-]?KEY|[aA](?:ccess|uth)[_-]?[tT]oken|(?:ACCESS|AUTH)[_-]?TOKEN)(?![A-Za-z0-9])['"]?\s*(?::\s*&?(?:'static\s+)?[A-Za-z_][\w.:<>]*\s*)?(?:=>|:=|=|:)\s*(?:[bBrRuU]|@)?(["'])(?!(?:[cC]hange_?[mM]e|CHANGE_?ME|[rR]eplace_?[mM]e|REPLACE_?ME|changeit|password|passw(?:or)?d|pwd|secret|hashed|bcrypt|argon2|example\w*|placeholder|dummy\w*|test\w*|sample\w*|redacted|REDACTED|none|null|nil|undefined|todo|TODO|fixme|string|str|text|x{3,}|X{3,}|\*{3,}|\.{3,}|[A-Z][a-z]+|[^\x00-\x7F]+|(?:your|YOUR|Your|my|MY|insert|INSERT|enter|ENTER)[_-]?\w*|[A-Za-z_]*(?:[pP]assword|PASSWORD|[sS]ecret|SECRET|[tT]oken|TOKEN)[A-Za-z_]*)\1)(?!(?:required|nullable|sometimes|confirmed|bail)\b)(?![$%{<[#~/]|\.\/)[^"'\s]{4,}\1|(?<=[;"'&?])\s*(?:[pP]assword|PASSWORD|[pP]wd|PWD)\s*=\s*(?![{$%<])[^;"'&\s]{4,}\s*(?=[;"'&])/,
    description: 'A password, secret, API key or access token is written in plaintext in the source code. It ends up in the Git history, build artifacts and every clone of the repository, where anyone with access can reuse it.',
    remediation: 'Load secrets from environment variables or a secrets manager (Vault, AWS Secrets Manager, Azure Key Vault...), rotate the exposed value, and keep only placeholders in code and sample config.'
  },
  {
    id: 'secret-aws-key',
    title: 'Hardcoded AWS access key',
    category: 'Hardcoded Secrets',
    owasp: 'A07:2021 – Identification and Authentication Failures',
    cwe: 'CWE-798',
    severity: 'critical',
    languages: ALL,
    // AKIA (long-term) or ASIA (temporary) key id, AWS doc keys ending in
    // EXAMPLE are skipped
    pattern: /(?<![0-9A-Z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])(?<!EXAMPLE)/,
    description: 'An AWS access key id (`AKIA...` / `ASIA...`) is present in plaintext in the code; together with its secret key it grants direct access to the AWS account if the repository leaks.',
    remediation: 'Revoke the exposed key immediately, then use IAM roles, environment variables or the AWS credentials chain instead of keys in code.'
  },
  {
    id: 'secret-private-key-block',
    title: 'Private key embedded in code',
    category: 'Hardcoded Secrets',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-321',
    severity: 'critical',
    languages: ALL,
    spansLines: true,
    windowSize: 4,
    // the PEM header has to be followed by key material (escaped \n, string
    // concat or real lines). A bare header constant used by a PEM parser
    // isn't a key.
    pattern: /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----(?:(?:\\r)?\\n|["'`+,;\s]|[A-Za-z-]{2,30}: [^"'\\\n]{1,80}){0,12}[A-Za-z0-9+/]{40}/,
    description: 'A private key (RSA/EC/DSA/OpenSSH/PGP) is stored directly in the source code, exposing the cryptographic material (TLS identity, signing or SSH key) to anyone with access to the repository.',
    remediation: 'Store private keys outside the repository (secrets vault, KMS/HSM, mounted file or environment) and load them at runtime; revoke and rotate the committed key.'
  },

  // ---------- Weak cryptography ----------
  {
    id: 'crypto-weak-hash-md5-sha1',
    title: 'MD5 or SHA-1 hash in use (check the purpose)',
    category: 'Weak Cryptography',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-328',
    severity: 'medium',
    confidence: 'low',
    languages: ALL,
    // HMAC-SHA1/PBKDF2-HMAC and usedforsecurity=False aren't reported
    pattern: /\b(?:md5|sha1)(?:hex|base64|_hex)?\s*\((?![^)\n]{0,200}\busedforsecurity\s*=\s*False)|["'](?:MD5|SHA-?1)["'](?<!(?:createhmac|hmac[\w.]*)\s*\([^)\n]{0,100}["'](?:MD5|SHA-?1)["'])|\bDigest::(?:MD5|SHA1)\b|\b(?:md5|sha1)\.(?:Sum|New)\s*\(|\bInsecure\.(?:MD5|SHA1)\b|\b(?:MD5|SHA1)(?:\.Create\s*\(|CryptoServiceProvider\b|Managed\b)|\bHashAlgorithmName\.(?:MD5|SHA1)\b|\bEVP_(?:md5|sha1)\s*\(|\b(?:MD5|SHA1)_Init\s*\(|\b(?:Md5|Sha1)::(?:new|digest)\s*\(|\bmd5::compute\s*\(/i,
    description: 'MD5 and SHA-1 are broken for security purposes (practical collisions, fast brute force). They must not protect passwords, signatures, tokens or integrity checks against tampering. Non-security uses (cache keys, checksums of trusted data) are acceptable: review what this hash is used for.',
    remediation: 'Use Argon2/bcrypt/scrypt (or PBKDF2) for passwords and SHA-256 or stronger for signatures and integrity; mark intentional non-security uses explicitly (`hashlib.md5(data, usedforsecurity=False)`).'
  },
  {
    id: 'crypto-weak-cipher-des',
    title: 'Weak symmetric cipher or mode (DES/3DES/RC4/Blowfish/ECB)',
    category: 'Weak Cryptography',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-327',
    severity: 'high',
    languages: ALL,
    // Cipher names only count inside a crypto API call or cipher constant, never as plain words in text.
    pattern: /\b(?:createCipher(?:iv)?|createDecipher(?:iv)?|getInstance|Cipher(?:\.new)?|OpenSSL::Cipher(?:::Cipher)?\.new|openssl_(?:en|de)crypt|openssl_cipher_iv_length|mcrypt_[a-z_]+|EVP_get_cipherbyname)\s*\([^;\n]{0,120}?["'](?:(?:des|desede|des3|3des|tripledes|des-ede3?|rc2|rc4|arcfour|bf|blowfish)(?:[-_/][\w/-]*)?|[\w-]*-ecb|\w+\/ecb\/\w*)["']|\bCipher\.getInstance\s*\(\s*"AES"\s*\)|["'][A-Z0-9]{2,12}\/ECB\/[A-Z0-9]{2,20}["']|\bMODE_ECB\b|\bMCRYPT_(?:MODE_ECB|3?DES|TRIPLEDES|RC2|ARCFOUR|BLOWFISH)\b|\b(?:DES|TripleDES|RC2)(?:\.Create\s*\(|CryptoServiceProvider\b)|\bCipherMode\.ECB\b|\bmodes\.ECB\s*\(|\b(?:DES3?|ARC4|ARC2|Blowfish)\.new\s*\(|\balgorithms\.(?:TripleDES|ARC4|Blowfish|IDEA|CAST5)\s*\(|\b(?:des\.New(?:TripleDES)?Cipher|rc4\.NewCipher)\s*\(|\bEVP_(?:des|rc4|rc2|bf|desx)\w*\s*\(|\bEVP_aes_\d+_ecb\s*\(|\bDES_\w+\s*\(|\bkCC(?:Algorithm(?:DES|3DES|RC4|RC2|Blowfish)|OptionECBMode)\b|\b(?:Des|TdesEde3|TdesEde2|Rc4|Blowfish)::new\b|\becb::(?:Encryptor|Decryptor)\b|\bOpenSSL::Cipher::(?:DES|RC4|RC2|BF)\b|\bALGORITHM\s*=\s*(?:DES|DESX|TRIPLE_DES(?:_3KEY)?|RC2|RC4(?:_128)?)\b/i,
    description: 'DES, 3DES, RC2, RC4 and Blowfish are broken or obsolete (small keys or blocks, keystream biases), and ECB mode encrypts identical blocks identically, leaking patterns in the data. `Cipher.getInstance("AES")` in Java silently defaults to ECB.',
    remediation: 'Use AES-256-GCM or ChaCha20-Poly1305 (authenticated encryption) with a random nonce per message, through a maintained library; always spell out the full transformation (`AES/GCM/NoPadding`).'
  },
  {
    id: 'crypto-insecure-random',
    title: 'Non-cryptographic PRNG used for a sensitive purpose',
    category: 'Insecure Randomness',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-338',
    severity: 'medium',
    languages: ['javascript', 'typescript', 'python', 'java', 'php', 'ruby'],
    // the line has to name a security value (token, password, salt, nonce, OTP,
    // session, reset code...), Math.random() for UI, games or sampling
    // isn't reported
    pattern: /^(?=[^\n]{0,400}?(?:[tT]oken|TOKEN|[sS]ecret|SECRET|[pP]assw|PASSW|[pP]wd(?![a-z])|PWD(?![A-Z])|[sS]alt(?![a-z])|SALT(?![A-Z])|[nN]once|NONCE|(?:\botp|Otp|OTP)(?![a-z])|[cC]srf|CSRF|[xX]srf|XSRF|[sS]ession(?!Storage)|SESSION|[aA]pi_?[kK]ey|API_?KEY|(?:[rR]eset|[vV]erif\w*|[cC]onfirm\w*|[aA]ctivation|[iI]nvite|[aA]uth|[sS]ms|[mM]fa|[lL]ogin)_?[cC]ode|[cC]aptcha|CAPTCHA|[cC]oupon|[vV]oucher))[^\n]{0,400}?(?:\bMath\.random\s*\(\s*\)|\b(?:random|np\.random|numpy\.random)\.(?:random|randint|randrange|choice|choices|sample|getrandbits|uniform|rand)\s*\(|(?<![\w.:])(?:mt_)?rand\s*\(|\b(?:uniqid|str_shuffle|lcg_value)\s*\(|\bnew\s+Random\s*\(|\bThreadLocalRandom\.current\s*\(\s*\)|\bRandomStringUtils\.random\w*\s*\(|\bRandom\.(?:rand|new)\b|\b_\.random\s*\()/,
    description: 'A non-cryptographic generator (`Math.random`, Python `random`, `rand`/`mt_rand`/`uniqid`, `java.util.Random`...) produces this security value. Its output is predictable from a few samples, so tokens, reset codes, OTPs, salts or session ids built with it can be guessed.',
    remediation: 'Use a CSPRNG: `crypto.randomBytes`/`crypto.randomUUID` (Node), `crypto.getRandomValues` (browser), `secrets` (Python), `SecureRandom` (Java/Ruby), `random_bytes`/`random_int` (PHP).'
  },
  {
    id: 'crypto-swift-md5-cc',
    title: 'CommonCrypto CC_MD5/CC_SHA1 hash in use (Swift)',
    category: 'Weak Cryptography',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-328',
    severity: 'medium',
    confidence: 'low',
    languages: ['swift'],
    pattern: /\bCC_(?:MD5|SHA1)(?:_Init)?\s*\(/,
    description: 'MD5 and SHA-1 (CommonCrypto `CC_MD5`/`CC_SHA1`, deprecated since iOS 13) are broken for password hashing, signatures and tamper detection. Review what the hash protects.',
    remediation: 'Use CryptoKit `SHA256`/`SHA512` for integrity and a password-hashing function (Argon2/bcrypt/PBKDF2) for passwords.'
  },
  {
    id: 'crypto-weak-rsa-key-size-python',
    title: 'RSA/DSA key generated with an undersized key length',
    category: 'Weak Cryptography',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-326',
    severity: 'medium',
    languages: ['python'],
    pattern: /\bRSA\.generate\s*\(\s*(?:bits\s*=\s*)?(?:[1-9]\d{1,2}|10[01]\d|102[0-4])\s*[,)]|\bgenerate_private_key\s*\([^)\n]{0,120}\bkey_size\s*=\s*(?:[1-9]\d{1,2}|10[01]\d|102[0-4])\b|\brsa\.newkeys\s*\(\s*(?:[1-9]\d{1,2}|10[01]\d|102[0-4])\s*[,)]/,
    description: 'RSA or DSA keys of 1024 bits or less (PyCryptodome `RSA.generate`, cryptography `generate_private_key(key_size=...)`, python-rsa `newkeys`) are breakable with modern resources and below every current baseline.',
    remediation: 'Generate at least 2048-bit keys (3072+ for long-term security), or switch to elliptic-curve keys (Ed25519, P-256).'
  },
  {
    id: 'crypto-weak-rsa-key-size-java',
    title: 'KeyPairGenerator initialized with an undersized key length',
    category: 'Weak Cryptography',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-326',
    severity: 'medium',
    languages: ['java'],
    spansLines: true,
    windowSize: 6,
    // reported on the initialize() line, the RSA/DSA/DH generator can be
    // created a few lines above
    pattern: /\.initialize(?<=\bKeyPairGenerator\.getInstance\s*\(\s*"(?:RSA|DSA|DH|DiffieHellman)"[\s\S]{0,400}?\.initialize)\s*\(\s*(?:[1-9]\d{1,2}|10[01]\d|102[0-4])\s*[,)]|\bnew\s+RSAKeyGenParameterSpec\s*\(\s*(?:[1-9]\d{1,2}|10[01]\d|102[0-4])\s*,/i,
    description: 'An RSA, DSA or Diffie-Hellman key pair generator is initialized with 1024 bits or less, which is breakable with modern computing resources and well below current recommended strength.',
    remediation: 'Initialize the generator with at least 2048 bits (3072+ for longer-term security), or use elliptic-curve keys.'
  },

  // ---------- ReDoS (beyond the JS/TS-specific rules in client-side.js) ----------
  {
    id: 'redos-python-nested-quantifiers',
    title: 'Regex with nested quantifiers (ReDoS risk)',
    category: 'ReDoS',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-1333',
    severity: 'medium',
    confidence: 'medium',
    languages: ['python'],
    pattern: /\bre\.(?:compile|match|search|fullmatch|findall|finditer|sub|subn|split)\s*\(\s*[rRbB]{0,2}(?:"[^"\n]{0,200}?\([^)"\n]{0,100}(?<!\\)[+*][^)"\n]{0,100}\)[+*{]|'[^'\n]{0,200}?\([^)'\n]{0,100}(?<!\\)[+*][^)'\n]{0,100}\)[+*{])/,
    description: 'A group that contains a quantifier is itself repeated, like `(a+)+` or `(\\w+\\s?)*`. When the inner parts can match the same text in several ways, a crafted input makes backtracking explode (catastrophic backtracking) and ties up the worker: a denial of service.',
    remediation: 'Rewrite the pattern so each character can only be matched one way (atomic structure, possessive logic, explicit separators), or bound the input length before matching untrusted text; the `regex` module supports timeouts.'
  },
  {
    id: 'redos-java-nested-quantifiers',
    title: 'Pattern.compile with nested quantifiers (ReDoS risk)',
    category: 'ReDoS',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-1333',
    severity: 'medium',
    confidence: 'medium',
    languages: ['java'],
    pattern: /(?:\bPattern\.compile|\.(?:matches|replaceAll|replaceFirst|split))\s*\(\s*"[^"\n]{0,200}?\([^)"\n]{0,100}(?<!\\)[+*][^)"\n]{0,100}\)[+*{]/,
    description: 'A group that contains a quantifier is itself repeated, like `(a+)+` or `(\\\\w+\\\\s?)*`. When the inner parts can match the same text in several ways, a crafted input makes backtracking explode and blocks the thread: a denial of service.',
    remediation: 'Rewrite the pattern to avoid ambiguous nested repetition (use possessive quantifiers `++`/`*+` or atomic groups), or limit the input length before matching untrusted text.'
  },
  {
    id: 'redos-php-preg-nested-quantifiers',
    title: 'preg_* regex with nested quantifiers (ReDoS risk)',
    category: 'ReDoS',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-1333',
    severity: 'medium',
    confidence: 'medium',
    languages: ['php'],
    pattern: /\bpreg_(?:match|match_all|replace|replace_callback|split|grep)\s*\(\s*(?:"[^"\n]{0,200}?\([^)"\n]{0,100}(?<!\\)[+*][^)"\n]{0,100}\)[+*{]|'[^'\n]{0,200}?\([^)'\n]{0,100}(?<!\\)[+*][^)'\n]{0,100}\)[+*{])/,
    description: 'A group that contains a quantifier is itself repeated, like `(a+)+`. A crafted input makes PCRE backtracking explode: the request either burns CPU or hits `pcre.backtrack_limit` and the match silently fails (a denial of service or a validation bypass).',
    remediation: 'Rewrite the pattern with possessive quantifiers or atomic groups (`(?>...)`), avoid ambiguous nested repetition, and limit input length before matching untrusted text.'
  },

  // ---------- SSRF ----------
  {
    id: 'ssrf-js-fetch-user-url',
    title: 'Outbound HTTP request to a user-supplied URL',
    category: 'Server-Side Request Forgery',
    owasp: SSRF_OWASP,
    cwe: 'CWE-918',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:fetch|axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.(?:get|post|stream))?|https?\.(?:get|request)|request(?:\.(?:get|post))?|superagent\.(?:get|post)|needle(?:\.(?:get|post))?)\s*\(\s*(?:req\.(?:query|body|params)\b|`\$\{\s*req\.(?:query|body|params)\b|["'`]https?:\/\/["'`]?\s*\+\s*req\.(?:query|body|params)\b|`https?:\/\/\$\{\s*req\.(?:query|body|params)\b)/,
    description: 'The server makes an HTTP request to a URL (or host) taken directly from the request. An attacker can reach internal services, cloud metadata endpoints (`169.254.169.254`) or other hosts behind the firewall: Server-Side Request Forgery.',
    remediation: 'Validate the URL against an allowlist of permitted hosts and schemes, resolve the host and block private, loopback and link-local ranges, and disable redirects to unvalidated locations.'
  },
  {
    id: 'ssrf-python-requests-user-url',
    title: 'HTTP client called with a user-supplied URL (Python)',
    category: 'Server-Side Request Forgery',
    owasp: SSRF_OWASP,
    cwe: 'CWE-918',
    severity: 'high',
    languages: ['python'],
    pattern: /\b(?:requests|httpx|urllib\.request|urllib3|session|client)\.(?:get|post|put|patch|delete|head|options|request|urlopen|stream)\s*\(\s*(?:["'][A-Z]+["']\s*,\s*)?(?:url\s*=\s*)?(?:request\.(?:args|form|values|json|GET|POST|data|query_params)\b|\b(?:[rR][fF]|[fF][rR]?)["']https?:\/\/\{\s*request\.)|\burlopen\s*\(\s*request\.(?:args|form|values|json|GET|POST)\b/,
    description: 'A URL (or host) taken from the request is fetched server-side, letting an attacker probe the internal network or cloud metadata endpoints (SSRF).',
    remediation: 'Restrict destinations via an allowlist, resolve and validate the target IP (reject private and link-local ranges) before making the request, and disable automatic redirects.'
  },
  {
    id: 'ssrf-java-url-connection',
    title: 'URL/URI/RestTemplate request to a request parameter',
    category: 'Server-Side Request Forgery',
    owasp: SSRF_OWASP,
    cwe: 'CWE-918',
    severity: 'high',
    languages: ['java'],
    pattern: /(?:\bnew\s+(?:URL|URI)|\bURI\.create|\.(?:getForObject|getForEntity|postForObject|postForEntity|exchange|uri))\s*\(\s*(?:"https?:\/\/"\s*\+\s*)?\b(?:req|request)\.getParameter\s*\(/,
    description: 'Opening a connection to a URL taken directly from a request parameter (`new URL`, `URI.create`, RestTemplate, WebClient) allows SSRF: access to internal services, cloud metadata endpoints, or arbitrary outbound requests on the server\'s behalf.',
    remediation: 'Validate the target against an allowlist of permitted hosts and block private/link-local address ranges before connecting.'
  },
  {
    id: 'ssrf-php-curl-user-url',
    title: 'cURL / file_get_contents on a user-supplied URL',
    category: 'Server-Side Request Forgery',
    owasp: SSRF_OWASP,
    cwe: 'CWE-918',
    severity: 'high',
    languages: ['php'],
    pattern: /(?:\bcurl_setopt\s*\([^,\n]{1,60},\s*CURLOPT_URL\s*,|\bcurl_init\s*\(|\b(?:file_get_contents|fopen|get_headers|readfile)\s*\()\s*(?:["']https?:\/\/["']\s*\.\s*)?\$_(?:GET|POST|REQUEST)\b/,
    description: 'A URL taken from a superglobal is fetched with cURL or a stream function (`file_get_contents`, `fopen`), allowing SSRF against internal services and cloud metadata endpoints; stream functions also accept local paths and `php://` wrappers.',
    remediation: 'Validate the target against an allowlist of permitted hosts (and the `http`/`https` scheme only) before making the request.'
  },
  {
    id: 'ssrf-go-http-get-user-url',
    title: 'http.Get / NewRequest with a request-derived URL',
    category: 'Server-Side Request Forgery',
    owasp: SSRF_OWASP,
    cwe: 'CWE-918',
    severity: 'high',
    languages: ['go'],
    pattern: /\bhttp\.(?:Get|Post|Head|PostForm)\s*\(\s*(?:r\.URL\.Query\(\)\.Get\s*\(|r\.(?:FormValue|PostFormValue)\s*\(|c\.(?:Query|PostForm|DefaultQuery)\s*\()|\bhttp\.NewRequest(?:WithContext)?\s*\((?:\s*\w+\s*,)?\s*(?:"[A-Z]+"|http\.Method\w+)\s*,\s*(?:r\.URL\.Query\(\)\.Get\s*\(|r\.(?:FormValue|PostFormValue)\s*\()/,
    description: 'Making an outbound request to a URL taken directly from the incoming request (query string or form value) allows SSRF.',
    remediation: 'Validate the target against an allowlist of permitted hosts and block private address ranges (e.g. with a custom `net.Dialer` `Control` function) before the request.'
  },
  {
    id: 'ssrf-ruby-net-http-user-url',
    title: 'HTTP request to a URL taken from params (Ruby)',
    category: 'Server-Side Request Forgery',
    owasp: SSRF_OWASP,
    cwe: 'CWE-918',
    severity: 'high',
    languages: ['ruby'],
    pattern: /\b(?:Net::HTTP\.(?:get|get_response|post_form)|HTTParty\.(?:get|post)|Faraday\.(?:get|post)|RestClient\.(?:get|post)|URI\.open)\s*\(?\s*(?:URI(?:\.parse)?\s*\(\s*)?params\[/,
    description: 'Fetching a URL taken directly from request params (Net::HTTP, HTTParty, Faraday, RestClient, `URI.open`) allows SSRF against internal services and cloud metadata endpoints.',
    remediation: 'Validate the target against an allowlist of permitted hosts and schemes before making the request, and block private address ranges.'
  },

  // ---------- XXE ----------
  {
    id: 'xxe-java-documentbuilder',
    title: 'XML parser factory without external entity protection',
    category: 'XXE',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-611',
    severity: 'high',
    languages: ['java'],
    spansLines: true,
    windowSize: 12,
    // Anchored on the factory line so the hardening check always sees the following lines.
    pattern: /\b(?:DocumentBuilderFactory|SAXParserFactory|XMLInputFactory)\.new(?:Default)?(?:NS)?(?:Factory|Instance)\s*\(\s*\)(?![\s\S]{0,1500}?(?:FEATURE_SECURE_PROCESSING|disallow-doctype-decl|external-general-entities|external-parameter-entities|load-external-dtd|ACCESS_EXTERNAL_DTD|ACCESS_EXTERNAL_SCHEMA|SUPPORT_DTD|IS_SUPPORTING_EXTERNAL_ENTITIES|isSupportingExternalEntities|supportDTD))/,
    description: 'A `DocumentBuilderFactory`, `SAXParserFactory` or `XMLInputFactory` is created and none of the XXE protections is set in the following lines. By default these parsers resolve DTDs and external entities, enabling XXE (local file disclosure, SSRF) when the XML comes from the user.',
    remediation: 'Disable DTDs on the factory: `factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true)` (or `XMLInputFactory.SUPPORT_DTD` = false for StAX), plus `XMLConstants.ACCESS_EXTERNAL_DTD` = "".'
  },
  {
    id: 'xxe-python-etree-parse',
    title: 'Python standard-library XML parser imported instead of defusedxml',
    category: 'XXE',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-776',
    severity: 'low',
    confidence: 'low',
    languages: ['python'],
    // the import is where the parser gets picked, imports of builder-only names
    // (Element, tostring...) are skipped
    pattern: /^\s*(?:import\s+xml\.(?:etree\.c?ElementTree|dom\.minidom|dom\.pulldom|sax)\b|from\s+xml\.(?:etree\.c?ElementTree|dom\.minidom|dom\.pulldom|sax)\s+import\s+(?=[^\n]*\b(?:parse|fromstring|fromstringlist|XML|XMLID|XMLParser|iterparse|XMLPullParser|parseString|make_parser)\b)|from\s+xml\.etree\s+import\s+c?ElementTree\b|from\s+xml\.dom\s+import\s+(?:minidom|pulldom)\b)/,
    description: 'This module parses XML with the standard library (`xml.etree`, `minidom`, `pulldom`, `sax`). With the expat bundled in current Python these parsers do not fetch external entities, but older interpreters and expat versions are open to entity-expansion attacks (billion laughs), and `xml.sax` before 3.7.1 resolved external entities. Review it if it parses untrusted XML.',
    remediation: 'Parse untrusted XML with `defusedxml` (`import defusedxml.ElementTree as ET`), which rejects DTDs and entity tricks on every Python version.'
  },
  {
    id: 'xxe-php-simplexml-no-disable',
    title: 'XML from the request parsed, or LIBXML_NOENT enabled (PHP)',
    category: 'XXE',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-611',
    severity: 'high',
    confidence: 'medium',
    languages: ['php'],
    pattern: /\bsimplexml_load_string\s*\(\s*(?:\$_(?:GET|POST|REQUEST)\b|file_get_contents\s*\(\s*['"]php:\/\/input['"]\s*\)|\$HTTP_RAW_POST_DATA\b)|(?:\bsimplexml_load_(?:string|file)|->load(?:XML|HTML)?|\bxml_parse|->xml|XMLReader::(?:XML|open))\s*\([^;\n]{0,300}\bLIBXML_(?:NOENT|DTDLOAD|DTDATTR)\b/,
    description: 'Request XML is parsed directly, or entity substitution / external DTD loading is switched on with `LIBXML_NOENT`/`LIBXML_DTDLOAD`. With those flags (or libxml2 before 2.9 on old PHP), external entities are resolved: local file disclosure and SSRF (XXE).',
    remediation: 'Never pass `LIBXML_NOENT` or `LIBXML_DTDLOAD` for untrusted XML; run PHP 8+ with libxml2 >= 2.9 (external entities off by default), and on older versions call `libxml_disable_entity_loader(true)` before parsing.'
  },
  {
    id: 'xxe-csharp-xmlreader-dtd',
    title: 'XML parser with DTD processing or an external resolver enabled (.NET)',
    category: 'XXE',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-611',
    severity: 'high',
    languages: ['csharp'],
    pattern: /\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b|\bXmlResolver\s*=\s*new\s+XmlUrlResolver\s*\(|\bProhibitDtd\s*=\s*false\b/,
    description: 'DTD processing is enabled (`DtdProcessing.Parse`, `ProhibitDtd = false`) or an `XmlUrlResolver` is attached, so external entities are resolved: an XXE attack (file disclosure, SSRF) if the XML comes from an untrusted source.',
    remediation: 'Leave `DtdProcessing` at `Prohibit` (the default) and `XmlResolver` at null for any XML from an untrusted source.'
  },
  {
    id: 'xxe-ruby-rexml-untrusted',
    title: 'REXML parsing request data directly',
    category: 'XXE',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-776',
    severity: 'medium',
    confidence: 'medium',
    languages: ['ruby'],
    pattern: /\bREXML::Document\.new\s*\(\s*(?:request\.(?:body|raw_post)|params\[)/,
    description: 'REXML parses the raw request body or a parameter. Several REXML releases were vulnerable to entity-expansion attacks (billion laughs, quadratic blowup) that exhaust memory and CPU on crafted XML.',
    remediation: 'Keep REXML updated (it now enforces entity expansion limits), cap the size of incoming XML, or parse with Nokogiri without the `noent` option.'
  },

  // ---------- Open Redirect ----------
  {
    id: 'redirect-js-open',
    title: 'HTTP redirect to an unvalidated URL',
    category: 'Open Redirect',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-601',
    severity: 'medium',
    languages: ['javascript', 'typescript'],
    pattern: /\bres\.(?:redirect|location)\s*\(\s*(?:\d{3}\s*,\s*)?req\.(?:query|body|params)\b|\bctx\.redirect\s*\(\s*ctx\.(?:query|request\.(?:query|body))\b/,
    description: 'Redirecting to a URL taken directly from the request enables an Open Redirect, often exploited to make phishing links look like they come from a trusted domain.',
    remediation: 'Only redirect to relative paths from an allowlist (reject `//` and absolute URLs), or map a key from the request to a fixed destination.'
  },
  {
    id: 'redirect-php-header-location',
    title: 'header("Location: ...") with a superglobal',
    category: 'Open Redirect',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-601',
    severity: 'medium',
    languages: ['php'],
    pattern: /\bheader\s*\(\s*["'][Ll]ocation:\s*(?:["']\s*\.\s*|\{?)\$_(?:GET|POST|REQUEST)\b/,
    description: 'Redirecting to a URL built from a superglobal allows Open Redirect, commonly used to make phishing links look like they originate from a trusted domain.',
    remediation: 'Validate the target against an allowlist of internal paths (reject absolute and protocol-relative URLs) before issuing the redirect.'
  },
  {
    id: 'redirect-python-flask-open',
    title: 'redirect() with a request parameter (Flask/Django)',
    category: 'Open Redirect',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-601',
    severity: 'medium',
    languages: ['python'],
    pattern: /\b(?:redirect|HttpResponseRedirect|HttpResponsePermanentRedirect)\s*\(\s*request\.(?:args|form|values|GET|POST)\b/,
    description: 'Redirecting to a URL taken directly from the request (e.g. a `next` parameter) enables an Open Redirect.',
    remediation: 'Check the target with `url_has_allowed_host_and_scheme` (Django) or an allowlist of internal paths before calling `redirect()`.'
  },
  {
    id: 'redirect-java-sendredirect',
    title: 'sendRedirect with a request parameter',
    category: 'Open Redirect',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-601',
    severity: 'medium',
    languages: ['java'],
    pattern: /\b\w*[rR]esp(?:onse)?\.sendRedirect\s*\(\s*\w*[rR]eq(?:uest)?\.getParameter\s*\(|"redirect:"\s*\+\s*\w*[rR]eq(?:uest)?\.getParameter\s*\(/,
    description: 'Redirecting to a URL taken directly from a request parameter (`sendRedirect` or a Spring `"redirect:" + ...` view name) enables an Open Redirect.',
    remediation: 'Validate the target against an allowlist of internal paths before redirecting.'
  },
  {
    id: 'redirect-csharp-response-redirect',
    title: 'Redirect with a request parameter (ASP.NET)',
    category: 'Open Redirect',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-601',
    severity: 'medium',
    languages: ['csharp'],
    pattern: /\b(?:Response\.Redirect(?:Permanent)?|Redirect(?:Permanent)?)\s*\(\s*(?:HttpContext\.)?Request\.(?:QueryString|Form|Params|Query)\b/,
    description: 'Redirecting to a URL taken directly from the request (`Response.Redirect` or an MVC `Redirect(...)` result) enables an Open Redirect.',
    remediation: 'Use `LocalRedirect(...)` or check `Url.IsLocalUrl(returnUrl)` before redirecting.'
  },
  {
    id: 'redirect-ruby-rails-open',
    title: 'redirect_to with a request parameter',
    category: 'Open Redirect',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-601',
    severity: 'medium',
    languages: ['ruby'],
    pattern: /\bredirect_to\s*\(?\s*params\[/,
    description: 'Redirecting to a URL taken directly from request params enables an Open Redirect.',
    remediation: 'Redirect only to known paths (e.g. `redirect_to(safe_path(params[:return_to]))` with an allowlist), or rely on Rails 7 `raise_on_open_redirects` without `allow_other_host: true`.'
  },

  // ---------- Zip Slip / Archive Path Traversal ----------
  {
    id: 'zipslip-java-zipentry-no-check',
    title: 'ZipEntry name used to build a path with no traversal check',
    category: 'Zip Slip / Archive Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['java'],
    spansLines: true,
    windowSize: 10,
    // anchored on the join line, a startsWith() check in the next lines
    // counts as validation
    pattern: /(?:\bnew\s+File(?:OutputStream)?\s*\(\s*[\w.()]+\s*(?:,|\+\s*(?:File\.separator\s*\+\s*)?)|\bPaths\.get\s*\(\s*[\w.()]+\s*,|\.resolve\s*\()\s*\w*(?:[eE]ntry|ze)\.getName\s*\(\s*\)(?![\s\S]{0,800}?\bstartsWith\s*\()/,
    description: 'An archive entry name can contain `../` sequences ("Zip Slip"). The extraction path is built from it and no canonical-path check follows, so a malicious archive can write files outside the destination directory (e.g. overwrite code or config). A check done before this line is not recognized.',
    remediation: 'Resolve the target (`getCanonicalPath()` / `toPath().normalize()`) and verify it starts with the destination directory plus a separator, for every entry, before writing.'
  },
  {
    id: 'zipslip-python-extractall-no-filter',
    title: 'Archive extraction without a member filter (tarfile)',
    category: 'Zip Slip / Archive Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    confidence: 'medium',
    languages: ['python'],
    spansLines: true,
    windowSize: 6,
    // zipfile sanitizes member names itself, tarfile doesn't before the 3.14
    // 'data' default. A bare extractall() (any archive) is kept too, it writes
    // untrusted content into the working directory.
    pattern: /(?:\.(?=extract)(?<=\btarfile\.open\b[\s\S]{0,300}?\.)|\b(?:tar|tarf|tar_?file|tar_?obj|tar_?ref|tf)\.)extract(?:all)?\s*\((?![^)\n]{0,200}\b(?:members\s*=|filter\s*=\s*(?!['"]fully_trusted['"])))|\.extractall\s*\(\s*\)/,
    description: 'A tar archive is extracted without a `filter=` or a validated `members=` list. Tar members can be named `../x`, be absolute paths or links, so a crafted archive writes files outside the destination directory (before Python 3.14 no filter is applied by default). A bare `extractall()` on any archive also writes its contents into the current working directory, where they can overwrite application files.',
    remediation: 'Pass `filter="data"` (Python 3.12+, backported to 3.8+ security releases), or check each member\'s resolved path stays inside the destination and skip links before extracting.'
  },
  {
    id: 'zipslip-node-extract-no-validation',
    title: 'Archive entry name used directly to build a write path',
    category: 'Zip Slip / Archive Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    spansLines: true,
    windowSize: 8,
    pattern: /\bpath\.(?:join|resolve)\s*\(\s*[\w.$]+\s*,\s*\w*(?:[eE]ntry|[hH]eader)\.(?:fileName|entryName|name|path)\s*\)(?![\s\S]{0,800}?(?:\.startsWith\s*\(|\bpath\.relative\s*\())/,
    description: 'An archive entry\'s name can contain `../` sequences ("Zip Slip"). It is joined into the extraction path and no containment check follows, so a malicious archive can write files outside the destination directory. A check done before this line is not recognized.',
    remediation: 'Resolve the joined path and verify it starts with `path.resolve(dest) + path.sep` (or that `path.relative(dest, target)` does not start with `..`) before writing each entry.'
  },
  {
    id: 'zipslip-go-filepath-join-entry',
    title: 'filepath.Join with an archive entry name, no traversal check',
    category: 'Zip Slip / Archive Path Traversal',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-22',
    severity: 'high',
    languages: ['go'],
    spansLines: true,
    windowSize: 8,
    pattern: /\bfilepath\.Join\s*\(\s*\w+\s*,\s*(?:f|file|zf|zipFile|hdr|header|h|entry|e|th)\.Name\s*\)(?![\s\S]{0,800}?(?:strings\.HasPrefix\s*\(|filepath\.Rel\s*\(|filepath\.IsLocal\s*\(|strings\.Contains\s*\([^)\n]{0,80}"\.\."))/,
    description: 'A ZIP/TAR entry name can contain `../` sequences ("Zip Slip"). It is joined into the extraction path and no prefix check follows, so a malicious archive can write files outside the destination directory. A check done before this line (e.g. `filepath.IsLocal`) is not recognized.',
    remediation: 'After joining, verify the result still starts with `filepath.Clean(dest) + string(os.PathSeparator)` (or use `filepath.IsLocal(name)` on Go 1.20+) before writing.'
  },

  // ---------- CORS misconfiguration ----------
  {
    id: 'cors-wildcard-credentials',
    title: 'CORS response header allows any origin (*)',
    category: 'CORS Misconfiguration',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-942',
    severity: 'medium',
    confidence: 'low',
    languages: ['javascript', 'typescript', 'python', 'java', 'csharp', 'go', 'php', 'ruby'],
    pattern: /Access-Control-Allow-Origin(?:['"]\s*(?:[,:]|=>|\]\s*=)\s*['"]\*['"]|\s*:\s*\*\s*['"])/i,
    description: '`Access-Control-Allow-Origin: *` lets any website read this endpoint\'s responses from a visitor\'s browser. Browsers do not attach cookies to wildcard CORS reads, but data protected only by network location (intranet, VPN, IP allowlist) becomes readable by any site. Fine for public, unauthenticated APIs.',
    remediation: 'Return an explicit allowlisted origin (and `Vary: Origin`) for anything that is not fully public; never reflect arbitrary origins together with `Access-Control-Allow-Credentials: true`.'
  },

  // ---------- Debug / info disclosure ----------
  {
    id: 'debug-flask-debug-true',
    title: 'Debug mode enabled (Flask/Django)',
    category: 'Security Misconfiguration',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-489',
    severity: 'high',
    languages: ['python'],
    pattern: /^\s*DEBUG\s*=\s*True\b|\b(?:app|application|server)\.debug\s*=\s*True\b|\.config\s*\[\s*['"]DEBUG['"]\s*\]\s*=\s*True\b|(?:\.run|\brun_simple)\s*\([^)\n]{0,200}\b(?:debug|use_debugger)\s*=\s*True\b|\.config\.(?:update|from_mapping)\s*\([^)\n]{0,200}\bDEBUG\s*=\s*True\b/,
    description: 'Debug mode is hardcoded on. Django then shows full stack traces, settings and SQL to any visitor; the Werkzeug debugger behind Flask `debug=True` offers an interactive Python console (remote code execution if its PIN is guessed or leaked).',
    remediation: 'Disable debug mode in production (`DEBUG = False`) and drive it from an environment variable (`DEBUG = os.environ.get("DJANGO_DEBUG") == "1"`).'
  },
  {
    id: 'debug-express-stack-trace',
    title: 'Stack trace exposed in an HTTP response',
    category: 'Improper Error Handling',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-209',
    severity: 'low',
    languages: ['javascript', 'typescript'],
    pattern: /\bres(?:\.status\s*\(\s*\d{3}\s*\))?\.(?:send|json|end|write)\s*\((?![^\n]{0,300}\b(?:NODE_ENV|isDev\w*|development)\b)\s*(?:\{[^}\n]{0,200}?\b)?(?:e|err|error|ex|exception)\.stack\b/,
    description: 'Returning `err.stack` to the client exposes implementation details (file paths, dependency versions, internal logic) that help an attacker plan further attacks.',
    remediation: 'Log the stack trace server-side only and return a generic error message (with a correlation id) to the client, or include the stack only when `NODE_ENV` is `development`.'
  },
  {
    id: 'debug-swift-ats-disabled',
    title: 'App Transport Security disabled (NSAllowsArbitraryLoads = true)',
    category: 'Insecure Transport',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-319',
    severity: 'high',
    languages: ['swift'],
    pattern: /\bNSAllowsArbitraryLoads(?:InWebContent|ForMedia)?["']?\s*(?::|=>|=)\s*(?:true|kCFBooleanTrue|NSNumber\s*\(\s*value\s*:\s*true\s*\)|1)\b|<key>NSAllowsArbitraryLoads<\/key>\s*<true\s*\/>/,
    description: 'Setting `NSAllowsArbitraryLoads` to true disables App Transport Security, allowing plain HTTP (unencrypted) connections and weak TLS, which exposes the traffic to interception and tampering.',
    remediation: 'Keep ATS enabled and add narrow, justified exceptions per domain (`NSExceptionDomains`) only where strictly required.'
  },

  // ---------- PHP dynamic code / variable injection ----------
  {
    id: 'php-extract-user-input',
    title: 'extract() / parse_str() creating variables from request data',
    category: 'Mass Assignment',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-621',
    severity: 'critical',
    languages: ['php'],
    pattern: /\bextract\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE|FILES|SERVER)\b(?!\s*,\s*EXTR_PREFIX_ALL\b)|\bparse_str\s*\(\s*[^,)\n]{1,200}\)/,
    description: '`extract()` (and single-argument `parse_str()`) turns every request key into a live PHP variable in the current scope. An attacker can define or overwrite ANY variable in the script, including ones that gate authentication or logic, just by naming request parameters accordingly.',
    remediation: 'Never call `extract()` on request data and always pass the result array to `parse_str($query, $params)`; read expected fields explicitly one at a time.'
  },
  {
    id: 'php-create-function-eval',
    title: 'create_function() (deprecated, eval-based)',
    category: 'Code Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-95',
    severity: 'high',
    confidence: 'medium',
    languages: ['php'],
    // Static single-quoted argument pairs are skipped.
    pattern: /\bcreate_function\s*\((?!\s*'[^'\n]*'\s*,\s*'[^'\n]*'\s*\))/,
    description: '`create_function()` builds its function body with `eval()` internally and was removed in PHP 8 because of this. Any request-influenced content in its arguments is arbitrary code execution.',
    remediation: 'Use an anonymous function (`function ($a) { ... }` or `fn($a) => ...`) instead; neither is evaluated from a string.'
  },
  {
    id: 'php-assert-string-eval',
    title: 'assert() called with a dynamic string',
    category: 'Code Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-95',
    severity: 'high',
    languages: ['php'],
    pattern: /(?<![>:$\w])assert\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)\b|"[^"\n]*\$|(?:"[^"\n]*"|'[^'\n]*')\s*\.)/,
    description: 'Before PHP 8, `assert()` evaluates a string argument as PHP code, exactly like `eval`. Here the asserted string is built from a variable or request data, which is arbitrary code execution.',
    remediation: 'Pass a boolean expression to `assert()` (never a string), validate input with explicit checks instead, and upgrade to PHP 8+ where string assertions are gone.'
  },

  // ---------- Framework secret-key / CSRF misconfiguration ----------
  {
    id: 'flask-hardcoded-secret-key',
    title: 'Flask SECRET_KEY hardcoded',
    category: 'Hardcoded Secrets',
    owasp: 'A07:2021 – Identification and Authentication Failures',
    cwe: 'CWE-798',
    severity: 'critical',
    languages: ['python'],
    pattern: /\bapp\.config\s*\[\s*['"]SECRET_KEY['"]\s*\]\s*=\s*[bB]?['"][^'"\n]{4,}['"]|\bapp\.secret_key\s*=\s*[bB]?['"][^'"\n]{4,}['"]|\.config\.(?:update|from_mapping)\s*\([^)\n]{0,200}\bSECRET_KEY\s*=\s*[bB]?['"][^'"\n]{3,}['"]/,
    description: 'Flask\'s SECRET_KEY signs session cookies and CSRF tokens. A hardcoded value visible in source control lets anyone who reads it forge valid sessions (log in as any user) or bypass CSRF protection.',
    remediation: 'Load `SECRET_KEY` from an environment variable or secrets manager, generated randomly per deployment (`secrets.token_hex(32)`).'
  },
  {
    id: 'django-hardcoded-secret-key',
    title: 'Django SECRET_KEY hardcoded',
    category: 'Hardcoded Secrets',
    owasp: 'A07:2021 – Identification and Authentication Failures',
    cwe: 'CWE-798',
    severity: 'critical',
    languages: ['python'],
    pattern: /^\s*SECRET_KEY\s*=\s*[bBrRuU]?['"][^'"\n]{10,}['"]/,
    description: 'Django\'s SECRET_KEY underpins session signing, password reset tokens and CSRF protection. A hardcoded value committed to source control compromises all of these if the repository leaks.',
    remediation: 'Load `SECRET_KEY` from an environment variable (`os.environ["DJANGO_SECRET_KEY"]`), never committed to version control, and rotate the exposed key.'
  },
  {
    id: 'django-allowed-hosts-wildcard',
    title: 'ALLOWED_HOSTS contains \'*\'',
    category: 'Security Misconfiguration',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-346',
    severity: 'medium',
    languages: ['python'],
    pattern: /\bALLOWED_HOSTS\s*=\s*[\[(][^\])\n]{0,200}['"]\*['"]/,
    description: 'A wildcard in `ALLOWED_HOSTS` disables Django\'s Host-header validation, exposing the application to HTTP Host header attacks (cache poisoning, password-reset-link poisoning).',
    remediation: 'List the specific hostnames the application serves (`ALLOWED_HOSTS = ["app.example.com"]`), loaded from the environment per deployment.'
  },
  {
    id: 'django-csrf-exempt',
    title: 'CSRF protection disabled on a Django view (@csrf_exempt)',
    category: 'CSRF',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-352',
    severity: 'medium',
    confidence: 'low',
    languages: ['python'],
    pattern: /@csrf_exempt\b|\bcsrf_exempt\s*\(\s*\w/,
    description: 'Disabling CSRF protection on a view removes Django\'s defense against cross-site request forgery for that endpoint. Justified for token-authenticated APIs and signed webhooks, but a real vulnerability on views used by logged-in browser sessions: review each occurrence.',
    remediation: 'Keep CSRF protection on cookie-authenticated views; for webhooks verify a signature instead, and scope the exemption to the single view that needs it.'
  },
  {
    id: 'spring-csrf-disabled',
    title: 'Spring Security CSRF protection disabled',
    category: 'CSRF',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-352',
    severity: 'medium',
    languages: ['java'],
    spansLines: true,
    windowSize: 3,
    pattern: /\.csrf\s*\(\s*(?:\)\s*\.\s*disable\s*\(\s*\)|(\w+)\s*->\s*\1\s*\.\s*disable\s*\(\s*\)\s*\)|\w*Configurer::disable\s*\))/,
    description: 'CSRF protection is disabled for the whole Spring Security filter chain. That is only safe for stateless APIs authenticated with tokens in headers; with session cookies, any website can make authenticated state-changing requests on behalf of a logged-in user.',
    remediation: 'Keep CSRF protection enabled for cookie-based session authentication; disable it only on a stateless, token-authenticated filter chain (`securityMatcher("/api/**")`).'
  },
  {
    id: 'csharp-cors-allow-any-origin',
    title: 'CORS policy allows any origin (AllowAnyOrigin / SetIsOriginAllowed)',
    category: 'CORS Misconfiguration',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-942',
    severity: 'medium',
    languages: ['csharp'],
    pattern: /\.AllowAnyOrigin\s*\(\s*\)|\.SetIsOriginAllowed\s*\(\s*\(?\s*\w*\s*\)?\s*=>\s*true\s*\)|\.WithOrigins\s*\(\s*"\*"\s*\)/,
    description: 'The CORS policy accepts every origin. `AllowAnyOrigin` lets any website read non-credentialed responses; `SetIsOriginAllowed(_ => true)` reflects every origin and, combined with `AllowCredentials()`, lets any website read authenticated API responses.',
    remediation: 'Use `.WithOrigins("https://trusted.example.com")` with an explicit allowlist, especially whenever `AllowCredentials()` is set.'
  },
  {
    id: 'csharp-viewstate-mac-disabled',
    title: 'ViewState MAC (integrity check) disabled',
    category: 'Security Misconfiguration',
    owasp: 'A08:2021 – Software and Data Integrity Failures',
    cwe: 'CWE-345',
    severity: 'critical',
    languages: ['csharp'],
    pattern: /\bEnableViewStateMac\s*=\s*["']?false\b/i,
    description: 'Disabling the ViewState MAC removes tamper protection on ASP.NET ViewState, allowing an attacker to forge ViewState data, a well-known remote code execution vector (deserialization) in classic ASP.NET applications.',
    remediation: 'Never disable `EnableViewStateMac`; it is a critical integrity control, not an optional performance setting (ASP.NET 4.5.2+ ignores the setting for this reason).'
  },
  {
    id: 'csharp-efcore-fromsqlraw-concat',
    title: 'EF Core raw SQL built by concatenation or interpolation',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['csharp'],
    // FromSqlRaw/ExecuteSqlRaw take a plain string, interpolation isn't
    // parameterized there
    pattern: /\b(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?)\s*\(\s*(?:(?:\$@?|@\$|@)?"(?:[^"\\\n]|\\.){0,300}"\s*\+\s*(?=[\w(])|(?:\$@?|@\$)"(?:[^"\\\n]|\\.){0,300}?(?<!\{)\{(?!\{)|(?:string|String)\.Format\s*\()|\b(?:ExecuteSqlCommand(?:Async)?|SqlQuery(?:<[\w.]+>)?|FromSql)\s*\(\s*(?:(?:\$@?|@\$|@)?"(?:[^"\\\n]|\\.){0,300}"\s*\+\s*(?=[\w(])|(?:string|String)\.Format\s*\()/,
    description: '`FromSqlRaw`/`ExecuteSqlRaw` receive a plain string, so concatenated or `$"..."`-interpolated values are pasted into the SQL text (the interpolation is not parameterized there); concatenation passed to `FromSql`/`ExecuteSqlCommand`/`SqlQuery` has the same effect. This bypasses Entity Framework\'s parameterization.',
    remediation: 'Use `FromSql($"...")` / `FromSqlInterpolated` / `ExecuteSqlInterpolated` (which turn interpolation holes into parameters), or pass `SqlParameter` objects to the Raw methods.'
  },

  // ---------- Node.js dynamic code execution ----------
  {
    id: 'node-execsync-concat',
    title: 'child_process.execSync with a dynamic string',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    pattern: /\bexecSync\s*\(\s*(?:`[^`\n]*\$\{(?!\s*(?:shellEscape|shellescape|escapeShellArg|quote)\s*\()|[^,)\n]{0,200}\+)/,
    description: '`execSync` passes its string to a shell, exactly like `exec`. If it contains an unvalidated variable, an attacker can chain additional commands.',
    remediation: 'Use `execFileSync`/`spawnSync` with an argument array (no shell), and validate or allowlist inputs.'
  },
  {
    id: 'node-vm-runinnewcontext',
    title: 'vm module runs code taken from the request',
    category: 'Code Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-95',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    pattern: /\bvm\.(?:runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(\s*[^,;\n]{0,200}?\breq\.(?:body|query|params|headers|cookies)\b|\bnew\s+vm\.Script\s*\(\s*[^,;\n]{0,200}?\breq\.(?:body|query|params|headers|cookies)\b/,
    description: 'Node\'s `vm` module is not a security boundary: its contexts can be escaped to the host process. Running request-derived code through it is effectively arbitrary code execution.',
    remediation: 'Do not execute request-derived strings as code, including through `vm`; if evaluation is a product requirement, use an isolated process or container (or `isolated-vm`) with strict limits.'
  },
  {
    id: 'node-multer-no-filefilter',
    title: 'multer upload configured with no fileFilter',
    category: 'Unrestricted File Upload',
    owasp: 'A04:2021 – Insecure Design',
    cwe: 'CWE-434',
    severity: 'low',
    confidence: 'low',
    languages: ['javascript', 'typescript'],
    spansLines: true,
    windowSize: 8,
    pattern: /\bmulter\s*\(\s*\{(?:(?!\bfileFilter\b)[^;]){0,500}?\b(?:dest|storage)\b(?:(?!\bfileFilter\b)[^;]){0,500}?\}\s*\)/,
    description: 'Without a `fileFilter`, multer accepts any uploaded file type, including executable scripts, HTML/SVG files served back to users, or files disguised with a misleading extension.',
    remediation: 'Add a `fileFilter` that checks the MIME type and extension against an explicit allowlist, set `limits`, and store uploads outside the web root under generated names.'
  },

  // ---------- Python misc dynamic execution ----------
  {
    id: 'python-os-popen',
    title: 'os.popen with a formatted or concatenated command',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['python'],
    pattern: /\bos\.popen\d?\s*\(\s*(?:\b(?:[rR][fF]|[fF][rR]?)["']|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\()|[\w.]+\s*\+)/,
    description: '`os.popen` executes the string through the shell, exactly like `os.system`. Any variable interpolated, formatted or concatenated into the command enables command injection.',
    remediation: 'Use `subprocess.run([...], capture_output=True)` with an argument list instead of a shell string.'
  },
  {
    id: 'jinja2-autoescape-disabled',
    title: 'Jinja2 Environment with autoescaping disabled',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    confidence: 'medium',
    languages: ['python'],
    // Explicit autoescape=False, or a single-line jinja2 Environment(...) that leaves the default (off).
    pattern: /\bEnvironment\s*\([^\n]{0,300}?\bautoescape\s*=\s*False\b|\b(?:jinja2\.Environment\s*\(|Environment\s*\(\s*loader\s*=)(?![^\n]{0,300}\bautoescape\b)[^\n]{0,300}\)\s*$/,
    description: 'This Jinja2 environment does not escape HTML (explicit `autoescape=False`, or the default, which is off for a plain `Environment`). Any variable rendered into an HTML template is output as-is, an XSS if it contains user input. Plain-text templates (emails, config) are fine.',
    remediation: 'Create the environment with `autoescape=select_autoescape(["html", "xml"])` (or `True`) and mark only already-sanitized values as safe with `Markup`.'
  },

  // ---------- Android/Kotlin WebView + storage ----------
  {
    id: 'kotlin-webview-addjavascriptinterface',
    title: 'addJavascriptInterface exposes native code to a WebView',
    category: 'Mobile Security',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-749',
    severity: 'medium',
    confidence: 'medium',
    languages: ['kotlin'],
    pattern: /\baddJavascriptInterface\s*\(/,
    description: 'Exposing a Kotlin/Java object to a WebView\'s JavaScript lets every page loaded in that WebView call its `@JavascriptInterface` methods. Any XSS or untrusted page (including over plain HTTP) gains native access; before API 17 it allowed full code execution through reflection.',
    remediation: 'Avoid `addJavascriptInterface` where possible; otherwise expose a minimal interface, only load trusted HTTPS content in that WebView, and prefer `WebMessagePort`/`addWebMessageListener` with an origin allowlist.'
  },
  {
    id: 'kotlin-sharedprefs-world-readable',
    title: 'File or SharedPreferences opened with MODE_WORLD_READABLE/WRITEABLE',
    category: 'Insecure Storage',
    owasp: 'A01:2021 – Broken Access Control',
    cwe: 'CWE-732',
    severity: 'high',
    languages: ['kotlin'],
    pattern: /\bMODE_WORLD_(?:READABLE|WRITEABLE)\b/,
    description: 'These deprecated modes (they throw a SecurityException from Android 7 / API 24) make the preferences or file readable or writable by every other app on the device, exposing or letting others tamper with its data.',
    remediation: 'Use `MODE_PRIVATE` (the safe default) and share data between apps through a `ContentProvider` or `FileProvider` with explicit permissions.'
  },

  // ---------- Go TLS configuration ----------
  {
    id: 'go-tls-min-version-old',
    title: 'TLS version limited to an outdated protocol',
    category: 'Insecure TLS / Crypto Configuration',
    owasp: 'A02:2021 – Cryptographic Failures',
    cwe: 'CWE-327',
    severity: 'high',
    languages: ['go'],
    pattern: /\b(?:MinVersion|MaxVersion)\s*(?::|=)\s*tls\.Version(?:SSL30|TLS10|TLS11)\b/,
    description: 'The TLS configuration allows (MinVersion) or caps at (MaxVersion) SSL 3.0, TLS 1.0 or TLS 1.1, which have known cryptographic weaknesses and are disallowed by PCI-DSS and current security baselines.',
    remediation: 'Set `MinVersion: tls.VersionTLS12` (or `tls.VersionTLS13`) and leave `MaxVersion` unset.'
  }
];
