'use strict';

/**
 * Dart and Flutter: HTTP/TLS, WebView, local storage, sqflite, crypto
 * packages (encrypt, crypto, pointycastle), dart:io processes and
 * shelf servers.
 */
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';

const DT = { languages: ['dart'] };
const DREQ = String.raw`request\.url\.queryParameters\s*\[`;

module.exports = [
  // ---------------------------------------------------------------- transport
  r('dart-bad-certificate-callback', 'TLS certificate errors accepted', 'CWE-295', 'high', 'high',
    /\bbadCertificateCallback\s*=\s*\([^)\n]*\)\s*(?:=>\s*true|\{\s*return\s+true\s*;?\s*\})|\bonBadCertificate\s*:\s*\([^)\n]*\)\s*=>\s*true/,
    'Any certificate is accepted, so HTTPS traffic can be intercepted.',
    'Remove the callback; for private CAs add them to a SecurityContext with setTrustedCertificatesBytes.',
    ['client.badCertificateCallback = (cert, host, port) => true;', 'httpClient.badCertificateCallback = (X509Certificate cert, String host, int port) { return true; };'],
    ['final context = SecurityContext()..setTrustedCertificatesBytes(caBytes);'],
    { ...DT, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }),
  r('dart-cleartext-http', 'Request to an http:// URL', 'CWE-319', 'low', 'medium',
    /\bUri\.(?:parse|http)\s*\(\s*(?:['"]http:\/\/|['"](?!localhost|127\.0\.0\.1|10\.0\.2\.2)[\w.-]+['"]\s*,)(?!localhost|127\.0\.0\.1|10\.0\.2\.2)/,
    'Data sent over plain HTTP can be read and modified on the network, and Android/iOS block it unless exceptions are configured.',
    'Use https:// (Uri.https) for every remote endpoint.',
    ['final resp = await http.get(Uri.parse("http://api.example.com/items"));', 'final uri = Uri.http("api.example.com", "/items");'],
    ['final resp = await http.get(Uri.parse("https://api.example.com/items"));', 'final uri = Uri.http("localhost", "/debug");'],
    { ...DT, category: 'Insecure Transport', owasp: CRYPTO }),

  // ---------------------------------------------------------------- WebView
  ...makeRuleSet({ ...DT, category: 'Mobile Security', owasp: MISCONF }, [
    r('dart-webview-file-access', 'WebView file access from file URLs enabled', 'CWE-200', 'high', 'medium',
      /\ballow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)\s*:\s*true\b/,
      'A local page (or injected script) can read other files and send them out.',
      'Keep these options false; load only the assets you need.',
      ['initialSettings: InAppWebViewSettings(allowFileAccessFromFileURLs: true),'],
      ['initialSettings: InAppWebViewSettings(allowFileAccessFromFileURLs: false),']),
    r('dart-webview-javascript-unrestricted', 'WebView with unrestricted JavaScript', 'CWE-79', 'low', 'low',
      /\bJavaScriptMode\.unrestricted\b|\bJavascriptMode\.unrestricted\b|\bjavaScriptEnabled\s*:\s*true\b/,
      'Scripts run in the WebView; if it can load untrusted or injected content, that script can call any exposed JavaScript channel.',
      'Enable JavaScript only for trusted origins and validate navigation with a NavigationDelegate.',
      ['controller.setJavaScriptMode(JavaScriptMode.unrestricted);'],
      ['controller.setJavaScriptMode(JavaScriptMode.disabled);'])
  ]),

  // ---------------------------------------------------------------- storage and logging
  ...makeRuleSet({ ...DT, category: 'Insecure Storage', owasp: CRYPTO }, [
    r('dart-shared-prefs-secret', 'Secret stored in SharedPreferences', 'CWE-312', 'medium', 'medium',
      /\.set(?:String|StringList)\s*\(\s*['"][^'"\n]*(?:token|password|passwd|secret|pin|api_?key|apikey|refresh)[^'"\n]*['"]/i,
      'SharedPreferences is a plain file (XML on Android, plist on iOS) readable from backups and rooted devices.',
      'Use flutter_secure_storage (Keychain / Keystore) for secrets.',
      ['await prefs.setString("access_token", token);'],
      ['await secureStorage.write(key: "access_token", value: token);', 'await prefs.setString("theme", "dark");'],
      { cwe: 'CWE-312' })
  ]),
  r('dart-log-sensitive', 'Secret printed to the log', 'CWE-532', 'medium', 'medium',
    /\b(?:print|debugPrint|log|logger\.\w+)\s*\([^\n]*(?:\$\{?[\w.]*?(?:[pP]assword|[tT]oken|[sS]ecret|[aA]piKey|[pP]rivateKey)\b)/,
    'Logcat and the iOS console are readable by tools and other people; logged tokens can be reused.',
    'Never log credentials; log identifiers instead.',
    ['print("logged in with token $accessToken");', 'debugPrint("password: ${user.password}");'],
    ['print("logged in as ${user.id}");'],
    { ...DT, category: 'Sensitive Data Exposure', owasp: LOGGING }),
  r('dart-clipboard-secret', 'Secret copied to the clipboard', 'CWE-200', 'medium', 'medium',
    /\bClipboard\.setData\s*\(\s*ClipboardData\s*\(\s*text:\s*\w*(?:[pP]assword|[tT]oken|[sS]ecret|[pP]in)\b/,
    'Other apps can read the clipboard (and some keyboards sync it), exposing the secret.',
    'Avoid copying secrets, or clear the clipboard after a short delay.',
    ['Clipboard.setData(ClipboardData(text: password));'],
    ['Clipboard.setData(ClipboardData(text: shareLink));'],
    { ...DT, category: 'Mobile Security', owasp: MISCONF }),

  // ---------------------------------------------------------------- injection
  r('dart-sql-interpolated', 'sqflite raw query built with interpolation', 'CWE-89', 'high', 'medium',
    /\.(?:rawQuery|rawInsert|rawUpdate|rawDelete|execute)\s*\(\s*(?:"[^"\n]*(?<!\\)\$(?:\{|[a-zA-Z_])|'[^'\n]*(?<!\\)\$(?:\{|[a-zA-Z_])|(?:"[^"\n]*"|'[^'\n]*')\s*\+)/,
    'Interpolated values become part of the SQL text and can change the statement.',
    'Use ? placeholders with arguments: db.rawQuery("... WHERE id = ?", [id]), or the query() helpers.',
    ['final rows = await db.rawQuery("SELECT * FROM notes WHERE title = \'$title\'");', "await db.execute('DELETE FROM items WHERE id = ' + id);"],
    ['final rows = await db.rawQuery("SELECT * FROM notes WHERE title = ?", [title]);'],
    { ...DT, category: 'SQL Injection', owasp: INJ }),
  r('dart-process-shell', 'dart:io process started through a shell with dynamic input', 'CWE-78', 'high', 'medium',
    /\bProcess\.(?:run|start|runSync)\s*\(\s*['"](?:\/bin\/)?(?:ba|z)?sh['"]\s*,\s*\[\s*['"]-c['"]\s*,(?!\s*['"][^'"$\n]*['"]\s*\])|\brunInShell:\s*true\b/,
    'The command line is interpreted by a shell, so values inside it can add commands.',
    'Run the executable directly with an argument list and runInShell: false.',
    ["final r = await Process.run('sh', ['-c', 'convert $input out.png']);", "await Process.run(cmd, args, runInShell: true);"],
    ["final r = await Process.run('convert', [input, 'out.png']);"],
    { ...DT, category: 'Command Injection', owasp: INJ }),
  r('dart-shelf-html-request', 'shelf response returns request data as HTML', 'CWE-79', 'high', 'medium',
    new RegExp(String.raw`\bResponse\.ok\s*\([^\n]*${DREQ}[^\n]*text\/html`),
    'The query parameter is sent back in an HTML response without escaping (reflected XSS).',
    'Escape with HtmlEscape().convert(value) or return JSON.',
    ["return Response.ok('<p>${request.url.queryParameters['q']}</p>', headers: {'content-type': 'text/html'});"],
    ["return Response.ok(jsonEncode({'q': request.url.queryParameters['q']}), headers: {'content-type': 'application/json'});"],
    { ...DT, category: 'XSS', owasp: INJ }),
  r('dart-shelf-redirect-request', 'shelf redirect to a URL from the request', 'CWE-601', 'medium', 'high',
    new RegExp(String.raw`\bResponse\.(?:found|seeOther|movedPermanently)\s*\(\s*${DREQ}`),
    'The redirect target comes from the request, enabling phishing links on your domain.',
    'Redirect to fixed paths or validate the target against an allowlist.',
    ["return Response.found(request.url.queryParameters['next']!);"],
    ["return Response.found('/dashboard');"],
    { ...DT, category: 'Open Redirect', owasp: BAC }),

  // ---------------------------------------------------------------- crypto
  ...makeRuleSet({ ...DT, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('dart-encrypt-literal-key', 'encrypt package key from a literal', 'CWE-321', 'high', 'high',
      /\bKey\.from(?:Utf8|Base64|Base16)\s*\(\s*['"][^'"\n]+['"]\s*\)/,
      'The key is compiled into the app and can be extracted from the binary.',
      'Generate keys at run time (Key.fromSecureRandom(32)) and store them in secure storage.',
      ["final key = Key.fromUtf8('my 32 length key................');"],
      ['final key = Key.fromSecureRandom(32);'],
      { category: 'Hardcoded Secrets', cwe: 'CWE-321' }),
    r('dart-encrypt-static-iv', 'encrypt package IV that is constant or all zeros', 'CWE-329', 'high', 'high',
      /\bIV\.(?:fromLength\s*\(\s*\d+\s*\)|fromUtf8\s*\(\s*['"]|fromBase64\s*\(\s*['"]|allZerosOfLength\s*\()/,
      'IV.fromLength returns zeros (and literal IVs never change), so encryption becomes deterministic and GCM nonces repeat.',
      'Use IV.fromSecureRandom(16) (or 12 for GCM) for every message and store it with the ciphertext.',
      ['final iv = IV.fromLength(16);', "final iv = IV.fromUtf8('1234567890123456');"],
      ['final iv = IV.fromSecureRandom(16);'],
      { cwe: 'CWE-329' }),
    r('dart-aes-ecb-mode', 'AES in ECB mode', 'CWE-327', 'high', 'high',
      /\bAESMode\.ecb\b|\bECBBlockCipher\s*\(/,
      'ECB encrypts identical blocks identically and reveals patterns in the data.',
      'Use AESMode.gcm (or CBC with a random IV plus an HMAC).',
      ['final encrypter = Encrypter(AES(key, mode: AESMode.ecb));'],
      ['final encrypter = Encrypter(AES(key, mode: AESMode.gcm));']),
    r('dart-weak-hash', 'MD5 or SHA-1 from package:crypto', 'CWE-328', 'medium', 'medium',
      /\b(?:md5|sha1)\.convert\s*\(/,
      'MD5 and SHA-1 are broken for collision resistance and too fast for password storage.',
      'Use sha256 for integrity and a password hash (argon2, bcrypt) for credentials.',
      ['final digest = md5.convert(utf8.encode(password));'],
      ['final digest = sha256.convert(bytes);'])
  ]),
  r('dart-insecure-random-secret', 'Secret generated with dart:math Random()', 'CWE-338', 'medium', 'medium',
    /\b\w*(?:[tT]oken|[sS]ecret|[pP]assword|[nN]once|[sS]alt|[oO]tp|[cC]ode|[pP]in)\s*=\s*[^\n]*\bRandom\s*\(\s*(?:\d+\s*)?\)/,
    'Random() is not cryptographically secure; values derived from it can be predicted.',
    'Use Random.secure() (backed by the platform CSPRNG).',
    ['final otp = Random().nextInt(999999).toString();'],
    ['final otp = Random.secure().nextInt(999999).toString();'],
    { ...DT, category: 'Insecure Randomness', owasp: CRYPTO }),
  r('dart-cors-any-origin', 'CORS header allows any origin', 'CWE-942', 'low', 'medium',
    /['"]Access-Control-Allow-Origin['"]\s*:\s*['"]\*['"]/i,
    'Every website can call this server from the browser; acceptable only for public, unauthenticated data.',
    'Return the specific trusted origin instead of *.',
    ["final headers = {'Access-Control-Allow-Origin': '*'};"],
    ["final headers = {'Access-Control-Allow-Origin': 'https://app.example.com'};"],
    { ...DT, category: 'CORS Misconfiguration', owasp: MISCONF })
];
