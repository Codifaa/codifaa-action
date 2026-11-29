'use strict';

// Swift (iOS/macOS): WebKit, CryptoKit and CommonCrypto, Keychain and file
// protection, networking trust evaluation, persistence and logging. On top
// of rules/swift.js.
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const DESIGN = 'A04:2021 – Insecure Design';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';
const OUTDATED = 'A06:2021 – Vulnerable and Outdated Components';

const SW = { languages: ['swift'] };

module.exports = [
  // ---------------------------------------------------------------- WebKit
  ...makeRuleSet({ ...SW, category: 'Mobile Security', owasp: MISCONF }, [
    r('swift-webview-file-url-access', 'WKWebView allows file:// pages to read other files', 'CWE-200', 'high', 'high',
      /\.setValue\s*\(\s*true\s*,\s*forKey:\s*"allow(?:FileAccessFromFileURLs|UniversalAccessFromFileURLs)"\s*\)/,
      'A local HTML file (or injected script) can read other files in the app container and send them out.',
      'Do not enable these private preferences; load local content with loadFileURL(_:allowingReadAccessTo:) limited to one folder.',
      ['config.preferences.setValue(true, forKey: "allowFileAccessFromFileURLs")'],
      ['webView.loadFileURL(page, allowingReadAccessTo: page.deletingLastPathComponent())']),
    r('swift-uiwebview-deprecated', 'UIWebView used', 'CWE-477', 'medium', 'high',
      /\bUIWebView\b/,
      'UIWebView is deprecated, rejected by the App Store, and lacks WKWebView\'s process isolation and JavaScript controls.',
      'Migrate to WKWebView and configure it with the least privileges needed.',
      ['let webView = UIWebView(frame: view.bounds)'],
      ['let webView = WKWebView(frame: view.bounds, configuration: config)'],
      { owasp: OUTDATED }),
    r('swift-evaluate-javascript-built', 'JavaScript built from data and run in a WebView', 'CWE-79', 'high', 'medium',
      /\.evaluateJavaScript\s*\(\s*(?:"[^"\n]*\\\(|"[^"\n]*"\s*\+)/,
      'Values interpolated into JavaScript can break out of the string and run their own script in the page.',
      'Pass data with callAsyncJavaScript(_:arguments:) or encode it as JSON before embedding.',
      ['webView.evaluateJavaScript("showName(\'\\(name)\')")'],
      ['webView.callAsyncJavaScript("showName(name)", arguments: ["name": name], in: nil, in: .page)'],
      { category: 'XSS', owasp: INJ }),
    r('swift-pasteboard-secret', 'Secret copied to the general pasteboard', 'CWE-200', 'medium', 'medium',
      /\bUIPasteboard\.general\.(?:string|strings|items)\s*=\s*[^\n]*\b\w*(?:[pP]assword|[tT]oken|[sS]ecret|[oO]tp|[pP]in)\b/,
      'Every app can read the general pasteboard, and Universal Clipboard syncs it to other devices.',
      'Avoid copying secrets; if needed use a named pasteboard with an expiration (setItems with .expirationDate).',
      ['UIPasteboard.general.string = password'],
      ['UIPasteboard.general.setItems([[UTType.plainText.identifier: code]], options: [.expirationDate: Date().addingTimeInterval(60), .localOnly: true])'])
  ]),

  // ---------------------------------------------------------------- crypto
  ...makeRuleSet({ ...SW, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('swift-symmetric-key-literal', 'CryptoKit key built from a literal', 'CWE-321', 'high', 'high',
      /\bSymmetricKey\s*\(\s*data:\s*(?:"[^"\n]*"\.data\s*\(|Data\s*\(\s*"[^"\n]*"\.utf8\s*\)|\[\s*UInt8\s*\]\s*\(\s*"[^"\n]*"\.utf8\s*\))/,
      'The key is compiled into the app; anyone can extract it from the binary and decrypt the data.',
      'Generate keys with SymmetricKey(size: .bits256) and keep them in the Keychain or Secure Enclave.',
      ['let key = SymmetricKey(data: "my-very-secret-key-32-bytes-long".data(using: .utf8)!)', 'let key = SymmetricKey(data: Data("secret".utf8))'],
      ['let key = SymmetricKey(size: .bits256)'],
      { category: 'Hardcoded Secrets', cwe: 'CWE-321' }),
    r('swift-fixed-nonce-iv', 'Constant nonce or IV', 'CWE-323', 'high', 'high',
      /\b(?:AES\.GCM|ChaChaPoly)\.Nonce\s*\(\s*data:\s*(?:Data\s*\(\s*(?:repeating:|"|\[)|"[^"\n]*"\.data|\[)|\blet\s+iv\s*(?::\s*\[UInt8\]\s*)?=\s*\[\s*UInt8\s*\]\s*\(\s*repeating:\s*0/,
      'A fixed nonce or IV is reused for every message, which breaks AES-GCM/ChaCha20 and makes CBC deterministic.',
      'Let CryptoKit generate the nonce (AES.GCM.seal(data, using: key)) or use SecRandomCopyBytes for IVs.',
      ['let nonce = try AES.GCM.Nonce(data: Data(repeating: 0, count: 12))', 'let iv = [UInt8](repeating: 0, count: kCCBlockSizeAES128)'],
      ['let sealed = try AES.GCM.seal(data, using: key)'],
      { cwe: 'CWE-323' }),
    r('swift-pbkdf-low-rounds', 'PBKDF2 with fewer than 10,000 rounds', 'CWE-916', 'medium', 'high',
      /\bCCKeyDerivationPBKDF\s*\((?:[^,\n]+,){6}\s*(?:UInt32\s*\(\s*)?\d{1,4}\s*\)?\s*,/,
      'Few rounds make brute-forcing the password behind the derived key cheap.',
      'Use at least 600,000 rounds with SHA-256 (or CCCalibratePBKDF), or Argon2.',
      ['CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, pwLen, salt, saltLen, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 1000, &key, keyLen)'],
      ['CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, pwLen, salt, saltLen, CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), 600000, &key, keyLen)'])
  ]),
  r('swift-insecure-random-secret', 'Secret generated with rand()/random()', 'CWE-338', 'medium', 'medium',
    /\b\w*(?:[tT]oken|[sS]ecret|[pP]assword|[nN]once|[sS]alt|[oO]tp|OTP|[pP]in|PIN)\s*=\s*[^\n]*(?<![.\w])(?:rand|random|drand48|lrand48)\s*\(\s*\)/,
    'The C rand()/random() functions are predictable; values derived from them can be guessed.',
    'Use SecRandomCopyBytes or Swift\'s SystemRandomNumberGenerator (Int.random(in:)).',
    ['let otp = String(format: "%06d", Int(random()) % 1000000)'],
    ['let otp = String(format: "%06d", Int.random(in: 0..<1_000_000))'],
    { ...SW, category: 'Insecure Randomness', owasp: CRYPTO }),

  // ---------------------------------------------------------------- storage and data protection
  ...makeRuleSet({ ...SW, category: 'Insecure Storage', owasp: CRYPTO }, [
    r('swift-file-protection-none', 'File written without data protection', 'CWE-311', 'medium', 'high',
      /\.noFileProtection\b|\bFileProtectionType\.none\b|\bNSFileProtectionNone\b|\.completeUntilFirstUserAuthentication\b(?=[^\n]*\b(?:token|password|secret|key)\w*\b)/i,
      'The file stays readable even while the device is locked, so data can be extracted from a lost device or backup.',
      'Write with .completeFileProtection (or at least .completeUnlessOpen) for sensitive data.',
      ['try data.write(to: url, options: .noFileProtection)', 'try FileManager.default.setAttributes([.protectionKey: FileProtectionType.none], ofItemAtPath: path)'],
      ['try data.write(to: url, options: .completeFileProtection)'],
      { cwe: 'CWE-311' }),
    r('swift-unarchiver-insecure', 'NSKeyedUnarchiver without secure coding', 'CWE-502', 'medium', 'high',
      /\bNSKeyedUnarchiver\.unarchiveObject\s*\(\s*with(?:File)?:|\bunarchiveTopLevelObjectWithData\s*\(|\.requiresSecureCoding\s*=\s*false\b/,
      'Without secure coding, the archive can instantiate unexpected classes (object substitution attacks).',
      'Use NSKeyedUnarchiver.unarchivedObject(ofClass:from:) with explicit classes, or Codable.',
      ['let obj = NSKeyedUnarchiver.unarchiveObject(with: data)', 'unarchiver.requiresSecureCoding = false'],
      ['let obj = try NSKeyedUnarchiver.unarchivedObject(ofClass: Settings.self, from: data)'],
      { category: 'Insecure Deserialization', owasp: INTEG, cwe: 'CWE-502' })
  ]),

  // ---------------------------------------------------------------- networking
  r('swift-alamofire-trust-disabled', 'Alamofire server trust evaluation disabled', 'CWE-295', 'high', 'high',
    /\bDisabled(?:Trust)?Evaluator\s*\(\s*\)|\.disableEvaluation\b|\ballHostsMustBeEvaluated:\s*false\b/,
    'Certificates are not validated for these hosts, so traffic can be intercepted with any certificate.',
    'Use DefaultTrustEvaluator or PinnedCertificatesTrustEvaluator for every host.',
    ['let manager = ServerTrustManager(evaluators: ["api.example.com": DisabledTrustEvaluator()])'],
    ['let manager = ServerTrustManager(evaluators: ["api.example.com": PinnedCertificatesTrustEvaluator()])'],
    { ...SW, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }),
  r('swift-sql-interpolated', 'SQLite query built with string interpolation', 'CWE-89', 'high', 'medium',
    /\.(?:run|execute|executeQuery|executeUpdate|prepare|scalar)\s*\(\s*(?:sql:\s*)?"[^"\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|REPLACE)\b[^"\n]*\\\(/i,
    'Interpolated values become part of the SQL text and can change the statement (SQLite.swift, FMDB, GRDB sql:).',
    'Use bound parameters ("... WHERE id = ?", arguments: [id]) or GRDB\'s literal: interpolation, which binds values.',
    ['try db.execute(sql: "DELETE FROM notes WHERE title = \'\\(title)\'")', 'let rows = try db.prepare("SELECT * FROM users WHERE name = \'\\(name)\'")'],
    ['try db.execute(sql: "DELETE FROM notes WHERE title = ?", arguments: [title])', 'try db.execute(literal: "DELETE FROM notes WHERE title = \\(title)")'],
    { ...SW, category: 'SQL Injection', owasp: INJ }),
  r('swift-javascriptcore-eval-dynamic', 'JavaScriptCore evaluates a dynamic script', 'CWE-95', 'medium', 'low',
    /\.evaluateScript\s*\((?!\s*"[^"\\\n]*"\s*\))/,
    'The script text is not a constant; if it comes from the network or users, it runs with access to the bridged native objects.',
    'Evaluate only bundled scripts; pass data through JSValue arguments.',
    ['let result = context.evaluateScript(remoteScript)'],
    ['let result = context.evaluateScript("1 + 1")'],
    { ...SW, category: 'Code Injection', owasp: INJ }),
  r('swift-biometric-without-keychain', 'Biometric check without a Keychain-bound secret', 'CWE-287', 'low', 'low',
    /\.evaluatePolicy\s*\(\s*\.deviceOwnerAuthentication(?:WithBiometrics)?\b/,
    'A boolean LAContext result can be bypassed on a compromised device; check that the protected secret is also gated by Keychain access control.',
    'Store the secret with SecAccessControlCreateWithFlags(.biometryCurrentSet) and read it to authenticate.',
    ['context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: reason) { ok, _ in'],
    ['let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)'],
    { ...SW, category: 'Broken Authentication', owasp: AUTH }),
  r('swift-log-sensitive', 'Secret written to the device log', 'CWE-532', 'medium', 'medium',
    /\b(?:print|debugPrint|NSLog|os_log|logger\.\w+|Logger\(\)\.\w+)\s*\([^\n]*(?:\\\(\s*[\w.]*?(?:[pP]assword|[tT]oken|[sS]ecret|[aA]piKey|[pP]rivateKey)\s*\)|"\s*,\s*[\w.]*?(?:[pP]assword|[tT]oken|[sS]ecret)\b)/,
    'Device logs are readable through sysdiagnose and Xcode, and often end up in crash reports.',
    'Do not log credentials; use os_log with %{private} for user data.',
    ['print("login ok, token: \\(accessToken)")', 'NSLog("password %@", password)'],
    ['print("login ok for \\(user.id)")'],
    { ...SW, category: 'Sensitive Data Exposure', owasp: LOGGING })
];
