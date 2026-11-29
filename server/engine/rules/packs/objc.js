'use strict';

/**
 * Objective-C (iOS/macOS): format strings, CommonCrypto, Keychain and data
 * protection, TLS trust, WebViews, persistence, plus the C string functions
 * Objective-C code inherits.
 */
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const DESIGN = 'A04:2021 – Insecure Design';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';
const OUTDATED = 'A06:2021 – Vulnerable and Outdated Components';

const OC = { languages: ['objc'] };

module.exports = [
  ...makeRuleSet({ ...OC, category: 'Memory Safety', owasp: DESIGN }, [
    r('objc-format-string-variable', 'NSLog or stringWithFormat with a non-literal format', 'CWE-134', 'high', 'high',
      /\bNSLog\s*\(\s*(?!@")[A-Za-z_][\w.]*\s*\)|\bstringWithFormat:\s*(?!@")[A-Za-z_][\w.]*\s*\]|\binitWithFormat:\s*(?!@")[A-Za-z_][\w.]*\s*\]/,
      'If the string contains %@ or %n directives (user text often does), the call reads or writes arbitrary memory.',
      'Always use a literal format: NSLog(@"%@", message).',
      ['NSLog(message);', 'NSString *s = [NSString stringWithFormat:userText];'],
      ['NSLog(@"%@", message);', 'NSString *s = [NSString stringWithFormat:@"%@", userText];'],
      { cwe: 'CWE-134' }),
    r('objc-unsafe-c-string-functions', 'Unbounded C string function in Objective-C', 'CWE-120', 'high', 'medium',
      /\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(/,
      'These functions do not check the destination size, so long input overflows the buffer.',
      'Use strlcpy/strlcat/snprintf with the buffer size, or NSString APIs.',
      ['strcpy(buffer, [name UTF8String]);'],
      ['strlcpy(buffer, [name UTF8String], sizeof(buffer));'],
      { cwe: 'CWE-120' })
  ]),
  ...makeRuleSet({ ...OC, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('objc-commoncrypto-weak', 'CommonCrypto with DES, 3DES, RC4 or ECB mode', 'CWE-327', 'high', 'high',
      /\bkCC(?:Algorithm(?:DES|3DES|RC4|RC2|Blowfish|CAST)|OptionECBMode)\b/,
      'These algorithms are broken or have 64-bit blocks, and ECB mode reveals plaintext patterns.',
      'Use AES in GCM mode (CryptoKit) or AES-CBC with a random IV and an HMAC.',
      ['CCCrypt(kCCEncrypt, kCCAlgorithmDES, kCCOptionPKCS7Padding, key, kCCKeySizeDES, iv, in, inLen, out, outLen, &moved);', 'CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionECBMode, key, 32, NULL, in, inLen, out, outLen, &moved);'],
      ['CCCrypt(kCCEncrypt, kCCAlgorithmAES, kCCOptionPKCS7Padding, key, 32, iv, in, inLen, out, outLen, &moved);']),
    r('objc-weak-hash', 'MD5 or SHA-1 from CommonCrypto', 'CWE-328', 'medium', 'medium',
      /\bCC_(?:MD2|MD4|MD5|SHA1)(?:_Init)?\s*\(/,
      'MD5 and SHA-1 are broken for collision resistance and too fast for password storage.',
      'Use CC_SHA256 for integrity and a slow KDF for passwords.',
      ['CC_MD5(data.bytes, (CC_LONG)data.length, digest);'],
      ['CC_SHA256(data.bytes, (CC_LONG)data.length, digest);'])
  ]),
  ...makeRuleSet({ ...OC, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO, cwe: 'CWE-295' }, [
    r('objc-tls-validation-disabled', 'TLS certificate validation disabled', 'CWE-295', 'high', 'high',
      /\ballowsAnyHTTPSCertificateForHost\b|\bsetAllowsAnyHTTPSCertificate\s*:\s*YES|\bkCFStreamSSLValidatesCertificateChain\s*:\s*@?(?:NO|\(id\)kCFBooleanFalse|kCFBooleanFalse)|\bkCFStreamSSLAllowsAnyRoot\b|\.allowInvalidCertificates\s*=\s*YES|\.validatesDomainName\s*=\s*NO/,
      'The connection accepts any certificate (or any host name), so traffic can be intercepted.',
      'Keep default validation; use AFSecurityPolicy pinning or add private CAs properly.',
      ['policy.allowInvalidCertificates = YES;', 'NSDictionary *settings = @{(id)kCFStreamSSLValidatesCertificateChain: @NO};'],
      ['policy.allowInvalidCertificates = NO;'])
  ]),
  ...makeRuleSet({ ...OC, category: 'Insecure Storage', owasp: CRYPTO }, [
    r('objc-keychain-accessible-always', 'Keychain item accessible while the device is locked', 'CWE-311', 'medium', 'high',
      /\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b/,
      'The item can be read even when the device is locked, and Always items migrate in backups.',
      'Use kSecAttrAccessibleWhenUnlockedThisDeviceOnly (or AfterFirstUnlockThisDeviceOnly for background access).',
      ['query[(id)kSecAttrAccessible] = (id)kSecAttrAccessibleAlways;'],
      ['query[(id)kSecAttrAccessible] = (id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly;'],
      { cwe: 'CWE-311' }),
    r('objc-file-protection-none', 'File written without data protection', 'CWE-311', 'medium', 'high',
      /\bNSFileProtectionNone\b|\bNSDataWritingFileProtectionNone\b/,
      'The file stays readable while the device is locked.',
      'Use NSFileProtectionComplete (NSDataWritingFileProtectionComplete) for sensitive data.',
      ['[data writeToFile:path options:NSDataWritingFileProtectionNone error:&error];'],
      ['[data writeToFile:path options:NSDataWritingFileProtectionComplete error:&error];'],
      { cwe: 'CWE-311' }),
    r('objc-userdefaults-secret', 'Secret stored in NSUserDefaults', 'CWE-312', 'medium', 'medium',
      /\bsetObject:\s*\w*(?:[pP]assword|[tT]oken|[sS]ecret|[pP]in)\s+forKey:|\bsetObject:[^\n]*forKey:\s*@"[^"\n]*(?:password|token|secret|pin)[^"\n]*"/i,
      'NSUserDefaults is an unencrypted plist readable from backups and jailbroken devices.',
      'Store secrets in the Keychain.',
      ['[[NSUserDefaults standardUserDefaults] setObject:password forKey:@"password"];'],
      ['[[NSUserDefaults standardUserDefaults] setObject:theme forKey:@"theme"];'],
      { cwe: 'CWE-312' }),
    r('objc-unarchiver-insecure', 'NSKeyedUnarchiver without secure coding', 'CWE-502', 'medium', 'high',
      /\bNSKeyedUnarchiver\s+unarchiveObjectWith(?:Data|File)\s*:|\bsetRequiresSecureCoding\s*:\s*NO\b/,
      'Archives can instantiate unexpected classes, enabling object substitution attacks.',
      'Use unarchivedObjectOfClass:fromData:error: with explicit classes.',
      ['id obj = [NSKeyedUnarchiver unarchiveObjectWithData:data];'],
      ['id obj = [NSKeyedUnarchiver unarchivedObjectOfClass:[Settings class] fromData:data error:&error];'],
      { category: 'Insecure Deserialization', owasp: INTEG, cwe: 'CWE-502' })
  ]),
  r('objc-sql-format', 'SQL built with stringWithFormat', 'CWE-89', 'high', 'medium',
    /\b(?:stringWithFormat|initWithFormat):\s*@"\s*(?:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)[^"\n]*%@/i,
    'Formatted values become part of the SQL text and can change the statement.',
    'Use sqlite3_prepare_v2 with ? placeholders and sqlite3_bind_*, or FMDB executeQuery: with arguments.',
    ['NSString *sql = [NSString stringWithFormat:@"SELECT * FROM users WHERE name = \'%@\'", name];'],
    ['FMResultSet *rs = [db executeQuery:@"SELECT * FROM users WHERE name = ?", name];'],
    { ...OC, category: 'SQL Injection', owasp: INJ }),
  r('objc-webview-js-built', 'JavaScript built with a format string and run in a WebView', 'CWE-79', 'high', 'medium',
    /\b(?:stringByEvaluatingJavaScriptFromString|evaluateJavaScript):\s*\[\s*NSString\s+stringWithFormat:/,
    'Formatted values can break out of the JavaScript string and run their own code in the page.',
    'Pass data as JSON (NSJSONSerialization) or use WKScriptMessageHandler.',
    ['[webView evaluateJavaScript:[NSString stringWithFormat:@"show(\'%@\')", name] completionHandler:nil];'],
    ['[webView evaluateJavaScript:@"refresh()" completionHandler:nil];'],
    { ...OC, category: 'XSS', owasp: INJ }),
  r('objc-uiwebview-deprecated', 'UIWebView used', 'CWE-477', 'medium', 'high',
    /\bUIWebView\b/,
    'UIWebView is deprecated, rejected by the App Store, and lacks WKWebView\'s isolation and controls.',
    'Migrate to WKWebView and configure it with the least privileges needed.',
    ['UIWebView *web = [[UIWebView alloc] initWithFrame:frame];'],
    ['WKWebView *web = [[WKWebView alloc] initWithFrame:frame configuration:config];'],
    { ...OC, category: 'Mobile Security', owasp: OUTDATED }),
  r('objc-nstask-shell', 'NSTask runs a shell with a dynamic command', 'CWE-78', 'high', 'medium',
    /[lL]aunchPath:\s*@"\/bin\/(?:ba|z)?sh"[^\n]*@"-c"\s*,\s*(?!@")[A-Za-z_]|\.launchPath\s*=\s*@"\/bin\/(?:ba|z)?sh"/,
    'The command string is interpreted by the shell, so values inside it can add commands.',
    'Launch the program directly with an arguments array of validated values.',
    ['[NSTask launchedTaskWithLaunchPath:@"/bin/sh" arguments:@[@"-c", command]];'],
    ['[NSTask launchedTaskWithLaunchPath:@"/usr/bin/tar" arguments:@[@"-xzf", archivePath]];'],
    { ...OC, category: 'Command Injection', owasp: INJ }),
  r('objc-cleartext-url', 'Network request to an http:// URL', 'CWE-319', 'low', 'medium',
    /\bURLWithString:\s*@"http:\/\/(?!localhost\b|127\.0\.0\.1\b)/,
    'Data sent over plain HTTP can be read and modified on the network (and needs an ATS exception).',
    'Use https:// endpoints for all remote services.',
    ['NSURL *url = [NSURL URLWithString:@"http://api.example.com/v1/items"];'],
    ['NSURL *url = [NSURL URLWithString:@"https://api.example.com/v1/items"];'],
    { ...OC, category: 'Insecure Transport', owasp: CRYPTO }),
  r('objc-pasteboard-secret', 'Secret copied to the general pasteboard', 'CWE-200', 'medium', 'medium',
    /\bgeneralPasteboard\]?\s*\.?\s*(?:string\s*=|setString:)\s*\w*(?:[pP]assword|[tT]oken|[sS]ecret|[pP]in)/,
    'Every app can read the general pasteboard, and Universal Clipboard syncs it to other devices.',
    'Avoid copying secrets, or set an expiration and localOnly options.',
    ['[UIPasteboard generalPasteboard].string = password;'],
    ['[UIPasteboard generalPasteboard].string = shareURL;'],
    { ...OC, category: 'Mobile Security', owasp: MISCONF }),
  r('objc-log-sensitive', 'Secret written with NSLog', 'CWE-532', 'medium', 'medium',
    /\bNSLog\s*\(\s*@"[^"\n]*"\s*,[^\n]*\b\w*(?:[pP]assword|[tT]oken|[sS]ecret|APIKey|ApiKey)\b/,
    'Device logs are collected in sysdiagnoses and crash reports and readable from a connected Mac.',
    'Do not log credentials; use os_log with %{private}@ for user data.',
    ['NSLog(@"login %@ / %@", username, password);'],
    ['NSLog(@"login %@", username);'],
    { ...OC, category: 'Sensitive Data Exposure', owasp: LOGGING }),
  r('objc-insecure-random-secret', 'Secret generated with rand()/random()', 'CWE-338', 'medium', 'medium',
    /\b\w*(?:[tT]oken|[sS]ecret|[pP]assword|[nN]once|[sS]alt|[oO]tp|[pP]in)\w*\s*=\s*[^\n;]*\b(?:rand|random)\s*\(\s*\)/,
    'rand() and random() are predictable; tokens made with them can be guessed.',
    'Use SecRandomCopyBytes or arc4random_buf.',
    ['NSUInteger pin = random() % 10000;'],
    ['uint32_t pin = arc4random_uniform(10000);'],
    { ...OC, category: 'Insecure Randomness', owasp: CRYPTO })
];
