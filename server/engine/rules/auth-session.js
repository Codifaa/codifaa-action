'use strict';

const { makeRuleSet } = require('./_builder');

const jwtRules = makeRuleSet(
  { category: 'JWT Misconfiguration', owasp: 'A02:2021 – Cryptographic Failures', cwe: 'CWE-347' },
  [
    {
      id: 'jwt-js-alg-none',
      title: "JWT verification allowing algorithm 'none'",
      severity: 'critical',
      languages: ['javascript', 'typescript'],
      pattern: /algorithms\s*:\s*\[[^\]\n]*['"]none['"]/i,
      description: "Allowing the `none` algorithm lets an attacker forge a valid JWT without knowing any secret: the signature is simply absent and accepted.",
      remediation: "Always restrict `algorithms` to an explicit strong algorithm (`['HS256']` or `['RS256']`), never `none`."
    },
    {
      id: 'jwt-js-decode-no-verify',
      title: 'jwt.decode() used instead of jwt.verify()',
      severity: 'critical',
      confidence: 'low',
      languages: ['javascript', 'typescript'],
      pattern: /\bjwt\.decode\s*\((?![^)\n]*complete\s*:\s*true)(?![^\n]*\bjwt\.verify\s*\()/,
      description: '`jwt.decode()` reads the token contents WITHOUT verifying its signature. If the decoded claims are trusted (user id, role...), an attacker can forge any token content without knowing the secret. Check how the result is used.',
      remediation: 'Use `jwt.verify(token, secret, { algorithms: [...] })`, which validates the signature before trusting the content; keep `jwt.decode` for non-security uses such as reading the `kid` header.'
    },
    {
      id: 'jwt-python-decode-no-verify',
      title: 'jwt.decode() with signature verification disabled',
      severity: 'critical',
      languages: ['python'],
      pattern: /jwt\.decode\s*\([^)\n]*(?:\bverify\s*=\s*False|["']verify_signature["']\s*:\s*False)/,
      description: 'Disabling signature verification (`verify=False` in PyJWT 1.x, `options={"verify_signature": False}` in PyJWT 2.x and python-jose) lets an attacker forge an arbitrary JWT, completely bypassing authentication.',
      remediation: 'Never disable signature verification; pass the key and an explicit `algorithms=[...]` list to `jwt.decode`.'
    },
    {
      id: 'jwt-java-parser-unsecured',
      title: 'JWT parsed with no verification key (parseClaimsJwt)',
      severity: 'high',
      languages: ['java'],
      pattern: /\.(?:parseClaimsJwt|parsePlaintextJwt|parseUnsecuredClaims|parseUnsecuredContent)\s*\(/,
      description: '`parseClaimsJwt` (no trailing "s") and the jjwt 0.12 `parseUnsecured*` methods accept UNSIGNED tokens. Using them on a token that is supposed to be signed means the signature is never verified.',
      remediation: 'Use `parseClaimsJws(token)` (jjwt 0.12: `parseSignedClaims`) with a configured signing key to validate the signature.'
    },
    {
      id: 'jwt-hardcoded-secret',
      title: 'Hardcoded JWT signing secret',
      category: 'Hardcoded Secrets',
      cwe: 'CWE-321',
      severity: 'critical',
      languages: ['javascript', 'typescript', 'python', 'java', 'php', 'csharp', 'go', 'ruby'],
      pattern: /\bjwt\.(?:sign|verify)\s*\(\s*(?:\{[^{}\n]*\}|[\w.]+)\s*,\s*['"`](?!\$\{)[^'"`\n]{3,}['"`]|\bjwt\.(?:encode|decode)\s*\(\s*(?:\{[^{}\n]*\}|[\w.]+)\s*,\s*['"][^'"\n]{3,}['"]|\bJWT\.(?:encode|decode)\s*\(\s*[\w.@]+\s*,\s*['"][^'"\n]{3,}['"]|\bJWT::(?:encode|decode)\s*\(\s*\$\w+\s*,\s*(?:new\s+Key\s*\(\s*)?['"][^'"\n]{3,}['"]|\.signWith\s*\(\s*SignatureAlgorithm\.\w+\s*,\s*"[^"\n]{3,}"|\bKeys\.hmacShaKeyFor\s*\(\s*"[^"\n]{3,}"|\bAlgorithm\.HMAC(?:256|384|512)\s*\(\s*"[^"\n]{3,}"|\.setSigningKey\s*\(\s*"[^"\n]{3,}"|\bnew\s+SymmetricSecurityKey\s*\(\s*Encoding\.\w+\.GetBytes\s*\(\s*"[^"\n]{3,}"|\.SignedString\s*\(\s*\[\]byte\s*\(\s*"[^"\n]{3,}"/,
      description: 'The JWT signing key is written in plaintext in the source code: anyone with repository access can extract it and forge valid tokens for any user.',
      remediation: 'Load the JWT secret from an environment variable or a secrets manager, never hardcoded in the code, and rotate any key that was committed.'
    }
  ]
);

// Cookie names that suggest a session or authentication cookie.
const SENSITIVE_COOKIE_NAME =
  '(?:[\'"`][^\'"`\\n]{0,40}(?:[Ss]ess|(?<![a-zA-Z])[Ss][Ii][Dd](?![a-zA-Z])|[Tt]oken|TOKEN|[Aa]uth|AUTH|[Jj][Ww][Tt]|[Ll]ogin|[Rr]emember|[Rr]efresh)[^\'"`\\n]{0,40}[\'"`]' +
  '|\\w*(?:[Ss]ession|SESSION|[Tt]oken|TOKEN|[Aa]uth|AUTH|SID|[Jj]wt|JWT)\\w*)';

const cookieSessionRules = makeRuleSet(
  { category: 'Insecure Cookie / Session', owasp: 'A05:2021 – Security Misconfiguration' },
  [
    {
      id: 'cookie-js-no-httponly',
      title: 'Session cookie set without HttpOnly',
      cwe: 'CWE-1004',
      severity: 'medium',
      languages: ['javascript', 'typescript'],
      spansLines: true,
      windowSize: 8,
      pattern: new RegExp(
        '\\bres\\.cookie\\s*\\(\\s*' + SENSITIVE_COOKIE_NAME + '\\s*,\\s*(?:[^,;{}()\\n]|\\([^()\\n]*\\)){1,200}\\s*' +
        '(?:\\)|,\\s*\\{(?![^{}]{0,400}\\bhttpOnly\\s*:\\s*true\\b)[^{}]{0,400}\\}\\s*\\))'
      ),
      description: 'A session or authentication cookie is set with `res.cookie` without `httpOnly: true` in its options: it remains readable from client-side JavaScript, so an XSS can directly read the cookie and steal the session.',
      remediation: "Always set `{ httpOnly: true, secure: true, sameSite: 'strict' }` on session cookies."
    },
    {
      id: 'cookie-express-session-no-secure',
      title: 'express-session configured without cookie.secure',
      cwe: 'CWE-614',
      severity: 'medium',
      languages: ['javascript', 'typescript'],
      spansLines: true,
      windowSize: 12,
      pattern: /\bsession\s*\(\s*\{(?![^;]{0,600}?\bsecure\s*:(?!\s*false\b))(?=[^;]{0,600}?\bsecret\s*:)(?:[^{}]|\{[^{}]*\}){0,600}\}\s*\)/,
      description: 'The `express-session` options set no `cookie.secure` (or set it to `false`): the session cookie can be sent over a plaintext HTTP connection, exposing the session to network interception.',
      remediation: 'Configure `cookie: { secure: true, httpOnly: true, sameSite: "strict" }` in `express-session`\'s options (with `app.set("trust proxy", 1)` behind a TLS-terminating proxy).'
    },
    {
      id: 'cookie-php-session-insecure',
      title: 'session.cookie_secure disabled (PHP)',
      cwe: 'CWE-614',
      severity: 'medium',
      languages: ['php'],
      pattern: /ini_set\s*\(\s*['"]session\.cookie_secure['"]\s*,\s*['"]?(?:0|false|off)['"]?\s*\)|\bsession_set_cookie_params\s*\(\s*\[[^\]\n]*['"]secure['"]\s*=>\s*false/i,
      description: 'Disabling `session.cookie_secure` (via `ini_set` or `session_set_cookie_params`) lets the PHP session cookie be transmitted over an unencrypted HTTP connection.',
      remediation: 'Set `session.cookie_secure` to `1` (or `\'secure\' => true` in `session_set_cookie_params`) and enable `session.cookie_httponly`.'
    },
    {
      id: 'cookie-django-insecure',
      title: 'SESSION_COOKIE_SECURE disabled (Django)',
      cwe: 'CWE-614',
      severity: 'medium',
      languages: ['python'],
      pattern: /\bSESSION_COOKIE_SECURE\s*=\s*False\b/,
      description: 'With `SESSION_COOKIE_SECURE = False`, the Django session cookie can be sent over plaintext HTTP, exposing it to network interception.',
      remediation: 'Set `SESSION_COOKIE_SECURE = True` (and `CSRF_COOKIE_SECURE = True`) in production settings.'
    },
    {
      id: 'cookie-rails-insecure',
      title: 'Rails session cookie without secure: true',
      cwe: 'CWE-614',
      severity: 'medium',
      confidence: 'low',
      languages: ['ruby'],
      spansLines: true,
      windowSize: 6,
      pattern: /\b(?:Rails\.application\.)?config\.session_store\b(?!(?:[^\n]*,[ \t]*\n){0,5}[^\n]*(?:\bsecure:|:secure\s*=>)(?!\s*(?:false|nil)\b))(?=(?:[^\n]*,[ \t]*\n){0,5}[^\n]*[^,\s][ \t]*(?:\n|$))/,
      description: 'The Rails session store is configured without `secure: true` (or with `secure: false`): unless `config.force_ssl` is enabled, the session cookie can be transmitted over an unencrypted HTTP connection.',
      remediation: 'Add `secure: true` (or `secure: Rails.env.production?`) and `httponly: true` to the `session_store` configuration, or enable `config.force_ssl`.'
    },
    {
      id: 'session-fixation-no-regenerate',
      title: 'Successful login with no session ID regeneration',
      cwe: 'CWE-384',
      severity: 'medium',
      languages: ['php'],
      spansLines: true,
      windowSize: 20,
      pattern: /(?:\bsession_start\s*\(\s*\)|\bpassword_verify\s*\()(?:(?!session_regenerate_id)[\s\S]){0,800}?\$_SESSION\s*\[\s*['"](?:user|user_id|uid|userid|username|logged_in|loggedin|is_logged_in|auth|authenticated|login|account_id)['"]\s*\]\s*=(?!=)(?![^\n]*session_regenerate_id|[^\n]*\n[^\n]*session_regenerate_id)(?=[^\n]*\n)/i,
      description: 'The user identity is written into the session after `session_start()`/`password_verify()` without calling `session_regenerate_id()`: an attacker who planted the pre-login session ID (session fixation) takes over the session once the victim logs in.',
      remediation: 'Call `session_regenerate_id(true)` immediately after a successful login, before writing user session data.'
    }
  ]
);

const tlsCryptoRules = makeRuleSet(
  { category: 'Insecure TLS / Crypto Configuration', owasp: 'A02:2021 – Cryptographic Failures', cwe: 'CWE-295' },
  [
    {
      id: 'tls-node-reject-unauthorized-false',
      title: 'TLS verification disabled (rejectUnauthorized: false)',
      severity: 'critical',
      languages: ['javascript', 'typescript'],
      pattern: /\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0\b|\bstrictSSL\s*:\s*false\b/,
      description: 'Disabling `rejectUnauthorized` (or setting `NODE_TLS_REJECT_UNAUTHORIZED=0`, or `strictSSL: false`) accepts any TLS certificate, including self-signed or fraudulent ones, making the application vulnerable to a man-in-the-middle (MITM) attack.',
      remediation: 'Never disable certificate verification in production; configure a custom certificate authority (`ca: [...]`) if needed.'
    },
    {
      id: 'tls-python-verify-false',
      title: 'TLS certificate verification disabled (Python)',
      severity: 'critical',
      languages: ['python'],
      pattern: /\.(?:get|post|put|patch|delete|head|options|request|stream|send|Client|AsyncClient)\s*\([^\n]*\bverify\s*=\s*False\b|\.verify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bverify_mode\s*=\s*ssl\.CERT_NONE\b|\bcert_reqs\s*=\s*(?:ssl\.)?CERT_NONE\b|\bcert_reqs\s*=\s*['"]CERT_NONE['"]/,
      description: '`verify=False` (requests, httpx), `ssl._create_unverified_context` or `CERT_NONE` disables TLS certificate validation for the remote server, exposing the connection to interception (MITM).',
      remediation: 'Leave verification on (the default), or supply a custom trusted certificate bundle (`verify="/path/ca.pem"`) if needed.'
    },
    {
      id: 'tls-java-trust-all',
      title: 'TrustManager that accepts every certificate',
      severity: 'critical',
      languages: ['java'],
      spansLines: true,
      windowSize: 4,
      pattern: /checkServerTrusted\s*\([^)]*\)\s*(?:throws\s+[\w.,\s]+)?\{\s*(?:return\s*;\s*)?\}/,
      description: 'A `TrustManager` whose `checkServerTrusted` does nothing (empty body) accepts any server certificate, completely disabling TLS protection against MITM attacks.',
      remediation: 'Implement real certificate validation, or use the JVM\'s default `TrustManager`.'
    },
    {
      id: 'tls-csharp-callback-true',
      title: 'Server certificate validation callback always returning true',
      severity: 'critical',
      languages: ['csharp'],
      pattern: /(?:ServerCertificate(?:Custom)?ValidationCallback|RemoteCertificateValidationCallback)\s*\+?=\s*(?:\(?[^)=;\n]{0,200}\)?\s*=>\s*(?:true\b|\{\s*return\s+true\s*;)|delegate\s*(?:\([^)\n]{0,200}\))?\s*\{\s*return\s+true\s*;)|\bDangerousAcceptAnyServerCertificateValidator\b/,
      description: 'A certificate validation callback that always returns `true` (or `DangerousAcceptAnyServerCertificateValidator`) accepts any certificate, including invalid or fraudulent ones, disabling TLS protection.',
      remediation: 'Implement real chain-of-trust validation (return `errors == SslPolicyErrors.None`), or remove this callback to use .NET\'s default validation.'
    },
    {
      id: 'tls-go-insecure-skip-verify',
      title: 'InsecureSkipVerify enabled (Go)',
      severity: 'critical',
      languages: ['go'],
      pattern: /\bInsecureSkipVerify\s*:\s*true\b|\.InsecureSkipVerify\s*=\s*true\b/,
      description: '`InsecureSkipVerify: true` disables verification of the remote server\'s TLS certificate, making the connection vulnerable to a MITM attack.',
      remediation: 'Remove this option; configure a custom trusted certificate pool (`RootCAs`) if an internal certificate is used.'
    },
    {
      id: 'tls-ruby-verify-none',
      title: 'OpenSSL::SSL::VERIFY_NONE used',
      severity: 'critical',
      languages: ['ruby'],
      pattern: /(?:(?<![=!<>])=(?![=~>])|=>|\w:)\s*(?:::)?OpenSSL::SSL::VERIFY_NONE\b|\bverify_ssl:\s*false\b|:verify_ssl\s*=>\s*false\b|\bssl:\s*\{[^}\n]*\bverify:\s*false\b/,
      description: 'Setting `verify_mode` to `VERIFY_NONE` (or `verify_ssl: false`, Faraday `ssl: { verify: false }`) disables all client-side TLS certificate verification, exposing the connection to interception (MITM).',
      remediation: 'Use `OpenSSL::SSL::VERIFY_PEER` and configure any needed trusted certificate authorities (`ca_file`).'
    },
    {
      id: 'tls-swift-ats-arbitrary-loads',
      title: 'Insecure certificate handling in URLSession (Swift)',
      severity: 'critical',
      languages: ['swift'],
      spansLines: true,
      windowSize: 12,
      pattern: /didReceive\s+challenge(?:(?!SecTrustEvaluate|SecCertificate|SecTrustCopy|[Pp]in(?:ned|ning)|evaluate)[\s\S]){0,600}?\.useCredential\s*,\s*URLCredential\s*\(\s*trust:/,
      description: 'A URLSession authentication challenge handler that trusts the presented server certificate without evaluating it (no `SecTrustEvaluateWithError`, no pinning) disables certificate validation, exposing the connection to a MITM attack.',
      remediation: 'Validate the certificate chain with `SecTrustEvaluateWithError` (or pin the expected certificate) before calling `useCredential`, or return `.performDefaultHandling`.'
    },
    {
      id: 'crypto-hardcoded-iv',
      title: 'Hardcoded initialization vector (IV)',
      category: 'Weak Cryptography',
      cwe: 'CWE-1204',
      severity: 'high',
      languages: ['javascript', 'typescript', 'python', 'java', 'csharp', 'go', 'php', 'ruby'],
      pattern: /\b(?:iv|IV|Iv)\s*:?=\s*(?:b|(?:Buffer\.from|Encoding\.\w+\.GetBytes|bytes\.fromhex|\[\]byte|hex\.DecodeString|base64\.b64decode|Convert\.FromBase64String)\s*\(\s*)?["'][^"'\s]{8,}["']|\bnew\s+IvParameterSpec\s*\(\s*(?:"[^"\n]*"\s*\.getBytes|new\s+byte\s*\[)|\bcreateCipheriv\s*\([^,\n]+,[^,\n]+,\s*(?:["'][^"'\n]{8,}["']|Buffer\.alloc\s*\(|Buffer\.from\s*\(\s*["'])|\bopenssl_encrypt\s*\((?:[^,\n]+,){4}\s*["'][^"'\n]{8,}["']/,
      description: 'The initialization vector is a constant (literal or all-zero) instead of being generated for every encryption: identical plaintexts produce identical ciphertexts in CBC, and IV reuse with GCM/CTR breaks confidentiality and integrity outright.',
      remediation: 'Generate a random, unique IV for every encryption operation via a CSPRNG (`crypto.randomBytes`, `os.urandom`, `SecureRandom`), and transmit it alongside the ciphertext (it does not need to be secret).'
    },
    {
      id: 'crypto-static-salt',
      title: 'Hardcoded hashing salt',
      category: 'Weak Cryptography',
      cwe: 'CWE-760',
      severity: 'medium',
      languages: ['javascript', 'typescript', 'python', 'java', 'csharp', 'php', 'ruby'],
      pattern: /salt\s*:?=\s*(?:b|\[\]byte\s*\(\s*|Buffer\.from\s*\(\s*|Encoding\.\w+\.GetBytes\s*\(\s*)?["'][^"'\n]{4,}["']/i,
      description: 'A fixed salt shared across all users defeats much of the point of salting: it allows precomputing hash tables (rainbow tables) specific to this application and reveals users who share a password.',
      remediation: 'Generate a random, unique salt per user/record via a CSPRNG, and store it alongside the hash (it does not need to be secret), or use bcrypt/argon2 which manage salts themselves.'
    }
  ]
);

const authLogicRules = makeRuleSet(
  { category: 'Broken Authentication', owasp: 'A07:2021 – Identification and Authentication Failures' },
  [
    {
      id: 'auth-plaintext-password-compare',
      title: 'Plaintext password comparison (==)',
      cwe: 'CWE-256',
      severity: 'critical',
      languages: ['javascript', 'typescript', 'python', 'php'],
      pattern: /\bpassword(?:['"]\])?\s*[!=]==?\s*(?:\$\w+\[['"]\w*password|\$_(?:POST|GET|REQUEST)|req\.|request\.|user\.|\$user\b|input)(?![\w.[\]'"]{0,40}(?:confirm|repeat|again|retype|verif))/i,
      description: 'Comparing a submitted password with a stored one using `==`/`===` implies it is stored unhashed and that the comparison is not constant-time, compounding two serious flaws.',
      remediation: "Store only a bcrypt/argon2 hash of the password, and compare using the library's dedicated verification function (e.g. `bcrypt.compare`, `password_verify`, `check_password_hash`)."
    },
    {
      id: 'auth-missing-rate-limit-login',
      title: 'Login route with no visible attempt limiting',
      cwe: 'CWE-307',
      severity: 'low',
      confidence: 'low',
      languages: ['javascript', 'typescript'],
      pattern: /\b(?:app|router|api|server)\.post\s*\(\s*['"`][^'"`\n]*\/(?:login|signin|sign-in|auth|authenticate|token)['"`]\s*,(?![^\n]*(?:[Ll]imit|[Bb]rute|[Ss]lowDown|[Tt]hrottl|captcha))/,
      // A limiter registered anywhere in the file (app.use(rateLimit(...))) counts.
      skipIfFileMatches: /\b(?:rateLimit|RateLimit|rate-limit|rateLimiter|RateLimiter|slowDown|express-brute|ExpressBrute|throttle|Throttle)\b/,
      description: 'A login route registered with no rate-limiting or brute-force middleware on it is vulnerable to credential stuffing and brute force (unless a global limiter is applied elsewhere).',
      remediation: 'Add a rate-limiting middleware (e.g. `express-rate-limit`, `rate-limiter-flexible`) on authentication routes.'
    },
    {
      id: 'auth-basic-auth-http',
      title: 'HTTP Basic authentication without enforced HTTPS',
      cwe: 'CWE-522',
      severity: 'medium',
      confidence: 'low',
      languages: ['javascript', 'typescript', 'python', 'java', 'php'],
      pattern: /^(?![^\n]*https:\/\/)[^\n]*?\bAuthorization['"]?\s*[:=,]\s*['"`]?Basic\s/,
      description: 'HTTP Basic authentication encodes credentials in base64 (not encrypted). Unless the request is guaranteed to go over HTTPS, credentials travel in the clear over the network and can easily be intercepted.',
      remediation: 'Enforce HTTPS on any request using Basic authentication, or migrate to a token-based authentication scheme (OAuth2/JWT).'
    },
    {
      id: 'auth-cors-credentials-wildcard',
      title: 'CORS credentials:true combined with a wildcard or reflected origin',
      category: 'CORS Misconfiguration',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-942',
      severity: 'high',
      languages: ['javascript', 'typescript'],
      spansLines: true,
      windowSize: 10,
      pattern: /credentials\s*:\s*true[^;]{0,300}?\borigin\s*:\s*(?:['"]\*['"]|true\b)|\borigin\s*:\s*(?:['"]\*['"]|true\b)[^;]{0,300}?\bcredentials\s*:\s*true|[Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Oo][Rr][Ii][Gg][Ii][Nn]['"]\s*,\s*req\.headers\.origin[\s\S]{0,300}?[Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]['"]\s*,\s*['"]?true|[Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Cc][Rr][Ee][Dd][Ee][Nn][Tt][Ii][Aa][Ll][Ss]['"]\s*,\s*['"]?true[\s\S]{0,300}?[Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Oo][Rr][Ii][Gg][Ii][Nn]['"]\s*,\s*req\.headers\.origin/,
      description: 'Combining `credentials: true` with an origin that reflects any caller (`origin: true`, echoing `req.headers.origin`) lets any third-party website make authenticated requests to the API and read the responses on the victim\'s behalf; with `origin: \'*\'` browsers refuse the credentials, which usually leads to exactly that reflection.',
      remediation: 'Replace the wildcard or reflected origin with an explicit list of trusted domains whenever `credentials: true` is required.'
    }
  ]
);

module.exports = [...jwtRules, ...cookieSessionRules, ...tlsCryptoRules, ...authLogicRules];
