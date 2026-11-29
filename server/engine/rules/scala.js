'use strict';

const { makeRuleSet } = require('./_builder');

module.exports = makeRuleSet(
  { languages: ['scala'] },
  [
    {
      id: 'scala-jdbc-statement-concat',
      title: 'JDBC/Anorm query built via string concatenation or interpolation',
      category: 'SQL Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-89',
      severity: 'critical',
      pattern: /\.(?:executeQuery|executeUpdate|execute|prepareStatement|addBatch)\s*\(\s*(?:"[^"\n]*"\s*\+|s"[^"\n]*\$(?:\{|\w))|\bSQL\s*\(\s*(?:s"[^"\n]*\$(?:\{|\w)|"[^"\n]*"\s*\+)/,
      description: 'Building a JDBC (or Anorm `SQL(...)`) query via string concatenation or the `s"..."` interpolator bypasses parameterization and allows SQL injection, exactly as in Java.',
      remediation: 'Use a `PreparedStatement` with bound parameters (`?`), or Anorm/Slick/Doobie safe interpolators (`SQL"..."`, `sql"..."`, `fr"..."`) that bind `$value` as a parameter.'
    },
    {
      id: 'scala-play-hardcoded-secret',
      title: 'Play Framework application secret hardcoded',
      category: 'Hardcoded Secrets',
      owasp: 'A07:2021 – Identification and Authentication Failures',
      cwe: 'CWE-798',
      severity: 'critical',
      languages: ['scala', 'config'],
      pattern: /\bplay\.(?:http\.secret\.key|crypto\.secret)["']?\s*(?:[:=]|->)\s*"(?!\$\{)[^"\n]{10,}"|\bapplication\.secret["']?\s*(?:[:=]|->)\s*"(?!\$\{)[^"\n]{10,}"/,
      description: "Play's `play.http.secret.key` signs session cookies and CSRF tokens. A hardcoded value committed to source control (application.conf or code) lets an attacker forge valid sessions if the repository leaks.",
      remediation: 'Load the secret from an environment variable in production (`play.http.secret.key=${?APPLICATION_SECRET}`), never hardcoded.'
    },
    {
      id: 'scala-play-csrf-check-disabled',
      title: 'Play Framework CSRF check explicitly bypassed',
      category: 'CSRF',
      owasp: 'A01:2021 – Broken Access Control',
      cwe: 'CWE-352',
      severity: 'medium',
      confidence: 'low',
      pattern: /"Csrf-Token"\s*->\s*"nocheck"/,
      description: "Play's `nocheck` header value deliberately bypasses CSRF validation for the request. Justified in some test/internal contexts, but worth a deliberate review each time it appears in application code.",
      remediation: 'Confirm this endpoint genuinely doesn\'t need CSRF protection before bypassing it, and never do so for a route reachable from a browser session.'
    },
    {
      id: 'scala-java-deserialization',
      title: 'ObjectInputStream.readObject on an untrusted stream',
      category: 'Insecure Deserialization',
      owasp: 'A08:2021 – Software and Data Integrity Failures',
      cwe: 'CWE-502',
      severity: 'critical',
      confidence: 'medium',
      pattern: /\bnew\s+ObjectInputStream\s*\((?![^\n]*?\)\s*\{)/,
      description: 'Scala runs on the JVM and shares Java\'s native deserialization risk: an `ObjectInputStream` (without a `resolveClass` allowlist) reading a stream from the network/user is a classic RCE vector (gadget chains) exactly as in Java. Check where the stream comes from.',
      remediation: 'Avoid native Java/Scala deserialization for external data; use JSON with a hardened library (e.g. circe, play-json) and explicit case class decoding, or an `ObjectInputFilter`/`resolveClass` allowlist.'
    },
    {
      id: 'scala-runtime-exec-concat',
      title: 'Runtime.exec / sys.process with a concatenated command',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'critical',
      pattern: /Runtime\.getRuntime(?:\s*\(\s*\))?\.exec\s*\(\s*(?:"[^"\n]*"\s*\+|s"[^"\n]*\$)|(?:"[^"\n]*"\s*\+[^;\n]{0,200}?\)|s"[^"\n]*\$[^"\n]*"\s*\)?)\s*\.(?:!!|!|lazyLines|lineStream|run)(?!\w)|\bProcess\s*\(\s*(?:"[^"\n]*"\s*\+|s"[^"\n]*\$)/,
      description: 'Building a command line via string concatenation or `s"..."` interpolation, whether through `Runtime.exec` (Java interop) or Scala\'s `sys.process` (`.!`, `.!!`, `Process(...)`), lets a value containing spaces or extra options inject arguments, and shell metacharacters if a shell is involved.',
      remediation: 'Use an argument-sequence form (`Seq("cmd", arg1, arg2).!!`, `Process(Seq(...))`) instead of building a single command string, and validate any user-influenced argument.'
    },
    {
      id: 'scala-xml-loadstring-untrusted',
      title: 'scala.xml.XML.loadString on untrusted input',
      category: 'XXE',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-611',
      severity: 'high',
      pattern: /\bXML\.(?:loadString|load)\s*\(\s*(?:request|req)\./,
      description: "Parsing request data with `scala.xml.XML.load`/`loadString` uses a JVM SAX parser that older scala-xml versions leave with external entities enabled, exposing an XXE attack (file disclosure, SSRF) when parsing untrusted XML.",
      remediation: 'Upgrade scala-xml and configure the underlying SAX parser to disallow DOCTYPE declarations (`XML.withSAXParser(...)`), or use Play\'s `request.body.asXml` / a hardened XML library.'
    },
    {
      id: 'scala-akka-http-complete-raw-html',
      title: 'Akka HTTP complete() with concatenated HTML',
      category: 'XSS',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-79',
      severity: 'high',
      pattern: /\bcomplete\s*\(\s*HttpEntity\s*\([^,\n]{0,80}text\/html[^,\n]{0,40},\s*(?:"[^"\n]*"\s*\+|s"[^"\n]*\$)/,
      description: 'Building an HTML response body via string concatenation or interpolation and returning it through Akka HTTP\'s `complete()` sends any embedded request data to the browser unescaped.',
      remediation: 'Escape any user-supplied value before inserting it into HTML (or use a templating engine such as Twirl that escapes by default), or return structured JSON via Akka HTTP\'s marshalling instead of hand-built HTML.'
    },
    {
      id: 'scala-weak-hash-md5-sha1',
      title: 'MessageDigest.getInstance with MD5/SHA-1',
      category: 'Weak Cryptography',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-327',
      severity: 'medium',
      pattern: /MessageDigest\.getInstance\s*\(\s*"(?:MD5|SHA-?1|MD2)"\s*\)|\bDigestUtils\.(?:md5|sha1|sha|md2)(?:Hex)?\s*\(/i,
      description: 'MD5 and SHA-1 are cryptographically broken (practical collisions) and should no longer be used for passwords, signatures, or security tokens.',
      remediation: 'Use bcrypt/argon2/scrypt for passwords, and SHA-256 or higher for integrity checks.'
    },
    {
      id: 'scala-insecure-random',
      title: 'scala.util.Random used for a sensitive purpose',
      category: 'Insecure Randomness',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-338',
      severity: 'medium',
      confidence: 'low',
      pattern: /^(?!\s*import\b)[^\n]*?(?:\bscala\.util\.Random\b|\bnew\s+(?:java\.util\.|scala\.util\.)?Random\s*\(|\bRandom\.(?:alphanumeric|nextString|nextInt|nextLong|nextBytes|nextPrintableChar|between)\b)/,
      description: '`scala.util.Random`/`java.util.Random` are not cryptographically secure: if this value is used for a session token, a password-reset link, a key or an OTP, its output is predictable. Check what the random value is used for.',
      remediation: 'Use `java.security.SecureRandom` for anything security-sensitive.'
    },
    {
      id: 'scala-hardcoded-secret-generic',
      title: 'Hardcoded password / secret',
      category: 'Hardcoded Secrets',
      owasp: 'A07:2021 – Identification and Authentication Failures',
      cwe: 'CWE-798',
      severity: 'high',
      pattern: /\b[a-zA-Z0-9_]{0,40}?(?:password|passwd|secret|api[_-]?key|access[_-]?token)(?![a-zA-Z])\s*(?::\s*String\s*)?=\s*"(?!\$\{)[^"\s]{4,}"|"[\w.-]{0,40}(?:password|passwd|secret|api[_-]?key|access[_-]?token)"\s*->\s*"(?!\$\{)[^"\s]{4,}"/i,
      description: 'A credential written in plaintext in the source code will end up in the Git history and be visible to anyone with repository access.',
      remediation: 'Load secrets from environment variables or a secrets manager (Vault, AWS Secrets Manager, ...), never hardcoded in the code.'
    },
    {
      id: 'scala-tls-trust-all-certs',
      title: 'X509TrustManager that accepts every certificate',
      category: 'Insecure TLS / Crypto Configuration',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-295',
      severity: 'critical',
      spansLines: true,
      windowSize: 3,
      pattern: /checkServerTrusted\s*\([^)]{0,200}\)[^={\n]{0,60}(?:=\s*(?:\{\s*\}|\(\s*\))|\{\s*\})/,
      description: 'A `TrustManager` whose `checkServerTrusted` does nothing (`{}` or `= ()`) accepts any server certificate, completely disabling TLS protection against man-in-the-middle attacks.',
      remediation: 'Implement real certificate validation, or use the JVM\'s default `TrustManager`.'
    }
  ]
);
