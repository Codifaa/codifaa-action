'use strict';

const { makeRuleSet } = require('./_builder');

module.exports = makeRuleSet(
  { languages: ['rust'] },
  [
    {
      id: 'rust-unsafe-block',
      title: 'unsafe block present',
      category: 'Memory Safety',
      owasp: 'A06:2021 – Vulnerable and Outdated Components',
      cwe: 'CWE-119',
      severity: 'low',
      confidence: 'low',
      pattern: /\bunsafe\s*\{/,
      description: "An `unsafe` block opts out of Rust's compile-time memory-safety guarantees for the code inside it. This is not automatically a bug (it's often required for FFI or low-level work), but every `unsafe` block is a place where the usual safety net doesn't apply and deserves a manual security review.",
      remediation: 'Keep `unsafe` blocks as small as possible, document the invariant that makes them sound in a `// SAFETY:` comment, and review them individually rather than trusting the compiler to catch mistakes inside them.'
    },
    {
      id: 'rust-mem-transmute',
      title: 'mem::transmute used to reinterpret a type',
      category: 'Memory Safety',
      owasp: 'A06:2021 – Vulnerable and Outdated Components',
      cwe: 'CWE-704',
      severity: 'high',
      pattern: /\btransmute(?:_copy)?\s*(?:::\s*<[^>\n]+>)?\s*\(/,
      description: "`transmute` reinterprets raw bits as a different type with no validation. Used on the wrong types (or wrong sizes, or to extend a lifetime), it produces undefined behavior (including memory corruption) that Rust's type system can no longer protect against.",
      remediation: 'Prefer safe conversion APIs (`From`/`TryFrom`, `f32::from_bits`, `as` for numeric casts, `bytemuck`) and reserve `transmute` for cases with no safe alternative, with a comment justifying why it is sound.'
    },
    {
      id: 'rust-unwrap-on-request-data',
      title: '.unwrap()/.expect() called directly on request-derived data',
      category: 'Improper Error Handling',
      owasp: 'A04:2021 – Insecure Design',
      cwe: 'CWE-248',
      severity: 'medium',
      spansLines: true,
      windowSize: 8,
      pattern: /\b(\w+)\s*:\s*web::(?:Query|Json|Path|Form)\s*<[^>\n]{1,80}>[\s\S]{0,300}?\b\1\b[^;\n]{0,100}?\.(?:unwrap|expect)\s*\(|\b(?:Query|Json|Path|Form)\s*\(\s*(\w+)\s*\)\s*:\s*(?:\w+::)*(?:Query|Json|Path|Form)\s*<[^>\n]{1,80}>[\s\S]{0,300}?\b\2\b[^;\n]{0,100}?\.(?:unwrap|expect)\s*\(|\b(\w+)\s*:\s*web::Bytes\b[\s\S]{0,300}?\b\3\b[^;\n]{0,100}?\.(?:unwrap|expect)\s*\(/,
      description: 'A handler calls `.unwrap()`/`.expect()` on a value derived from its request extractor (actix-web `web::Query/Json/Path/Form/Bytes`, axum `Query/Json/Path/Form`): malformed input panics the task, letting any client abort requests or, with `panic = "abort"`, crash the server (denial of service).',
      remediation: 'Handle the `Result`/`Option` explicitly (`match`, `?`, `map_err` to a 400 response) instead of unwrapping request-derived values.'
    },
    {
      id: 'rust-tls-danger-accept-invalid-certs',
      title: 'TLS certificate validation disabled (danger_accept_invalid_certs)',
      category: 'Insecure TLS / Crypto Configuration',
      owasp: 'A02:2021 – Cryptographic Failures',
      cwe: 'CWE-295',
      severity: 'critical',
      pattern: /\.danger_accept_invalid_(?:certs|hostnames)\s*\(\s*true\s*\)/,
      description: 'These reqwest options disable TLS certificate (or hostname) validation for outgoing HTTP requests, making the connection vulnerable to a man-in-the-middle attack.',
      remediation: 'Remove this option in production; configure a custom root certificate via `.add_root_certificate(...)` if an internal CA is required.'
    },
    {
      id: 'rust-println-sensitive',
      title: 'Sensitive-looking value written to standard output/logs',
      category: 'Sensitive Data Exposure',
      owasp: 'A09:2021 – Security Logging and Monitoring Failures',
      cwe: 'CWE-532',
      severity: 'medium',
      pattern: /\b(?:println|eprintln|print|eprint|(?:log::|tracing::)?(?:info|debug|warn|error|trace))!\s*\(\s*"(?:[^"\\\n]|\\.)*"\s*,[^;\n]{0,200}?\b(?:\w+_)?(?:password|passwd|secret|token|api_key|apikey|access_key|private_key)\b|\b(?:println|eprintln|print|eprint|(?:log::|tracing::)?(?:info|debug|warn|error|trace))!\s*\(\s*"[^"\n]*\{(?:\w+_)?(?:password|passwd|secret|token|api_key|apikey|access_key|private_key)(?::[^}\n]*)?\}/i,
      description: 'A variable whose name suggests a credential or token is passed as an argument to a print/log macro, writing that sensitive value into logs, which are often less tightly controlled than the application itself (log aggregators, disk retention, third-party log shippers).',
      remediation: 'Redact or omit credentials and tokens from log output; log an identifier (or a masked prefix) instead of the secret value itself.'
    },
    {
      id: 'rust-actix-cors-permissive',
      title: 'Actix-web CORS configured to allow any origin',
      category: 'CORS Misconfiguration',
      owasp: 'A05:2021 – Security Misconfiguration',
      cwe: 'CWE-942',
      severity: 'medium',
      spansLines: true,
      windowSize: 6,
      pattern: /\bCors::permissive\s*\(\s*\)|\bCors::(?:default|new)\s*\(\s*\)[\s\S]{0,200}?\.allow_any_origin\s*\(\s*\)/,
      description: 'Allowing every origin on a CORS-enabled API (`allow_any_origin()` or `Cors::permissive()`) lets any third-party website make requests to it from a victim\'s browser, which is especially dangerous if the API also accepts credentials.',
      remediation: 'Restrict allowed origins to an explicit list of trusted domains with `.allowed_origin(...)`.'
    },
    {
      id: 'rust-command-dynamic-binary-path',
      title: 'Command::new() invoked with a non-literal executable path',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'high',
      confidence: 'medium',
      pattern: /\bCommand::new\s*\(\s*&?(?![A-Z][A-Z0-9_]*\s*\))[a-z_]\w*(?:\.\w+(?:\(\))?|\[[^\]\n]{1,40}\]){0,4}\s*\)/,
      description: 'Building the executable path itself from a variable (rather than a fixed literal) lets an attacker who influences that variable control which program actually runs, not just its arguments.',
      remediation: 'Use a fixed, literal path or binary name for `Command::new` (or map user choices to fixed paths via an allowlist), and validate any user-influenced argument passed via `.arg()` separately.'
    }
  ]
);
