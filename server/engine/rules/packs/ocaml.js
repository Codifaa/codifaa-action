'use strict';

// OCaml: Stdlib / Unix / Lwt, Dream and Opium web handlers, Cohttp and Piaf
// clients, Postgresql / Sqlite3 / Caqti, Marshal, Cryptokit, Mirage_crypto,
// ocaml-tls / ocaml-ssl. These rules look at the sink together with
// Printf.sprintf / ^ building or a request accessor on the same line. Values
// that go through variables first are handled by the data-flow pass (taint.js,
// rules in taint-sinks-more.js).
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const ML = { languages: ['ocaml'] };
// Request accessors of Dream, Opium and Cohttp handlers.
const REQ = String.raw`(?:\bDream\.(?:query|param|header|body|cookie|queries|all_queries)\s+\w+|\bRequest\.(?:query|header|cookie)\s+"[^"\n]*"|\bRouter\.param\s+\w+|\bUri\.get_query_param'?\s)`;
const SQL_KW = String.raw`\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|INTO|VALUES)\b`;
const STR = String.raw`(?:[^"\\\n]|\\.)*`;
// Printf.sprintf "...%s..." / Format.asprintf / "..." ^ x / x ^ "..."
const BUILT = String.raw`(?:(?:Printf\.sprintf|Format\.asprintf|sprintf)\s+"${STR}%s|"${STR}"\s*\^\s*[\w(]|[a-z_][\w.']*\s*\^\s*["\w(]|String\.concat\s)`;
const SHELL_SINK = String.raw`\b(?:Sys\.command|Unix\.system|Unix\.open_process(?:_in|_out|_full)?|Lwt_process\.shell)\b`;

module.exports = [
  // ================================================================ Commands
  ...makeRuleSet({ ...ML, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('ml-shell-request', 'Shell command run with a request value', 'CWE-78', 'critical', 'high',
      new RegExp(String.raw`${SHELL_SINK}[^\n]{0,200}?${REQ}`),
      'A request value reaches a command run by /bin/sh, so the client can append ; | $( ) and run arbitrary commands.',
      'Use Unix.create_process / Unix.open_process_args (argument arrays, no shell) with validated values.',
      ['let code = Sys.command ("ping -c 1 " ^ Dream.query request "host" |> Option.get) in', 'Lwt_process.shell (Printf.sprintf "convert %s out.png" (Dream.param request "file"))'],
      ['let code = Unix.create_process "ping" [| "ping"; "-c"; "1"; host |] Unix.stdin Unix.stdout Unix.stderr in']),
    r('ml-shell-command-built', 'Shell command built with sprintf or ^', 'CWE-78', 'high', 'medium',
      new RegExp(String.raw`${SHELL_SINK}\s*\(?\s*${BUILT}`),
      'Sys.command, Unix.system and Unix.open_process run the string through /bin/sh; metacharacters in any concatenated value start extra commands.',
      'Run the program directly with Unix.create_process or Unix.open_process_args and pass each value as its own argument (or quote it with Filename.quote).',
      ['let rc = Sys.command (Printf.sprintf "tar czf %s %s" archive dir) in', 'let ic = Unix.open_process_in ("grep " ^ pattern ^ " /var/log/app.log") in'],
      ['let rc = Sys.command (Printf.sprintf "tar czf %s %s" (Filename.quote archive) (Filename.quote dir)) in', 'let ic = Unix.open_process_args_in "grep" [| "grep"; pattern; "/var/log/app.log" |] in'],
      { skipIfFileMatches: /Filename\.quote_command|Filename\.quote\b/ }),
    r('ml-exec-shell-c', 'Shell started with -c and a dynamic command', 'CWE-78', 'high', 'medium',
      /\bUnix\.(?:execv|execvp|execve|execvpe|create_process|create_process_env)\s+"(?:\/bin\/)?(?:ba|z)?sh"\s+\[\|\s*"[^"\n]*"\s*;\s*"-c"\s*;(?!\s*")/,
      'Passing a variable as the -c argument of a shell is the same as building a shell command: metacharacters in it run extra commands.',
      'Execute the target program directly with its arguments as separate array elements.',
      ['Unix.execv "/bin/sh" [| "sh"; "-c"; cmd |]'],
      ['Unix.execv "/usr/bin/gzip" [| "gzip"; "-9"; path |]', 'Unix.execv "/bin/sh" [| "sh"; "-c"; "rm -rf /tmp/cache" |]'])
  ]),

  // ================================================================ SQL
  ...makeRuleSet({ ...ML, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('ml-sql-query-built', 'Database query built with sprintf or ^', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`(?:#exec|#send_query|\bSqlite3\.(?:exec|exec_no_headers|prepare)\s+\w+|\bMysql\.exec\s+\w+|\bPostgresql\.\w+|\bPgx\.(?:execute|simple_query)\s+\w+)\s*(?:~\w+:\S+\s+)*\(?\s*(?:(?:Printf\.sprintf|Format\.asprintf|sprintf)\s+"${STR}${SQL_KW}${STR}%s|"${STR}${SQL_KW}${STR}"\s*\^)`, 'i'),
      'The SQL text is formatted with values, so quotes in them change the statement.',
      'Use parameters: conn#exec ~params:[| name |] "SELECT ... WHERE name = $1", Sqlite3.bind, or Caqti requests with typed parameters.',
      ['let res = conn#exec (Printf.sprintf "SELECT * FROM users WHERE name = \'%s\'" name) in', 'Sqlite3.exec db ("DELETE FROM sessions WHERE token = \'" ^ token ^ "\'")'],
      ['let res = conn#exec ~params:[| name |] "SELECT * FROM users WHERE name = $1" in', 'let res = conn#exec (Printf.sprintf "SELECT * FROM t LIMIT %d" limit) in']),
    r('ml-sql-string-built', 'SQL statement assembled with sprintf or ^', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`\blet\s+\w*(?:sql|query|stmt)\w*\s*=\s*(?:(?:Printf\.sprintf|Format\.asprintf|sprintf)\s+"${STR}\b(?:SELECT\b${STR}\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b${STR}%s|"${STR}\b(?:SELECT\b${STR}\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b${STR}"\s*\^)`, 'i'),
      'A SQL string is built from values and executed later; any user-controlled part becomes SQL code.',
      'Keep the SQL constant with $1 / ? placeholders and bind the values.',
      ['let sql = Printf.sprintf "SELECT * FROM orders WHERE customer = \'%s\'" customer in', 'let query = "DELETE FROM cache WHERE k = \'" ^ key ^ "\'" in'],
      ['let sql = "SELECT * FROM orders WHERE customer = $1" in', 'let sql = Printf.sprintf "SELECT * FROM orders LIMIT %d" n in'])
  ]),

  // ================================================================ Deserialization and memory safety
  r('ml-marshal-input', 'Marshal used to decode data', 'CWE-502', 'high', 'medium',
    /\bMarshal\.(?:from_string|from_bytes|from_channel)\b|(?<![\w.])input_value\b/,
    'Marshal is not type-safe: decoding data an attacker can supply or modify crashes the program or corrupts memory, which can lead to code execution.',
    'Use a typed format (JSON with ppx_yojson_conv, Protobuf, Sexp) for anything that crosses a trust boundary.',
    ['let state : state = Marshal.from_string payload 0 in', 'let v = input_value ic in'],
    ['let state = state_of_yojson (Yojson.Safe.from_string payload) in', 'Marshal.to_channel oc state []'],
    { ...ML, category: 'Insecure Deserialization', owasp: INTEG }),
  ...makeRuleSet({ ...ML, category: 'Memory Safety', owasp: INTEG }, [
    r('ml-obj-magic', 'Obj.magic bypasses the type system', 'CWE-843', 'medium', 'low',
      /\bObj\.magic\b/,
      'Obj.magic converts a value to any type without checks; a wrong assumption crashes the program or corrupts memory.',
      'Use proper variants, GADTs or explicit conversions instead of Obj.magic.',
      ['let (x : int) = Obj.magic value in'],
      ['let x = int_of_string value in'],
      { oncePerFile: true }),
    r('ml-unsafe-access', 'Bounds-unchecked unsafe accessor used', 'CWE-125', 'low', 'low',
      /\b(?:Bytes|String|Array|Float\.Array|Bigarray\.Array[123])\.unsafe_(?:get|set|blit|fill|sub)\b/,
      'unsafe_get / unsafe_set skip bounds checks; an index computed from external data reads or writes outside the buffer.',
      'Use the checked accessors (Bytes.get, Array.get) unless the index is proven in range right before the call.',
      ['let c = Bytes.unsafe_get buf i in', 'Array.unsafe_set table idx v'],
      ['let c = Bytes.get buf i in'],
      { oncePerFile: true })
  ]),

  // ================================================================ Web: XSS, CSRF, cookies, redirects
  ...makeRuleSet({ ...ML, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('ml-dream-html-request', 'Request value sent as HTML without escaping', 'CWE-79', 'high', 'high',
      new RegExp(String.raw`\bDream\.html\b(?![^\n]*\bhtml_escape\b)[^\n]{0,200}?${REQ}`),
      'The request value is inserted into an HTML response without escaping, so a crafted link runs script in the visitor\'s browser.',
      'Escape with Dream.html_escape (or use a template with <%s ... %>, which escapes) before building the page.',
      ['Dream.html (Printf.sprintf "<h1>Hello %s</h1>" (Dream.param request "name"))', 'Dream.html ("<p>" ^ Option.value ~default:"" (Dream.query request "q") ^ "</p>")'],
      ['Dream.html (Printf.sprintf "<h1>Hello %s</h1>" (Dream.html_escape (Dream.param request "name")))']),
    r('ml-dream-html-built', 'HTML response built with sprintf or ^', 'CWE-79', 'high', 'medium',
      new RegExp(String.raw`\bDream\.html\b(?![^\n]*\bhtml_escape\b)\s*\(?\s*(?:(?:Printf\.sprintf|Format\.asprintf|sprintf)\s+"${STR}<${STR}%s|"${STR}<${STR}"\s*\^)`),
      'HTML is assembled from values without escaping; data from users or the database runs as script (stored or reflected XSS).',
      'Escape every value with Dream.html_escape or render with Tyxml / Dream templates.',
      ['Dream.html (Printf.sprintf "<li>%s</li>" item.title)', 'Dream.html ("<p>" ^ comment.body ^ "</p>")'],
      ['Dream.html (Printf.sprintf "<li>%s</li>" (Dream.html_escape item.title))']),
    r('ml-tyxml-unsafe-data', 'Tyxml Unsafe.data with built or request content', 'CWE-79', 'medium', 'medium',
      new RegExp(String.raw`\bUnsafe\.data\s+(?:\(\s*)?(?:(?:Printf\.sprintf|Format\.asprintf)\s|[^\n]{0,80}?${REQ})`),
      'Unsafe.data inserts raw markup into the page; content built from values or taken from the request runs as HTML.',
      'Use Tyxml text nodes (txt), which escape their content.',
      ['div [ Unsafe.data (Printf.sprintf "<b>%s</b>" name) ]'],
      ['div [ b [ txt name ] ]'])
  ]),
  r('ml-dream-csrf-disabled', 'Dream form parsed with CSRF checking disabled', 'CWE-352', 'high', 'high',
    /\bDream\.(?:form|multipart)\s+~csrf:false\b/,
    'The form is accepted without verifying its CSRF token, so another site can submit it with the user\'s session.',
    'Remove ~csrf:false and include Dream.csrf_tag in the forms.',
    ['match%lwt Dream.form ~csrf:false request with'],
    ['match%lwt Dream.form request with'],
    { ...ML, category: 'CSRF', owasp: BAC }),
  r('ml-dream-cookie-flags-off', 'Cookie set with secure or http_only disabled', 'CWE-614', 'medium', 'high',
    /\bDream\.set_cookie\b[^\n]{0,200}~(?:secure|http_only):false\b/,
    'The cookie is sent over plain HTTP or readable by scripts, exposing what it holds.',
    'Keep the defaults (secure and http_only) or set them explicitly to true.',
    ['Dream.set_cookie response request "theme" theme ~secure:false;', 'Dream.set_cookie response request "sid" sid ~http_only:false;'],
    ['Dream.set_cookie response request "theme" theme;'],
    { ...ML, category: 'Insecure Cookie / Session', owasp: MISCONF }),
  r('ml-dream-hardcoded-secret', 'Dream secret written in the code', 'CWE-798', 'high', 'high',
    /\bDream\.set_secret\s+"[^"\n]{8,}"/,
    'The secret signs sessions and CSRF tokens; anyone with the source can forge them.',
    'Load the secret from the environment (Sys.getenv "DREAM_SECRET") or a secrets store.',
    ['@@ Dream.set_secret "my-very-secret-session-key"'],
    ['@@ Dream.set_secret (Sys.getenv "DREAM_SECRET")'],
    { ...ML, category: 'Hardcoded Secrets', owasp: AUTH }),
  r('ml-dream-redirect-request', 'Redirect to a URL from the request', 'CWE-601', 'medium', 'high',
    new RegExp(String.raw`\bDream\.redirect\s+\w+\s+(?:\(\s*)?(?:Option\.(?:get|value)\s+(?:~default:"[^"\n]*"\s+)?\(?\s*)?${REQ}`),
    'The redirect target is taken from the request, so links on your domain can forward users to phishing pages.',
    'Redirect only to local paths you validate or to an allowlist of targets.',
    ['Dream.redirect request (Dream.param request "next")', 'Dream.redirect request (Option.get (Dream.query request "return_to"))'],
    ['Dream.redirect request "/dashboard"'],
    { ...ML, category: 'Open Redirect', owasp: BAC }),
  r('ml-http-request-url', 'Server-side HTTP request to a URL from the request', 'CWE-918', 'high', 'high',
    new RegExp(String.raw`\b(?:Cohttp_lwt_unix\.Client|Cohttp_eio\.Client|Cohttp_async\.Client|Client|Piaf\.Client\.Oneshot|Hyper)\.(?:get|post|call|request|put|delete)\b[^\n]{0,80}?(?:Uri\.of_string\s+)?\(?\s*(?:Option\.get\s+\(?\s*)?${REQ}`),
    'The server fetches a URL chosen by the client, reaching internal services and cloud metadata endpoints.',
    'Parse the URL, compare its host with an allowlist and reject private address ranges before fetching.',
    ['Cohttp_lwt_unix.Client.get (Uri.of_string (Dream.param request "url"))'],
    ['Cohttp_lwt_unix.Client.get (Uri.of_string "https://api.partner.example/v1/rates")'],
    { ...ML, category: 'Server-Side Request Forgery', owasp: SSRF }),

  // ================================================================ Files
  r('ml-file-request-path', 'File accessed with a path from the request', 'CWE-22', 'high', 'high',
    new RegExp(String.raw`\b(?:open_in(?:_bin)?|open_out(?:_bin)?|Unix\.openfile|Sys\.remove|Unix\.unlink|In_channel\.(?:with_open_bin|with_open_text|open_bin|open_text)|Out_channel\.(?:with_open_bin|with_open_text|open_bin|open_text)|Filename\.concat|Lwt_io\.(?:open_file|with_file))\b[^\n]{0,120}?${REQ}`),
    'The client chooses the path, so ../ sequences or absolute paths read or overwrite other files.',
    'Use Filename.basename, check the name against an allowlist and serve files with Dream.static / Dream.from_filesystem rooted at a fixed folder.',
    ['let ic = open_in (Filename.concat "docs" (Dream.param request "file")) in', 'Sys.remove ("uploads/" ^ Dream.param request "name")'],
    ['let ic = open_in (Filename.concat "docs" (Filename.basename name)) in', 'Dream.static "assets"'],
    { ...ML, category: 'Path Traversal', owasp: BAC }),
  r('ml-predictable-temp-file', 'Fixed file name created under /tmp', 'CWE-377', 'low', 'medium',
    /\bopen_out(?:_bin|_gen)?\s+(?:\[[^\]\n]*\]\s+0o?\d+\s+)?\(?\s*"\/tmp\/[\w.-]+"|\bopen_out(?:_bin)?\s+\(\s*"\/tmp\/"\s*\^/,
    'A predictable /tmp path can be created or linked in advance by another local user to read or redirect what the program writes.',
    'Use Filename.temp_file or Filename.open_temp_file, which create unique files with private permissions.',
    ['let oc = open_out "/tmp/report.csv" in', 'let oc = open_out_bin ("/tmp/" ^ name) in'],
    ['let path, oc = Filename.open_temp_file "report" ".csv" in'],
    { ...ML, category: 'Insecure Temporary File', owasp: BAC }),
  r('ml-world-writable-permissions', 'File or folder made writable by everyone', 'CWE-732', 'medium', 'high',
    /\bUnix\.(?:chmod|fchmod|openfile|mkdir)\b[^\n]{0,120}\b0o[0-7]?[0-7][0-7][2367]\b|\bUnix\.umask\s+0o?0+\b/,
    'Other local users can modify the file or directory (or every new file, with umask 0), planting data or code the program trusts.',
    'Use owner-only modes such as 0o600 for files and 0o700 for directories.',
    ['Unix.chmod path 0o777;', 'let fd = Unix.openfile path [Unix.O_CREAT; Unix.O_WRONLY] 0o666 in', 'ignore (Unix.umask 0o000)'],
    ['Unix.chmod path 0o600;', 'Unix.mkdir dir 0o700;'],
    { ...ML, category: 'Insecure File Permissions', owasp: BAC }),

  // ================================================================ TLS
  ...makeRuleSet({ ...ML, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }, [
    r('ml-tls-accept-any-certificate', 'TLS authenticator accepts any certificate', 'CWE-295', 'high', 'high',
      /\bX509\.Authenticator\.null\b|fun\s+\?ip:_\s+~host:_\s+_\s*->\s*Ok\s+None\b|\blet\s+\w*authenticator\w*\s+\?ip:_\s+~host:_\s+_\s*=\s*Ok\s+None\b/,
      'The authenticator never validates the server certificate, so a man in the middle can impersonate the server.',
      'Use Ca_certs.authenticator () (system trust anchors) or X509.Authenticator.chain_of_trust with your CA.',
      ['let authenticator = X509.Authenticator.null in', 'let authenticator ?ip:_ ~host:_ _ = Ok None in', 'Tls.Config.client ~authenticator:(fun ?ip:_ ~host:_ _ -> Ok None) ()'],
      ['let authenticator = Result.get_ok (Ca_certs.authenticator ()) in'],
      { cwe: 'CWE-295' }),
    r('ml-ssl-verify-disabled', 'ocaml-ssl context without certificate verification', 'CWE-295', 'high', 'medium',
      /\bSsl\.set_verify\s+\w+\s+\[\s*\]/,
      'An empty verify mode list disables peer certificate verification for this context.',
      'Use Ssl.set_verify ctx [ Ssl.Verify_peer ] None and load trusted CAs with Ssl.set_default_verify_paths.',
      ['Ssl.set_verify ctx [] None;'],
      ['Ssl.set_verify ctx [ Ssl.Verify_peer ] None;'],
      { cwe: 'CWE-295' }),
    r('ml-ssl-old-protocol', 'SSL 3, TLS 1.0 or TLS 1.1 selected', 'CWE-326', 'high', 'high',
      /\bSsl\.create_context\s+Ssl\.(?:SSLv3|TLSv1|TLSv1_1)\b|\bSsl\.(?:SSLv3|TLSv1_1)\b/,
      'Deprecated protocol versions are vulnerable to downgrade and known attacks.',
      'Use Ssl.TLSv1_2 or Ssl.TLSv1_3 (or SSLv23 with old versions disabled).',
      ['let ctx = Ssl.create_context Ssl.TLSv1 Ssl.Client_context in'],
      ['let ctx = Ssl.create_context Ssl.TLSv1_3 Ssl.Client_context in'],
      { cwe: 'CWE-326' })
  ]),

  // ================================================================ Crypto, randomness, secrets, regex
  ...makeRuleSet({ ...ML, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('ml-digest-password', 'Password hashed with Digest (MD5)', 'CWE-916', 'high', 'high',
      /\bDigest\.(?:string|bytes|substring|subbytes)\s+\(?[^\n]{0,40}\b\w*(?:password|passwd|pwd|secret)\w*/i,
      'The stdlib Digest module is MD5: fast and broken, so leaked password hashes are cracked quickly.',
      'Hash passwords with argon2 (ocaml-argon2) or bcrypt (safepass) using a per-user salt.',
      ['let stored = Digest.to_hex (Digest.string password) in', 'let h = Digest.string (salt ^ user_pwd) in'],
      ['let stored = Argon2.ID.hash_encoded ~t_cost:3 ~m_cost:65536 ~parallelism:1 ~pwd:password ~salt ~hash_len:32 ~encoded_len:108 in', 'let cache_key = Digest.to_hex (Digest.string url) in']),
    r('ml-weak-hash-library', 'MD5 or SHA-1 used from a crypto library', 'CWE-328', 'medium', 'high',
      // HMAC with SHA-1 isn't broken: Digestif.SHA1.hmac_string
      /\bCryptokit\.Hash\.(?:md5|sha1|ripemd160)\b|\bDigestif\.(?:MD5|SHA1)\b(?!\s*\.\s*\(?\s*hmac)|\bMirage_crypto\.Hash\.(?:MD5|SHA1)\b/,
      'MD5 and SHA-1 collisions are practical; they must not protect signatures, tokens or integrity checks.',
      'Use SHA-256 or BLAKE2 (Digestif.SHA256, Cryptokit.Hash.sha256 ()).',
      ['let h = Cryptokit.hash_string (Cryptokit.Hash.md5 ()) payload in', 'let d = Digestif.SHA1.digest_string data in'],
      ['let d = Digestif.SHA256.digest_string data in', 'let key = Digestif.SHA1.(hmac_string ~key:secret salt |> to_hex) in']),
    r('ml-weak-cipher', 'Weak cipher or ECB mode used', 'CWE-327', 'high', 'high',
      /\bCryptokit\.Cipher\.(?:des|triple_des|arcfour|blowfish)\b|\bCryptokit\.Cipher\.aes\b[^\n]{0,80}~mode:\s*Cryptokit\.Cipher\.ECB\b|\bMirage_crypto\.(?:Cipher_block\.)?(?:DES|AES)\.ECB\b|\bMirage_crypto\.(?:Cipher_stream\.)?ARC4\b/,
      'DES, 3DES, RC4 and Blowfish are weak, and ECB mode leaks patterns in the data.',
      'Use AES-GCM or ChaCha20-Poly1305 (Mirage_crypto.AES.GCM, Mirage_crypto.Chacha20) with a unique nonce.',
      ['let c = Cryptokit.Cipher.triple_des key Cryptokit.Cipher.Encrypt in', 'let key = Mirage_crypto.AES.ECB.of_secret secret in'],
      ['let key = Mirage_crypto.AES.GCM.of_secret secret in'])
  ]),
  r('ml-random-for-secret', 'Random used to build a secret', 'CWE-338', 'medium', 'medium',
    /\blet\s+\w*(?:token|password|passwd|secret|salt|nonce|otp|pin|key|code)\w*\s*=\s*[^\n]{0,120}?\bRandom\.(?:int|bits|full_int|int64|int32|float|bool|nativeint)\b/i,
    'Stdlib Random is a predictable generator: tokens, keys and codes built from it can be reproduced.',
    'Use Mirage_crypto_rng.generate or Cryptokit.Random.secure_rng for secrets.',
    ['let reset_code = Random.int 1_000_000 in', 'let session_token = Printf.sprintf "%Lx" (Random.int64 Int64.max_int) in'],
    ['let session_token = Mirage_crypto_rng.generate 32 |> Base64.encode_string in', 'let jitter = Random.int 500 in'],
    { ...ML, category: 'Insecure Randomness', owasp: CRYPTO }),
  r('ml-hardcoded-secret', 'Password or secret written as a literal', 'CWE-798', 'high', 'medium',
    /\blet\s+\w*(?:password|passwd|pwd|secret|api_key|apikey|token)\s*=\s*"(?!(?:changeme|password|secret|example|placeholder|dummy|test|x{3,}|\*{3,})")[^"\s]{4,}"|~(?:password|secret|api_key|token):"[^"\s]{4,}"/i,
    'The credential is compiled into the binary and kept in the repository.',
    'Read it at start-up from the environment (Sys.getenv_opt) or a secrets manager.',
    ['let db_password = "Pg-Prod-2024!"', 'let conn = new Postgresql.connection ~user:"app" ~password:"S3cret-2024" () in'],
    ['let db_password = Sys.getenv "DB_PASSWORD"', 'let password_label = "Enter your password"'],
    { ...ML, category: 'Hardcoded Secrets', owasp: AUTH }),
  r('ml-regex-from-request', 'Regular expression compiled from the request', 'CWE-1333', 'medium', 'medium',
    new RegExp(String.raw`\b(?:Str\.regexp|Re\.Perl\.compile_pat|Re\.Pcre\.regexp|Pcre\.regexp|Re\.Posix\.compile_pat)\s+(?:\(\s*)?(?:Option\.get\s+\(?\s*)?${REQ}`),
    'A user-supplied pattern can be crafted to match far more than intended or (with backtracking engines such as Str or PCRE) to take very long to run.',
    'Escape user text for literal matching (Str.quote, Re.str) instead of compiling it as a pattern.',
    ['let re = Str.regexp (Dream.query request "pattern" |> Option.get) in', 'let re = Re.Perl.compile_pat (Dream.param request "filter") in'],
    ['let re = Str.regexp (Str.quote (Dream.param request "filter")) in'],
    { ...ML, category: 'Regular Expression Injection (ReDoS)', owasp: INJ })
];
