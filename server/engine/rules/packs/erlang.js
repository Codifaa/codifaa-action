'use strict';

// Erlang/OTP: os, ports, ssl / httpc / hackney, crypto, ssh, cowboy, epgsql /
// mysql-otp / odbc, xmerl, distribution settings (vm.args, sys.config,
// rebar.config). These rules look at the call together with the evidence (++
// concatenation, io_lib:format, binaries built from variables, request values
// from cowboy_req). Values that go through variables first are handled by the
// data-flow pass (taint.js, rules in taint-sinks-more.js).
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const DESIGN = 'A04:2021 – Insecure Design';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';

const ERL = { languages: ['erlang'] };
// Request data read in cowboy / yaws handlers.
const REQ = String.raw`\b(?:cowboy_req:(?:binding|bindings|match_qs|parse_qs|qs_val|qs|read_body|read_urlencoded_body|read_part_body|header|headers|parse_cookies|match_cookies|path_info|body_qs|body)|yaws_api:(?:queryvar|postvar|getvar|parse_query|parse_post))\s*\(`;
const SQL_KW = String.raw`\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|INTO|VALUES)\b`;
// string built from a variable: "..." ++ X, io_lib:format("~s", ...),
// <<"...", X/binary>>
const sqlBuilt = (kw) =>
  String.raw`(?:"[^"\n]*${kw}[^"\n]*"\s*\+\+\s*[A-Z_(]|io_lib:format\s*\(\s*"[^"\n]*${kw}[^"\n]*~[sptw]|<<"[^"\n]*${kw}[^"\n]*"\s*,\s*[A-Z_]\w*\s*\/\s*binary)`;

module.exports = [
  // ================================================================ Commands and code loading
  ...makeRuleSet({ ...ERL, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('erl-os-cmd-built', 'os:cmd with a command built from values', 'CWE-78', 'high', 'medium',
      /\bos:cmd\s*\(\s*(?:"[^"\n]*"\s*\+\+|[A-Z_]\w*\s*\+\+|io_lib:format\s*\(|lists:(?:concat|flatten|append)\s*\(|binary_to_list\s*\(\s*<<|string:join\s*\(|unicode:characters_to_list\s*\()/,
      'os:cmd runs its argument through /bin/sh; values concatenated into it can add ; | $( ) and run arbitrary commands.',
      'Use open_port({spawn_executable, Path}, [{args, [Arg1, Arg2]}]) with validated arguments, which does not involve a shell.',
      ['Out = os:cmd("ping -c 1 " ++ Host),', 'os:cmd(io_lib:format("tar czf ~s ~s", [Archive, Dir])),', 'os:cmd(binary_to_list(<<"convert ", File/binary>>))'],
      ['Port = open_port({spawn_executable, "/bin/ping"}, [{args, ["-c", "1", Host]}, exit_status]),', 'Uptime = os:cmd("uptime"),']),
    r('erl-open-port-spawn-dynamic', 'open_port spawn with a dynamic command line', 'CWE-78', 'high', 'medium',
      /\bopen_port\s*\(\s*\{\s*spawn\s*,\s*(?:"[^"\n]*"\s*\+\+|[A-Z_]\w*\s*(?:\+\+|\})|io_lib:format\s*\(|lists:(?:concat|flatten)\s*\()/,
      '{spawn, Command} parses the command line (and may go through a shell), so values in it can inject arguments or commands.',
      'Use {spawn_executable, Path} with {args, [...]} for every variable part.',
      ['Port = open_port({spawn, "convert " ++ In ++ " " ++ Out}, [exit_status]),', 'P = open_port({spawn, Cmd}, [binary]),'],
      ['Port = open_port({spawn_executable, os:find_executable("convert")}, [{args, [In, Out]}, exit_status]),', 'P = open_port({spawn, "cat"}, [binary]),'])
  ]),
  ...makeRuleSet({ ...ERL, category: 'Code Injection', owasp: INJ }, [
    r('erl-eval-exprs', 'Erlang code evaluated at run time', 'CWE-95', 'high', 'medium',
      /\berl_eval:(?:exprs|expr|expr_list)\s*\(/,
      'Expressions parsed from text are executed with full privileges; if the text comes from a client, a file or a message, it runs arbitrary code (os:cmd, file access).',
      'Do not evaluate external input; parse a restricted data format (JSON, file:consult on trusted files) and dispatch on known commands.',
      ['{value, Result, _} = erl_eval:exprs(Exprs, erl_eval:new_bindings()),'],
      ['{ok, Terms} = file:consult(code:priv_dir(myapp) ++ "/defaults.config"),'],
      { cwe: 'CWE-95' }),
    r('erl-code-load-binary', 'Module loaded from a binary at run time', 'CWE-494', 'medium', 'low',
      /\bcode:load_binary\s*\(/,
      'Loading compiled code from a binary (often downloaded or received in a message) runs whatever that binary contains in the node.',
      'Load only modules shipped in the release; if hot loading is required, verify a signature of the beam before loading it.',
      ['{module, Mod} = code:load_binary(Mod, Filename, Beam),'],
      ['{module, Mod} = code:ensure_loaded(Mod),'],
      { category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-494' }),
    r('erl-apply-from-string', 'Module or function name converted from a string and applied', 'CWE-470', 'medium', 'medium',
      /\b(?:erlang:)?apply\s*\(\s*(?:list_to_atom|binary_to_atom|list_to_existing_atom|binary_to_existing_atom)\s*\(|\b(?:erlang:)?apply\s*\([^,\n]+,\s*(?:list_to_atom|binary_to_atom|list_to_existing_atom|binary_to_existing_atom)\s*\(/,
      'The module or function to call comes from text; a client that controls it can call any loaded function, including os:cmd or file operations.',
      'Map external names to a fixed list of allowed {Module, Function} pairs.',
      ['apply(list_to_atom(ModName), list_to_atom(FunName), Args),', 'erlang:apply(?MODULE, binary_to_existing_atom(Action, utf8), [Req]),'],
      ['{M, F} = maps:get(Action, ?ALLOWED_ACTIONS), apply(M, F, Args),'],
      { category: 'Unsafe Reflection', cwe: 'CWE-470' })
  ]),

  // ================================================================ Deserialization and atoms
  r('erl-binary-to-term-unsafe', 'binary_to_term without the safe option', 'CWE-502', 'high', 'medium',
    /\b(?:erlang:)?binary_to_term\s*\(\s*(?:[^,()\n]|\([^()\n]*\))+\)/,
    'Decoding external term data without [safe] can create unlimited atoms (crashing the node) and external function references; untrusted input must not be decoded this way.',
    'Use binary_to_term(Bin, [safe]) for any data that crossed a trust boundary, or exchange JSON / protobuf instead.',
    ['Term = binary_to_term(Body),', 'Msg = erlang:binary_to_term(Data),'],
    ['Term = binary_to_term(Body, [safe]),', 'Bin = term_to_binary(State),'],
    { ...ERL, category: 'Insecure Deserialization', owasp: INTEG }),
  ...makeRuleSet({ ...ERL, category: 'Denial of Service', owasp: DESIGN, cwe: 'CWE-400' }, [
    r('erl-atom-from-request', 'Atom created from request data', 'CWE-400', 'high', 'high',
      new RegExp(String.raw`\b(?:erlang:)?(?:list_to_atom|binary_to_atom)\s*\([^\n]{0,120}?${REQ}`),
      'Atoms are never garbage collected; creating them from client input lets an attacker fill the atom table and crash the whole node.',
      'Use binary_to_existing_atom / list_to_existing_atom, or keep the value as a binary and match it against known values.',
      ['Action = binary_to_atom(cowboy_req:binding(action, Req), utf8),'],
      ['Action = binary_to_existing_atom(cowboy_req:binding(action, Req), utf8),']),
    r('erl-atom-from-runtime-value', 'Atom created from a run-time value', 'CWE-400', 'medium', 'low',
      /\b(?:erlang:)?(?:list_to_atom|binary_to_atom)\s*\((?!\s*["'<])(?!\s*(?:erlang:)?(?:atom_to_list|atom_to_binary|integer_to_list|integer_to_binary)\s*\()(?![^\n]{0,120}cowboy_req:)/,
      'Every distinct value creates a permanent atom; if the value comes from network input or user data, the atom table can be exhausted and the node crashes.',
      'Use the *_to_existing_atom variants or keep external values as binaries.',
      ['Key = list_to_atom(Name),', 'Type = binary_to_atom(TypeBin, utf8),'],
      ['Key = list_to_existing_atom(Name),', 'Default = list_to_atom("default"),', 'DBMod = list_to_atom(atom_to_list(Module) ++ "_" ++ atom_to_list(Type)),', 'Proc = binary_to_atom(\n    <<(atom_to_binary(Base, latin1))/binary, "_global">>,\n    latin1),'],
      { oncePerFile: true })
  ]),

  // ================================================================ SQL
  ...makeRuleSet({ ...ERL, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('erl-sql-query-built', 'Database query text built from values', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`\b(?:epgsql:(?:squery|equery|prepared_query)|pgsql:(?:squery|equery)|pgo:query|mysql:query|emysql:execute|odbc:(?:sql_query|param_query)|esqlite3:(?:q|exec|prepare)|sqlite3:sql_exec)\s*\(\s*[^,\n]+,\s*${sqlBuilt(SQL_KW)}`, 'i'),
      'The SQL text is concatenated or formatted with values, so quotes in them change the statement.',
      'Use parameterized queries: epgsql:equery(C, "SELECT ... WHERE id = $1", [Id]) or mysql:query(Pid, "... WHERE id = ?", [Id]).',
      ['epgsql:squery(C, "SELECT * FROM users WHERE name = \'" ++ Name ++ "\'"),', 'mysql:query(Pid, <<"DELETE FROM jobs WHERE owner = \'", Owner/binary, "\'">>),', 'odbc:sql_query(Ref, io_lib:format("SELECT * FROM t WHERE id = ~s", [Id])),'],
      ['epgsql:equery(C, "SELECT * FROM users WHERE name = $1", [Name]),', 'mysql:query(Pid, <<"DELETE FROM jobs WHERE owner = ?">>, [Owner]),']),
    r('erl-sql-string-built', 'SQL statement assembled into a variable', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`\b[A-Z]\w*\s*=\s*${sqlBuilt(String.raw`\b(?:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`)}`, 'i'),
      'A SQL statement is built from values and executed later; a quote in any value changes it.',
      'Keep SQL constant with $1 / ? placeholders and pass values as a parameter list.',
      ['Sql = "SELECT * FROM orders WHERE customer = \'" ++ Customer ++ "\'",', 'Q = io_lib:format("DELETE FROM cache WHERE k = \'~s\'", [Key]),'],
      ['Sql = "SELECT * FROM orders WHERE customer = $1",', 'Msg = io_lib:format("deleted ~p rows", [N]),'])
  ]),

  // ================================================================ TLS and SSH
  ...makeRuleSet({ ...ERL, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO, cwe: 'CWE-295' }, [
    r('erl-tls-client-verify-none', 'TLS client does not verify the server certificate', 'CWE-295', 'high', 'high',
      /(?:\bssl:connect\s*\(|\bhttpc:request\s*\(|\bhackney:(?:request|get|post|put)\s*\(|\bgun:open\s*\(|\{\s*ssl\s*,\s*\[|\bssl_options\b|\btls_opts\b|\btransport_opts\b)[\s\S]{0,300}?\{\s*verify\s*,\s*verify_none\s*\}/,
      'With verify_none the client accepts any certificate, so anyone on the network path can impersonate the server and read or change the traffic.',
      'Use {verify, verify_peer}, {cacerts, public_key:cacerts_get()} and server name checking (customize_hostname_check).',
      ['{ok, Sock} = ssl:connect(Host, 443, [{verify, verify_none}]),', { lang: 'erlang', code: 'Opts = [{ssl, [{verify, verify_none}]}],\nhttpc:request(get, {Url, []}, Opts, []),', line: 1 }],
      ['{ok, Sock} = ssl:connect(Host, 443, [{verify, verify_peer}, {cacerts, public_key:cacerts_get()}]),', 'ranch_ssl:listen([{port, 8443}, {verify, verify_none}, {certfile, Cert}]),'],
      { spansLines: true, windowSize: 6, prefilter: /verify_none/ }),
    r('erl-hackney-insecure', 'hackney request with the insecure option', 'CWE-295', 'high', 'high',
      /\bhackney:(?:request|get|post|put|delete|head)\s*\([^\n]{0,300}\[\s*(?:[^\]\n]*,\s*)?insecure\s*(?:,[^\]\n]*)?\]/,
      'The insecure option disables certificate checks for this request.',
      'Remove insecure and pass {ssl_options, [{cacertfile, Path}]} if the server uses a private CA.',
      ['{ok, Status, _, Ref} = hackney:request(get, Url, [], <<>>, [insecure]),'],
      ['{ok, Status, _, Ref} = hackney:request(get, Url, [], <<>>, [{pool, default}]),']),
    r('erl-tls-old-versions', 'TLS versions below 1.2 enabled', 'CWE-326', 'high', 'high',
      /\{\s*versions\s*,\s*\[[^\]\n]*(?:\bsslv3\b|\btlsv1\b(?!\.)|'tlsv1\.1')/,
      'SSL 3.0, TLS 1.0 and TLS 1.1 are deprecated and vulnerable to downgrade and known protocol attacks.',
      'Allow only [\'tlsv1.2\', \'tlsv1.3\'].',
      ["{versions, ['tlsv1.2', 'tlsv1.1', tlsv1]}", '{versions, [sslv3]}'],
      ["{versions, ['tlsv1.2', 'tlsv1.3']}"],
      { cwe: 'CWE-326' }),
    r('erl-ssh-accept-any-host', 'SSH client accepts unknown host keys silently', 'CWE-295', 'high', 'high',
      /\{\s*silently_accept_hosts\s*,\s*true\s*\}/,
      'The client trusts any host key, so a man in the middle can impersonate the SSH server and capture credentials or data.',
      'Keep silently_accept_hosts false and provide known hosts (user_dir with known_hosts) or a key callback that checks fingerprints.',
      ['{ok, Conn} = ssh:connect(Host, 22, [{user, "deploy"}, {silently_accept_hosts, true}]),'],
      ['{ok, Conn} = ssh:connect(Host, 22, [{user, "deploy"}, {user_dir, KeyDir}]),'])
  ]),
  ...makeRuleSet({ ...ERL, category: 'Broken Authentication', owasp: AUTH }, [
    r('erl-ssh-pwdfun-accept-all', 'SSH daemon accepts every password', 'CWE-287', 'critical', 'high',
      /\{\s*pwdfun\s*,\s*fun\s*\([^)\n]*\)\s*->\s*true\b/,
      'The password callback returns true for any user and password, so anyone can log into the SSH daemon (and its Erlang shell).',
      'Check the credentials (against a hashed store) and return false by default; prefer public key authentication.',
      ['ssh:daemon(2222, [{system_dir, Dir}, {pwdfun, fun(_User, _Pwd) -> true end}]),'],
      ['ssh:daemon(2222, [{system_dir, Dir}, {pwdfun, fun check_password/2}]),'],
      { cwe: 'CWE-287' }),
    r('erl-ssh-user-passwords-literal', 'SSH daemon users and passwords written in the code', 'CWE-798', 'high', 'high',
      /\{\s*user_passwords\s*,\s*\[\s*\{\s*"[^"\n]+"\s*,\s*"[^"\n]{3,}"/,
      'The SSH login credentials are stored in the source, so everyone with the code (or the release) can log in.',
      'Authenticate with public keys (user_dir / authorized_keys) or a pwdfun that checks hashed secrets from configuration.',
      ['ssh:daemon(2222, [{user_passwords, [{"admin", "admin123"}]}]),'],
      ['ssh:daemon(2222, [{system_dir, SysDir}, {user_dir, UserDir}, {auth_methods, "publickey"}]),'],
      { category: 'Hardcoded Secrets', cwe: 'CWE-798' }),
    r('erl-hardcoded-cookie', 'Erlang distribution cookie hardcoded', 'CWE-798', 'high', 'high',
      /\berlang:set_cookie\s*\((?:\s*[^,()\n]+(?:\(\s*\))?\s*,)?\s*'[^'\n]+'\s*\)|^\s*-setcookie\s+(?!\$)\S+/m,
      'Anyone who knows the cookie can connect a node to the cluster and run arbitrary code on every node.',
      'Generate a random cookie per environment and provide it at start-up (RELX_COOKIE, a protected ~/.erlang.cookie), never in source or vm.args in git.',
      ["erlang:set_cookie(node(), 'secret_cluster_cookie'),", { lang: 'erlang', code: '-name myapp@127.0.0.1\n-setcookie myapp_cookie_2024', line: 2, path: 'config/vm.args' }],
      ['erlang:set_cookie(node(), list_to_atom(os:getenv("ERLANG_COOKIE"))),', { lang: 'erlang', code: '-name myapp@127.0.0.1\n-setcookie ${ERLANG_COOKIE}', path: 'config/vm.args' }],
      { category: 'Hardcoded Secrets', cwe: 'CWE-798' })
  ]),

  // ================================================================ Crypto and randomness
  ...makeRuleSet({ ...ERL, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('erl-weak-hash', 'MD5, MD4 or SHA-1 hash used', 'CWE-328', 'medium', 'high',
      // HMAC with SHA-1 or MD5 isn't broken the way the plain hashes are
      /\bcrypto:(?:hash|hash_init)\s*\(\s*(?:md5|md4|sha)\s*,|\berlang:md5\s*\(/,
      'MD5, MD4 and SHA-1 (the sha atom) are broken for collisions and far too fast for passwords.',
      'Use crypto:hash(sha256, Data); for passwords use a KDF such as crypto:pbkdf2_hmac(sha256, ...) with many iterations, or bcrypt / argon2.',
      ['Digest = crypto:hash(md5, Password),', 'H = crypto:hash(sha, Payload),', 'Sum = erlang:md5(Bin),'],
      ['Digest = crypto:hash(sha256, Payload),', 'Key = crypto:pbkdf2_hmac(sha256, Password, Salt, 600000, 32),']),
    r('erl-weak-cipher', 'Weak cipher or ECB mode used', 'CWE-327', 'high', 'high',
      /\bcrypto:(?:crypto_one_time|crypto_init|block_encrypt|block_decrypt|stream_init)\s*\(\s*(?:des_\w+|des3_\w+|des_ede3\w*|rc2_cbc|rc4|blowfish_\w+|aes_(?:128|192|256)_ecb|aes_ecb)\b/,
      'DES, 3DES, RC2, RC4 and Blowfish are weak, and ECB mode leaks patterns in the data.',
      'Use aes_256_gcm with a random 12-byte IV per message (crypto:crypto_one_time_aead/6).',
      ['Enc = crypto:crypto_one_time(des_ede3_cbc, Key, IV, Data, true),', 'C = crypto:crypto_one_time(aes_128_ecb, Key, Data, [{encrypt, true}]),'],
      ['{Enc, Tag} = crypto:crypto_one_time_aead(aes_256_gcm, Key, IV, Data, AAD, true),'])
  ]),
  r('erl-random-for-secret', 'rand used to build a secret', 'CWE-338', 'medium', 'medium',
    /\b[A-Z]\w*(?:Token|Password|Passwd|Secret|Salt|Nonce|Otp|Pin|Code|Key)\w*\s*=\s*[^\n]{0,120}?\b(?:rand|random):(?:uniform|uniform_real|bytes)\s*\(/,
    'rand and random are not cryptographic generators; tokens, codes and keys built from them can be predicted.',
    'Use crypto:strong_rand_bytes(N) (encoded with base64 or binary:encode_hex) for secrets.',
    ['ResetCode = rand:uniform(999999),', 'SessionToken = integer_to_list(rand:uniform(1 bsl 62)),'],
    ['SessionToken = base64:encode(crypto:strong_rand_bytes(32)),', 'Delay = rand:uniform(500),'],
    { ...ERL, category: 'Insecure Randomness', owasp: CRYPTO }),

  // ================================================================ Web, XML, files, logs, secrets
  ...makeRuleSet({ ...ERL, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('erl-cowboy-cookie-flags-off', 'Cookie set with secure or http_only turned off', 'CWE-614', 'medium', 'high',
      /\bcowboy_req:set_resp_cookie\s*\([^\n]{0,300}#\{[^}\n]{0,200}(?:secure\s*=>\s*false|http_only\s*=>\s*false)/,
      'The cookie is sent over plain HTTP or readable by scripts, exposing the session it carries.',
      'Pass #{secure => true, http_only => true, same_site => lax} to set_resp_cookie.',
      ['Req2 = cowboy_req:set_resp_cookie(<<"sid">>, Sid, Req, #{secure => false, http_only => true}),'],
      ['Req2 = cowboy_req:set_resp_cookie(<<"sid">>, Sid, Req, #{secure => true, http_only => true, same_site => lax}),'],
      { cwe: 'CWE-614' }),
    r('erl-cowboy-cookie-no-options', 'Cookie set without security options', 'CWE-1004', 'medium', 'medium',
      /\bcowboy_req:set_resp_cookie\s*\(\s*(?:[^,()\n]|\([^()\n]*\))+,\s*(?:[^,()\n]|\([^()\n]*\))+,\s*(?:[^,()\n]|\([^()\n]*\))+\)/,
      'Without options the cookie has neither the secure nor the http_only flag, so it travels over HTTP and is readable by scripts.',
      'Use the four-argument form with #{secure => true, http_only => true, same_site => lax}.',
      ['Req2 = cowboy_req:set_resp_cookie(<<"sid">>, Sid, Req),'],
      ['Req2 = cowboy_req:set_resp_cookie(<<"sid">>, Sid, Req, #{secure => true, http_only => true}),'],
      { cwe: 'CWE-1004' })
  ]),
  r('erl-xmerl-default-entities', 'XML parsed with xmerl default entity handling', 'CWE-611', 'medium', 'medium',
    /\bxmerl_scan:(?:string|file)\s*\(\s*(?:[^,()\n]|\([^()\n]*\))+\)/,
    'With default options xmerl resolves entities (including SYSTEM entities from the file system); a crafted document can read local files or expand entities exponentially.',
    'Parse untrusted XML with [{allow_entities, false}] (OTP 26.2+) or a parser configured without DTD support.',
    ['{Doc, _Rest} = xmerl_scan:string(Xml),'],
    ['{Doc, _Rest} = xmerl_scan:string(Xml, [{allow_entities, false}]),'],
    { ...ERL, category: 'XXE', owasp: MISCONF }),
  r('erl-file-request-path', 'File accessed with a path from the request', 'CWE-22', 'high', 'high',
    new RegExp(String.raw`\b(?:file:(?:read_file|write_file|delete|open|consult|read_file_info|list_dir|rename|copy)|filename:join)\s*\([^\n]{0,160}?${REQ}`),
    'The path comes from the request, so ../ sequences or absolute paths read or overwrite other files on the node.',
    'Use filename:basename/1 and check the name against an allowlist, or use filelib:safe_relative_path/2 under a fixed directory.',
    ['{ok, Data} = file:read_file(filename:join(DocRoot, cowboy_req:binding(name, Req))),'],
    ['{ok, Data} = file:read_file(filename:join(DocRoot, filename:basename(Name))),'],
    { ...ERL, category: 'Path Traversal', owasp: BAC }),
  r('erl-log-secret', 'Password or token written to the logs', 'CWE-532', 'medium', 'medium',
    /\b(?:logger:(?:info|debug|notice|warning|error)|io:format|error_logger:(?:info_msg|error_msg|warning_msg)|lager:\w+)\s*\([^\n]{0,200}\b(?:Password|Passwd|Pwd|Secret|Token|ApiKey)\b/,
    'Credentials written to logs are readable by operators, log shippers and anyone with access to the log storage.',
    'Log identifiers only, or redact the value before logging.',
    ['logger:info("login ~s with password ~s", [User, Password]),', 'io:format("token: ~p~n", [Token]),'],
    ['logger:info("login attempt for ~s", [User]),'],
    { ...ERL, category: 'Sensitive Data Exposure', owasp: LOGGING }),
  r('erl-hardcoded-secret', 'Password or secret written as a literal', 'CWE-798', 'high', 'medium',
    /\{\s*(?:password|passwd|pwd|secret|api_key|apikey|token|secret_key|access_key|client_secret)\s*,\s*(?:"(?!(?:changeme|password|secret|x{3,})")[^"\s]{4,}"|<<"(?!(?:changeme|password|secret)")[^"\s]{4,}">>)\s*\}|\b[A-Z]\w*(?:Password|Passwd|Pwd|Secret|ApiKey|Token)\s*=\s*(?:"[^"\s]{4,}"|<<"[^"\s]{4,}">>)/,
    'The credential is stored in the source or a committed sys.config, where anyone with the repository or the release can read it.',
    'Read secrets at start-up from the environment (os:getenv) or a secrets manager, and keep them out of sys.config in version control.',
    ['{password, "Pg-Prod-2024!"}', '{api_key, <<"a8f5f167f44f4964e6c998dee827110c">>}', 'DbPassword = "S3cr3t-2024",'],
    ['{password, {env, "DB_PASSWORD"}}', 'DbPassword = os:getenv("DB_PASSWORD"),', '{password_length, 16}'],
    { ...ERL, category: 'Hardcoded Secrets', owasp: AUTH })
];
