'use strict';

// Clojure: Ring / Compojure / Reitit handlers, next.jdbc and clojure.java.jdbc,
// HoneySQL, hiccup, selmer, clj-http / http-kit, buddy, nippy and Java interop.
// No data-flow pass for Clojure: rules look at request values ((:params req),
// (get-in req [:params :x])...) together with the sink, and str / format
// building next to the sink.
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const CLJ = { languages: ['clojure'] };
const REQ_KEYS = String.raw`(?:params|query-params|form-params|route-params|path-params|body-params|multipart-params|headers|cookies)`;
// Ring request values.
const REQ = String.raw`(?:\((?:get-in|get)\s+(?:req|request)\s+\[?\s*:${REQ_KEYS}\b|\(:(?:${REQ_KEYS}|body|query-string|uri)\s+(?:req|request)\b|\(:[\w-]+\s+\(:${REQ_KEYS}\s+(?:req|request)\)|\(->>?\s+(?:req|request)\s+:${REQ_KEYS}\b)`;
const SQL_KW = String.raw`\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM|INTO|VALUES|ORDER\s+BY)\b`;
// (str "...SQL..." x) or (format "...SQL...%s" x)
const SQL_BUILT = String.raw`\(\s*(?:str\s+"[^"\n]*${SQL_KW}[^"\n]*"\s+[^"\s)]|format\s+"[^"\n]*${SQL_KW}[^"\n]*%s)`;
const JDBC_FN = String.raw`\(\s*(?:[\w.-]+\/)?(?:query|execute!|execute-one!|db-do-commands|db-do-prepared|db-query-with-resultset|plan|execute-batch!|select!|insert!|update!)\s`;

module.exports = [
  // ================================================================ SQL injection
  ...makeRuleSet({ ...CLJ, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('clj-sql-request', 'SQL text built from a Ring request value', 'CWE-89', 'critical', 'high',
      new RegExp(String.raw`\((?:str|format)\s+"[^"\n]*${SQL_KW}[^\n]{0,200}?${REQ}`, 'i'),
      'A request parameter is pasted into SQL text, so quotes and operators in it change the query.',
      'Pass values as parameters: (jdbc/execute! ds ["SELECT * FROM users WHERE name = ?" (get-in req [:params :name])]).',
      ['(jdbc/execute! ds [(str "SELECT * FROM users WHERE name = \'" (get-in req [:params :name]) "\'")])', '(jdbc/query db [(format "DELETE FROM jobs WHERE id = %s" (:id (:params req)))])'],
      ['(jdbc/execute! ds ["SELECT * FROM users WHERE name = ?" (get-in req [:params :name])])']),
    r('clj-jdbc-query-built', 'JDBC query text built with str or format', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`${JDBC_FN}[^\s()\[\]]+\s+\[?\s*${SQL_BUILT}`, 'i'),
      'The SQL statement handed to next.jdbc / clojure.java.jdbc is assembled from values; anything user-controlled in them can rewrite the query.',
      'Use the parameter vector form ["... WHERE id = ?" id] or HoneySQL data maps (formatted with params).',
      ['(jdbc/query db [(str "SELECT * FROM orders WHERE customer = \'" customer "\'")])', '(jdbc/execute! ds [(format "UPDATE accounts SET email = \'%s\' WHERE id = 1" email)])'],
      ['(jdbc/query db ["SELECT * FROM orders WHERE customer = ?" customer])', '(jdbc/execute! ds (sql/format {:update :accounts :set {:email email} :where [:= :id 1]}))']),
    r('clj-sql-string-built', 'SQL statement assembled with str or format', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`(?<![\w-])[\w-]*(?:sql|query|stmt)\s+\(\s*(?:str\s+"[^"\n]*\b(?:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"\n]*"\s+[^"\s)]|format\s+"[^"\n]*\b(?:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[^"\n]*%s)`, 'i'),
      'A SQL string is built from values and executed later; any user-controlled part becomes SQL code.',
      'Keep the SQL constant with ? placeholders and pass values in the parameter vector.',
      ['(let [sql (str "SELECT * FROM users WHERE email = \'" email "\'")]', '(def delete-query (format "DELETE FROM cache WHERE k = \'%s\'" k))'],
      ['(let [sql "SELECT * FROM users WHERE email = ?"]', '(let [msg (str "Selected " n " rows")]']),
    r('clj-raw-sql-fragment-built', 'Raw SQL fragment built with str or format', 'CWE-89', 'high', 'medium',
      /\[:raw\s+\(\s*(?:str|format)\s|\((?:[\w.-]+\/)?(?:raw|exec-raw)\s+\[?\s*\(\s*(?:str|format)\s/i,
      'HoneySQL :raw and Korma raw / exec-raw insert the text into the query as is, so values concatenated into it are not parameters.',
      'Express the condition as HoneySQL data ([:= :col value]) or use [:raw "..."] with [:param ...] placeholders.',
      ['(sql/format {:select [:*] :from [:t] :where [:raw (str "name = \'" n "\'")]})', '(exec-raw [(str "DELETE FROM logs WHERE src = \'" src "\'")])'],
      ['(sql/format {:select [:*] :from [:t] :where [:= :name n]})'])
  ]),

  // ================================================================ Commands and code evaluation
  ...makeRuleSet({ ...CLJ, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('clj-shell-request', 'Shell command run with a request value', 'CWE-78', 'critical', 'high',
      new RegExp(String.raw`\((?:clojure\.java\.shell\/|shell\/|sh\/|babashka\.process\/|p\/)?(?:sh|shell|process)\s[^\n]{0,200}?${REQ}`, 'i'),
      'A request value reaches an operating system command, letting the client run other commands or inject options.',
      'Never pass request data to sh. Map it to fixed commands and validate arguments against strict patterns.',
      ['(sh "ping" "-c" "1" (get-in req [:params :host]))', '(shell/sh "bash" "-c" (str "nslookup " (:domain (:params req))))'],
      ['(sh "ping" "-c" "1" validated-host)', '(sh "uptime")']),
    r('clj-shell-c-built', 'sh -c command built from values', 'CWE-78', 'high', 'medium',
      /\((?:clojure\.java\.shell\/|shell\/|sh\/)?sh\s+"(?:sh|bash|zsh|\/bin\/sh|\/bin\/bash|cmd(?:\.exe)?|powershell)"\s+"(?:-c|\/c|-Command)"\s+(?!")/i,
      'A shell receives a command line built at run time; metacharacters in any value run extra commands.',
      'Call the program directly with separate arguments: (sh "tar" "czf" out src).',
      ['(sh "bash" "-c" (str "tar czf " out " " src))', '(sh "sh" "-c" cmd)'],
      ['(sh "tar" "czf" out src)', '(sh "bash" "-c" "rm -rf /tmp/build-cache")']),
    r('clj-runtime-exec-built', 'Runtime.exec with a command built from values', 'CWE-78', 'high', 'medium',
      /\(\s*\.exec\s+\(\s*Runtime\/getRuntime\s*\)\s+\(\s*(?:str|format)\s/,
      'The command string is assembled from values and split on spaces by Runtime.exec, so values can add arguments or (through a shell) commands.',
      'Use ProcessBuilder with an argument vector of validated values.',
      ['(.exec (Runtime/getRuntime) (str "convert " in " " out))'],
      ['(.start (ProcessBuilder. ["convert" in out]))'])
  ]),
  ...makeRuleSet({ ...CLJ, category: 'Code Injection', owasp: INJ, cwe: 'CWE-95' }, [
    r('clj-eval-read-string', 'Code read from a string and evaluated', 'CWE-95', 'critical', 'high',
      /\((?:clojure\.core\/)?eval\s+\((?:clojure\.core\/)?(?:read-string|load-string)\s|\((?:clojure\.core\/)?load-string\s+(?!")/,
      'The string is read and executed as Clojure code; if any part of it comes from a user, a file or a message, it runs arbitrary code in the JVM.',
      'Do not evaluate data. Parse it with clojure.edn/read-string and dispatch on known keywords.',
      ['(eval (read-string expr))', '(load-string (:code (:params req)))'],
      ['(clojure.edn/read-string expr)', '(load-string "(+ 1 2)")']),
    r('clj-read-string-untrusted', 'clojure.core/read-string used on data', 'CWE-502', 'high', 'medium',
      /(?<![\w.\/-])(?:clojure\.core\/)?read-string\s+(?!")/,
      'clojure.core/read-string honors #= reader evaluation (when *read-eval* is true, the default) and can instantiate classes, so reading untrusted text executes code.',
      'Use clojure.edn/read-string (safe reader for data) or a JSON parser.',
      ['(read-string (slurp (:body req)))', '(let [cfg (read-string s)] cfg)'],
      ['(edn/read-string (slurp (:body req)))', '(clojure.edn/read-string s)', '(read-string "{:a 1}")'],
      { category: 'Insecure Deserialization', owasp: INTEG, skipIfFileMatches: /\(binding\s+\[\s*\*read-eval\*\s+false\b/ }),
    r('clj-read-eval-enabled', 'Reader evaluation explicitly enabled', 'CWE-95', 'high', 'high',
      /\*read-eval\*\s+true\b|\(alter-var-root\s+#'(?:clojure\.core\/)?\*read-eval\*\s+\(constantly\s+true\)\)/,
      'With *read-eval* true, the reader executes #=(...) forms found in the text being read, so reading data becomes code execution.',
      'Bind *read-eval* to false around any read, or use clojure.edn.',
      ['(binding [*read-eval* true] (read-string s))', "(alter-var-root #'*read-eval* (constantly true))"],
      ['(binding [*read-eval* false] (read-string s))']),
    r('clj-resolve-request', 'Function resolved from a request value', 'CWE-470', 'high', 'high',
      new RegExp(String.raw`\((?:resolve|ns-resolve|requiring-resolve)\b[^\n]{0,120}?${REQ}`),
      'The request names the var that is resolved and called, so a client can invoke any function on the classpath (including shell or file functions).',
      'Map request values to a fixed map of handler functions: (get handlers (keyword action)).',
      ['((resolve (symbol (get-in req [:params :fn]))) data)', '(requiring-resolve (symbol (:handler (:params req))))'],
      ['((get handlers (keyword (get-in req [:params :fn]))) data)'],
      { category: 'Unsafe Reflection', owasp: INJ })
  ]),

  // ================================================================ Deserialization
  ...makeRuleSet({ ...CLJ, category: 'Insecure Deserialization', owasp: INTEG, cwe: 'CWE-502' }, [
    r('clj-object-input-stream', 'Java object deserialization', 'CWE-502', 'high', 'medium',
      /\(\s*(?:java\.io\.)?ObjectInputStream\.\s|\(\s*\.readObject\s/,
      'Java deserialization of data an attacker can supply runs gadget chains present on the classpath (remote code execution).',
      'Exchange data as EDN, JSON or Transit; if Java serialization is unavoidable, use an ObjectInputFilter allowlist.',
      ['(let [ois (ObjectInputStream. (io/input-stream body))] (.readObject ois))'],
      ['(edn/read (java.io.PushbackReader. (io/reader body)))']),
    r('clj-nippy-thaw', 'nippy thaws serialized data', 'CWE-502', 'medium', 'low',
      /\((?:taoensso\.nippy\/|nippy\/)thaw(?:-from-file|-from-in!)?\s/,
      'nippy can rebuild Java Serializable objects; thawing data an attacker controls can run gadget chains unless the class allowlist is strict.',
      'Only thaw data your application froze, keep nippy up to date and restrict *thaw-serializable-allowlist*.',
      ['(nippy/thaw (:body req))'],
      ['(nippy/freeze state)'])
  ]),

  // ================================================================ XSS and templates
  ...makeRuleSet({ ...CLJ, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('clj-hiccup-raw-request', 'Request value rendered as raw HTML', 'CWE-79', 'high', 'high',
      new RegExp(String.raw`\((?:hiccup2?\.(?:core|util)\/|h\/|hu\/|util\/)?raw(?:-string)?\s[^\n]{0,160}?${REQ}`),
      'raw / raw-string disables escaping, so the request value is inserted into the page as HTML and its scripts run.',
      'Insert the value as a normal hiccup child (hiccup2 escapes strings) or escape it with hiccup.util/escape-html.',
      ['[:div (h/raw (get-in req [:params :comment]))]', '(hiccup.util/raw-string (str "<p>" (:q (:params req)) "</p>"))'],
      ['[:div (get-in req [:params :comment])]', '[:div (h/raw "<hr>")]']),
    r('clj-html-response-request', 'HTML response built with a request value', 'CWE-79', 'high', 'high',
      new RegExp(String.raw`(?:\((?:ring\.util\.response\/|response\/|resp\/|r\/)?response\s+|:body\s+)\((?:str|format)\s+"[^"\n]*<[^\n]{0,200}?${REQ}`),
      'The response body is HTML assembled with a request value, so markup and script in it run in the visitor\'s browser.',
      'Render pages with hiccup2 or selmer (auto-escaping), or escape the value with hiccup.util/escape-html.',
      ['(response (str "<h1>Hello " (get-in req [:params :name]) "</h1>"))', '{:status 200 :body (str "<p>Results for " (:q (:params req)) "</p>")}'],
      ['(response (str (h/html [:h1 "Hello " (get-in req [:params :name])])))']),
    r('clj-hiccup1-request', 'Request value rendered with hiccup 1 (no auto-escaping)', 'CWE-79', 'medium', 'medium',
      new RegExp(String.raw`\((?:hiccup\.core\/|hiccup\.page\/|h\/|page\/)?html5?\s[^\n]{0,200}?(?<!(?:escape-html|h\/h|util\/escape-html)\s{1,3})${REQ}`),
      'hiccup 1.x does not escape strings, so a request value placed in the markup is rendered as HTML.',
      'Move to hiccup2 (h/html escapes by default) or wrap values with hiccup.util/escape-html.',
      [{ lang: 'clojure', code: '(ns app.views (:require [hiccup.core :refer [html]]))\n(html [:p "Hello " (get-in req [:params :name])])', line: 2 }, { lang: 'clojure', code: '(ns app.views (:require [hiccup.page :refer [html5]]))\n(html5 [:body (:q (:params req))])', line: 2 }],
      ['(ns app.views (:require [hiccup.core :refer [html]] [hiccup.util :refer [escape-html]]))\n(html [:p "Hello " (escape-html (get-in req [:params :name]))])'],
      { requireFileMatches: /hiccup\.(?:core|page)\b/, skipIfFileMatches: /hiccup2/ })
  ]),
  r('clj-template-from-request', 'Template text taken from the request', 'CWE-1336', 'high', 'high',
    new RegExp(String.raw`\((?:selmer\.parser\/|selmer\/|parser\/)?render\s+${REQ}`),
    'The template itself comes from the request, so the client controls tags and filters evaluated on the server (template injection).',
    'Render only templates shipped with the application and pass request values as data.',
    ['(selmer/render (get-in req [:params :template]) {:user user})'],
    ['(selmer/render-file "templates/profile.html" {:user user})'],
    { ...CLJ, category: 'Server-Side Template Injection', owasp: INJ }),

  // ================================================================ Ring configuration
  ...makeRuleSet({ ...CLJ, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('clj-cookie-not-secure', 'Cookie or session cookie without the secure flag', 'CWE-614', 'medium', 'high',
      /:secure\s+false\b/,
      'The cookie is also sent over plain HTTP, where it can be read or replaced on the network.',
      'Set :secure true (and :http-only true, :same-site :lax) in :cookie-attrs or the cookie map.',
      ['(wrap-session handler {:cookie-attrs {:secure false :http-only true}})', '{:cookies {"theme" {:value v :secure false}}}'],
      ['(wrap-session handler {:cookie-attrs {:secure true :http-only true :same-site :lax}})']),
    r('clj-cookie-not-httponly', 'Cookie or session cookie readable by scripts', 'CWE-1004', 'medium', 'high',
      /:http-only\s+false\b/,
      'Scripts in the page (an XSS payload) can read the cookie and steal the session or token.',
      'Set :http-only true for cookies scripts do not need.',
      ['(wrap-session handler {:cookie-attrs {:http-only false}})'],
      ['(wrap-session handler {:cookie-attrs {:http-only true :secure true}})']),
    r('clj-cookie-store-hardcoded-key', 'Session cookie store key written in the code', 'CWE-798', 'high', 'high',
      /\(\s*(?:ring\.middleware\.session\.cookie\/|cookie\/)?cookie-store\s+\{[^}\n]{0,80}:key\s+(?:\(\s*\.getBytes\s+)?"[^"\n]{8,}"/,
      'Anyone with the source can forge or decrypt session cookies signed with this key.',
      'Load the 16-byte key from the environment or a secrets store (and rotate it).',
      ['(wrap-session handler {:store (cookie-store {:key (.getBytes "a-16-byte-secret")})})', '(cookie-store {:key "0123456789abcdef"})'],
      ['(cookie-store {:key (codecs/hex->bytes (System/getenv "SESSION_KEY"))})'],
      { category: 'Hardcoded Secrets', owasp: AUTH, cwe: 'CWE-798' })
  ]),
  r('clj-anti-forgery-disabled', 'CSRF protection disabled in Ring defaults', 'CWE-352', 'high', 'medium',
    /\[\s*:security\s+:anti-forgery\s*\]\s+false\b|:anti-forgery\s+false\b/,
    'Forms and state-changing routes accept cross-site requests, so another site can submit them with the user\'s cookies.',
    'Keep anti-forgery enabled for cookie-authenticated routes (site-defaults); use api-defaults only for token-authenticated APIs.',
    ['(wrap-defaults app (assoc-in site-defaults [:security :anti-forgery] false))', '{:security {:anti-forgery false :xss-protection {:enable? true}}}'],
    ['(wrap-defaults app site-defaults)'],
    { ...CLJ, category: 'CSRF', owasp: BAC }),
  r('clj-cors-any-origin', 'CORS allows any origin', 'CWE-942', 'medium', 'medium',
    /:access-control-allow-origin\s+\[?\s*#"\.\*"|"[Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Oo][Rr][Ii][Gg][Ii][Nn]"\s*\]?\s+"\*"/,
    'Any website can call the API from a browser and read the responses (with credentials if they are allowed).',
    'List the allowed origins explicitly: :access-control-allow-origin [#"https://app\\.example\\.com"].',
    ['(wrap-cors handler :access-control-allow-origin [#".*"] :access-control-allow-methods [:get :post])', '(assoc-in resp [:headers "Access-Control-Allow-Origin"] "*")'],
    ['(wrap-cors handler :access-control-allow-origin [#"https://app\\.example\\.com"])'],
    { ...CLJ, category: 'CORS Misconfiguration', owasp: MISCONF }),
  r('clj-redirect-request', 'Redirect to a URL from the request', 'CWE-601', 'medium', 'high',
    new RegExp(String.raw`\((?:ring\.util\.response\/|response\/|resp\/|r\/)?redirect\s+${REQ}`),
    'The redirect target is taken from the request, so links on your domain can forward users to phishing pages.',
    'Redirect only to relative paths you validate or to an allowlist of targets.',
    ['(redirect (get-in req [:params :next]))', '(response/redirect (:return-to (:params req)))'],
    ['(redirect "/dashboard")'],
    { ...CLJ, category: 'Open Redirect', owasp: BAC }),

  // ================================================================ Files, HTTP, XML, TLS
  r('clj-file-request', 'File path or resource taken from the request', 'CWE-22', 'high', 'high',
    new RegExp(String.raw`\((?:clojure\.java\.io\/|io\/)?(?:file|resource|input-stream|reader|delete-file|make-parents|as-file)\s+(?:\(str\s+)?(?:(?:"[^"\n]*"|[\w.-]+)\s+){0,4}${REQ}|\((?:slurp|spit)\s+(?:\(str\s+)?(?:(?:"[^"\n]*"|[\w.-]+)\s+){0,4}${REQ}|\((?:ring\.util\.response\/|response\/)?(?:file-response|resource-response)\s+${REQ}`),
    'The client chooses which file is read or written (../ sequences, absolute paths; slurp also fetches URLs).',
    'Keep only the file name ((.getName (io/file x))), check it against an allowlist and resolve it under a fixed directory.',
    ['(slurp (io/file "docs" (get-in req [:params :name])))', '(file-response (:path (:params req)) {:root "public"})'],
    ['(slurp (io/file "docs" (allowed-docs (get-in req [:params :name]))))', '(io/resource "templates/home.html")'],
    { ...CLJ, category: 'Path Traversal', owasp: BAC }),
  r('clj-http-request-url', 'Server-side HTTP request to a URL from the request', 'CWE-918', 'high', 'high',
    new RegExp(String.raw`\((?:client|http|clj-http\.client|org\.httpkit\.client|hk|aleph\.http)\/(?:get|post|put|delete|head|request)\s+${REQ}|\(slurp\s+${REQ}`),
    'The server fetches a URL chosen by the client, reaching internal services and cloud metadata endpoints.',
    'Parse the URL, compare the host to an allowlist and block private address ranges before fetching.',
    ['(http/get (get-in req [:params :url]))', '(client/post (:callback (:params req)) {:body payload})'],
    ['(http/get "https://api.partner.example/v1/rates")'],
    { ...CLJ, category: 'Server-Side Request Forgery', owasp: SSRF }),
  r('clj-http-insecure', 'HTTP client accepts any TLS certificate', 'CWE-295', 'high', 'high',
    /:insecure\?\s+true\b/,
    'clj-http / http-kit skip certificate validation, so a man in the middle can read or change the traffic.',
    'Remove :insecure? true; trust a private CA with :trust-store instead.',
    ['(client/get url {:insecure? true})', '(http/request {:url u :method :get :insecure? true})'],
    ['(client/get url {:trust-store "certs/corp.jks" :trust-store-pass pass})'],
    { ...CLJ, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }),
  r('clj-xml-external-entities', 'XML parsed with DTD support or from the request', 'CWE-611', 'high', 'medium',
    new RegExp(String.raw`:support-dtd\s+true\b|\((?:clojure\.xml\/|xml\/)parse\s[^\n]{0,80}?${REQ}`),
    'Parsing client XML with DTDs enabled (clojure.xml uses the default SAX parser) lets external entities read files or reach internal URLs (XXE).',
    'Use clojure.data.xml with :support-dtd false (the default) or configure the SAX parser to disallow DOCTYPE declarations.',
    ['(xml/parse (:body req))', '(data.xml/parse rdr :support-dtd true)'],
    ['(data.xml/parse rdr :support-dtd false)'],
    { ...CLJ, category: 'XXE', owasp: MISCONF }),

  // ================================================================ Crypto, randomness, secrets, REPL
  ...makeRuleSet({ ...CLJ, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('clj-weak-hash', 'MD5 or SHA-1 hash used', 'CWE-328', 'medium', 'high',
      /\(MessageDigest\/getInstance\s+"(?:MD5|MD2|SHA-?1|SHA)"\)|\((?:digest|buddy\.core\.hash|hash)\/(?:md5|sha-1|sha1)\s/i,
      'MD5 and SHA-1 are broken for collisions and far too fast for passwords.',
      'Use SHA-256 for integrity (buddy.core.hash/sha256) and buddy.hashers/derive (bcrypt / argon2) for passwords.',
      ['(MessageDigest/getInstance "MD5")', '(digest/md5 password)', '(hash/sha1 payload)'],
      ['(MessageDigest/getInstance "SHA-256")', '(hashers/derive password {:alg :argon2id})']),
    r('clj-weak-cipher', 'Weak cipher or ECB mode used', 'CWE-327', 'high', 'high',
      /\(Cipher\/getInstance\s+"(?:(?:DES|DESede|RC2|RC4|ARCFOUR|Blowfish)(?:\/\w+\/\w+)?|AES|\w+\/ECB\/\w+)"\)/i,
      'DES, 3DES, RC2, RC4 and Blowfish are weak, and "AES" alone means ECB, which leaks patterns in the data.',
      'Use "AES/GCM/NoPadding" with a random 12-byte IV (or buddy.core.crypto with AES-GCM).',
      ['(Cipher/getInstance "DES/CBC/PKCS5Padding")', '(Cipher/getInstance "AES")', '(Cipher/getInstance "AES/ECB/PKCS5Padding")'],
      ['(Cipher/getInstance "AES/GCM/NoPadding")'])
  ]),
  r('clj-random-for-secret', 'rand or rand-int used to build a secret', 'CWE-338', 'medium', 'medium',
    /(?<![\w-])[\w-]{0,30}(?:token|password|passwd|secret|salt|nonce|otp|session-id|api-key|reset-code|pin)\s+\((?:str\s+\(|apply\s+str\s+\(\s*repeatedly\s+\d+\s+#?\(|format\s+"[^"\n]*"\s+\()?(?:rand-int|rand|rand-nth|shuffle)\b/,
    'clojure.core/rand uses java.util.Random, which is predictable; tokens and codes made with it can be guessed.',
    'Use java.security.SecureRandom or buddy.core.nonce/random-bytes and encode the bytes.',
    ['(let [token (str (rand-int 1000000))]', '(def reset-code (apply str (repeatedly 6 #(rand-int 10))))'],
    ['(let [token (codecs/bytes->hex (nonce/random-bytes 32))]', '(let [delay-ms (rand-int 500)]'],
    { ...CLJ, category: 'Insecure Randomness', owasp: CRYPTO }),
  ...makeRuleSet({ ...CLJ, category: 'Hardcoded Secrets', owasp: AUTH, cwe: 'CWE-798' }, [
    r('clj-hardcoded-secret', 'Password or secret written as a literal', 'CWE-798', 'high', 'medium',
      /:(?:password|pass|pwd|secret|api-key|apikey|token|client-secret|access-key|secret-key|private-key)\s+"(?!(?:changeme|change-me|password|secret|example|placeholder|dummy|test|x{3,}|\*{3,})")[^"\s]{4,}"|\(def\s+[\w-]*(?:password|secret|api-key|token)\s+"(?!(?:changeme|password|secret)")[^"\s]{4,}"/,
      'The credential is stored in the code and in every jar built from it.',
      'Read it from the environment or a secrets manager (System/getenv, aero #env, Vault).',
      ['(def db {:dbtype "postgresql" :dbname "shop" :user "app" :password "Sh0p-2024!"})', '(def api-key "a8f5f167f44f4964e6c998dee827110c")'],
      ['(def db {:dbtype "postgresql" :dbname "shop" :user "app" :password (System/getenv "DB_PASSWORD")})', '(def password-label "Enter your password")']),
    r('clj-jwt-hardcoded-secret', 'JWT signed or verified with a literal secret', 'CWE-798', 'high', 'high',
      /\((?:jwt|buddy\.sign\.jwt|jws|buddy\.sign\.jws)\/(?:sign|unsign|encrypt|decrypt)\s+(?:\{[^{}\n]{0,200}\}|[^\s(){}]+)\s+"[^"\n]{8,}"/,
      'Anyone with the source can mint valid tokens for any user.',
      'Load the signing key from the environment or a key store and rotate it.',
      ['(jwt/sign {:user-id 42} "my-super-secret-key")', '(jwt/unsign token "my-super-secret-key" {:alg :hs256})'],
      ['(jwt/sign {:user-id 42} (System/getenv "JWT_SECRET"))'])
  ]),
  r('clj-repl-exposed', 'REPL server listening on all interfaces', 'CWE-306', 'critical', 'high',
    /\((?:nrepl\.server\/|nrepl\/)?start-server\b[^\n]{0,200}:bind\s+"(?:0\.0\.0\.0|::)"|:address\s+"0\.0\.0\.0"[^}\n]{0,200}clojure\.core\.server\/repl|clojure\.core\.server\/repl[^}\n]{0,200}:address\s+"0\.0\.0\.0"/,
    'An nREPL or socket REPL reachable from the network gives anyone who connects full code execution in the process, without authentication.',
    'Bind REPL servers to 127.0.0.1 and reach them through an SSH tunnel; never enable them in production images.',
    ['(nrepl/start-server :bind "0.0.0.0" :port 7888)', '{:port 5555 :address "0.0.0.0" :accept clojure.core.server/repl}'],
    ['(nrepl/start-server :bind "127.0.0.1" :port 7888)'],
    { ...CLJ, category: 'Broken Authentication', owasp: AUTH })
];
