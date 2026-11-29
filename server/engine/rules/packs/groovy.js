'use strict';

/**
 * Groovy: language features (GString execute, GroovyShell, Eval), Grails
 * controllers, Jenkins pipelines (Jenkinsfile) and Gradle build scripts.
 */
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';
const SUPPLY = 'A06:2021 – Vulnerable and Outdated Components';

const GR = { languages: ['groovy'] };

module.exports = [
  // ---------------------------------------------------------------- code and command execution
  ...makeRuleSet({ ...GR, category: 'Code Injection', owasp: INJ, cwe: 'CWE-95' }, [
    r('groovy-dynamic-evaluation', 'Groovy code evaluated from a variable', 'CWE-95', 'high', 'medium',
      /\bnew\s+GroovyShell\s*\([^)\n]*\)\s*\.(?:evaluate|parse|run)\s*\(\s*(?!["']{1}[^"'$\n]*["']\s*\))|\bEval\.(?:me|x|xy|xyz)\s*\((?!\s*["'][^"'$\n]*["']\s*\))|\b(?:shell|groovyShell)\.(?:evaluate|parse)\s*\((?!\s*["'][^"'$\n]*["']\s*\))/,
      'The evaluated text is Groovy code with full access to the JVM; if users can influence it, they can run anything.',
      'Do not evaluate user input. If scripting is required, use SecureASTCustomizer with a sandbox and an allowlist.',
      ['def result = new GroovyShell().evaluate(params.expr)', 'def v = Eval.me(formula)'],
      ['def v = Eval.me("1 + 1")']),
    r('groovy-template-engine-dynamic', 'Groovy template created from dynamic text', 'CWE-1336', 'high', 'medium',
      /\bnew\s+(?:SimpleTemplateEngine|GStringTemplateEngine|StreamingTemplateEngine|MarkupTemplateEngine)\s*\([^)\n]*\)\s*\.createTemplate\s*\((?!\s*["'][^"'$\n]*["']\s*\))(?!\s*new\s+File)/,
      'Groovy templates run embedded code (${...} and <% %>), so a template string controlled by users is code execution.',
      'Load templates from files you ship and pass user values in the binding.',
      ['def t = new SimpleTemplateEngine().createTemplate(params.template).make(binding)'],
      ['def t = new SimpleTemplateEngine().createTemplate(new File("templates/mail.tpl")).make(binding)'],
      { category: 'Server-Side Template Injection', cwe: 'CWE-1336' }),
    r('groovy-class-forname-params', 'Class loaded by a name from request parameters', 'CWE-470', 'high', 'high',
      /\bClass\.forName\s*\(\s*params\./,
      'The request chooses which class is loaded and instantiated.',
      'Map the parameter to an explicit set of allowed classes.',
      ['def handler = Class.forName(params.type).newInstance()'],
      ['def handler = HANDLERS[params.type] ?: DefaultHandler'],
      { category: 'Unsafe Reflection', cwe: 'CWE-470' })
  ]),
  ...makeRuleSet({ ...GR, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('groovy-gstring-execute', 'Command built from a GString and executed', 'CWE-78', 'high', 'medium',
      /"[^"\n]*\$\{?[\w.]+\}?[^"\n]*"\s*\.execute\s*\(|"[^"\n]*"\s*\+\s*[\w.]+\s*\)?\s*\.execute\s*\(/,
      'String.execute() splits the command on spaces; interpolated values can add arguments, and with "sh -c" whole commands.',
      'Use the list form: ["convert", input, output].execute().',
      ['def proc = "convert ${input} out.png".execute()', 'def out = ("ping -c 1 " + host).execute().text'],
      ['def proc = ["convert", input, "out.png"].execute()']),
    r('jenkins-sh-params-interpolation', 'Pipeline step interpolates build parameters into a shell command', 'CWE-78', 'high', 'high',
      /\b(?:sh|bat|powershell|pwsh)\s*\(?\s*(?:script\s*:\s*)?"[^"\n]*\$\{?\s*params\./,
      'Anyone who can start the build can put shell syntax in the parameter, and Groovy interpolation pastes it into the command.',
      'Use single quotes so the shell reads the value from the environment: sh \'git checkout "$BRANCH"\' with environment { BRANCH = params.BRANCH }.',
      ['sh "git checkout ${params.BRANCH}"', 'bat "deploy.cmd ${params.TARGET}"'],
      ['sh \'git checkout "$BRANCH"\'']),
    r('jenkins-sh-secret-interpolation', 'Secret interpolated into a pipeline shell command', 'CWE-532', 'medium', 'medium',
      /\b(?:sh|bat|powershell|pwsh)\s*\(?\s*(?:script\s*:\s*)?"[^"\n]*\$\{?\s*(?:env\.)?\w*(?:PASS(?:WORD)?|TOKEN|SECRET|API_?KEY|CREDENTIALS?)\b/i,
      'Groovy interpolation puts the secret into the command line, where it shows in process listings and can leak into logs.',
      'Use single-quoted strings and let the shell expand the variable: sh \'curl -u "$USER:$PASS" ...\'.',
      ['sh "curl -u admin:${API_TOKEN} https://api.example.com/deploy"'],
      ['sh \'curl -u "admin:$API_TOKEN" https://api.example.com/deploy\''],
      { category: 'Sensitive Data Exposure', owasp: LOGGING, cwe: 'CWE-532' })
  ]),
  r('groovy-sql-concat', 'groovy.sql.Sql query built by concatenation', 'CWE-89', 'high', 'medium',
    /\bsql\.(?:rows|execute|eachRow|firstRow|executeUpdate|executeInsert|query)\s*\(\s*(?:"[^"\n]*"\s*\+|'[^'\n]*'\s*\+|[^\n]*\bSql\.expand\s*\()/,
    'Concatenated strings (and Sql.expand) are sent as raw SQL; only GString placeholders are turned into bind parameters.',
    'Use a GString ("... WHERE id = ${id}") or explicit parameters (sql.rows("... WHERE id = ?", [id])).',
    ['def rows = sql.rows("SELECT * FROM users WHERE name = \'" + name + "\'")', 'sql.execute("DELETE FROM jobs WHERE id = ${Sql.expand(id)}")'],
    ['def rows = sql.rows("SELECT * FROM users WHERE name = ${name}")', 'def rows = sql.rows("SELECT * FROM users WHERE name = ?", [name])'],
    { ...GR, category: 'SQL Injection', owasp: INJ }),

  // ---------------------------------------------------------------- Grails
  r('grails-render-params', 'Grails render outputs a request parameter', 'CWE-79', 'high', 'medium',
    /\brender\s*\(?\s*(?:text\s*:\s*)?params\.\w+\b(?!\.encodeAs)/,
    'render writes the parameter into the response without HTML encoding.',
    'Render a GSP view (encoded by default) or encode with encodeAsHTML().',
    ['render params.message', 'render(text: params.q)'],
    ['render params.message.encodeAsHTML()', 'render(view: "show", model: [q: params.q])'],
    { ...GR, category: 'XSS', owasp: INJ }),
  r('grails-redirect-params', 'Redirect to a URL taken from request parameters', 'CWE-601', 'medium', 'high',
    /\bredirect\s*\(?\s*(?:url|uri)\s*:\s*params\./,
    'The redirect target is controlled by the request, which enables phishing links on your domain.',
    'Redirect to controller/action names, or validate the target against an allowlist.',
    ['redirect(url: params.next)'],
    ['redirect(controller: "home", action: "index")'],
    { ...GR, category: 'Open Redirect', owasp: BAC }),
  r('grails-mass-assignment', 'Domain object bound from all request parameters', 'CWE-915', 'medium', 'medium',
    /\bnew\s+[A-Z]\w*\s*\(\s*params\s*\)|\.properties\s*=\s*params\b|\bbindData\s*\(\s*\w+\s*,\s*params\s*\)/,
    'Every parameter is copied onto the object, including fields the form never showed (role, admin, owner).',
    'Bind an explicit list: bindData(user, params, [include: ["name", "email"]]) or use command objects.',
    ['def user = new User(params)', 'user.properties = params'],
    ['bindData(user, params, [include: ["name", "email"]])'],
    { ...GR, category: 'Mass Assignment', owasp: INTEG }),
  r('groovy-url-from-params', 'URL fetched from request parameters', 'CWE-918', 'high', 'high',
    /\bnew\s+URL\s*\(\s*params\.\w+|\bparams\.\w+\.toURL\s*\(\s*\)/,
    'The server fetches an address chosen by the client and can be used to reach internal services.',
    'Allow only known hosts and refuse private and link-local addresses.',
    ['def body = new URL(params.url).text'],
    ['def body = new URL("https://api.example.com/items/${id}").text'],
    { ...GR, category: 'Server-Side Request Forgery', owasp: SSRF }),
  r('groovy-file-from-params', 'File path built from request parameters', 'CWE-22', 'high', 'high',
    /\bnew\s+File\s*\([^)\n]*\bparams\.(?!(?:long|int|double|boolean|float|short|byte|date|list)\s*\()\w+/,
    'The request controls part of the path, so ../ sequences reach files outside the intended directory.',
    'Look files up by id, or take only the file name and verify the canonical path.',
    ['def f = new File("/srv/files/" + params.name)', 'response.outputStream << new File(dir, params.file).bytes'],
    ['def f = new File(dir, Document.get(params.long("id")).storedName)'],
    { ...GR, category: 'Path Traversal', owasp: BAC }),

  // ---------------------------------------------------------------- deserialization, XML, crypto
  r('groovy-object-input-stream', 'Java deserialization with ObjectInputStream', 'CWE-502', 'high', 'medium',
    /\bnew\s+ObjectInputStream\s*\(/,
    'readObject() can instantiate any serializable class; gadget chains turn crafted bytes into code execution.',
    'Use JSON (JsonSlurper) or set an ObjectInputFilter allowlist.',
    ['def obj = new ObjectInputStream(request.inputStream).readObject()'],
    ['def obj = new JsonSlurper().parse(request.inputStream)'],
    { ...GR, category: 'Insecure Deserialization', owasp: INTEG }),
  r('groovy-xml-doctype-allowed', 'XmlSlurper or XmlParser allows DOCTYPE declarations', 'CWE-611', 'high', 'high',
    /\bnew\s+Xml(?:Slurper|Parser)\s*\(\s*\w+\s*,\s*\w+\s*,\s*true\s*\)/,
    'With DOCTYPE allowed, external entities in the XML can read local files or reach internal hosts (XXE).',
    'Use the default constructor (DOCTYPE disallowed) or pass false as the third argument.',
    ['def xml = new XmlSlurper(false, true, true).parseText(body)'],
    ['def xml = new XmlSlurper().parseText(body)'],
    { ...GR, category: 'XXE', owasp: MISCONF }),
  r('groovy-weak-hash', 'MD5 or SHA-1 used from Groovy or Grails', 'CWE-328', 'medium', 'medium',
    /\.encodeAs(?:MD5|SHA1)\s*\(|\bMessageDigest\.getInstance\s*\(\s*["'](?:MD5|SHA-?1|MD2|MD4)["']\s*\)|\.md5\s*\(\s*\)/i,
    'MD5 and SHA-1 are broken for collision resistance and far too fast for passwords.',
    'Use SHA-256 for integrity and bcrypt/Argon2 (Spring Security PasswordEncoder) for passwords.',
    ['def hash = password.encodeAsMD5()', 'def md = MessageDigest.getInstance("SHA1")'],
    ['def hash = passwordEncoder.encode(password)', 'def md = MessageDigest.getInstance("SHA-256")'],
    { ...GR, category: 'Weak Cryptography', owasp: CRYPTO }),
  r('groovy-trust-all-certificates', 'TrustManager or HostnameVerifier that accepts everything', 'CWE-295', 'high', 'high',
    /\bvoid\s+checkServerTrusted\s*\([^)]*\)\s*\{\s*\}|\bsetDefaultHostnameVerifier\s*\(\s*\{\s*\w+\s*,\s*\w+\s*->\s*true\s*\}|\bNoopHostnameVerifier\b/,
    'Any certificate (or any host name) is accepted, so TLS traffic can be intercepted.',
    'Remove the custom trust logic; add private CAs to the trust store instead.',
    ['void checkServerTrusted(X509Certificate[] chain, String authType) {}', 'HttpsURLConnection.setDefaultHostnameVerifier({ host, session -> true } as HostnameVerifier)'],
    ['def ctx = SSLContext.getInstance("TLSv1.3")'],
    { ...GR, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }),
  r('groovy-insecure-random-secret', 'Secret generated with java.util.Random', 'CWE-338', 'medium', 'medium',
    /\b\w*(?:[tT]oken|[sS]ecret|[pP]assword|[nN]once|[sS]alt|[cC]ode|[pP]in)\s*=\s*[^\n]{0,120}?(?:\bnew\s+Random\s*\(|\bMath\.random\s*\(\s*\)|\bRandomStringUtils\.random\w*\s*\()/,
    'java.util.Random and RandomStringUtils are predictable; tokens made with them can be guessed.',
    'Use SecureRandom (for example new BigInteger(130, new SecureRandom())).',
    ['def resetToken = new Random().nextLong().toString()', 'def password = RandomStringUtils.randomAlphanumeric(12)'],
    ['def resetToken = new BigInteger(130, new SecureRandom()).toString(32)'],
    { ...GR, category: 'Insecure Randomness', owasp: CRYPTO }),

  // ---------------------------------------------------------------- Jenkins and Gradle configuration
  r('jenkins-csrf-protection-disabled', 'Jenkins CSRF protection (crumb issuer) disabled', 'CWE-352', 'high', 'high',
    /\bsetCrumbIssuer\s*\(\s*null\s*\)/,
    'Without a crumb issuer, any website a Jenkins user visits can trigger builds or change configuration.',
    'Keep the DefaultCrumbIssuer enabled.',
    ['Jenkins.instance.setCrumbIssuer(null)'],
    ['Jenkins.instance.setCrumbIssuer(new DefaultCrumbIssuer(true))'],
    { ...GR, category: 'CSRF', owasp: BAC }),
  r('gradle-repository-insecure-protocol', 'Dependency repository over HTTP', 'CWE-494', 'high', 'high',
    /\burl\s*(?:=\s*)?(?:\(\s*)?(?:uri\s*\(\s*)?["']http:\/\/|\ballowInsecureProtocol\s*(?:=\s*)?true\b/,
    'Artifacts downloaded over plain HTTP can be replaced in transit, injecting malicious code into the build.',
    'Use https:// repository URLs and remove allowInsecureProtocol.',
    ['maven { url "http://repo.example.com/maven2" }', 'maven { url = uri("http://nexus.internal/repository/releases")\n  allowInsecureProtocol = true }'],
    ['maven { url "https://repo.example.com/maven2" }'],
    { ...GR, category: 'Software Supply Chain', owasp: SUPPLY }),
  r('gradle-dynamic-dependency-version', 'Dependency with a dynamic version', 'CWE-829', 'medium', 'medium',
    /["'][\w.-]+:[\w.-]+:(?:\+|latest\.(?:release|integration|milestone)|[\d.]*\.\+)["']/,
    'Each build may download a different (possibly compromised or broken) version, so builds are neither reproducible nor reviewed.',
    'Pin exact versions and use dependency locking or verification metadata.',
    ['implementation "com.squareup.okhttp3:okhttp:4.+"', "implementation 'org.example:lib:latest.release'"],
    ['implementation "com.squareup.okhttp3:okhttp:4.12.0"'],
    { ...GR, category: 'Software Supply Chain', owasp: SUPPLY })
];
