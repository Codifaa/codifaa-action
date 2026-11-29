'use strict';

module.exports = [
  // ---------- NoSQL Injection ----------
  {
    id: 'nosqli-js-mongo-where',
    title: 'MongoDB $where operator with user input',
    category: 'NoSQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-943',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    pattern: /['"]?\$where['"]?\s*:\s*(?:req\.|`[^`\n]*\$\{|(["'])(?:(?!\1)[^\n])*\1\s*\+)/,
    description: 'MongoDB\'s `$where` operator executes server-side JavaScript. Inserting user input into it (directly, by concatenation or in a template literal) allows code injection, not just query injection.',
    remediation: 'Avoid `$where`; use standard MongoDB query operators (or `$expr`) with values passed separately.'
  },
  {
    id: 'nosqli-js-mongo-object-body',
    title: 'MongoDB filter built directly from req.body or req.query',
    category: 'NoSQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-943',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    pattern: /^(?![^\n]*\b(?:createHmac|createHash|createCipheriv|createDecipheriv|createSign|createVerify)\s*\()[^\n]*?\.(?:find|findOne|findOneAndUpdate|findOneAndDelete|findOneAndReplace|update|updateOne|updateMany|deleteOne|deleteMany|countDocuments|exists)\s*\(\s*req\.(?:body|query)\s*[,)]/,
    description: 'Passing `req.body` or `req.query` directly as a MongoDB filter lets an attacker inject operators (`$ne`, `$gt`, `$where`...) to bypass authentication or exfiltrate data.',
    remediation: 'Explicitly build the filter object from expected fields, casting each value to the expected type; never pass `req.body` or `req.query` as-is.'
  },
  {
    id: 'nosqli-python-pymongo-raw',
    title: 'PyMongo query with an unvalidated request dictionary',
    category: 'NoSQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-943',
    severity: 'high',
    languages: ['python'],
    pattern: /\.(?:find|find_one|find_one_and_update|find_one_and_delete|update_one|update_many|delete_one|delete_many|count_documents)\s*\(\s*request\.(?:json|form|args|values|get_json\s*\(\s*\)|(?:form|args|values)\.to_dict\s*\(\s*\))\s*[,)]/,
    description: 'A MongoDB query dictionary taken directly from an HTTP request allows injecting MongoDB operators (`$ne`, `$regex`, `$where`...) as keys or values.',
    remediation: 'Extract and validate each field individually (casting to the expected type) before building the MongoDB filter.'
  },

  // ---------- LDAP Injection ----------
  {
    id: 'ldapi-java-search-filter',
    title: 'LDAP filter built via concatenation',
    category: 'LDAP Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-90',
    severity: 'high',
    languages: ['java'],
    pattern: /(?:\.search\s*\((?:\s*(?:"[^"\n]*"|[\w.]+(?:\(\s*\))?)\s*,){0,3}\s*|\bString\s+\w*[Ff]ilter\w*\s*=\s*)(?:"\([^"\n]*"\s*\+|String\.format\s*\(\s*"\([^"\n]*%s)(?![^;\n]*(?:filterEncode|encodeForLDAP|escapeLDAPSearchFilter|escapeLdap|LdapEncoder|Filter\.encodeValue))/,
    description: 'An LDAP search filter built via string concatenation or String.format lets an attacker inject LDAP metacharacters (`*`, `)`, `(`) to alter search logic or bypass authentication.',
    remediation: 'Escape LDAP special characters in every user value (RFC 4515, e.g. Spring `LdapEncoder.filterEncode`), or use filter arguments such as JNDI `search(base, "(uid={0})", new Object[]{user}, controls)`.'
  },
  {
    id: 'ldapi-csharp-directory-search',
    title: 'DirectorySearcher.Filter with a concatenated string',
    category: 'LDAP Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-90',
    severity: 'high',
    languages: ['csharp'],
    pattern: /\.Filter\s*=\s*(?:"[^"\n]*"\s*\+|\$@?"[^"\n]*\{|@\$"[^"\n]*\{|[Ss]tring\.Format\s*\(\s*@?"[^"\n]*\{0)(?![^;\n]*(?:LdapFilterEncode|FilterEncode|EscapeLdap|LdapEscape))/,
    description: 'An LDAP filter assigned via concatenation, string interpolation or String.Format is vulnerable to LDAP metacharacter injection.',
    remediation: 'Escape user values (`\\`, `*`, `(`, `)`, NUL) before inserting them into the LDAP filter, e.g. with `Encoder.LdapFilterEncode`.'
  },
  {
    id: 'ldapi-php-ldap-search',
    title: 'ldap_search with an unescaped superglobal',
    category: 'LDAP Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-90',
    severity: 'high',
    languages: ['php'],
    pattern: /\bldap_(?:search|list|read)\s*\((?![^;\n]*ldap_escape)[^;\n]*\$_(?:GET|POST|REQUEST|COOKIE)\b/,
    description: 'An HTTP request value inserted directly into an `ldap_search`/`ldap_list`/`ldap_read` filter enables LDAP injection.',
    remediation: 'Use `ldap_escape($value, "", LDAP_ESCAPE_FILTER)` on every user value before building the search filter.'
  },
  {
    id: 'ldapi-python-search-s-concat',
    title: 'LDAP search filter built via f-string, % or concatenation (Python)',
    category: 'LDAP Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-90',
    severity: 'high',
    languages: ['python'],
    pattern: /(?:\.search_(?:s|st|ext|ext_s)\s*\([^\n]{0,200}?|\bsearch_filter\s*=\s*)(?:f['"]\([^'"\n]*\{|['"]\([^'"\n]*['"]\s*(?:%|\+|\.format\s*\())(?![^\n]*(?:escape_filter_chars|filter_format))/,
    description: 'An LDAP search filter (python-ldap `search_s`, ldap3 `search_filter`) built with an f-string, `%` formatting or concatenation lets an attacker inject LDAP metacharacters to alter search logic or bypass authentication.',
    remediation: 'Escape every user value with `ldap.filter.escape_filter_chars()` or build the filter with `ldap.filter.filter_format()` (ldap3: `escape_filter_chars` from `ldap3.utils.conv`).'
  },
  {
    id: 'ldapi-node-ldapjs-concat',
    title: 'LDAP filter string built from request data',
    category: 'LDAP Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-90',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    pattern: /\bfilter\s*:\s*(?:`\([^`\n]*\$\{\s*req\.|['"]\([^'"\n]*['"]\s*\+\s*req\.)/,
    description: 'Building an LDAP filter string by interpolating or concatenating request data directly allows LDAP metacharacter injection.',
    remediation: 'Build the filter with ldapjs filter objects (`new EqualityFilter({ attribute, value })`) or escape LDAP special characters in every user value.'
  },

  // ---------- XPath Injection ----------
  {
    id: 'xpathi-java-xpath-evaluate',
    title: 'XPath.evaluate with a concatenated expression',
    category: 'XPath Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-643',
    severity: 'high',
    languages: ['java'],
    pattern: /\bxpath\.(?:evaluate|compile)\s*\(\s*(?:"[^"\n]*"\s*\+|String\.format\s*\(\s*"[^"\n]*%s)/i,
    description: 'An XPath expression built via concatenation or String.format with user input allows altering the query logic to access unauthorized nodes of the XML document.',
    remediation: 'Use bound XPath variables (`XPathVariableResolver` with `$name` in the expression) instead of concatenating values into the expression.'
  },
  {
    id: 'xpathi-csharp-selectnodes',
    title: 'SelectNodes/SelectSingleNode with a concatenated string',
    category: 'XPath Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-643',
    severity: 'high',
    languages: ['csharp'],
    pattern: /\.Select(?:SingleNode|Nodes)\s*\(\s*(?:"[^"\n]*"\s*\+|\$@?"[^"\n]*\{|@\$"[^"\n]*\{|[Ss]tring\.Format\s*\(\s*@?"[^"\n]*\{0)/,
    description: 'Concatenating or interpolating user input into an XPath expression allows altering the query and accessing unintended data in the XML document.',
    remediation: 'Compile the expression with XPath variables (`XPathExpression` plus a custom `XsltContext`), or strictly validate the input against an allowlist before building the expression.'
  },

  // ---------- CRLF / Header Injection ----------
  {
    id: 'crlf-js-set-header',
    title: 'HTTP header set from unfiltered user input',
    category: 'CRLF / Header Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-113',
    severity: 'medium',
    confidence: 'low',
    languages: ['javascript', 'typescript'],
    pattern: /\bres\.(?:setHeader|header|set|append)\s*\(\s*[^,\n]+,\s*req\.(?:query|body|params)\b/,
    description: 'A response header value taken directly from the request is attacker-controlled. Node.js rejects raw CR/LF in header values, so response splitting needs an old runtime or a proxy that decodes them, but the value still lets an attacker inject cookies (`Set-Cookie`), spoof `Content-Disposition` file names or reflect CORS headers.',
    remediation: 'Validate the value against the expected format (reject any `\\r` or `\\n`), or encode it for the header (e.g. `content-disposition` for file names) before setting it.'
  },
  {
    id: 'crlf-java-set-header',
    title: 'HttpServletResponse.setHeader with a request parameter',
    category: 'CRLF / Header Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-113',
    severity: 'medium',
    languages: ['java'],
    pattern: /\b(?:\w*[Rr]esponse|resp)\.(?:setHeader|addHeader)\s*\([^;\n]*?\b(?:request|req)\.getParameter\s*\((?![^;\n]*(?:replaceAll|replace\s*\(|encode|sanitiz|strip))/,
    description: 'A value from `getParameter()` inserted directly into an HTTP header may contain `\\r\\n` characters, enabling header injection or response splitting on containers that do not filter them.',
    remediation: 'Validate the value against the expected format or strip line breaks (`value.replaceAll("[\\\\r\\\\n]", "")`) before using it in a response header.'
  },
  {
    id: 'crlf-python-set-header',
    title: 'Flask/Django response header built from user input',
    category: 'CRLF / Header Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-113',
    severity: 'medium',
    confidence: 'low',
    languages: ['python'],
    pattern: /\bresponse(?:\.headers)?\s*\[[^\]\n]+\]\s*=\s*request\.(?:args|form|values|GET|POST|cookies|COOKIES)\b(?![^\n]*\.replace\s*\()/,
    description: 'Assigning a request value directly to a response header gives the client control over that header. Recent Werkzeug and Django reject line breaks, but older versions allow CRLF injection, and the value can still spoof headers such as `Content-Disposition` or `Access-Control-Allow-Origin`.',
    remediation: 'Validate the value against the expected format (and strip `\\r`/`\\n`) before assigning it to an HTTP header.'
  },

  // ---------- CSV Injection ----------
  {
    id: 'csvi-generic-writerow-user-input',
    title: 'CSV export with a cell that may start with = + - @',
    category: 'CSV Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1236',
    severity: 'low',
    confidence: 'low',
    languages: ['python', 'php', 'java', 'ruby'],
    pattern: /(?:\bwriterows?\s*\(|\bfputcsv\s*\(\s*\$\w+\s*,|\.writeNext\s*\(|\bcsv\s*<<)(?![^\n]*(?:saniti[sz]e|escape|neutrali[sz]e|safe_?cell|csv_?safe))(?!\s*(?:new\s+String\s*\[\s*\]\s*)?[[{(]?\s*(?:['"][^'"\n]*['"]\s*(?:,\s*)?)+[\]})]?\s*\)?\s*;?\s*$)/,
    description: 'A CSV row built from data values (not just constant headers) is written without formula neutralization. If any cell comes from users, a value such as `=HYPERLINK(...)` or `=CMD(...)` is executed as a formula when the export is opened in Excel/Sheets (CSV Injection). Review where the values come from.',
    remediation: "Prefix any cell starting with `=`, `+`, `-`, `@`, tab or carriage return with a single quote before writing it (for example in a `sanitize_cell` helper applied to every value)."
  },

  // ---------- Mass Assignment ----------
  {
    id: 'massassign-js-object-assign-body',
    title: 'Request body copied wholesale into a model (mass assignment)',
    category: 'Mass Assignment',
    owasp: 'A04:2021 – Insecure Design',
    cwe: 'CWE-915',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    pattern: /^(?![^\n]*\b(?:createHmac|createHash|createCipheriv|createDecipheriv|createSign|createVerify)\s*\()[^\n]*?(?:Object\.assign\s*\(\s*[\w.]+\s*,\s*req\.body\s*\)|\.\.\.\s*req\.body\b(?!\s*\.)|\bnew\s+[A-Z]\w*\s*\(\s*req\.body\s*\)|\b[A-Z]\w*\.(?:create|build|insertMany|bulkCreate)\s*\(\s*req\.body\s*[,)]|\.(?:findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|update)\s*\([^;\n]{0,120}?,\s*req\.body\s*[,)]|\.(?:set|update)\s*\(\s*req\.body\s*\)|\b(?:data|\$set)\s*:\s*req\.body\s*[,}])/,
    description: 'Merging, spreading or saving `req.body` as a whole into a model object (user, order...) lets an attacker set unintended sensitive fields (e.g. `isAdmin: true`, `role: "admin"`, `balance`).',
    remediation: 'Explicitly build an allowlist of fields permitted to be updated from the request (destructuring or `_.pick(req.body, [...])`).'
  },
  {
    id: 'massassign-rails-permit-bang',
    title: 'params.permit! (allows every parameter)',
    category: 'Mass Assignment',
    owasp: 'A04:2021 – Insecure Design',
    cwe: 'CWE-915',
    severity: 'critical',
    languages: ['ruby'],
    pattern: /\bparams\b[^\n;]{0,80}?\.permit!/,
    description: '`permit!` completely disables Rails\' Strong Parameters protection and allows EVERY field sent by the client, including unintended sensitive fields.',
    remediation: 'Explicitly list the allowed fields: `params.require(:user).permit(:name, :email)`.'
  },
  {
    id: 'massassign-csharp-model-bind',
    title: 'TryUpdateModel without a property allowlist',
    category: 'Mass Assignment',
    owasp: 'A04:2021 – Insecure Design',
    cwe: 'CWE-915',
    severity: 'medium',
    languages: ['csharp'],
    pattern: /\b(?:Try)?UpdateModel(?:Async)?\s*(?:<\w+>)?\s*\(\s*\w+\s*\)/,
    description: 'Calling `TryUpdateModel`/`UpdateModel` without explicitly specifying allowed properties binds ALL model properties from the incoming request.',
    remediation: 'Specify the allowed properties: `TryUpdateModelAsync<T>(model, "", m => m.Name, m => m.Email)` or bind to a dedicated view model.'
  },

  // ---------- SSTI (languages not covered by xss.js) ----------
  {
    id: 'ssti-java-freemarker',
    title: 'FreeMarker template compiled from a dynamic string',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    confidence: 'medium',
    languages: ['java'],
    pattern: /new\s+Template\s*\(\s*(?:"[^"\n]*"|\w+)\s*,\s*new\s+StringReader\s*\((?!\s*")/,
    description: 'Compiling a FreeMarker template from a string held in a variable allows Server-Side Template Injection if that string contains user input, often exploitable as code execution (`?new()`, `freemarker.template.utility.Execute`).',
    remediation: 'Load templates only from static project files (`cfg.getTemplate("name.ftl")`), never from a string built with user input; pass user data as the data model.'
  },
  {
    id: 'ssti-csharp-razor-compile',
    title: 'Dynamic Razor compilation of a template string',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    confidence: 'medium',
    languages: ['csharp'],
    pattern: /\bRazor\.(?:Compile|Parse)\s*\((?!\s*@?")|\.RunCompile\s*\((?!\s*@?")|\bCompileRenderStringAsync\s*\(\s*[^,\n]+,(?!\s*@?")/,
    description: 'Compiling and executing a Razor template whose source is held in a variable (RazorEngine `RunCompile`/`Parse`, RazorLight `CompileRenderStringAsync`) allows Server-Side Template Injection, with .NET code execution, if that source contains user input.',
    remediation: 'Never compile a Razor template from user input; render precompiled views or cached template keys (`Engine.Razor.Run("key", ...)`) and pass user data as the model.'
  },
  {
    id: 'ssti-node-handlebars-compile',
    title: 'Handlebars.compile on a request-supplied template',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:[Hh]andlebars|hbs)\.(?:compile|precompile)\s*\(\s*(?:req\.|`[^`\n]*\$\{\s*req\.)/,
    description: 'Compiling a Handlebars template directly from request data allows Server-Side Template Injection, potentially leading to remote code execution via known Handlebars gadget chains.',
    remediation: 'Only compile templates from static, trusted files; pass user data as template variables, never as the template source itself.'
  },
  {
    id: 'ssti-node-pug-render',
    title: 'Pug/Jade render() with a dynamic template string',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    pattern: /\b(?:pug|jade)\.(?:render|compile)\s*\(\s*(?:req\.|`[^`\n]*\$\{\s*req\.)/,
    description: 'Rendering or compiling a Pug/Jade template built from request data allows Server-Side Template Injection. Pug templates can execute arbitrary JavaScript, making this a direct code execution vector.',
    remediation: 'Only render precompiled, static template files (`pug.renderFile`); pass user data as locals, never as the template source.'
  },
  {
    id: 'ssti-node-ejs-render',
    title: 'ejs.render() with a dynamic template string',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    pattern: /\bejs\.(?:render|compile)\s*\(\s*(?:req\.|`[^`\n]*\$\{\s*req\.)/,
    description: 'Rendering or compiling an EJS template built directly from request data allows Server-Side Template Injection, since EJS templates can embed and execute arbitrary JavaScript.',
    remediation: 'Only render precompiled, static template files (`ejs.renderFile`); pass user data as locals, never as the template source.'
  },

  // ---------- Log4Shell-style expression-language injection ----------
  {
    id: 'log4shell-jndi-lookup-pattern',
    title: 'Logged value that could carry a JNDI lookup (Log4Shell pattern)',
    category: 'Expression Language Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-917',
    severity: 'high',
    confidence: 'low',
    languages: ['java'],
    pattern: /\blog(?:ger)?\.(?:info|warn|error|debug|trace|fatal)\s*\((?![^;\n]*(?:sanitiz|escape|encode|replace))[^;\n]*?\b(?:request|req)\.getHeader\s*\(/i,
    description: 'Logging a raw HTTP header is exactly the shape of the Log4Shell (CVE-2021-44228) vulnerability: Log4j 2.0-beta9 to 2.14.1 evaluates `${jndi:ldap://...}` sequences found inside logged strings, leading to remote code execution. On patched libraries the risk is log forging, so check the Log4j version in use.',
    remediation: 'Upgrade Log4j to 2.17.1 or later (or remove the JndiLookup class), and avoid logging raw, unvalidated header values; sanitize line breaks and `${` sequences first.'
  },
  {
    id: 'java-reflection-classforname-injection',
    title: 'Class.forName with a request-derived class name',
    category: 'Unsafe Reflection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-470',
    severity: 'critical',
    languages: ['java'],
    pattern: /(?:\bClass\.forName|\.loadClass)\s*\(\s*\w*(?:request|req)\.get(?:Parameter|Header)\s*\(/,
    description: 'Loading a class whose name comes directly from user input lets an attacker load and instantiate arbitrary classes available on the classpath (unsafe reflection), a common step toward code execution.',
    remediation: 'Map the user value to a class through a strict allowlist (e.g. a `Map<String, Class<?>>`) instead of calling `Class.forName` on it.'
  },
  {
    id: 'java-hibernate-native-query-concat',
    title: 'Hibernate createNativeQuery built via concatenation',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['java'],
    pattern: /createNativeQuery\s*\(\s*(?:"[^"\n]*"\s*\+|String\.format\s*\(\s*"[^"\n]*%s)/,
    description: 'Building a native SQL query via concatenation or String.format bypasses Hibernate\'s usual parameter binding, exposing the same SQL injection risk as raw JDBC.',
    remediation: 'Use named or positional parameters (`setParameter`) instead of concatenating values into the native query string.'
  },

  // ---------- Ruby dynamic dispatch / object injection ----------
  {
    id: 'ruby-send-dynamic-method',
    title: '.send with a user-controlled method name',
    category: 'Unsafe Reflection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-470',
    severity: 'high',
    languages: ['ruby'],
    pattern: /(?:\.|\b)(?:send|__send__|public_send|try)\s*\(\s*(?:params\[|"[^"\n]*#\{\s*params\[)/,
    description: '`.send` calls a method by name, bypassing Ruby\'s `private` access checks (`public_send` and `try` still reach every public method). If the method name comes from user input, an attacker can invoke unintended methods such as `destroy` or `update_columns`.',
    remediation: 'Validate the method name against an explicit allowlist (or map it with a `case`) before dispatching; `public_send` alone is not enough.'
  },
  {
    id: 'ruby-constantize-user-input',
    title: '.constantize on a user-controlled string',
    category: 'Unsafe Reflection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-470',
    severity: 'critical',
    languages: ['ruby'],
    pattern: /\bparams\[[^\]\n]+\](?:\.\w+){0,3}?\.(?:safe_)?constantize\b|\bconst_get\s*\(\s*params\[/,
    description: '`.constantize` (and `const_get`) turns a string into a live Ruby constant (often a class), which can then be instantiated. On a user-controlled string, this allows instantiating arbitrary classes available in the application (object injection).',
    remediation: 'Map the string to a class through an explicit allowlist (e.g. `{ "pdf" => PdfExporter }.fetch(params[:type])`) instead of calling `.constantize` on it.'
  },
  {
    id: 'ruby-render-inline-user-input',
    title: 'render inline: with user-controlled content',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    languages: ['ruby'],
    pattern: /\brender\s*\(?\s*(?:inline:|:inline\s*=>)\s*(?:params\[|"[^"\n]*#\{\s*params\[)/,
    description: '`render inline:` compiles and executes its argument as an ERB template. If that string comes from user input, this is Server-Side Template Injection with direct code execution.',
    remediation: 'Never pass user input to `render inline:`; render a static template and pass user data as a local variable instead (`render inline: "<%= title %>", locals: { title: params[:title] }`).'
  }
];
