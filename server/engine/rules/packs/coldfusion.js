'use strict';

// ColdFusion / CFML (Adobe ColdFusion and Lucee): tag pages (.cfm), components
// (.cfc) and cfscript.
//
// These rules look at the request value and the sink together: a #url.x# /
// #form.x# interpolation in a <cfquery> body, a request scope passed straight
// to a file, HTTP or eval function, and dangerous settings in Application.cfc.
// Values that go through variables first are handled by the data-flow pass
// (taint.js, rules in taint-sinks-more.js).
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const DESIGN = 'A04:2021 – Insecure Design';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const CF = { languages: ['coldfusion'] };

// request-controlled values: url, form and cookie scopes (dot or bracket
// access) and the CGI fields the client sends. A value passed through an
// encoder, or used as a key into an allowlist struct (actions[url.action]),
// isn't the raw request value.
const SANITIZER = String.raw`(?:encodeFor\w{1,20}|htmlEditFormat|htmlCodeFormat|xmlFormat|urlEncodedFormat|getFileFromPath|listLast|val|int|isValid|canonicalize)`;
const REQ_SCOPE = String.raw`(?:(?:url|form|cookie)(?:\.[a-z_]\w*|\[\s*["'][^"'\n]{1,60}["']\s*\])|cgi\.(?:http_referer|query_string|path_info|http_user_agent|http_host|http_x_forwarded_for|http_x_forwarded_host|request_uri|http_cookie|http_accept_language))`;
const REQ = String.raw`(?<![\w.$])(?<!\[\s*)(?<!${SANITIZER}\(\s*)${REQ_SCOPE}`;
// not inside a CFML tag's attributes (<cfqueryparam value="#url.id#">, <cfset x
// = "#url.x#">), those aren't SQL text or page output. (?=#) first so the
// lookbehind only runs where an interpolation starts.
const NOT_IN_CF_TAG = String.raw`(?=#)(?<!<cf[a-z]+\b[^>]{0,400})`;
// match is inside an open <tag> ... </tag> body
const INSIDE = (tag) => String.raw`(?<=<${tag}\b[^>]{0,400}>(?:[^<]|<(?!\/${tag}\b)){0,1500})`;
// match isn't inside a <tag> body (no unclosed opening tag before it, no
// closing tag after it)
const NOT_INSIDE = (tag) =>
  String.raw`(?<!<${tag}\b[^>]{0,400}>(?:[^<]|<(?!\/${tag}\b)){0,1500})(?!(?:[^<]|<(?!${tag}\b)){0,1500}<\/${tag}\b)`;
// A single # that opens an interpolation (## is an escaped hash).
const HASH_OPEN = String.raw`(?<!#)#(?!#)\s*`;
const HASH_VAR = String.raw`${HASH_OPEN}(?!encodeFor\w{1,20}\s*\(|\w{1,60}\s*\(\s*\)\s*#)[a-z_]`;
// A quoted string (attribute value or literal) with an interpolation that
// holds a request value: "#url.x#", "docs/#url.x#", "#expandPath('./' & url.x)#".
const STR_REQ = String.raw`(?:"[^"\n]*#[^#\n]{0,80}?${REQ}|'[^'\n]*#[^#\n]{0,80}?${REQ})`;
const re = (s) => new RegExp(s, 'i');

module.exports = [
  // ================================================================ SQL injection
  ...makeRuleSet({ ...CF, category: 'SQL Injection', owasp: INJ }, [
    r('cf-cfquery-request-value', 'Request value interpolated into a cfquery', 'CWE-89', 'critical', 'high',
      re(String.raw`${NOT_IN_CF_TAG}#\s*${REQ}\s*#${INSIDE('cfquery')}`),
      'A url, form, cookie or CGI value is written straight into the SQL text of a <cfquery>. ColdFusion only doubles single quotes, so numeric positions, ORDER BY, IN lists and backslash-escaping databases still let the request change the statement.',
      'Bind every value with <cfqueryparam value="#url.id#" cfsqltype="cf_sql_integer">; map sort columns to an allowlist of column names.',
      [
        { lang: 'coldfusion', code: '<cfquery name="q" datasource="#application.dsn#">\n  SELECT * FROM users WHERE id = #url.id#\n</cfquery>', line: 2 },
        { lang: 'coldfusion', code: '<cfquery name="q" datasource="app">\nSELECT name, price FROM products\nWHERE category = \'#form.category#\'\nORDER BY #url.sort#\n</cfquery>', line: 3 },
        { lang: 'coldfusion', code: '<cfquery name="q" datasource="app">\n  UPDATE prefs SET theme = \'x\' WHERE token = \'#cookie.remember_token#\'\n</cfquery>', line: 2 }
      ],
      [
        '<cfquery name="q" datasource="#application.dsn#">\n  SELECT * FROM users WHERE id = <cfqueryparam value="#url.id#" cfsqltype="cf_sql_integer">\n</cfquery>',
        '<cfquery name="q" datasource="app">\nSELECT * FROM users WHERE id = #val(url.id)#\n</cfquery>',
        '<cfquery name="q" datasource="app">\nSELECT id FROM t\n</cfquery>\n<cfoutput>#encodeForHTML(url.id)#</cfoutput>'
      ],
      { spansLines: true, windowSize: 30, prefilter: /<cfquery/i }),
    r('cf-cfquery-unparameterized-variable', 'Variable interpolated into a cfquery without cfqueryparam', 'CWE-89', 'high', 'medium',
      re(String.raw`${NOT_IN_CF_TAG}${HASH_OPEN}(?!(?:url|form|cookie|cgi)\b)(?!(?:val|int|round|fix|ceiling|floor|abs|createODBCDate(?:Time)?|createODBCTime|now|len|arrayLen|listLen|numberFormat|javacast|preserveSingleQuotes)\s*\()[a-z_][\w.]{0,60}(?:\[[^\]\n]{1,40}\])?\s*#(?![a-z_]\w*#)${INSIDE('cfquery')}`),
      'A variable is written into the SQL text of a <cfquery> instead of being bound. When it holds data from a request, a CFC argument or the database, it can change the statement (ID lists, ORDER BY and numeric positions need no quotes to break out).',
      'Bind it with <cfqueryparam> (list="true" for IN lists); validate identifiers such as sort columns against an allowlist.',
      [
        { lang: 'coldfusion', code: '<cfquery name="q" datasource="app">\n  SELECT * FROM orders WHERE customer_id = #arguments.customerId#\n</cfquery>', line: 2 },
        { lang: 'coldfusion', code: '<cfquery name="q" datasource="app">\nDELETE FROM items WHERE id IN (#idList#)\n</cfquery>', line: 2 }
      ],
      [
        '<cfquery name="q" datasource="app">\n  SELECT * FROM orders WHERE customer_id = <cfqueryparam value="#arguments.customerId#" cfsqltype="cf_sql_integer">\n</cfquery>',
        '<cfquery name="q" datasource="app">\nDELETE FROM items WHERE id IN (<cfqueryparam value="#idList#" cfsqltype="cf_sql_integer" list="true">)\n</cfquery>',
        '<cfquery name="q" datasource="#dsn#">\nSELECT * FROM t WHERE created < #createODBCDateTime(now())#\n</cfquery>'
      ],
      { spansLines: true, windowSize: 30, prefilter: /<cfquery/i }),
    r('cf-queryexecute-string-built', 'queryExecute SQL built with interpolation or concatenation', 'CWE-89', 'high', 'medium',
      re(String.raw`(?:(?<![.\w])queryExecute\s*\(\s*|\.setSQL\s*\(\s*|\bnew\s+Query\s*\([^)\n]{0,80}?\bsql\s*=\s*)(?:sql\s*=\s*)?(?:"[^"\n]*${HASH_VAR}|'[^'\n]*${HASH_VAR}|"[^"\n]*"\s*&|'[^'\n]*'\s*&)`),
      'The SQL text of queryExecute is built from #variables# or concatenation, so request data inside those values becomes SQL code.',
      'Use named or positional parameters: queryExecute("SELECT * FROM users WHERE email = :email", {email: {value: form.email, cfsqltype: "cf_sql_varchar"}}).',
      [
        'q = queryExecute("SELECT * FROM users WHERE email = \'#form.email#\'");',
        'result = queryExecute("SELECT * FROM orders WHERE id = " & arguments.id, {}, {datasource: "app"});',
        'qs.setSQL("DELETE FROM sessions WHERE token = \'#url.token#\'");'
      ],
      [
        'q = queryExecute("SELECT * FROM users WHERE email = :email", {email: {value: form.email, cfsqltype: "cf_sql_varchar"}});',
        'qs.setSQL("DELETE FROM sessions WHERE token = :token");',
        'q = queryExecute("SELECT * FROM ##recent_orders WHERE id = ?", [arguments.id]);'
      ]),
    r('cf-preservesinglequotes', 'preserveSingleQuotes disables quote escaping in SQL', 'CWE-89', 'high', 'medium',
      /#\s*preserveSingleQuotes\s*\(/i,
      'preserveSingleQuotes() turns off the automatic doubling of single quotes in cfquery text, so a value containing a quote ends the SQL string and injects code.',
      'Pass values with <cfqueryparam> (list="true" for lists) and build dynamic clauses from an allowlist instead of raw SQL fragments.',
      [
        '<cfquery name="q" datasource="app">\nSELECT * FROM t WHERE #preserveSingleQuotes(whereClause)#\n</cfquery>',
        'sql = "SELECT * FROM t WHERE name IN (#preserveSingleQuotes(nameList)#)";'
      ],
      [
        '<cfquery name="q" datasource="app">\nSELECT * FROM t WHERE name IN (<cfqueryparam value="#nameList#" cfsqltype="cf_sql_varchar" list="true">)\n</cfquery>',
        'q = queryExecute("SELECT * FROM t WHERE name IN (:names)", {names: {value: nameList, list: true}});'
      ])
  ]),

  // ================================================================ XSS
  ...makeRuleSet({ ...CF, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('cf-output-request-value', 'Request value written to the page without encoding', 'CWE-79', 'high', 'high',
      re(String.raw`${NOT_IN_CF_TAG}#\s*${REQ}\s*#${NOT_INSIDE('cfquery')}${NOT_INSIDE('cfscript')}`),
      'A url, form, cookie or CGI value is output inside <cfoutput> as is. ColdFusion does not encode #expressions#, so a crafted link runs script in the victim\'s session (reflected XSS).',
      'Encode for the output context: #encodeForHTML(url.q)#, #encodeForHTMLAttribute(form.email)#, #encodeForJavaScript(...)# or #encodeForURL(...)#.',
      [
        { lang: 'coldfusion', code: '<cfoutput>\n<h1>Results for #url.q#</h1>\n</cfoutput>', line: 2 },
        { lang: 'coldfusion', code: '<cfoutput><input type="text" name="email" value="#form.email#"></cfoutput>', line: 1 },
        { lang: 'coldfusion', code: '<cfoutput>\n<p>You came from #cgi.http_referer#</p>\n</cfoutput>', line: 2 }
      ],
      [
        '<cfoutput>\n<h1>Results for #encodeForHTML(url.q)#</h1>\n</cfoutput>',
        '<cfoutput>\n<input type="text" name="email" value="#encodeForHTMLAttribute(form.email)#">\n</cfoutput>',
        '<cfoutput>\n<cfquery name="q" datasource="app">\nSELECT * FROM t WHERE id = <cfqueryparam value="#url.id#" cfsqltype="cf_sql_integer">\n</cfquery>\n</cfoutput>',
        '<cfset greeting = "Hello #url.name#">\n<cfoutput>#encodeForHTML(greeting)#</cfoutput>'
      ],
      { spansLines: true, windowSize: 30, requireFileMatches: /<cfoutput\b/i, prefilter: /#\s*(?:url|form|cookie|cgi)\b/i }),
    r('cf-writeoutput-request-value', 'writeOutput of a request value without encoding', 'CWE-79', 'high', 'high',
      re(String.raw`(?<![.\w])writeOutput\s*\(\s*(?:${REQ}\s*[)&]|[^;\n]{0,200}?(?:#\s*${REQ}\s*#|&\s*${REQ}\s*(?:[)&]|$)))`),
      'writeOutput() sends the request value to the browser unencoded, so injected markup or script runs in the page.',
      'Wrap the value in encodeForHTML() (or the encoder for the context): writeOutput(encodeForHTML(url.name)).',
      [
        'writeOutput(url.name);',
        'writeOutput("<p>" & form.comment & "</p>");',
        'writeOutput("<p>Hello #url.name#</p>");'
      ],
      [
        'writeOutput(encodeForHTML(url.name));',
        'writeOutput("<p>" & encodeForHTML(form.comment) & "</p>");',
        'writeOutput("<p>Hello #encodeForHTML(url.name)#</p>");'
      ]),
    r('cf-cfcontent-request-type', 'Response content type taken from the request', 'CWE-79', 'medium', 'high',
      re(String.raw`<cfcontent\b[^>]{0,400}\btype\s*=\s*["']#\s*${REQ}\s*#`),
      'The client chooses the Content-Type of the response, so content it controls can be served as text/html and run script.',
      'Map the requested format to a fixed list of content types (json, csv, pdf) and reject anything else.',
      ['<cfcontent type="#url.format#" reset="true">'],
      ['<cfcontent type="application/json" reset="true">', '<cfcontent type="#formats[validFormat]#" reset="true">'])
  ]),

  // ================================================================ Code injection
  ...makeRuleSet({ ...CF, category: 'Code Injection', owasp: INJ, cwe: 'CWE-95' }, [
    r('cf-evaluate-request', 'evaluate() of a request value', 'CWE-95', 'critical', 'high',
      re(String.raw`(?<![.\w])(?:evaluate|precisionEvaluate)\s*\(\s*(?:${REQ}|${STR_REQ}|[^)\n]{0,120}&\s*${REQ})`),
      'evaluate() runs its argument as a CFML expression. A request value inside it can call any function, read any scope or run createObject("java", ...): remote code execution.',
      'Never evaluate input. Read dynamic keys with bracket notation (form["field_" & i]) and dispatch through a struct of allowed actions.',
      ['result = evaluate(url.expr);', '<cfset total = evaluate("price * #form.qty#")>', 'v = evaluate("variables." & url.name);'],
      ['result = form["field_" & i];', 'total = price * val(form.qty);']),
    r('cf-evaluate-dynamic-string', 'evaluate() of a string built from variables', 'CWE-95', 'high', 'medium',
      re(String.raw`(?<![.\w])(?:evaluate|precisionEvaluate)\s*\((?!\s*(?:${REQ}|${STR_REQ}|[^)\n]{0,120}&\s*${REQ}))\s*(?:"[^"\n]*${HASH_VAR}|'[^'\n]*${HASH_VAR}|[^)\n]{0,120}["']\s*&)`),
      'evaluate() compiles a string assembled from variables. If any part of it comes from a user, a database row or a file, it executes as CFML code.',
      'Replace dynamic evaluation with bracket notation (variables[name], form["field_" & i]) or a struct of allowed functions.',
      ['value = evaluate("form.field_#i#");', '<cfset result = evaluate("session.cart." & itemKey)>'],
      ['value = form["field_" & i];', '<cfset result = session.cart[itemKey]>']),
    r('cf-iif-request', 'iif() with request values (dynamic evaluation)', 'CWE-95', 'high', 'medium',
      re(String.raw`(?<![.\w])iif\s*\([^;\n]{0,200}?(?<!\bde\s*\(\s*)${REQ}`),
      'iif() evaluates its second and third arguments as CFML expressions, so a request value passed to it (or interpolated into those strings) is executed.',
      'Use the ternary operator (cond ? a : b) or wrap literal results in de(); never pass request values to iif().',
      ['label = iif(isAdmin, url.adminLabel, de("User"));', '<cfset msg = iif(ok, "\'#form.message#\'", de(""))>'],
      ['label = isAdmin ? encodeForHTML(url.adminLabel) : "User";', 'label = iif(isAdmin, de("Admin"), de("User"));']),
    r('cf-include-request-path', 'cfinclude or cfmodule template from the request', 'CWE-98', 'critical', 'high',
      re(String.raw`<cf(?:include|module)\b[^>]{0,400}\btemplate\s*=\s*${STR_REQ}|(?<![.\w])include\s+(?:${STR_REQ}|${REQ})`),
      'The page to include comes from the request: ../ sequences read other files and any reachable .cfm (including uploaded ones) is executed as code.',
      'Map the parameter to a fixed list of templates (struct of allowed pages) and include the mapped value.',
      ['<cfinclude template="#url.page#.cfm">', '<cfmodule template="modules/#form.widget#.cfm">', 'include "views/#url.view#.cfm";'],
      ['<cfinclude template="views/#pages[validPage]#.cfm">', '<cfinclude template="includes/header.cfm">', 'include "views/home.cfm";']),
    r('cf-include-dynamic-template', 'cfinclude of a template path held in a variable', 'CWE-98', 'medium', 'low',
      re(String.raw`<cfinclude\b(?![^>\n]{0,400}?${REQ})[^>]{0,400}\btemplate\s*=\s*(?:"[^"\n]*${HASH_VAR}|'[^'\n]*${HASH_VAR})`),
      'The included template path is computed at run time. If any part of it can be influenced by a user or stored data, other files can be executed.',
      'Resolve the path from a fixed allowlist of templates and include only mapped values.',
      ['<cfinclude template="#variables.layoutPath#">', '<cfinclude template="themes/#theme#/header.cfm">'],
      ['<cfinclude template="themes/default/header.cfm">', '<cfinclude template="#url.page#.cfm">'])
  ]),
  r('cf-setvariable-request-name', 'setVariable() with a request-controlled variable name', 'CWE-914', 'high', 'high',
    re(String.raw`(?<![.\w])setVariable\s*\(\s*(?:${REQ}|${STR_REQ}|[^,\n]{0,80}&\s*${REQ})`),
    'The request chooses which variable is written, so it can overwrite session flags (session.isAdmin), application settings or any other scope.',
    'Write to a fixed key of a dedicated struct after checking the name against an allowlist.',
    ['setVariable(url.name, url.value);', '<cfset setVariable("session.#form.key#", form.value)>'],
    ['preferences[allowedKey] = form.value;', 'setVariable("variables.pageTitle", "Home");'],
    { ...CF, category: 'Mass Assignment', owasp: BAC }),

  // ================================================================ Command injection
  ...makeRuleSet({ ...CF, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('cf-cfexecute-request', 'cfexecute with request values in the command or arguments', 'CWE-78', 'critical', 'high',
      re(String.raw`<cfexecute\b[^>]{0,400}\b(?:name|arguments)\s*=\s*${STR_REQ}|(?<![.\w])cfexecute\s*\([^;]{0,300}?\b(?:name|arguments)\s*=\s*(?:${REQ}|${STR_REQ}|[^,;\n]{0,80}&\s*${REQ})`),
      'The request controls the program or its arguments, so an attacker can run other commands or inject options on the server.',
      'Do not pass request data to cfexecute. If an argument is unavoidable, validate it against a strict pattern and pass it as a separate array element without a shell.',
      [
        '<cfexecute name="/usr/bin/convert" arguments="#url.file# out.png" timeout="10">',
        { lang: 'coldfusion', code: '<cfexecute\n  name="#form.tool#"\n  timeout="5">\n</cfexecute>', line: 1 },
        'cfexecute(name = "/usr/bin/ping", arguments = "-c 1 " & url.host, timeout = 5);'
      ],
      [
        '<cfexecute name="/usr/bin/convert" arguments="#safeName# out.png" timeout="10">',
        'cfexecute(name = "/usr/bin/uptime", timeout = 5, variable = "out");'
      ],
      { spansLines: true, windowSize: 6, prefilter: /cfexecute/i }),
    r('cf-cfexecute-shell-interpolated', 'cfexecute runs a shell with interpolated arguments', 'CWE-78', 'high', 'medium',
      re(String.raw`<cfexecute\b(?=[^>]{0,400}\bname\s*=\s*["'](?:[^"'\n]*[\\/])?(?:cmd(?:\.exe)?|sh|bash|zsh|powershell(?:\.exe)?|pwsh)["'])(?![^>]{0,400}${REQ})[^>]{0,400}\barguments\s*=\s*(?:"[^"\n]*${HASH_VAR}|'[^'\n]*${HASH_VAR})`),
      'A shell (sh -c, cmd /c, PowerShell) receives arguments built from variables: shell metacharacters in any of them start extra commands.',
      'Call the target program directly (name="/usr/bin/tool") and validate each argument against a strict pattern.',
      ['<cfexecute name="/bin/sh" arguments="-c \'tar czf #archiveName# /data\'" timeout="30">', '<cfexecute name="C:\\Windows\\System32\\cmd.exe" arguments="/c dir #folder#">'],
      ['<cfexecute name="/bin/tar" arguments="czf backup.tgz /data" timeout="30">', '<cfexecute name="/bin/sh" arguments="-c \'/opt/app/rotate.sh\'" timeout="30">'],
      { spansLines: true, windowSize: 6, prefilter: /cfexecute/i }),
    r('cf-java-runtime-exec', 'Java Runtime or ProcessBuilder created from CFML', 'CWE-78', 'medium', 'low',
      /\bcreateObject\s*\(\s*["']java["']\s*,\s*["']java\.lang\.(?:ProcessBuilder["']|Runtime["'][^;\n]*\.exec\s*\()/i,
      'The page starts operating system processes through Java. Review where the command and its arguments come from: request data reaching them is command injection.',
      'Prefer a fixed command with validated arguments, run without a shell; keep process execution out of request handlers.',
      ['proc = createObject("java", "java.lang.Runtime").getRuntime().exec(cmd);', 'pb = createObject("java", "java.lang.ProcessBuilder").init(cmd);'],
      ['sb = createObject("java", "java.lang.StringBuilder").init();', 'free = createObject("java", "java.lang.Runtime").getRuntime().freeMemory();'])
  ]),

  // ================================================================ Path traversal and files
  ...makeRuleSet({ ...CF, category: 'Path Traversal', owasp: BAC, cwe: 'CWE-22' }, [
    r('cf-cffile-request-path', 'cffile reads or writes a path from the request', 'CWE-22', 'high', 'high',
      re(String.raw`<cffile\b[^>]{0,400}\b(?:file|source|destination)\s*=\s*${STR_REQ}`),
      'The file path comes from the request, so ../ sequences read, overwrite or delete files outside the intended folder (source code, Application.cfc, OS files).',
      'Resolve names against a fixed folder with getFileFromPath() or an allowlist, then check the canonical path stays inside it.',
      [
        '<cffile action="read" file="#expandPath(\'./docs/\' & url.name)#" variable="content">',
        { lang: 'coldfusion', code: '<cffile action="delete"\n  file="#application.uploadDir#/#form.filename#">', line: 1 }
      ],
      [
        '<cffile action="read" file="#expandPath(\'./docs/\' & getFileFromPath(url.name))#" variable="content">',
        '<cffile action="read" file="#expandPath(\'./docs/terms.txt\')#" variable="content">'
      ],
      { spansLines: true, windowSize: 6, prefilter: /<cffile/i }),
    r('cf-file-function-request-path', 'File function called with a request-controlled path', 'CWE-22', 'high', 'high',
      re(String.raw`(?<![.\w])(?:fileRead(?:Binary)?|fileWrite|fileAppend|fileDelete|fileCopy|fileMove|fileOpen|fileSetAccessMode|directoryList|directoryDelete|directoryRename|directoryCopy|spreadsheetRead)\s*\(\s*(?:${REQ}|[^)\n]{0,120}?(?:&\s*${REQ}|#\s*${REQ}|\(\s*${REQ}))`),
      'The request decides which file or folder is read, written or deleted; ../ sequences escape the intended folder.',
      'Strip directories with getFileFromPath(), check the name against an allowlist and verify the canonical path is inside the base folder.',
      ['content = fileRead(expandPath("./docs/" & url.doc));', 'fileDelete(form.path);', 'files = directoryList(expandPath(url.dir));'],
      ['content = fileRead(expandPath("./docs/" & getFileFromPath(url.doc)));', 'content = fileRead(expandPath("./docs/help.txt"));']),
    r('cf-cfcontent-request-file', 'cfcontent serves a file chosen by the request', 'CWE-22', 'high', 'high',
      re(String.raw`<cfcontent\b[^>]{0,400}\bfile\s*=\s*${STR_REQ}`),
      'The download path comes from the request: ../ sequences download any file the server can read (configuration, source code, credentials).',
      'Look the file up by an id in a table or allowlist, and serve only files from a fixed folder after getFileFromPath().',
      ['<cfcontent type="application/pdf" file="#expandPath(\'./reports/\')##url.file#" deletefile="no">', '<cfcontent file="#form.path#">'],
      ['<cfcontent type="application/pdf" file="#expandPath(\'./reports/\')##getFileFromPath(url.file)#" deletefile="no">', '<cfcontent type="application/pdf" file="#report.path#">']),
    r('cf-cfdirectory-request', 'cfdirectory on a folder from the request', 'CWE-22', 'high', 'high',
      re(String.raw`<cfdirectory\b[^>]{0,400}\b(?:directory|newdirectory)\s*=\s*${STR_REQ}`),
      'The request selects the folder to list, create, rename or delete, exposing or destroying files outside the intended area.',
      'Map the request to known folder names and build the path from a fixed base folder.',
      ['<cfdirectory action="list" directory="#expandPath(url.dir)#" name="files">', '<cfdirectory action="delete" directory="#form.folder#" recurse="true">'],
      ['<cfdirectory action="list" directory="#expandPath(\'./uploads\')#" name="files">'])
  ]),
  ...makeRuleSet({ ...CF, category: 'Unrestricted File Upload', owasp: DESIGN, cwe: 'CWE-434' }, [
    r('cf-cffile-upload-no-accept', 'File upload without an accept list', 'CWE-434', 'high', 'medium',
      /<cffile\b(?=[^>]{0,600}\baction\s*=\s*["']upload(?:all)?["'])(?![^>]{0,600}\baccept\s*=)[^>]{0,600}>/i,
      'cffile action="upload" without accept takes any file type, including .cfm or .jsp files that run as code if they land in a web folder.',
      'Add accept with MIME types and extensions (accept="image/png,image/jpeg,.png,.jpg" strict="true"), store uploads outside the web root and rename them.',
      ['<cffile action="upload" fileField="photo" destination="#uploadDir#" nameConflict="makeUnique">', { lang: 'coldfusion', code: '<cffile action="uploadAll"\n  destination="#uploadDir#">', line: 1 }],
      ['<cffile action="upload" fileField="photo" destination="#uploadDir#" accept="image/png,image/jpeg" strict="true" nameConflict="makeUnique">'],
      { spansLines: true, windowSize: 6, prefilter: /<cffile/i }),
    r('cf-fileupload-no-accept', 'fileUpload() without an accept list', 'CWE-434', 'high', 'medium',
      /(?<![.\w])fileUpload(?:All)?\s*\(\s*(?:(?:[^,()\n]|\([^()\n]*\))+,\s*(?:[^,()\n]|\([^()\n]*\))+\)|(?![^;\n]*\baccept\s*=)[^;\n]*\bdestination\s*=)/i,
      'fileUpload() is called without the accept argument, so any file type is stored, including server-side scripts.',
      'Pass accept (and strict=true): fileUpload(uploadDir, "photo", "image/png,image/jpeg", "makeUnique"), and store files outside the web root.',
      ['result = fileUpload(expandPath("./uploads"), "photo");', 'result = fileUpload(destination = uploadDir, fileField = "doc");'],
      ['result = fileUpload(uploadDir, "photo", "image/png,image/jpeg", "makeUnique");', 'result = fileUpload(destination = uploadDir, fileField = "doc", accept = "application/pdf", strict = true);']),
    r('cf-upload-destination-webroot', 'Upload stored inside the web root', 'CWE-434', 'medium', 'low',
      /<cffile\b(?=[^>]{0,600}\baction\s*=\s*["']upload)[^>]{0,600}\bdestination\s*=\s*["']#\s*expandPath\s*\(|(?<![.\w])fileUpload(?:All)?\s*\(\s*(?:destination\s*=\s*)?expandPath\s*\(/i,
      'Uploaded files are written under the web root (expandPath), where a file that passes the type check with a server-side extension can be requested and executed.',
      'Store uploads outside the web root (getTempDirectory() or a dedicated folder), rename them, and serve them through a controlled download page.',
      ['<cffile action="upload" fileField="photo" destination="#expandPath(\'./uploads\')#" accept="image/png">', 'r = fileUpload(expandPath("./uploads"), "photo", "image/png");'],
      ['<cffile action="upload" fileField="photo" destination="#application.storageDir#" accept="image/png">', 'r = fileUpload(getTempDirectory(), "photo", "image/png");'],
      { spansLines: true, windowSize: 6, prefilter: /expandPath/i })
  ]),
  r('cf-upload-nameconflict-overwrite', 'Upload overwrites existing files', 'CWE-73', 'medium', 'medium',
    /\bnameConflict\s*=\s*["']overwrite["']|(?<![.\w])fileUpload(?:All)?\s*\([^;\n]{0,200},\s*["']overwrite["']/i,
    'With nameConflict="overwrite" the client-supplied file name replaces any existing file of the same name in the destination folder.',
    'Use nameConflict="makeUnique" (or generate the stored name yourself) and keep the original name only as metadata.',
    ['<cffile action="upload" fileField="doc" destination="#dir#" accept="application/pdf" nameConflict="overwrite">', 'r = fileUpload(dir, "doc", "application/pdf", "overwrite");'],
    ['<cffile action="upload" fileField="doc" destination="#dir#" accept="application/pdf" nameConflict="makeUnique">'],
    { ...CF, category: 'Path Traversal', owasp: BAC }),
  r('cf-cfzip-unzip', 'Archive extracted with cfzip', 'CWE-22', 'medium', 'low',
    /<cfzip\b[^>]{0,400}\baction\s*=\s*["']unzip["']|(?<![.\w])cfzip\s*\([^;\n]{0,200}\baction\s*=\s*["']unzip/i,
    'Extracting an archive writes entries under names chosen by whoever built it; with an untrusted archive, entries using ../ can land outside the destination.',
    'Only extract trusted archives, list the entries first (action="list") and reject names containing .. or absolute paths.',
    ['<cfzip action="unzip" file="#uploaded#" destination="#workDir#" overwrite="true">'],
    ['<cfzip action="list" file="#uploaded#" name="entries">'],
    { ...CF, category: 'Zip Slip / Archive Path Traversal', owasp: BAC }),

  // ================================================================ Redirects, SSRF, LDAP, XPath, XXE
  r('cf-redirect-request-url', 'Redirect to a URL taken from the request', 'CWE-601', 'medium', 'high',
    re(String.raw`<cflocation\b[^>]{0,400}\burl\s*=\s*["']#\s*${REQ}|(?<![.\w])location\s*\(\s*(?:url\s*=\s*)?(?:${REQ}|["']#\s*${REQ})`),
    'The redirect target comes from the request, so a link on your domain can send users to a phishing site (open redirect).',
    'Redirect only to relative paths you validate (starting with a single /) or to entries of an allowlist.',
    ['<cflocation url="#url.returnUrl#" addtoken="no">', 'location(url = form.next, addToken = false);', 'location(url.goto);'],
    ['<cflocation url="/account/home.cfm" addtoken="no">', 'location(url = "/login.cfm?next=#encodeForURL(url.next)#", addToken = false);'],
    { ...CF, category: 'Open Redirect', owasp: BAC }),
  ...makeRuleSet({ ...CF, category: 'Server-Side Request Forgery', owasp: SSRF, cwe: 'CWE-918' }, [
    r('cf-cfhttp-request-url', 'cfhttp request to a URL from the request', 'CWE-918', 'high', 'high',
      re(String.raw`<cfhttp\b[^>]{0,400}\burl\s*=\s*["'](?:https?:\/\/)?#\s*${REQ}|(?:(?<![.\w])cfhttp\s*\(|\bnew\s+http\s*\()[^;\n]{0,200}?\burl\s*=\s*(?:${REQ}|["'](?:https?:\/\/)?#\s*${REQ})|\.setURL\s*\(\s*(?:${REQ}|["'](?:https?:\/\/)?#\s*${REQ})`),
      'The server fetches a URL (or host) chosen by the client: internal services, cloud metadata endpoints and admin panels become reachable through it.',
      'Allow only known hosts: parse the URL, compare the host to an allowlist and block private and link-local addresses.',
      ['<cfhttp url="#url.target#" method="get" result="res">', 'cfhttp(url = form.webhook, method = "post", result = "res");', 'httpService.setURL("https://#url.host#/status");'],
      ['<cfhttp url="https://api.partner.example/v1/status" method="get" result="res">', 'cfhttp(url = application.webhookUrl, method = "post", result = "res");']),
    r('cf-remote-source-request', 'cfimage, cfdocument or imageRead loads a source from the request', 'CWE-918', 'high', 'high',
      re(String.raw`<cf(?:image|htmltopdf)\b[^>]{0,400}\bsource\s*=\s*["']#\s*${REQ}|<cfdocument\b[^>]{0,400}\bsrc\s*=\s*["']#\s*${REQ}|(?<![.\w])imageRead\s*\(\s*${REQ}`),
      'These tags fetch the given URL or path on the server, so the client can make it read internal URLs or local files.',
      'Accept only uploaded files or ids that map to known locations; never pass a client URL or path to the server-side fetch.',
      ['<cfimage action="read" source="#url.img#" name="pic">', '<cfdocument format="pdf" src="#form.page#"></cfdocument>', 'pic = imageRead(url.src);'],
      ['<cfimage action="read" source="#expandPath(\'./img/logo.png\')#" name="pic">', 'pic = imageRead(expandPath("./img/logo.png"));'])
  ]),
  r('cf-cfldap-filter-request', 'LDAP filter built from a request value', 'CWE-90', 'high', 'high',
    re(String.raw`<cfldap\b[^>]{0,600}\bfilter\s*=\s*${STR_REQ}|(?<![.\w])cfldap\s*\([^;]{0,400}?\bfilter\s*=\s*(?:${STR_REQ}|[^,;\n]{0,120}&\s*${REQ})`),
    'The request value is placed in the LDAP filter unescaped: characters such as * ( ) | & change the query, bypassing a login or listing the directory.',
    'Escape the value for LDAP filters (encodeForLDAP(form.user)) and validate it against the expected format.',
    [
      { lang: 'coldfusion', code: '<cfldap action="query" server="ldap.corp" name="u"\n  start="dc=corp,dc=example"\n  filter="(uid=#form.username#)">', line: 1 },
      'cfldap(action = "query", server = "ldap.corp", name = "u", start = "dc=corp", filter = "(cn=" & url.name & ")");'
    ],
    ['<cfldap action="query" server="ldap.corp" name="u" start="dc=corp,dc=example" filter="(uid=#encodeForLDAP(form.username)#)">'],
    { ...CF, category: 'LDAP Injection', owasp: INJ, spansLines: true, windowSize: 8, prefilter: /cfldap/i }),
  ...makeRuleSet({ ...CF, category: 'XPath Injection', owasp: INJ, cwe: 'CWE-643' }, [
    r('cf-xmlsearch-request', 'XPath query built from a request value', 'CWE-643', 'high', 'high',
      re(String.raw`(?<![.\w])xmlSearch\s*\([^,\n]{1,80},\s*(?:${STR_REQ}|[^)\n]{0,120}&\s*${REQ})`),
      'The XPath expression contains a request value, so quotes and operators in it rewrite the query (reading other nodes or bypassing a check).',
      'Validate the value strictly (ids, known names) or encode it with encodeForXPath() before placing it in the expression.',
      ['nodes = xmlSearch(doc, "/users/user[@name=\'#url.name#\']");', 'nodes = xmlSearch(doc, "//item[@id=\'" & form.id & "\']");'],
      ['nodes = xmlSearch(doc, "/users/user[@name=\'#encodeForXPath(url.name)#\']");', 'nodes = xmlSearch(doc, "/users/user");']),
    r('cf-xmlsearch-dynamic', 'XPath query built from variables', 'CWE-643', 'high', 'medium',
      re(String.raw`(?<![.\w])xmlSearch\s*\([^,\n]{1,80},\s*(?![^)\n]*${REQ})(?:"[^"\n]*${HASH_VAR}|'[^'\n]*${HASH_VAR}|"[^"\n]*"\s*&|'[^'\n]*'\s*&)`),
      'The XPath expression is assembled from variables. If one of them carries user data, it can change the query.',
      'Encode interpolated values with encodeForXPath() or validate them against a strict pattern first.',
      ['nodes = xmlSearch(doc, "//order[customer=\'#customerName#\']");', 'nodes = xmlSearch(doc, "//item[@sku=\'" & sku & "\']");'],
      ['nodes = xmlSearch(doc, "//order[customer=\'#encodeForXPath(customerName)#\']");', 'nodes = xmlSearch(doc, "//order");'])
  ]),
  ...makeRuleSet({ ...CF, category: 'XXE', owasp: MISCONF, cwe: 'CWE-611' }, [
    r('cf-xmlparse-request', 'XML from the request parsed with xmlParse', 'CWE-611', 'high', 'medium',
      re(String.raw`(?<![.\w])xmlParse\s*\(\s*(?:${REQ}|getHTTPRequestData\s*\(\s*\)\.content|toString\s*\(\s*getHTTPRequestData)`),
      'Client-supplied XML is parsed. Unless external entities and DTDs are disabled (this.xmlFeatures), the document can read local files or call internal URLs (XXE).',
      'Set this.xmlFeatures = {externalGeneralEntities: false, secure: true, disallowDoctypeDecl: true} in Application.cfc, or accept JSON instead.',
      ['doc = xmlParse(form.xml);', 'doc = xmlParse(getHTTPRequestData().content);'],
      ['doc = xmlParse(expandPath("./config/menu.xml"));', 'data = deserializeJSON(getHTTPRequestData().content);']),
    r('cf-xmlfeatures-external-entities', 'XML external entities or DTDs enabled in xmlFeatures', 'CWE-611', 'high', 'high',
      /\bxmlFeatures\b(?:\s*=\s*\{[^}]{0,400}?|\s*\.\s*|\s*\[\s*["'])\b(?:externalGeneralEntities["']?\s*\]?\s*[:=]\s*(?:true\b|["']?yes\b)|secure["']?\s*\]?\s*[:=]\s*(?:false\b|["']?no\b)|disallowDoctypeDecl["']?\s*\]?\s*[:=]\s*(?:false\b|["']?no\b))/i,
      'The application turns on external entity resolution or DOCTYPE processing for every xmlParse() call, so any parsed document can read server files or reach internal hosts (XXE).',
      'Keep this.xmlFeatures = {externalGeneralEntities: false, secure: true, disallowDoctypeDecl: true}.',
      ['this.xmlFeatures = {externalGeneralEntities: true, secure: false};', { lang: 'coldfusion', code: 'this.xmlFeatures = {\n  disallowDoctypeDecl: false\n};', line: 1 }, 'this.xmlFeatures.secure = false;'],
      ['this.xmlFeatures = {externalGeneralEntities: false, secure: true, disallowDoctypeDecl: true};'],
      { spansLines: true, windowSize: 8, prefilter: /xmlFeatures/i })
  ]),

  // ================================================================ Deserialization and reflection
  ...makeRuleSet({ ...CF, category: 'Insecure Deserialization', owasp: INTEG, cwe: 'CWE-502' }, [
    r('cf-objectload', 'objectLoad() deserializes Java objects', 'CWE-502', 'high', 'medium',
      /(?<![.\w])objectLoad\s*\(/i,
      'objectLoad() rebuilds Java objects from serialized bytes. Data that an attacker can supply or modify (uploads, cookies, shared storage) triggers gadget chains in the server classpath: remote code execution.',
      'Store data as JSON (serializeJSON / deserializeJSON) or only load objects written by the application to storage users cannot modify.',
      ['cart = objectLoad(toBinary(cookie.cart));', 'state = objectLoad(uploadedPath);'],
      ['cart = deserializeJSON(cookie.cart);', 'objectSave(state, expandPath("./cache/state.bin"));']),
    r('cf-cfwddx-request', 'WDDX packet from the request deserialized', 'CWE-502', 'high', 'medium',
      re(String.raw`<cfwddx\b(?=[^>]{0,400}\baction\s*=\s*["']wddx2cfml["'])(?=[^>]{0,400}\binput\s*=\s*["']#\s*(?:${REQ}|toString\s*\(\s*getHTTPRequestData))`),
      'A client-supplied WDDX packet is converted back into CFML objects; WDDX deserialization of untrusted data has led to remote code execution in ColdFusion.',
      'Exchange data as JSON and validate it with deserializeJSON() plus explicit field checks.',
      ['<cfwddx action="wddx2cfml" input="#form.packet#" output="data">'],
      ['<cfset data = deserializeJSON(form.packet)>', '<cfwddx action="cfml2wddx" input="#data#" output="packet">'])
  ]),
  ...makeRuleSet({ ...CF, category: 'Unsafe Reflection', owasp: INJ, cwe: 'CWE-470' }, [
    r('cf-createobject-request', 'Component or class name taken from the request', 'CWE-470', 'high', 'high',
      re(String.raw`(?<![.\w])createObject\s*\(\s*["'](?:component|java|webservice|com|\.net|dotnet)["']\s*,\s*(?:${REQ}|${STR_REQ}|[^,)\n]{0,80}&\s*${REQ})|<cfobject\b[^>]{0,400}\b(?:component|class|webservice)\s*=\s*${STR_REQ}`),
      'The request picks which component or Java class is instantiated, letting an attacker create arbitrary objects (java.lang.Runtime, admin components) on the server.',
      'Map the request value to a fixed struct of allowed component paths before calling createObject().',
      ['svc = createObject("component", url.service);', 'obj = createObject("java", form.className);', '<cfobject component="services.#url.name#" name="svc">'],
      ['svc = createObject("component", "services.#services[url.service]#");', 'svc = createObject("component", "services.UserService");']),
    r('cf-invoke-request', 'Method or component to invoke taken from the request', 'CWE-470', 'high', 'high',
      re(String.raw`<cfinvoke\b[^>]{0,400}\b(?:component|method|webservice)\s*=\s*${STR_REQ}|(?<![.\w])invoke\s*\(\s*[^,\n]{1,80},\s*(?:${REQ}|${STR_REQ})|\b\w+\s*\[\s*${REQ_SCOPE}\s*\]\s*\(`),
      'The request chooses the component or method that runs, so private or administrative methods become callable.',
      'Dispatch through an allowlist (struct of allowed actions) and call the mapped method.',
      ['<cfinvoke component="#url.cfc#" method="run" returnvariable="r">', 'result = invoke(service, url.method);', 'result = service[form.action]();'],
      ['<cfinvoke component="services.Report" method="#actions[url.action]#" returnvariable="r">', 'result = service.listOrders();'])
  ]),

  // ================================================================ Mass assignment
  ...makeRuleSet({ ...CF, category: 'Mass Assignment', owasp: BAC, cwe: 'CWE-915' }, [
    r('cf-structappend-request-into-scope', 'All request fields copied into a trusted scope', 'CWE-915', 'high', 'high',
      /(?<![.\w])structAppend\s*\(\s*(?:session|application|client|variables|this|request|server)\b[\w.]*\s*,\s*(?:url|form|cookie)\s*[,)]/i,
      'structAppend copies every request field into the session (or another trusted scope), so a request can set flags such as session.isAdmin or session.userId.',
      'Copy only the expected fields, one by one, after validating them.',
      ['structAppend(session, form);', '<cfset structAppend(session.user, url, true)>'],
      ['session.user.displayName = trim(form.displayName);', 'structAppend(local.defaults, settings);']),
    r('cf-loop-copies-request-into-session', 'Loop copies request fields into the session', 'CWE-915', 'high', 'medium',
      /<cfloop\b[^>]{0,200}\bcollection\s*=\s*["']#\s*(?:form|url)\s*#["'][^>]{0,200}>[\s\S]{0,400}?\b(?:session|application|client)\s*(?:\.\s*\w+\s*)?\[\s*\w+\s*\]\s*=|\bfor\s*\(\s*(?:var\s+)?(\w+)\s+in\s+(?:form|url)\s*\)[\s\S]{0,300}?\b(?:session|application|client)\s*(?:\.\s*\w+\s*)?\[\s*\1\s*\]\s*=/i,
      'Every submitted field name is written into the session, so an attacker can add or overwrite any session key (roles, user id).',
      'Iterate over a fixed list of allowed field names and copy only those.',
      [
        { lang: 'coldfusion', code: '<cfloop collection="#form#" item="key">\n  <cfset session.profile[key] = form[key]>\n</cfloop>', line: 1 },
        { lang: 'coldfusion', code: 'for (var k in form) {\n  session[k] = form[k];\n}', line: 1 }
      ],
      [
        '<cfloop list="firstName,lastName,phone" index="key">\n  <cfset session.profile[key] = trim(form[key])>\n</cfloop>',
        'for (var k in ["firstName", "lastName"]) {\n  session.profile[k] = trim(form[k]);\n}'
      ],
      { spansLines: true, windowSize: 8, prefilter: /\b(?:session|application|client)\b/i })
  ]),

  // ================================================================ Headers, CORS, mail, logs
  r('cf-header-request-value', 'Response header value taken from the request', 'CWE-113', 'medium', 'medium',
    re(String.raw`<cfheader\b[^>]{0,400}\bvalue\s*=\s*${STR_REQ}|(?<![.\w])cfheader\s*\([^;\n]{0,200}\bvalue\s*=\s*(?:${REQ}|${STR_REQ}|[^,;\n]{0,80}&\s*${REQ})|getPageContext\s*\(\s*\)\s*\.getResponse\s*\(\s*\)\s*\.(?:set|add)Header\s*\([^,\n]{1,80},\s*${REQ}`),
    'A request value is written into a response header. On containers that do not strip line breaks it splits the response; otherwise it still controls the header (Location, Content-Disposition, caching).',
    'Validate the value against the expected format, strip CR and LF, and prefer fixed header values.',
    ['<cfheader name="Content-Disposition" value="attachment; filename=#url.name#">', 'cfheader(name = "X-Lang", value = url.lang);'],
    ['<cfheader name="Content-Disposition" value="attachment; filename=report.pdf">', 'cfheader(name = "X-Frame-Options", value = "DENY");'],
    { ...CF, category: 'CRLF / Header Injection', owasp: INJ }),
  ...makeRuleSet({ ...CF, category: 'CORS Misconfiguration', owasp: MISCONF, cwe: 'CWE-942' }, [
    r('cf-cors-reflected-origin', 'CORS allows whatever Origin the request sends', 'CWE-942', 'high', 'high',
      /Access-Control-Allow-Origin["']\s*,?\s*(?:value\s*=\s*)?(?:["']#\s*cgi\.http_origin\s*#["']|cgi\.http_origin\b|getHTTPRequestData\s*\(\s*\)\.headers\s*\[\s*["']origin)/i,
      'The Origin header is echoed back as Access-Control-Allow-Origin, so any website can read this application\'s responses in the user\'s browser (with credentials if they are allowed).',
      'Compare the Origin to an allowlist of trusted origins and only echo matching values.',
      ['<cfheader name="Access-Control-Allow-Origin" value="#cgi.http_origin#">', 'cfheader(name = "Access-Control-Allow-Origin", value = cgi.http_origin);'],
      ['<cfif listFindNoCase(application.allowedOrigins, cgi.http_origin)><cfheader name="Access-Control-Allow-Origin" value="#cgi.http_origin#"></cfif>'],
      { skipIfFileMatches: /listFindNoCase\s*\([^)\n]{0,120}http_origin|arrayFindNoCase\s*\([^)\n]{0,120}http_origin|structKeyExists\s*\([^)\n]{0,120}http_origin/i }),
    r('cf-cors-wildcard', 'CORS allows any origin', 'CWE-942', 'medium', 'medium',
      /Access-Control-Allow-Origin["']\s*,?\s*(?:value\s*=\s*)?["']\*["']/i,
      'Access-Control-Allow-Origin: * lets every website read these responses. That is only acceptable for public, unauthenticated data.',
      'Return the header only for an allowlist of origins, or remove it for endpoints that serve user data.',
      ['<cfheader name="Access-Control-Allow-Origin" value="*">', 'cfheader(name = "Access-Control-Allow-Origin", value = "*");'],
      ['<cfheader name="Access-Control-Allow-Origin" value="https://app.example.com">'])
  ]),
  r('cf-cfmail-header-request', 'Mail header built from a request value', 'CWE-93', 'medium', 'medium',
    re(String.raw`<cfmail\b[^>]{0,500}\b(?:from|cc|bcc|subject|replyto|failto)\s*=\s*${STR_REQ}|<cfmailparam\b[^>]{0,300}\bvalue\s*=\s*${STR_REQ}`),
    'A request value goes into a mail header: line breaks in it add recipients or headers, turning the form into a spam relay.',
    'Validate addresses with isValid("email", ...), strip CR and LF from subjects and keep sender headers fixed.',
    [{ lang: 'coldfusion', code: '<cfmail to="support@example.com"\n  from="#form.email#"\n  subject="#form.subject#">\n#encodeForHTML(form.message)#\n</cfmail>', line: 1 }, '<cfmailparam name="Reply-To" value="#form.email#">'],
    ['<cfmail to="support@example.com" from="noreply@example.com" subject="Contact form" replyto="#validatedEmail#">\n#encodeForHTML(form.message)#\n</cfmail>'],
    { ...CF, category: 'Email Header Injection', owasp: INJ, spansLines: true, windowSize: 6, prefilter: /cfmail/i }),
  r('cf-log-request-value', 'Request value written to a log as is', 'CWE-117', 'low', 'medium',
    re(String.raw`<cflog\b[^>]{0,400}\btext\s*=\s*${STR_REQ}|(?<![.\w])writeLog\s*\([^;\n]{0,200}?(?:#\s*${REQ}|&\s*${REQ}|\btext\s*=\s*${REQ}|\(\s*${REQ})`),
    'Line breaks in the request value forge new log entries, and markup in it can attack whoever views the logs.',
    'Strip CR and LF (reReplace(value, "[\\r\\n]", " ", "all")) or encode the value before logging it.',
    ['<cflog file="app" text="Login failed for #form.username#">', 'writeLog(text = "Search: " & url.q, file = "app");'],
    ['<cflog file="app" text="Login failed for #encodeForHTML(form.username)#">', 'writeLog(text = "Search done", file = "app");'],
    { ...CF, category: 'Log Injection', owasp: LOGGING }),

  // ================================================================ Cookies and session
  ...makeRuleSet({ ...CF, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('cf-cfcookie-without-secure', 'Cookie set without the secure flag', 'CWE-614', 'medium', 'medium',
      /<cfcookie\b(?![^>]{0,500}\bsecure\s*=\s*["']?(?:true|yes)\b)(?![^>]{0,500}\bexpires\s*=\s*["']now["'])[^>]{0,500}>|(?<![.\w])cfcookie\s*\((?![^;\n]{0,300}\bsecure\s*=\s*["']?(?:true|yes)\b)(?![^;\n]{0,300}\bexpires\s*=\s*["']now)[^;\n]{0,300}\)/i,
      'The cookie is also sent over plain HTTP, where anyone on the network path can read or replace it.',
      'Add secure="true" (and httponly="true", samesite="Lax") to every cookie: <cfcookie name="pref" value="#v#" secure="true" httponly="true">.',
      ['<cfcookie name="remember" value="#token#" expires="30" httponly="true">', 'cfcookie(name = "lang", value = lang, httpOnly = true);'],
      ['<cfcookie name="remember" value="#token#" expires="30" secure="true" httponly="true">', '<cfcookie name="remember" value="" expires="now">'],
      { spansLines: true, windowSize: 6, prefilter: /cfcookie/i }),
    r('cf-cfcookie-without-httponly', 'Cookie set without the httponly flag', 'CWE-1004', 'medium', 'medium',
      /<cfcookie\b(?![^>]{0,500}\bhttponly\s*=\s*["']?(?:true|yes)\b)(?![^>]{0,500}\bexpires\s*=\s*["']now["'])[^>]{0,500}>|(?<![.\w])cfcookie\s*\((?![^;\n]{0,300}\bhttponly\s*=\s*["']?(?:true|yes)\b)(?![^;\n]{0,300}\bexpires\s*=\s*["']now)[^;\n]{0,300}\)/i,
      'Without httponly, any script running in the page (an XSS payload) can read the cookie and steal the session or token it holds.',
      'Add httponly="true" to cookies that scripts do not need to read.',
      ['<cfcookie name="remember" value="#token#" expires="30" secure="true">', 'cfcookie(name = "auth", value = token, secure = true);'],
      ['<cfcookie name="remember" value="#token#" expires="30" secure="true" httponly="true">', 'cfcookie(name = "auth", value = token, secure = true, httpOnly = true);'],
      { spansLines: true, windowSize: 6, prefilter: /cfcookie/i }),
    r('cf-sessioncookie-flag-disabled', 'Session cookie secure or httpOnly flag turned off', 'CWE-614', 'high', 'high',
      /\bsessionCookie\s*(?:\.\s*|\[\s*["'])(?:secure|httpOnly)["']?\s*\]?\s*=\s*(?:false\b|["']?no\b|0\b)|\bsessionCookie\s*=\s*\{[^}]{0,300}\b(?:secure|httpOnly)["']?\s*[:=]\s*(?:false\b|["']?no\b)/i,
      'The session cookie (CFID/CFTOKEN or JSESSIONID) is sent over plain HTTP or exposed to scripts, so it can be sniffed or stolen through XSS: session hijacking.',
      'Set this.sessionCookie = {secure: true, httpOnly: true, sameSite: "Lax"} in Application.cfc.',
      ['this.sessionCookie.secure = false;', 'this.sessionCookie = {httpOnly: false, secure: true};'],
      ['this.sessionCookie = {httpOnly: true, secure: true, sameSite: "Lax"};', 'this.sessionCookie.secure = true;']),
    r('cf-client-storage-cookie', 'Client variables stored in a browser cookie', 'CWE-565', 'medium', 'high',
      /\bclientStorage\s*=\s*["']cookie["']/i,
      'With clientStorage="cookie" the client scope lives in a cookie the user can read and edit, so any value kept there (role, cart, user id) can be forged.',
      'Store client variables in a database (clientStorage="myDatasource") or use the session scope.',
      ['this.clientStorage = "cookie";', '<cfapplication name="shop" clientmanagement="yes" clientstorage="cookie">'],
      ['this.clientStorage = "clientDB";', '<cfapplication name="shop" clientmanagement="yes" clientstorage="clientDB">']),
    r('cf-session-timeout-days', 'Session timeout of one day or more', 'CWE-613', 'low', 'medium',
      /\bsessionTimeout\s*=\s*["']?#?\s*createTimeSpan\s*\(\s*0*[1-9]\d*\s*,/i,
      'Sessions stay valid for days, so a stolen or forgotten session (shared computer) remains usable for a long time.',
      'Use a short idle timeout (for example createTimeSpan(0, 0, 30, 0)) and a separate remember-me mechanism if needed.',
      ['this.sessionTimeout = createTimeSpan(7, 0, 0, 0);', '<cfapplication name="app" sessionmanagement="yes" sessiontimeout="#createTimeSpan(1,0,0,0)#">'],
      ['this.sessionTimeout = createTimeSpan(0, 0, 30, 0);'])
  ]),

  // ================================================================ Cryptography and randomness
  ...makeRuleSet({ ...CF, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('cf-hash-password-weak', 'Password hashed with MD5, SHA-1 or the default hash()', 'CWE-328', 'high', 'high',
      /(?<![.\w])hash\s*\((?=[^;\n]{0,200}\b\w*(?:password|passwd|pwd)\w*)(?:(?:[^,()\n]|\([^()\n]*\))+\)|[^;\n]{0,200}?,\s*["'](?:MD5|MD2|MD4|SHA|SHA-?1)["'])/i,
      'hash() defaults to MD5; MD5 and SHA-1 password hashes are cracked at billions of guesses per second once the table leaks.',
      'Use a slow password hash: generateBCryptHash(password) / verifyBCryptHash(), generateSCryptHash(), or generatePBKDFKey("PBKDF2WithHmacSHA256", password, salt, 310000, 256).',
      ['stored = hash(form.password);', '<cfset pwHash = hash(salt & arguments.password, "SHA")>', 'h = hash(newPassword, "MD5", "UTF-8");'],
      ['stored = generateBCryptHash(form.password);', 'etag = hash(fileContent, "SHA-256");']),
    r('cf-hash-password-fast', 'Password hashed with a single fast SHA-2 round', 'CWE-916', 'medium', 'medium',
      /(?<![.\w])hash\s*\((?=[^;\n]{0,200}\b\w*(?:password|passwd|pwd)\w*)[^;\n]{0,200}?,\s*["']SHA-?(?:256|384|512)["']\s*(?:,\s*["'][\w-]+["']\s*)?\)/i,
      'A single SHA-2 round is fast to compute, so leaked password hashes can be brute-forced quickly even with a salt.',
      'Use generateBCryptHash(), generateSCryptHash() or generatePBKDFKey with a high iteration count.',
      ['pwHash = hash(salt & form.password, "SHA-256");', 'h = hash(password, "SHA-512", "UTF-8");'],
      ['pwHash = generateBCryptHash(form.password);', 'checksum = hash(fileContent, "SHA-256");']),
    r('cf-hash-weak-algorithm', 'MD5 or SHA-1 used through hash()', 'CWE-328', 'low', 'medium',
      /(?<![.\w])hash\s*\((?![^;\n]{0,200}\b\w*(?:password|passwd|pwd)\w*)[^;\n]{0,200}?,\s*["'](?:MD5|MD2|MD4|SHA|SHA-?1)["']/i,
      'MD5 and SHA-1 are broken for collision resistance: they must not protect integrity, signatures or tokens.',
      'Use hash(value, "SHA-256") for integrity checks and hmac(value, key, "HMACSHA256") when a secret is involved.',
      ['sig = hash(payload & secretKey, "MD5");', 'digest = hash(fileContent, "SHA-1");'],
      ['digest = hash(fileContent, "SHA-256");', 'sig = hmac(payload, secretKey, "HMACSHA256");']),
    r('cf-encrypt-cfmx-compat', 'encrypt() with the default CFMX_COMPAT algorithm', 'CWE-327', 'high', 'high',
      /(?<![.\w])(?:encrypt|decrypt)\s*\(\s*(?:(?:[^,()\n]|\([^()\n]*\))+,\s*(?:[^,()\n]|\([^()\n]*\))+\)|[^;\n]{0,200}?,\s*["']CFMX_COMPAT["'])/i,
      'Without an algorithm, encrypt() uses CFMX_COMPAT, a weak XOR-based scheme that does not protect the data.',
      'Pass a real cipher and a generated key: encrypt(data, generateSecretKey("AES", 256), "AES/CBC/PKCS5Padding", "Base64").',
      ['token = encrypt(userId, application.key);', 'enc = encrypt(data, key, "CFMX_COMPAT", "Hex");'],
      ['token = encrypt(userId, application.key, "AES/CBC/PKCS5Padding", "Base64");', 'enc = encryptionService.encrypt(data, key);']), // gitleaks:allow (cipher names, not secrets)
    r('cf-encrypt-weak-cipher', 'encrypt() with DES, 3DES, RC2, RC4 or Blowfish', 'CWE-327', 'high', 'high',
      /(?<![.\w])(?:encrypt|decrypt|encryptBinary|decryptBinary)\s*\([^;\n]{0,200}?,\s*["'](?:DES|DESEDE|TRIPLEDES|RC2|RC4|ARCFOUR|BLOWFISH)(?:\/\w+\/\w+)?["']/i,
      'DES, RC2 and RC4 are broken and 3DES or Blowfish use 64-bit blocks that leak data at volume; encrypted values can be recovered.',
      'Use AES in an authenticated or CBC mode with a 256-bit generated key: "AES/GCM/NoPadding" or "AES/CBC/PKCS5Padding".', // gitleaks:allow (cipher names, not secrets)
      ['enc = encrypt(cardNumber, key, "DES", "Base64");', 'enc = encrypt(data, key, "DESEDE/CBC/PKCS5Padding", "Hex");'], // gitleaks:allow (cipher names, not secrets)
      ['enc = encrypt(cardNumber, key, "AES/CBC/PKCS5Padding", "Base64");']), // gitleaks:allow (cipher names, not secrets)
    r('cf-encrypt-ecb-mode', 'encrypt() with AES in ECB mode', 'CWE-327', 'medium', 'high',
      /(?<![.\w])(?:encrypt|decrypt|encryptBinary|decryptBinary)\s*\([^;\n]{0,200}?,\s*["'](?:AES|[A-Z0-9]+\/ECB\/\w+)["']/i,
      'The algorithm "AES" alone means AES/ECB/PKCS5Padding: identical plaintext blocks give identical ciphertext, which leaks patterns and allows block reordering.',
      'Specify a mode with an IV: "AES/CBC/PKCS5Padding" (with a MAC) or "AES/GCM/NoPadding".',
      ['enc = encrypt(ssn, key, "AES", "Base64");', 'enc = encrypt(data, key, "AES/ECB/PKCS5Padding", "Hex");'], // gitleaks:allow (cipher names, not secrets)
      ['enc = encrypt(ssn, key, "AES/CBC/PKCS5Padding", "Base64");', 'enc = encrypt(data, key, "AES/GCM/NoPadding", "Base64");']) // gitleaks:allow (cipher names, not secrets)
  ]),
  r('cf-rand-for-secret', 'rand() or randRange() used to build a secret', 'CWE-338', 'medium', 'medium',
    /\b(?:\w*(?:token|password|passwd|salt|nonce|secret|apikey|resetcode)|otp|pin|pincode)\w*\s*&?=[^;\n]{0,200}?(?<![.\w])(?:rand|randRange)\s*\((?![^)\n]{0,80}["']SHA1PRNG["'])/i,
    'Without the "SHA1PRNG" argument, rand() and randRange() use a predictable generator, so tokens, codes and passwords built from them can be guessed.',
    'Pass the secure algorithm (randRange(100000, 999999, "SHA1PRNG")) or use generateSecretKey() / createUUID() for tokens.',
    ['resetToken = randRange(100000, 999999);', '<cfset tempPassword = tempPassword & chr(randRange(65, 90))>', 'otp = int(rand() * 1000000);'],
    ['resetToken = randRange(100000, 999999, "SHA1PRNG");', 'delay = randRange(1, 5);'],
    { ...CF, category: 'Insecure Randomness', owasp: CRYPTO }),

  // ================================================================ Information exposure
  ...makeRuleSet({ ...CF, category: 'Sensitive Data Exposure', owasp: MISCONF }, [
    r('cf-cfdump-in-code', 'cfdump or writeDump left in application code', 'CWE-215', 'low', 'low',
      /<cfdump\b|(?<![.\w])writeDump\s*\(/i,
      'Dumps print whole structures (queries, sessions, exceptions) to the page; left in production they leak internal data, SQL and file paths.',
      'Remove dumps from production code, or log the structure server side instead of rendering it.',
      ['<cfdump var="#session#">', 'writeDump(var = cfcatch, abort = true);'],
      ['writeLog(text = serializeJSON(summary), file = "debug");'],
      { oncePerFile: true, excludePaths: /(?:^|\/)tests?\// }),
    r('cf-debug-output-enabled', 'Debug output enabled for the page', 'CWE-215', 'low', 'medium',
      /\bshowdebugoutput\s*=\s*["']?(?:yes|true)\b/i,
      'showDebugOutput turns on ColdFusion debugging output for the page when debugging is enabled on the server, exposing queries, scopes and timings.',
      'Use showdebugoutput="no" in production pages and disable debugging in the ColdFusion administrator.',
      ['<cfsetting showdebugoutput="yes">', 'setting showdebugoutput = true;'],
      ['<cfsetting showdebugoutput="no" enablecfoutputonly="yes">']),
    r('cf-robust-exception-enabled', 'Detailed exception information enabled', 'CWE-209', 'medium', 'high',
      /\bthis\.enableRobustException\s*=\s*(?:true\b|["']?yes\b)/i,
      'Robust exception information shows stack traces, file paths and SQL to every visitor when an error occurs.',
      'Set this.enableRobustException = false and handle errors with onError() and a generic error page.',
      ['this.enableRobustException = true;'],
      ['this.enableRobustException = false;'],
      { category: 'Improper Error Handling' }),
    r('cf-error-details-output', 'Exception details written to the page', 'CWE-209', 'medium', 'medium',
      re(String.raw`${NOT_IN_CF_TAG}(?<!\b(?:\w*log\w*\.(?:error|warn|warning|info|debug|fatal|trace)|writeLog|throw)\s*\((?:[^()]|\([^()]*\)){0,400})#\s*cfcatch\.(?:stacktrace|detail|sql|queryError|tagContext|nativeErrorCode|sqlState|where)\b[^#\n]{0,40}#${NOT_INSIDE('cfmail')}|(?<![.\w])writeOutput\s*\(\s*(?:cfcatch\b|\w+\.(?:stacktrace|detail|tagContext|queryError|sql)\b)`),
      'Stack traces, SQL statements and detail messages shown to the user reveal file paths, table names and library versions that help an attacker.',
      'Show a generic message with an incident id, and log cfcatch details with writeLog() or cflog.',
      ['<cfoutput><p>Error: #cfcatch.detail#</p></cfoutput>', 'writeOutput(e.stacktrace);', 'writeOutput(cfcatch.message & cfcatch.detail);'],
      ['<cfoutput><p>Something went wrong (ref #errorId#).</p></cfoutput>', '<cflog file="errors" text="#cfcatch.detail#">', 'writeLog(text = e.message & " " & e.detail, file = "errors");'],
      { category: 'Improper Error Handling', spansLines: true, windowSize: 20, prefilter: /cfcatch|stacktrace|detail|tagContext|queryError|\.sql\b/i })
  ]),

  // ================================================================ Hardcoded secrets and transport
  ...makeRuleSet({ ...CF, category: 'Hardcoded Secrets', owasp: AUTH, cwe: 'CWE-798' }, [
    r('cf-tag-password-literal', 'Password written as a literal tag attribute', 'CWE-798', 'high', 'high',
      /<cf[a-z]+\b[^>]{0,400}\b(?:password|userpassword|ownerpassword|proxypassword|passphrase)\s*=\s*(["'])(?!#)(?!(?:changeme|change_me|password|secret|x{3,}|\*{3,})\1)[^"'#\s]{3,}\1/i,
      'The password of a datasource, LDAP, mail, FTP or HTTP connection is stored in the source code, where everyone with repository access (and every backup) can read it.',
      'Configure the datasource in the administrator or read the secret from an environment variable or vault at startup.',
      ['<cfquery name="q" datasource="crm" username="sa" password="Winter2024!">', { lang: 'coldfusion', code: '<cfldap action="query" server="ldap.corp"\n  username="cn=svc" password="Sv3rv1ce!">', line: 1 }, '<cfhttp url="https://api.example.com" username="api" password="pa55word99">'],
      ['<cfquery name="q" datasource="crm">', '<cfhttp url="https://api.example.com" username="api" password="#application.apiPassword#">', '<cfinput type="password" name="password">'],
      { spansLines: true, windowSize: 6, prefilter: /password|passphrase/i }),
    r('cf-script-secret-literal', 'Password or secret assigned as a literal', 'CWE-798', 'high', 'medium',
      /(?<![\w])\w*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|client_?secret|private_?key)(?<!<cf(?!set\b|script\b)[a-z]+\b[^>\n]{0,400})["']?\s*(?:=|:)\s*(["'])(?!#)(?!(?:changeme|change_me|replaceme|password|passwd|secret|example\w*|placeholder|dummy\w*|test\w*|sample\w*|redacted|none|null|todo|x{3,}|\*{3,}|\.{3,})\1)[^"'#\s]{4,}\1/i,
      'A credential is written in the code. Anyone with access to the repository, a backup or a decompiled build can use it, and rotating it needs a code change.',
      'Load secrets at startup from environment variables (server.system.environment) or a secrets manager, never from source.',
      ['<cfset variables.dbPassword = "s3cretPass!">', 'this.datasources.main = {class: "org.postgresql.Driver", password: "Pg_admin_2024"};', 'apiKey = "' + 'a8f5f167f44f4964e6c998dee827110c";'],
      ['<cfset variables.dbPassword = server.system.environment.DB_PASSWORD>', 'apiKey = application.secrets.apiKey;', 'passwordLabel = "Enter your password";', 'password = "";']),
    r('cf-cfhttp-credentials-over-http', 'Credentials sent with cfhttp over plain HTTP', 'CWE-319', 'medium', 'high',
      /<cfhttp\b(?=[^>]{0,500}\burl\s*=\s*["']http:\/\/(?!localhost\b|127\.0\.0\.1\b))(?=[^>]{0,500}\b(?:password|proxypassword)\s*=)|(?<![.\w])cfhttp\s*\((?=[^;\n]{0,300}\burl\s*=\s*["']http:\/\/(?!localhost\b|127\.))(?=[^;\n]{0,300}\bpassword\s*=)/i,
      'Basic credentials sent over plain HTTP can be read by anyone on the network path.',
      'Use an https:// URL for every authenticated request.',
      [{ lang: 'coldfusion', code: '<cfhttp url="http://partner.example.com/api"\n  username="svc" password="#application.partnerPassword#">', line: 1 }, 'cfhttp(url = "http://partner.example.com/api", username = "svc", password = pw);'],
      ['<cfhttp url="https://partner.example.com/api" username="svc" password="#application.partnerPassword#">'],
      { category: 'Insecure Transport', owasp: CRYPTO, spansLines: true, windowSize: 6, prefilter: /cfhttp/i }),
    r('cf-cfftp-without-secure', 'FTP connection with credentials without secure="yes"', 'CWE-319', 'medium', 'medium',
      /<cfftp\b(?=[^>]{0,500}\bpassword\s*=)(?![^>]{0,500}\bsecure\s*=\s*["']?(?:yes|true)\b)[^>]{0,500}>|(?:(?<![.\w])cfftp\s*\(|\bnew\s+ftp\s*\()(?=[^;\n]{0,300}\bpassword\s*=)(?![^;\n]{0,300}\bsecure\s*=\s*["']?(?:yes|true)\b)/i,
      'Plain FTP sends the user name, password and files in clear text.',
      'Use SFTP with secure="yes" (and a known host fingerprint) or HTTPS file transfer.',
      [{ lang: 'coldfusion', code: '<cfftp action="open" connection="ftp1" server="files.example.com"\n  username="svc" password="#ftpPassword#">', line: 1 }],
      ['<cfftp action="open" connection="ftp1" server="files.example.com" username="svc" password="#ftpPassword#" secure="yes" fingerprint="#knownFingerprint#">'],
      { category: 'Insecure Transport', owasp: CRYPTO, spansLines: true, windowSize: 6, prefilter: /cfftp|new\s+ftp/i })
  ])
];
