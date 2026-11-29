'use strict';

// VB6, VBA (Office macros), VBScript (.vbs) and classic ASP pages.
//
// These rules look at the request value (Request("x"), Request.Form,
// Request.QueryString...) and the sink in the same statement, or & string
// building next to the sink. Values that go through variables first are handled
// by the data-flow pass (taint.js, rules in taint-sinks-more.js).
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const DESIGN = 'A04:2021 – Insecure Design';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const VB = { languages: ['vb6'] };
const re = (s) => new RegExp(s, 'i');

// classic ASP request value. Server variables the client can't set
// (REMOTE_ADDR, LOGON_USER...) don't count. Request("x") reads the query string
// first, so the client can supply any name, only Request.ServerVariables names
// set by the server are safe.
const SERVER_SET = 'REMOTE_ADDR|REMOTE_HOST|LOCAL_ADDR|SERVER_PORT|SERVER_PORT_SECURE|HTTPS|REQUEST_METHOD|CONTENT_LENGTH|LOGON_USER|AUTH_USER|AUTH_TYPE|APPL_PHYSICAL_PATH|APPL_MD_PATH|URL|SCRIPT_NAME|PATH_TRANSLATED|SERVER_SOFTWARE|SERVER_PROTOCOL|GATEWAY_INTERFACE|INSTANCE_ID';
const REQ_BASE = String.raw`\bRequest\.ServerVariables\s*\(\s*(?!"(?:${SERVER_SET})")[^()\n]{1,60}\)|\bRequest(?:\.(?:QueryString|Form|Cookies|Item))?\s*\(\s*[^()\n]{1,60}\)|\bRequest\.(?:QueryString|Form)\b(?!\s*[.(])`;
// Encoded or converted to a number: no longer the raw request text.
const REQ = String.raw`(?<!(?:HTMLEncode|URLEncode|URLPathEncode|CLng|CInt|CDbl|CSng|CCur|CByte|CBool|CDate|Int|Fix|Abs|IsNumeric|IsDate|Len|LenB)\s*\((?:\s*\w+\s*\(){0,2}\s*)(?:${REQ_BASE})`;
// & followed by a variable (not a literal, a line-break constant or a
// numeric conversion).
const VAR_CONCAT = String.raw`[&+]\s*(?!(?:vbCrLf|vbNewLine|vbTab|vbCr|vbLf|Chr\$?|ChrW\$?|CLng|CInt|CDbl|CSng|CCur|CByte|Int|Fix|Abs|Format\$?|FormatNumber|FormatDateTime|Year|Month|Day|Now|Date|Time)\b|\w*(?:Escape|Encode|Sanitize|Quote|Clean)\w*\s*\()[A-Za-z_]`;
const SQL_TEXT = String.raw`"[^"\n]*\b(?:SELECT\b[^"\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\[?\w+\]?\s+SET|DELETE\s+FROM|EXEC(?:UTE)?\s|WHERE|AND|OR|ORDER\s+BY|VALUES)\b[^"\n]*"`;

module.exports = [
  // ================================================================ SQL injection
  ...makeRuleSet({ ...VB, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('vb6-sql-request-concat', 'SQL text concatenated with a request value', 'CWE-89', 'critical', 'high',
      re(String.raw`${SQL_TEXT}\s*[&+][^\n]{0,200}?${REQ}`),
      'A request value is pasted into SQL text: quotes and operators in it rewrite the statement (read or change any data, sometimes run commands with xp_cmdshell).',
      'Use an ADODB.Command with ? placeholders and .Parameters.Append .CreateParameter(...); convert ids with CLng() at least.',
      [
        'sql = "SELECT * FROM users WHERE name = \'" & Request.Form("name") & "\'"',
        'Set rs = conn.Execute("DELETE FROM cart WHERE id = " & Request("id"))',
        'cmd.CommandText = "UPDATE accounts SET email = \'" & Request.QueryString("email") & "\' WHERE id = 1"'
      ],
      [
        'Set rs = conn.Execute("DELETE FROM cart WHERE id = " & CLng(Request("id")))',
        'cmd.CommandText = "UPDATE accounts SET email = ? WHERE id = ?"',
        'cmd.Parameters.Append cmd.CreateParameter("email", adVarChar, adParamInput, 255, Request.Form("email"))'
      ]),
    r('vb6-sql-sink-concat', 'Query executed from SQL text built with a variable', 'CWE-89', 'high', 'medium',
      re(String.raw`(?:\.(?:Execute|Open|OpenRecordset)\b\s*\(?|\.CommandText\s*=|\bDoCmd\.RunSQL\b\s*\(?|\bCurrentDb(?:\(\))?\.Execute\b\s*\(?)\s*${SQL_TEXT}\s*${VAR_CONCAT}`),
      'The statement handed to ADO or DAO is concatenated from variables. Any of them holding user or file data can change the SQL.',
      'Use ADODB.Command parameters (or DAO QueryDef parameters) instead of concatenation.',
      [
        'Set rs = conn.Execute("SELECT * FROM orders WHERE customer = \'" & customerName & "\'")',
        'rs.Open "SELECT * FROM items WHERE sku = \'" & txtSku.Text & "\'", conn',
        'DoCmd.RunSQL "DELETE FROM tblLog WHERE user = \'" & strUser & "\'"',
        'CurrentDb.Execute "UPDATE tblItems SET qty = 0 WHERE name = \'" & itemName & "\'"'
      ],
      [
        'Set rs = conn.Execute("SELECT * FROM orders WHERE id = " & CLng(orderId))',
        'rs.Open "SELECT * FROM items ORDER BY sku", conn',
        'DoCmd.RunSQL "DELETE FROM tblLog WHERE created < Date() - 30"'
      ]),
    r('vb6-sql-string-built', 'SQL statement assembled with string concatenation', 'CWE-89', 'high', 'medium',
      re(String.raw`\b\w+\s*=\s*(?:\w+\s*&\s*)?${SQL_TEXT}\s*${VAR_CONCAT}`),
      'The SQL text is built by concatenating variables. When one of them carries input (a form field, a file, a cell), it injects SQL into the query that runs later.',
      'Keep the SQL constant with ? placeholders and pass the values through ADODB.Command parameters.',
      [
        'strSQL = "SELECT * FROM users WHERE login = \'" & strLogin & "\' AND pwd = \'" & strPwd & "\'"',
        'sql = sql & " AND region = \'" & region & "\'"'
      ],
      [
        'strSQL = "SELECT * FROM users WHERE login = ? AND pwd_hash = ?"',
        'sql = sql & " AND id = " & CLng(regionId)',
        'sql = "SELECT * FROM t" & vbCrLf & "ORDER BY name"'
      ])
  ]),

  // ================================================================ Command injection and code execution
  ...makeRuleSet({ ...VB, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('vb6-shell-concat', 'Shell() command built by concatenation', 'CWE-78', 'high', 'medium',
      /(?<![.\w"])Shell\s*\(?\s*(?:"[^"\n]*"\s*[&+]\s*(?!vbCrLf\b)[A-Za-z_(]|[A-Za-z_]\w*\s*[&+])/i,
      'The command line passed to Shell is assembled from variables; quotes, & or | in them run other programs.',
      'Validate every argument against a strict pattern, quote it, and avoid cmd /c; prefer a fixed program with fixed arguments.',
      ['Shell "cmd /c copy " & srcFile & " " & dstFile, vbHide', 'taskId = Shell("notepad.exe " & fileName, vbNormalFocus)', 'Shell(strCmd & " /quiet")'],
      ['Shell "notepad.exe", vbNormalFocus', 'Set sh = CreateObject("WScript.Shell")']),
    r('vb6-wscript-shell-request', 'WScript.Shell runs a command containing a request value', 'CWE-78', 'critical', 'high',
      re(String.raw`(?<!Application)\.(?:Run|Exec)\b\s*\(?[^\n]{0,200}?${REQ}`),
      'A request value reaches WScript.Shell.Run/Exec: the attacker chooses the command run on the web server.',
      'Never pass request data to WScript.Shell. Map the request to fixed commands and validate any argument against a strict pattern.',
      [{ lang: 'vb6', code: 'Set sh = Server.CreateObject("WScript.Shell")\nsh.Run "cmd /c ping " & Request("host"), 0, True', line: 2 }, { lang: 'vb6', code: 'Set shell = CreateObject("WScript.Shell")\nSet ex = shell.Exec("nslookup " & Request.Form("domain"))', line: 2 }],
      ['Set sh = Server.CreateObject("WScript.Shell")\nsh.Run "cmd /c ping -n 1 127.0.0.1", 0, True', 'Set sh = CreateObject("WScript.Shell")\nApplication.Run "Macro1", Request("x")'],
      { requireFileMatches: /WScript\.Shell/i }),
    r('vb6-wscript-shell-concat', 'WScript.Shell command built by concatenation', 'CWE-78', 'high', 'medium',
      re(String.raw`(?<!Application)\.(?:Run|Exec)\b\s*\(?\s*(?:"[^"\n]*"\s*${VAR_CONCAT}|[A-Za-z_]\w*\s*${VAR_CONCAT})`),
      'The command line given to WScript.Shell is concatenated from variables; shell metacharacters in any of them start extra commands.',
      'Quote and validate each argument, or call the program through a fixed command line; never build cmd /c strings from input.',
      [{ lang: 'vb6', code: 'Set sh = CreateObject("WScript.Shell")\nsh.Run "cmd /c del " & targetPath, 0, True', line: 2 }, { lang: 'vb6', code: 'Set wsh = CreateObject("WScript.Shell")\nSet p = wsh.Exec("powershell -File " & scriptPath)', line: 2 }],
      ['Set sh = CreateObject("WScript.Shell")\nsh.Run "cmd /c del C:\\temp\\cache.tmp", 0, True', 'Set sh = CreateObject("WScript.Shell")\nsh.Run Chr(34) & appPath & Chr(34), 1, False'],
      { requireFileMatches: /WScript\.Shell/i }),
    r('vb6-asp-wscript-shell', 'WScript.Shell created in an ASP page', 'CWE-78', 'medium', 'low',
      /\bServer\.CreateObject\s*\(\s*"WScript\.Shell"\s*\)/i,
      'A web page creates WScript.Shell, so it can run operating system commands (a common web shell pattern). Review every command it runs and where its arguments come from.',
      'Move system tasks out of web pages into a scheduled job with fixed commands.',
      ['Set sh = Server.CreateObject("WScript.Shell")'],
      ['Set fso = Server.CreateObject("Scripting.FileSystemObject")'],
      { languages: ['vb6'] })
  ]),
  ...makeRuleSet({ ...VB, category: 'Code Injection', owasp: INJ, cwe: 'CWE-95' }, [
    r('vb6-execute-request', 'Execute or Eval of a request value', 'CWE-95', 'critical', 'high',
      re(String.raw`(?<![.\w])(?:Execute|ExecuteGlobal|Eval)\b\s*\(?[^\n]{0,160}?${REQ}`),
      'Execute, ExecuteGlobal and Eval run their argument as VBScript; a request value inside it executes attacker code on the server.',
      'Never evaluate input. Dispatch through Select Case on known values.',
      ['Execute Request("cmd")', 'result = Eval("total * " & Request.Form("qty"))', 'ExecuteGlobal "Dim " & Request.QueryString("v")'],
      ['result = total * CLng(Request.Form("qty"))', 'Select Case Request("action")']),
    r('vb6-execute-dynamic', 'Execute or Eval of a string built from variables', 'CWE-95', 'high', 'medium',
      re(String.raw`(?<![.\w])(?:Execute|ExecuteGlobal|Eval)\b\s*\(?\s*(?:"[^"\n]*"\s*${VAR_CONCAT}|[A-Za-z_]\w*\s*[&+])`),
      'Code is assembled from variables and executed. If one of them contains data from a user, a file or a database, it runs as VBScript.',
      'Replace dynamic code with explicit logic (Select Case, dictionaries of handlers).',
      ['Execute "Call " & handlerName & "()"', 'value = Eval(prefix & "_total")'],
      ['Call RunHandler(handlerName)', 'value = totals(prefix)']),
    r('vb6-scriptcontrol-dynamic', 'ScriptControl evaluates dynamic code', 'CWE-95', 'high', 'medium',
      re(String.raw`\.(?:Eval|ExecuteStatement|AddCode)\b\s*\(?\s*(?:${REQ}|"[^"\n]*"\s*${VAR_CONCAT}|[A-Za-z_]\w*\s*${VAR_CONCAT})`),
      'MSScriptControl runs VBScript or JScript given as text; text built from input executes arbitrary code with the application\'s rights.',
      'Do not evaluate input with ScriptControl; parse the expected format explicitly.',
      [{ lang: 'vb6', code: 'Set sc = CreateObject("MSScriptControl.ScriptControl")\nresult = sc.Eval("1 + " & txtFormula.Text)', line: 2 }, { lang: 'vb6', code: 'Set sc = Server.CreateObject("MSScriptControl.ScriptControl")\nsc.AddCode Request("script")', line: 2 }],
      ['Set sc = CreateObject("MSScriptControl.ScriptControl")\nresult = sc.Eval("1 + 2")'],
      { requireFileMatches: /ScriptControl/i })
  ]),
  ...makeRuleSet({ ...VB, category: 'Unsafe Reflection', owasp: INJ, cwe: 'CWE-470' }, [
    r('vb6-callbyname-request', 'Method or macro name taken from the request', 'CWE-470', 'high', 'high',
      re(String.raw`\bCallByName\s*\([^,\n]{1,60},\s*${REQ}|\bApplication\.Run\b\s*\(?\s*${REQ}`),
      'The request decides which method or macro runs, so private or administrative routines become callable.',
      'Map the request value to an allowlist with Select Case and call the mapped routine.',
      ['result = CallByName(svc, Request("method"), VbMethod)', 'Application.Run Request.Form("macro")'],
      ['result = CallByName(svc, "ListOrders", VbMethod)']),
    r('vb6-createobject-request', 'COM object created from a class name in the request', 'CWE-470', 'high', 'high',
      re(String.raw`\b(?:Server\.)?(?:CreateObject|GetObject)\s*\(\s*${REQ}`),
      'The request chooses which COM class is instantiated (WScript.Shell, Scripting.FileSystemObject...), giving the attacker the object\'s powers.',
      'Instantiate only fixed ProgIDs and select between them with Select Case.',
      ['Set obj = Server.CreateObject(Request("component"))', 'Set o = GetObject(Request.QueryString("moniker"))'],
      ['Set obj = Server.CreateObject("ADODB.Connection")'])
  ]),

  // ================================================================ ASP output, redirects, headers
  ...makeRuleSet({ ...VB, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('vb6-asp-write-request', 'Request value written to the page without HTMLEncode', 'CWE-79', 'high', 'high',
      re(String.raw`\bResponse\.Write\b\s*\(?[^\n]{0,200}?${REQ}`),
      'Response.Write sends the request value back unencoded: a crafted link runs script in the victim\'s session (reflected XSS).',
      'Encode on output: Response.Write Server.HTMLEncode(Request("q")).',
      ['Response.Write "<p>Results for " & Request.QueryString("q") & "</p>"', 'Response.Write(Request.Form("comment"))', 'Response.Write "<input value=""" & Request("email") & """>"'],
      ['Response.Write "<p>Results for " & Server.HTMLEncode(Request.QueryString("q")) & "</p>"', 'Response.Write Server.HTMLEncode(Trim(Request.Form("comment")))', 'Response.Write CLng(Request("page"))']),
    r('vb6-asp-inline-request', 'Request value output with <%= %> without HTMLEncode', 'CWE-79', 'high', 'high',
      re(String.raw`<%=\s*[^%\n]{0,200}?${REQ}`),
      'The <%= %> block prints the request value as is, so markup and script in it run in the page (reflected XSS).',
      'Use <%= Server.HTMLEncode(Request("q")) %> (or URLEncode inside URLs).',
      ['<input type="text" name="q" value="<%= Request("q") %>">', '<p>Hello <%= Request.Form("name") %></p>'],
      ['<input type="text" name="q" value="<%= Server.HTMLEncode(Request("q")) %>">', '<a href="list.asp?page=<%= Server.URLEncode(Request("page")) %>">next</a>']),
    r('vb6-asp-write-recordset', 'Database field written to the page without HTMLEncode', 'CWE-79', 'medium', 'low',
      /\bResponse\.Write\b\s*\(?[^\n]{0,120}?(?<![.\w])(?:rs|objRS|oRS|rst|recordset|rsData)\s*(?:\.Fields)?\s*\(\s*"[^"\n]+"\s*\)(?:\.Value)?(?!\s*\))/i,
      'Values read from the database are written unencoded. If users can store text in those columns (comments, names), it runs as script for every visitor (stored XSS). Review every field this page writes.',
      'Wrap database values with Server.HTMLEncode() when writing them into HTML.',
      ['Response.Write "<td>" & rs("comment") & "</td>"', 'Response.Write objRS.Fields("title").Value'],
      ['Response.Write "<td>" & Server.HTMLEncode(rs("comment")) & "</td>"'],
      { oncePerFile: true })
  ]),
  r('vb6-asp-error-output', 'Error description written to the page', 'CWE-209', 'medium', 'high',
    /\bResponse\.Write\b[^\n]{0,120}\bErr\.(?:Description|Source)\b|<%=\s*Err\.(?:Description|Source)\b/i,
    'Error text from ADO or COM components (SQL fragments, paths, driver names) is shown to the visitor and helps an attacker map the system.',
    'Log Err.Description on the server and show a generic message with an incident reference.',
    ['Response.Write "Database error: " & Err.Description', '<%= Err.Description %>'],
    ['Response.Write "Something went wrong. Reference: " & errorId'],
    { ...VB, category: 'Improper Error Handling', owasp: MISCONF }),
  r('vb6-asp-redirect-request', 'Redirect to a URL taken from the request', 'CWE-601', 'medium', 'high',
    re(String.raw`\bResponse\.Redirect\b\s*\(?\s*(?:${REQ}|"https?:\/\/"\s*&\s*${REQ})`),
    'The redirect target comes from the request, so a link on your site can forward users to a phishing page (open redirect).',
    'Redirect only to relative paths you check (starting with a single /) or to entries of an allowlist.',
    ['Response.Redirect Request("returnUrl")', 'Response.Redirect("http://" & Request.QueryString("host") & "/login")'],
    ['Response.Redirect "/account/home.asp"', 'Response.Redirect "/login.asp?next=" & Server.URLEncode(Request("next"))'],
    { ...VB, category: 'Open Redirect', owasp: BAC }),
  r('vb6-asp-header-request', 'Response header set from a request value', 'CWE-113', 'medium', 'medium',
    re(String.raw`\bResponse\.(?:AddHeader\b\s*\(?\s*"[^"\n]+"\s*,|Status\s*=|ContentType\s*=|Charset\s*=)[^\n]{0,120}?${REQ}`),
    'A request value is written into a response header; line breaks or crafted values split the response or change how the browser treats it.',
    'Use fixed header values or validate the value against a strict pattern (no CR or LF).',
    ['Response.AddHeader "Content-Disposition", "attachment; filename=" & Request("file")', 'Response.ContentType = Request.QueryString("type")'],
    ['Response.AddHeader "Content-Disposition", "attachment; filename=report.pdf"', 'Response.ContentType = "application/json"'],
    { ...VB, category: 'CRLF / Header Injection', owasp: INJ }),
  r('vb6-cdo-header-request', 'Mail header set from a request value', 'CWE-93', 'medium', 'medium',
    re(String.raw`\.(?:To|From|Cc|Bcc|Subject|ReplyTo|Sender)\s*=\s*[^\n]{0,80}?${REQ}`),
    'A request value goes into an e-mail header: line breaks in it add recipients or headers and turn the form into a spam relay.',
    'Validate addresses against a strict pattern, strip CR and LF from subjects, and keep From fixed.',
    [{ lang: 'vb6', code: 'Set objMail = Server.CreateObject("CDO.Message")\nobjMail.Subject = "Contact: " & Request.Form("subject")', line: 2 }, { lang: 'vb6', code: 'Set msg = CreateObject("CDO.Message")\nmsg.From = Request("email")', line: 2 }],
    ['Set objMail = Server.CreateObject("CDO.Message")\nobjMail.Subject = "Contact form message"', 'Set msg = CreateObject("CDO.Message")\nmsg.ReplyTo = validatedEmail'],
    { ...VB, category: 'Email Header Injection', owasp: INJ, requireFileMatches: /CDO\.Message|CDONTS\.NewMail|Persits\.MailSender|JMail\.(?:Message|SMTPMail)/i }),

  // ================================================================ Files and server-side includes
  r('vb6-asp-server-execute-request', 'Server.Execute or Server.Transfer to a page from the request', 'CWE-98', 'high', 'high',
    re(String.raw`\bServer\.(?:Execute|Transfer)\b\s*\(?[^\n]{0,80}?${REQ}`),
    'The request selects which ASP page is executed, letting an attacker run other scripts in the application (including uploaded ones) or read them with ../.',
    'Map the parameter to a fixed list of pages with Select Case.',
    ['Server.Execute(Request("page") & ".asp")', 'Server.Transfer "modules/" & Request.QueryString("m")'],
    ['Server.Execute("includes/header.asp")'],
    { ...VB, category: 'Code Injection', owasp: INJ }),
  ...makeRuleSet({ ...VB, category: 'Path Traversal', owasp: BAC, cwe: 'CWE-22' }, [
    r('vb6-asp-mappath-request', 'Server.MapPath on a request value', 'CWE-22', 'high', 'high',
      re(String.raw`\bServer\.MapPath\s*\([^)\n]{0,80}?${REQ}`),
      'The physical path is built from the request: ../ sequences reach files outside the intended folder (global.asa, database files, web.config).',
      'Accept only file names matching a strict pattern (no slashes or dots sequences) or map ids to known files.',
      ['path = Server.MapPath("docs/" & Request("file"))', 'Set f = fso.OpenTextFile(Server.MapPath(Request.QueryString("p")))'],
      ['path = Server.MapPath("docs/manual.pdf")']),
    r('vb6-file-api-request', 'File system call with a path from the request', 'CWE-22', 'high', 'high',
      re(String.raw`\.(?:OpenTextFile|CreateTextFile|DeleteFile|DeleteFolder|CopyFile|MoveFile|CopyFolder|MoveFolder|GetFile|GetFolder|OpenAsTextStream|LoadFromFile|SaveToFile)\b\s*\(?[^\n]{0,160}?${REQ}`),
      'FileSystemObject or ADODB.Stream reads, writes or deletes a path chosen by the request, so ../ sequences reach any file the IIS account can access.',
      'Strip directories from the name, check it against a strict pattern and combine it with a fixed folder.',
      ['fso.DeleteFile "D:\\uploads\\" & Request("name")', 'stream.LoadFromFile Request.Form("path")'],
      ['fso.DeleteFile "D:\\uploads\\" & safeName', 'stream.LoadFromFile Server.MapPath("files/report.pdf")'])
  ]),

  // ================================================================ SSRF, TLS, transport
  r('vb6-http-request-url', 'Server-side HTTP request to a URL from the request', 'CWE-918', 'high', 'high',
    re(String.raw`\.Open\b\s*\(?\s*"(?:GET|POST|PUT|DELETE|HEAD|PATCH)"\s*,\s*(?:${REQ}|"https?:\/\/"\s*&\s*${REQ})`),
    'ServerXMLHTTP or WinHttpRequest fetches a URL chosen by the client, reaching internal services and cloud metadata endpoints.',
    'Allow only known hosts: parse the URL, compare the host to an allowlist and block internal addresses.',
    ['xhr.Open "GET", Request("url"), False', 'http.Open("POST", "http://" & Request.Form("host") & "/api", False)'],
    ['xhr.Open "GET", "https://api.partner.example/v1/rates", False', 'xhr.Open "GET", "https://api.partner.example/v1/item?id=" & Server.URLEncode(Request("id")), False'],
    { ...VB, category: 'Server-Side Request Forgery', owasp: SSRF }),
  ...makeRuleSet({ ...VB, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO, cwe: 'CWE-295' }, [
    r('vb6-serverxmlhttp-ignore-cert', 'ServerXMLHTTP set to ignore certificate errors', 'CWE-295', 'high', 'high',
      /\.setOption\b\s*\(?\s*(?:2|SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS)\s*,\s*(?:13056|&H3300|SXH_SERVER_CERT_IGNORE_\w+)/i,
      'Option 2 with 13056 (SXH_SERVER_CERT_IGNORE_ALL_SERVER_ERRORS) accepts any certificate, so anyone on the network path can impersonate the server and read or change the traffic.',
      'Remove the option and fix the certificate chain on the server (or install the internal CA) instead of ignoring errors.',
      ['xhr.setOption 2, 13056', 'http.setOption(SXH_OPTION_IGNORE_SERVER_SSL_CERT_ERROR_FLAGS, SXH_SERVER_CERT_IGNORE_ALL_SERVER_ERRORS)'],
      ['xhr.setTimeouts 5000, 5000, 10000, 10000', 'xhr.setOption 3, ""']),
    r('vb6-winhttp-ignore-cert', 'WinHttpRequest set to ignore certificate errors', 'CWE-295', 'high', 'high',
      /\.Option\s*\(\s*(?:4|WinHttpRequestOption_SslErrorIgnoreFlags)\s*\)\s*=\s*(?!0\b)(?:&H[0-9A-F]+|\d+|SslErrorFlag_\w+)/i,
      'SslErrorIgnoreFlags tells WinHTTP to accept invalid, expired or mismatched certificates, which allows man-in-the-middle attacks.',
      'Leave option 4 at 0 and fix the certificate problem on the server side.',
      ['http.Option(4) = 13056', 'req.Option(WinHttpRequestOption_SslErrorIgnoreFlags) = &H3300'],
      ['http.Option(4) = 0', 'http.Option(6) = False'])
  ]),
  ...makeRuleSet({ ...VB, owasp: CRYPTO }, [
    r('vb6-http-credentials-cleartext', 'Credentials sent over plain HTTP', 'CWE-319', 'medium', 'high',
      /\.Open\b\s*\(?\s*"[A-Z]+"\s*,\s*"http:\/\/(?!localhost\b|127\.0\.0\.1\b)[^"\n]*"\s*,\s*[^,\n]+,\s*[^,\n]+,\s*[^,\n)]+/i,
      'User name and password are sent with an http:// request, so they travel in clear text and can be captured on the network.',
      'Use an https:// URL for authenticated requests.',
      ['xhr.Open "GET", "http://intranet.corp/api/report", False, user, pass'],
      ['xhr.Open "GET", "https://intranet.corp/api/report", False, user, pass', 'xhr.Open "GET", "http://intranet.corp/status", False'],
      { category: 'Insecure Transport' }),
    r('vb6-http-hardcoded-password', 'HTTP request with a hardcoded password', 'CWE-798', 'high', 'high',
      /\.Open\b\s*\(?\s*"[A-Z]+"\s*,\s*[^,\n]+,\s*(?:False|True|0|-1)\s*,\s*"[^"\n]+"\s*,\s*"(?!(?:changeme|password|secret|x{3,}|\*{3,})")[^"\s]{4,}"/i,
      'The password for the remote service is stored in the macro or script, where anyone who opens the file can read it.',
      'Read credentials from Windows Credential Manager, an encrypted configuration or a prompt at run time.',
      ['xhr.Open "GET", "https://api.example.com/data", False, "svc_report", "Report2024!"'],
      ['xhr.Open "GET", "https://api.example.com/data", False, user, GetSecret("api")'],
      { category: 'Hardcoded Secrets', owasp: AUTH })
  ]),

  // ================================================================ XML
  ...makeRuleSet({ ...VB, category: 'XXE', owasp: MISCONF, cwe: 'CWE-611' }, [
    r('vb6-msxml-resolve-externals', 'MSXML resolveExternals enabled', 'CWE-611', 'high', 'high',
      /\.resolveExternals\s*=\s*True\b/i,
      'With resolveExternals the parser fetches external entities and DTDs, so an XML document can read local files or call internal URLs (XXE).',
      'Keep resolveExternals = False and setProperty "ProhibitDTD", True (use MSXML2.DOMDocument.6.0).',
      ['xmlDoc.resolveExternals = True'],
      ['xmlDoc.resolveExternals = False']),
    r('vb6-msxml-prohibitdtd-false', 'MSXML DTD processing allowed', 'CWE-611', 'medium', 'medium',
      /\.setProperty\b\s*\(?\s*"ProhibitDTD"\s*,\s*False\b/i,
      'Allowing DTDs enables entity expansion (billion laughs) and, with external resolution, file disclosure through crafted XML.',
      'Leave ProhibitDTD at True for documents you did not create.',
      ['xmlDoc.setProperty "ProhibitDTD", False'],
      ['xmlDoc.setProperty "ProhibitDTD", True']),
    r('vb6-msxml3-load-request', 'Request body parsed with an MSXML 3 parser', 'CWE-611', 'high', 'medium',
      re(String.raw`\.load(?:XML)?\b\s*\(?\s*(?:${REQ}|Request\b(?!\s*[.(]))`),
      'Microsoft.XMLDOM and MSXML2.DOMDocument(.3.0) resolve external entities by default, and this page parses XML sent by the client (XXE: file disclosure, SSRF).',
      'Use MSXML2.DOMDocument.6.0, set resolveExternals = False and ProhibitDTD = True before loading.',
      [{ lang: 'vb6', code: 'Set xmlDoc = Server.CreateObject("MSXML2.DOMDocument")\nxmlDoc.async = False\nxmlDoc.load Request', line: 3 }, { lang: 'vb6', code: 'Set xmlDoc = CreateObject("Microsoft.XMLDOM")\nxmlDoc.loadXML Request.Form("xml")', line: 2 }],
      ['Set xmlDoc = Server.CreateObject("MSXML2.DOMDocument")\nxmlDoc.load Server.MapPath("config.xml")', 'Set xmlDoc = Server.CreateObject("MSXML2.DOMDocument")\nxmlDoc.resolveExternals = False\nxmlDoc.load Request'],
      { requireFileMatches: /"(?:Microsoft\.XMLDOM|MSXML2\.(?:FreeThreaded)?DOMDocument(?:\.3\.0)?)"/i, skipIfFileMatches: /\.resolveExternals\s*=\s*False/i })
  ]),
  ...makeRuleSet({ ...VB, category: 'Code Injection', owasp: INJ }, [
    r('vb6-msxml-xslt-script', 'XSLT script execution enabled in MSXML', 'CWE-94', 'high', 'high',
      /\.setProperty\b\s*\(?\s*"AllowXsltScript"\s*,\s*True\b/i,
      'AllowXsltScript lets a stylesheet run embedded JScript or VBScript with the application\'s rights: an untrusted XSLT becomes code execution.',
      'Keep AllowXsltScript = False and only apply stylesheets shipped with the application.',
      ['xslDoc.setProperty "AllowXsltScript", True'],
      ['xslDoc.setProperty "AllowXsltScript", False']),
    r('vb6-msxml-document-function', 'XSLT document() function enabled in MSXML', 'CWE-73', 'medium', 'medium',
      /\.setProperty\b\s*\(?\s*"AllowDocumentFunction"\s*,\s*True\b/i,
      'The XSLT document() function can read local files and URLs; with a stylesheet an attacker influences, it discloses server data.',
      'Leave AllowDocumentFunction = False unless every stylesheet is trusted.',
      ['xslDoc.setProperty "AllowDocumentFunction", True'],
      ['xslDoc.setProperty "AllowDocumentFunction", False'],
      { category: 'Path Traversal', owasp: BAC })
  ]),
  r('vb6-xpath-concat', 'XPath query built by concatenation', 'CWE-643', 'high', 'medium',
    re(String.raw`\.(?:selectNodes|selectSingleNode)\b\s*\(\s*"[^"\n]*"\s*${VAR_CONCAT}`),
    'The XPath expression includes a variable; quotes in it change the query and expose or bypass other nodes.',
    'Validate the value against a strict pattern (ids, known names) before using it in the expression.',
    ['Set node = xmlDoc.selectSingleNode("//user[@name=\'" & userName & "\']")', 'Set list = doc.selectNodes("//item[@cat=\'" & Request("cat") & "\']")'],
    ['Set node = xmlDoc.selectSingleNode("//user[@id=\'" & CLng(userId) & "\']")', 'Set list = doc.selectNodes("//item")'],
    { ...VB, category: 'XPath Injection', owasp: INJ }),
  r('vb6-ldap-filter-concat', 'LDAP filter built by concatenation', 'CWE-90', 'high', 'medium',
    re(String.raw`"[^"\n]*\((?:sAMAccountName|cn|uid|mail|userPrincipalName|displayName|givenName|sn|memberOf|distinguishedName)=[^"\n]*"\s*${VAR_CONCAT}`),
    'The LDAP filter is concatenated with a variable; characters such as * ( ) | & in it change the query (login bypass, directory dump).',
    'Escape LDAP special characters (\\2a, \\28, \\29, \\5c, \\00) in the value, or validate it against a strict pattern.',
    ['cmd.CommandText = "<LDAP://dc=corp,dc=local>;(&(objectCategory=user)(sAMAccountName=" & userName & "));cn;subtree"', 'filter = "(&(objectClass=person)(mail=" & Request("mail") & "))"'],
    ['cmd.CommandText = "<LDAP://dc=corp,dc=local>;(&(objectCategory=user)(sAMAccountName=" & EscapeLdap(userName) & "));cn;subtree"'],
    { ...VB, category: 'LDAP Injection', owasp: INJ }),

  // ================================================================ Cryptography and randomness
  ...makeRuleSet({ ...VB, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('vb6-capicom-weak-hash', 'CAPICOM hash with MD2, MD4, MD5 or SHA-1', 'CWE-328', 'medium', 'high',
      /(?<!Const\s+)\bCAPICOM_HASH_ALGORITHM_(?:MD2|MD4|MD5|SHA1)\b/i,
      'MD2, MD4, MD5 and SHA-1 are broken: collisions are practical and fast password cracking is trivial.',
      'Use CAPICOM_HASH_ALGORITHM_SHA_256 (or SHA-512) for integrity, and a slow salted KDF for passwords.',
      ['oHash.Algorithm = CAPICOM_HASH_ALGORITHM_MD5', 'hd.Algorithm = CAPICOM_HASH_ALGORITHM_SHA1'],
      ['oHash.Algorithm = CAPICOM_HASH_ALGORITHM_SHA_256', 'Const CAPICOM_HASH_ALGORITHM_MD5 = 3']),
    r('vb6-capicom-weak-cipher', 'CAPICOM encryption with DES, 3DES, RC2 or RC4', 'CWE-327', 'high', 'high',
      /(?<!Const\s+)\bCAPICOM_ENCRYPTION_ALGORITHM_(?:RC2|RC4|DES|3DES)\b/i,
      'DES, RC2 and RC4 are broken and 3DES is deprecated; data encrypted with them can be recovered.',
      'Use CAPICOM_ENCRYPTION_ALGORITHM_AES with a 256-bit key length.',
      ['oEnc.Algorithm.Name = CAPICOM_ENCRYPTION_ALGORITHM_DES', 'ed.Algorithm.Name = CAPICOM_ENCRYPTION_ALGORITHM_RC4'],
      ['oEnc.Algorithm.Name = CAPICOM_ENCRYPTION_ALGORITHM_AES']),
    r('vb6-cryptoapi-weak-algorithm', 'CryptoAPI call with a weak algorithm id', 'CWE-327', 'high', 'high',
      /\bCrypt(?:CreateHash|DeriveKey|GenKey)\b\s*\(?[^\n]{0,120}\bCALG_(?:MD2|MD4|MD5|SHA1?|DES|3DES(?:_112)?|RC2|RC4)\b/i,
      'The CryptoAPI call uses MD2/MD4/MD5/SHA-1 or DES/3DES/RC2/RC4, which no longer protect integrity or confidentiality.',
      'Use CALG_SHA_256 or stronger for hashes and CALG_AES_256 for encryption (or move to CNG / .NET).',
      ['lResult = CryptCreateHash(hProv, CALG_MD5, 0, 0, hHash)', 'CryptDeriveKey hProv, CALG_RC4, hHash, 0, hKey'],
      ['lResult = CryptCreateHash(hProv, CALG_SHA_256, 0, 0, hHash)', 'CryptDeriveKey hProv, CALG_AES_256, hHash, 0, hKey']),
    r('vb6-dotnet-weak-crypto', 'Weak .NET hash or cipher created from VBA or VBScript', 'CWE-327', 'medium', 'high',
      /\bCreateObject\s*\(\s*"System\.Security\.Cryptography\.(?:MD5CryptoServiceProvider|SHA1(?:CryptoServiceProvider|Managed)|DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)"/i,
      'MD5 and SHA-1 are broken for integrity and passwords; DES, 3DES and RC2 no longer protect data.',
      'Use System.Security.Cryptography.SHA256Managed (integrity) and AES (RijndaelManaged with a 256-bit key, CBC + HMAC) for encryption.',
      ['Set md5 = CreateObject("System.Security.Cryptography.MD5CryptoServiceProvider")', 'Set des = CreateObject("System.Security.Cryptography.DESCryptoServiceProvider")'],
      ['Set sha = CreateObject("System.Security.Cryptography.SHA256Managed")'])
  ]),
  ...makeRuleSet({ ...VB, category: 'Insecure Randomness', owasp: CRYPTO }, [
    r('vb6-rnd-for-secret', 'Rnd used to build a password, token or code', 'CWE-338', 'medium', 'medium',
      /\b\w*(?:password|passwd|pwd|token|salt|nonce|otp|secret|sessionid|resetcode|pincode)\w*\s*=\s*[^\n]{0,120}?(?<![.\w])Rnd\b/i,
      'Rnd is a predictable linear generator seeded from the clock: passwords, tokens and codes made with it can be guessed.',
      'Generate secrets with CryptGenRandom / BCryptGenRandom (or CAPICOM.Utilities.GetRandom) instead of Rnd.',
      ['newPassword = newPassword & Chr(Int(Rnd * 26) + 65)', 'token = CStr(Int(Rnd() * 1000000))'],
      ['newPassword = GenerateSecureString(16)', 'delayMs = Int(Rnd * 500)']),
    r('vb6-randomize-constant-seed', 'Random generator seeded with a constant', 'CWE-336', 'medium', 'medium',
      /\bRandomize(?:\s*\(\s*|\s+)-?\d+(?:\.\d+)?(?:\s*\))?[ \t]*$/im,
      'Seeding Rnd with a fixed number produces the same sequence on every run, so every "random" value is predictable.',
      'Do not use Rnd for anything security related; use CryptGenRandom. For non-security uses, call Randomize without a seed.',
      ['Randomize 42', 'Randomize(12345)'],
      ['Randomize', 'Randomize Timer'])
  ]),

  // ================================================================ Session, cookies, trust boundaries
  ...makeRuleSet({ ...VB, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('vb6-asp-cookie-secure-false', 'Cookie explicitly sent without the Secure flag', 'CWE-614', 'medium', 'high',
      /\bResponse\.Cookies\s*\([^)\n]+\)\.Secure\s*=\s*False\b/i,
      'The cookie is also sent over plain HTTP, where it can be read or replaced on the network.',
      'Set Response.Cookies("name").Secure = True and serve the site over HTTPS only.',
      ['Response.Cookies("auth").Secure = False'],
      ['Response.Cookies("auth").Secure = True']),
    r('vb6-asp-password-cookie', 'Password stored in a cookie', 'CWE-315', 'high', 'high',
      /\bResponse\.Cookies\s*\(\s*"(?:[^"\n]*(?:password|passwd|pwd)[^"\n]*"\s*\)(?:\s*\(\s*"[^"\n]*"\s*\))?|[^"\n]*"\s*\)\s*\(\s*"[^"\n]*(?:password|passwd|pwd)[^"\n]*"\s*\))\s*=/i,
      'The password is kept in a cookie: it is visible in the browser, sent on every request and exposed to scripts and proxies.',
      'Keep only a random session identifier client side and store authentication state on the server.',
      ['Response.Cookies("password") = Request.Form("pwd")', 'Response.Cookies("login")("pwd") = strPassword'],
      ['Response.Cookies("sessionRef") = sessionToken']),
    r('vb6-asp-session-timeout-long', 'Session timeout longer than two hours', 'CWE-613', 'low', 'medium',
      /\bSession\.Timeout\s*=\s*(?:1[3-9]\d|[2-9]\d{2}|\d{4,})\b/i,
      'Sessions stay valid for hours, so an unattended or stolen session remains usable for a long time.',
      'Use a short idle timeout (20 to 30 minutes) and ask for the password again before sensitive actions.',
      ['Session.Timeout = 480'],
      ['Session.Timeout = 20'])
  ]),
  r('vb6-asp-session-from-request', 'Session value set directly from the request', 'CWE-501', 'medium', 'high',
    re(String.raw`\bSession\s*\([^)\n]{1,60}\)\s*=\s*(?:(?:Trim|LTrim|RTrim|LCase|UCase|CStr)\s*\(\s*)?${REQ}`),
    'Request data is stored in the session, where the rest of the application treats it as trusted (a user can set flags such as Session("isAdmin") or Session("userId")).',
    'Validate the value and derive privileges server side; never copy request fields into session keys that control access.',
    ['Session("isAdmin") = Request("admin")', 'Session(key) = Request.Form(key)'],
    ['Session("isAdmin") = IsUserAdmin(Session("userId"))', 'Session("lang") = ValidLanguage(Request("lang"))'],
    { ...VB, category: 'Trust Boundary Violation', owasp: BAC }),

  // ================================================================ Secrets
  r('vb6-hardcoded-password', 'Password or secret assigned as a literal', 'CWE-798', 'high', 'medium',
    /(?<![\w])(?!(?:lbl|txt|cmd|frm|chk|opt|cbo|lst|btn|lab)[a-z])\w*(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|client_?secret)(?:\s+As\s+String)?\s*=\s*"(?!(?:changeme|password|passwd|secret|example\w*|placeholder|dummy\w*|test\w*|x{3,}|\*{3,}|[^"\n]*:)")[^"\s]{4,}"|\.Properties\s*\(\s*"(?:Password|Pwd)"\s*\)\s*=\s*"(?!(?:changeme|password|x{3,}|\*{3,})")[^"\s]{4,}"/i,
    'A credential is written in the code or macro, where anyone with the file (or the repository) can read it; rotating it needs a new release.',
    'Read secrets at run time from Windows Credential Manager, a protected configuration (DPAPI) or the environment.',
    ['Const DB_PASSWORD As String = "Sup3rS3cret!"', 'cn.Properties("Password") = "Adm1nPass"', 'apiKey = "' + 'a8f5f167f44f4964e6c998dee827110c"', 'conn.Password = "Welcome2024"'],
    ['dbPassword = GetSecret("db")', 'txtPwd.PasswordChar = "*"', 'lblPassword = "Password:"', 'password = ""'],
    { ...VB, category: 'Hardcoded Secrets', owasp: AUTH }),

  // ================================================================ Macro and dropper patterns
  ...makeRuleSet({ ...VB, category: 'Software Supply Chain', owasp: INTEG }, [
    r('vb6-vba-autoexec-launcher', 'Auto-run macro that starts programs or downloads files', 'CWE-506', 'high', 'medium',
      /\bSub\s+(?:AutoOpen|Auto_Open|AutoExec|AutoClose|Auto_Close|Document_Open|Document_Close|DocumentOpen|Workbook_Open|Workbook_Activate|Workbook_BeforeClose)\s*\([^)\n]*\)(?:(?!\bEnd\s+Sub\b)[\s\S]){0,1500}?(?:(?<![.\w"])Shell\b|WScript\.Shell|URLDownloadToFile|powershell|MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|ADODB\.Stream)/i,
      'A macro that runs automatically when the document opens or closes launches programs, PowerShell or downloads: the classic malicious-document pattern. Legitimate automation rarely needs this.',
      'Remove process launching and downloads from auto-run macros; sign macros and keep automation in reviewed add-ins.',
      [{ lang: 'vb6', code: 'Sub AutoOpen()\n    Dim s As String\n    s = "powershell -nop -w hidden -c ..."\n    Shell s, vbHide\nEnd Sub', line: 1 }, { lang: 'vb6', code: 'Private Sub Workbook_Open()\n    URLDownloadToFile 0, url, Environ("TEMP") & "\\u.exe", 0, 0\nEnd Sub', line: 1 }],
      ['Private Sub Workbook_Open()\n    Sheets("Summary").Activate\n    Application.StatusBar = "Ready"\nEnd Sub', 'Sub AutoOpen()\n    Call RefreshToc\nEnd Sub\nSub Other()\n    Shell "notepad.exe"\nEnd Sub'],
      { spansLines: true, windowSize: 30, prefilter: /\bSub\s+(?:Auto|Document_|DocumentOpen|Workbook_)/i }),
    r('vb6-vba-shellcode-apis', 'Macro declares memory and thread APIs used to run shellcode', 'CWE-506', 'high', 'medium',
      /\bDeclare\s+(?:PtrSafe\s+)?(?:Function|Sub)\s+(?:CreateThread|CreateRemoteThread|EnumSystemCodePages\w*|EnumDateFormats\w*|EnumSystemLocales\w*)\b[^\n]{0,120}\bLib\s+"kernel32/i,
      'Declaring CreateThread (or a callback-taking Enum* API) next to VirtualAlloc is how macros copy and run shellcode in memory.',
      'Remove the low-level declarations; if the document is not yours, treat it as malicious.',
      [{ lang: 'vb6', code: 'Private Declare PtrSafe Function VirtualAlloc Lib "kernel32" (ByVal a As LongPtr, ByVal b As Long, ByVal c As Long, ByVal d As Long) As LongPtr\nPrivate Declare PtrSafe Function CreateThread Lib "kernel32" (ByVal a As Long, ByVal b As Long, ByVal c As LongPtr, ByVal d As Long, ByVal e As Long, ByRef f As Long) As LongPtr', line: 2 }],
      ['Private Declare PtrSafe Function CreateThread Lib "kernel32" (ByVal a As Long) As LongPtr', 'Private Declare Sub CopyMemory Lib "kernel32" Alias "RtlMoveMemory" (dst As Any, src As Any, ByVal n As Long)'],
      { requireFileMatches: /\bDeclare\s+(?:PtrSafe\s+)?Function\s+VirtualAlloc(?:Ex)?\b/i, oncePerFile: true }),
    r('vb6-urldownloadtofile', 'File downloaded with URLDownloadToFile', 'CWE-494', 'medium', 'low',
      /(?<!Declare\s(?:PtrSafe\s)?Function\s)\bURLDownloadToFile[AW]?\b\s*\(?\s*(?:0|&?\w)/i,
      'The code downloads a file without any integrity check; if it is later executed or loaded, whoever controls the URL or the network controls the code.',
      'Download over HTTPS from a trusted host and verify a pinned SHA-256 hash or signature before using the file.',
      ['URLDownloadToFile 0, "http://updates.example.com/tool.exe", target, 0, 0', 'r = URLDownloadToFileA(0, srcUrl, dest, 0, 0)'],
      ['Private Declare PtrSafe Function URLDownloadToFile Lib "urlmon" Alias "URLDownloadToFileA" (ByVal p As LongPtr, ByVal u As String, ByVal f As String, ByVal r As Long, ByVal c As LongPtr) As Long']),
    r('vb6-temp-executable', 'Executable or script written to TEMP under a fixed name', 'CWE-377', 'medium', 'low',
      /\bEnviron\$?\s*\(\s*"(?:TEMP|TMP)"\s*\)\s*&\s*"\\[\w.-]+\.(?:exe|bat|cmd|vbs|ps1|js|jse|hta|scr|dll)"/i,
      'A program or script is written to the temporary folder under a predictable name; another process can replace it before it runs, and droppers use the same pattern.',
      'Avoid writing executables at run time; if unavoidable, use a unique name in a private folder and verify a hash before running it.',
      ['target = Environ("TEMP") & "\\update.exe"', 'path = Environ$("TMP") & "\\run.vbs"'],
      ['target = Environ("TEMP") & "\\report.csv"'])
  ])
];
