'use strict';

// VB.NET: data access, output, processes, serialization, crypto and TLS. VB
// ignores case so most patterns use the i flag.
const { makeRuleSet, r } = require('../_builder');
const { sqlStatement } = require('../_sql');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const BAC = 'A01:2021 – Broken Access Control';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const DESIGN = 'A04:2021 – Insecure Design';

const VB = { languages: ['vbnet'] };
// VB string literal ("" escapes a quote) and string building (& or + with a
// non-literal, interpolated string with a hole, String.Format).
const VBSTR = `"(?:[^"\\n]|"")*"`;
const VBBUILT = `(?:${VBSTR}\\s*[&+]\\s*(?!\\s*")[\\w(]|\\$"(?:[^"\\n]|"")*?\\{|String\\.Format\\s*\\()`;
const VBREQ = `(?:HttpContext\\.Current\\.)?Request\\.(?:QueryString|Form|Params|Item|Cookies)\\s*\\(`;

module.exports = [
  ...makeRuleSet({ ...VB, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('vb-sql-command-built', 'ADO.NET command built with string concatenation', 'CWE-89', 'critical', 'high',
      new RegExp(`\\bNew\\s+(?:Sql|OleDb|Odbc|MySql|Npgsql|SQLite|Oracle)(?:Command|DataAdapter)\\s*\\(\\s*${VBBUILT}|\\.CommandText\\s*=\\s*${VBBUILT}`, 'i'),
      'The SQL text is assembled with & or + from values, so user input can change the statement (read, modify or delete data).',
      'Use parameters: New SqlCommand("SELECT ... WHERE Id = @id", conn) and cmd.Parameters.AddWithValue("@id", id).',
      ['Dim cmd As New SqlCommand("SELECT * FROM Users WHERE Name = \'" & name & "\'", conn)', 'cmd.CommandText = "DELETE FROM Orders WHERE Id = " & orderId'],
      ['Dim cmd As New SqlCommand("SELECT * FROM Users WHERE Name = @name", conn)', 'cmd.CommandText = "DELETE FROM Orders WHERE Id = @id"']),
    r('vb-sql-string-built', 'SQL statement concatenated with a value', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`"\s*${sqlStatement('"')}[^"\n]*"\s*[&+]\s*(?!\s*")[\w(]`),
      'The SQL string is concatenated with a value. If that value can come from a user, the query can be rewritten.',
      'Keep the SQL constant and pass values as parameters.',
      ['Dim sql As String = "SELECT * FROM Accounts WHERE Owner = \'" & owner & "\'"'],
      ['Dim sql As String = "SELECT * FROM Accounts WHERE Owner = @owner"', 'lblStatus.Text = "Select a file from the list " & folderName']),
  ]),

  ...makeRuleSet({ ...VB, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('vb-process-start-built', 'Process started with a command built from data', 'CWE-78', 'critical', 'high',
      new RegExp(`\\bProcess\\.Start\\s*\\(\\s*(?:${VBSTR}\\s*,\\s*)?(?:${VBBUILT}|${VBREQ})`, 'i'),
      'The command or its arguments include values; with cmd.exe or a shell, metacharacters in them run additional commands.',
      'Start the program directly with ProcessStartInfo.ArgumentList and validate values against an allowlist.',
      ['Process.Start("cmd.exe", "/c ping " & host)', 'Process.Start(Request.QueryString("cmd"))'],
      ['Process.Start("notepad.exe")', 'psi.ArgumentList.Add(host)']),
    r('vb-shell-built', 'Shell() called with a command built from data', 'CWE-78', 'critical', 'high',
      new RegExp(`(?<![\\w.])Shell\\s*\\(\\s*${VBBUILT}`, 'i'),
      'Shell() hands the string to the command interpreter, so concatenated values can inject extra commands.',
      'Use Process.Start with a fixed executable and ArgumentList.',
      ['Shell("cmd /c del " & fileName)'],
      ['Shell("calc.exe")']),
    r('vb-wscript-shell', 'WScript.Shell COM object created', 'CWE-78', 'medium', 'low',
      /\bCreateObject\s*\(\s*"WScript\.Shell"\s*\)/i,
      'WScript.Shell runs command lines through the shell. Check that nothing built from user data reaches its Run or Exec methods.',
      'Use System.Diagnostics.Process with explicit arguments instead of WScript.Shell.',
      ['Dim sh = CreateObject("WScript.Shell")'],
      ['Dim fso = CreateObject("Scripting.FileSystemObject")'])
  ]),

  ...makeRuleSet({ ...VB, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('vb-response-write-request', 'Request value written to the response without encoding', 'CWE-79', 'high', 'high',
      new RegExp(`\\bResponse\\.Write\\s*\\(\\s*(?:${VBSTR}\\s*[&+]\\s*)?${VBREQ}`, 'i'),
      'The request value is written as HTML, so a crafted link reflects script into the page.',
      'Encode with HttpUtility.HtmlEncode before writing.',
      ['Response.Write(Request.QueryString("msg"))', 'Response.Write("Hello " & Request.Form("name"))'],
      ['Response.Write(HttpUtility.HtmlEncode(Request.QueryString("msg")))']),
    r('vb-control-text-from-request', 'Web Forms control text set from the request', 'CWE-79', 'high', 'high',
      new RegExp(`\\.(?:Text|InnerHtml)\\s*=\\s*(?:${VBSTR}\\s*[&+]\\s*)?${VBREQ}`, 'i'),
      'Labels, Literals and InnerHtml render raw HTML, so request data assigned to them is a reflected XSS.',
      'Encode the value with HttpUtility.HtmlEncode or use InnerText.',
      ['lblName.Text = Request.QueryString("name")'],
      ['lblName.Text = HttpUtility.HtmlEncode(Request.QueryString("name"))']),
    r('vb-request-validation-disabled', 'Request validation disabled', 'CWE-79', 'medium', 'medium',
      /<\s*ValidateInput\s*\(\s*False\s*\)\s*>|<\s*AllowHtml(?:\s*\(\s*\))?\s*>/i,
      'Without request validation every page that displays this input must encode it correctly, or stored and reflected XSS follows.',
      'Keep validation on and sanitize any HTML that must be accepted.',
      ['<ValidateInput(False)>', '<AllowHtml>'],
      ['<ValidateAntiForgeryToken>'])
  ]),

  r('vb-path-from-request', 'File path built from request data', 'CWE-22', 'high', 'high',
    new RegExp(`(?:\\bServer\\.MapPath|\\bFile\\.(?:ReadAllText|ReadAllBytes|Open|OpenRead|WriteAllText|Delete)|\\bResponse\\.(?:WriteFile|TransmitFile))\\s*\\([^\\n]{0,200}?${VBREQ}`, 'i'),
    'The path contains request data, so ../ sequences or absolute paths can reach other files on the server.',
    'Use Path.GetFileName() on the input and verify the full path stays under the intended folder.',
    ['Dim text = File.ReadAllText(Server.MapPath("~/docs/") & Request.QueryString("file"))', 'Response.WriteFile(Server.MapPath(Request.QueryString("f")))'],
    ['Dim text = File.ReadAllText(Path.Combine(docsRoot, Path.GetFileName(fileName)))'],
    { ...VB, category: 'Path Traversal', owasp: BAC }),
  r('vb-redirect-request', 'Redirect to a URL taken from the request', 'CWE-601', 'medium', 'high',
    new RegExp(`\\bResponse\\.Redirect\\s*\\(\\s*${VBREQ}`, 'i'),
    'The redirect target is controlled by the link, so attackers can send users from your domain to a phishing site.',
    'Redirect only to local paths (check with Url.IsLocalUrl) or to an allowlist of hosts.',
    ['Response.Redirect(Request.QueryString("returnUrl"))'],
    ['Response.Redirect("~/Default.aspx")'],
    { ...VB, category: 'Open Redirect', owasp: BAC }),

  r('vb-binaryformatter-family', 'BinaryFormatter-family serializer used', 'CWE-502', 'high', 'high',
    /\bNew\s+(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\b/i,
    'These formatters create whatever types the payload names, so deserializing untrusted data executes code.',
    'Use System.Text.Json or DataContractSerializer with known types.',
    ['Dim formatter As New BinaryFormatter()', 'Dim f = New LosFormatter()'],
    ['Dim order = JsonSerializer.Deserialize(Of Order)(json)'],
    { ...VB, category: 'Insecure Deserialization', owasp: INTEG }),
  r('vb-xml-dtd-enabled', 'XML parser resolves DTDs or external entities', 'CWE-611', 'high', 'high',
    /\bXmlResolver\s*=\s*New\s+XmlUrlResolver\b|\bProhibitDtd\s*=\s*False\b|\bDtdProcessing\s*=\s*DtdProcessing\.Parse\b/i,
    'With DTD processing or a URL resolver, crafted XML can read local files or reach internal URLs (XXE).',
    'Set DtdProcessing = DtdProcessing.Prohibit and XmlResolver = Nothing.',
    ['settings.DtdProcessing = DtdProcessing.Parse', 'doc.XmlResolver = New XmlUrlResolver()'],
    ['settings.DtdProcessing = DtdProcessing.Prohibit', 'doc.XmlResolver = Nothing'],
    { ...VB, category: 'XXE', owasp: MISCONF }),

  ...makeRuleSet({ ...VB, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('vb-weak-hash', 'MD5 or SHA-1 hash algorithm', 'CWE-328', 'medium', 'medium',
      /\b(?:MD5|SHA1)\.Create\s*\(|\bNew\s+(?:MD5CryptoServiceProvider|SHA1CryptoServiceProvider|SHA1Managed|HMACMD5)\b/i,
      'MD5 and SHA-1 have practical collision attacks and must not protect integrity, signatures or passwords.',
      'Use SHA256 / HMACSHA256, and a password hashing function for passwords.',
      ['Dim md5 = MD5.Create()', 'Dim sha = New SHA1Managed()'],
      ['Dim sha = SHA256.Create()']),
    r('vb-weak-cipher', 'DES, 3DES or RC2 encryption', 'CWE-327', 'high', 'high',
      /\b(?:DES|TripleDES|RC2)\.Create\s*\(|\bNew\s+(?:DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\b/i,
      'These ciphers have small keys or 64-bit blocks and no longer protect data adequately.',
      'Use AES-GCM (AesGcm) with 256-bit keys.',
      ['Dim des = New TripleDESCryptoServiceProvider()', 'Dim alg = DES.Create()'],
      ['Dim aes = Aes.Create()']),
    r('vb-ecb-mode', 'Block cipher in ECB mode', 'CWE-327', 'high', 'high',
      /\bCipherMode\.ECB\b/i,
      'ECB leaks patterns of the plaintext and provides no integrity.',
      'Use AES-GCM, or CBC with a random IV and an HMAC.',
      ['aes.Mode = CipherMode.ECB'],
      ['aes.Mode = CipherMode.CBC']),
    r('vb-static-iv', 'Constant or all-zero IV', 'CWE-329', 'high', 'high',
      /\.IV\s*=\s*(?:Encoding\.\w+\.GetBytes\s*\(\s*"|New\s+Byte\s*\(\s*\d+\s*\)\s*\{\s*\})/i,
      'A fixed IV makes encryption deterministic and weakens CBC against chosen-plaintext attacks.',
      'Call aes.GenerateIV() for each message and store the IV with the ciphertext.',
      ['aes.IV = Encoding.UTF8.GetBytes("1234567890123456")', 'aes.IV = New Byte(15) {}'],
      ['aes.GenerateIV()'])
  ]),
  r('vb-hardcoded-crypto-key', 'Encryption key written in the source code', 'CWE-321', 'high', 'high',
    /\.Key\s*=\s*(?:Encoding\.\w+\.GetBytes\s*\(\s*"[^"\n]{4,}"|New\s+Byte\s*\(\s*\)\s*\{\s*\d)/i,
    'Anyone with the source or the compiled assembly can read the key and decrypt the data.',
    'Load keys from a protected store (Data Protection API, Key Vault) at run time.',
    ['aes.Key = Encoding.UTF8.GetBytes("my-secret-key-0123456789abcdefgh")'],
    ['aes.Key = keyStore.GetKey("orders")'],
    { ...VB, category: 'Hardcoded Secrets', owasp: CRYPTO }),
  r('vb-random-for-secrets', 'Non-cryptographic random used for a secret', 'CWE-338', 'medium', 'medium',
    /\b\w*(?:token|password|secret|salt|nonce|otp|resetcode|apikey)\w*(?:\s+As\s+\w+)?\s*=\s*[^'\n]{0,80}(?:\bNew\s+Random\b|\b\w*(?:rnd|random|rng)\.Next\s*\(|(?<![\w.])Rnd\s*\()/i,
    'Random and Rnd() are predictable; tokens or passwords generated with them can be guessed.',
    'Use RandomNumberGenerator.GetBytes() / GetInt32() for secrets.',
    ['Dim resetCode As String = rnd.Next(100000, 999999).ToString()', 'token = CStr(Int(Rnd() * 1000000))'],
    ['Dim resetCode As String = RandomNumberGenerator.GetInt32(100000, 1000000).ToString()', 'Dim delay As Integer = rnd.Next(100, 500)'],
    { ...VB, category: 'Insecure Randomness', owasp: CRYPTO }),
  ...makeRuleSet({ ...VB, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }, [
    r('vb-certificate-validation-disabled', 'TLS certificate validation always succeeds', 'CWE-295', 'high', 'high',
      /\bServerCertificate(?:Custom)?ValidationCallback\s*=\s*Function\s*\([^)]*\)\s*True\b|\bDangerousAcceptAnyServerCertificateValidator\b/i,
      'Every certificate is accepted, so anyone on the network path can impersonate the server.',
      'Remove the callback, or validate the certificate chain and host name properly.',
      ['ServicePointManager.ServerCertificateValidationCallback = Function(s, c, ch, e) True'],
      ['ServicePointManager.ServerCertificateValidationCallback = Nothing']),
    r('vb-weak-tls-protocol', 'SSL 3.0, TLS 1.0 or TLS 1.1 enabled', 'CWE-327', 'medium', 'high',
      /\bSecurityProtocolType\.(?:Ssl3|Tls|Tls11)\b/i,
      'These protocol versions are deprecated and open to downgrade attacks.',
      'Allow only SecurityProtocolType.Tls12 and Tls13, or let the OS choose.',
      ['ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls'],
      ['ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12 Or SecurityProtocolType.Tls13'])
  ]),
  r('vb-smtp-ssl-disabled', 'SMTP client without TLS', 'CWE-319', 'medium', 'high',
    /\.EnableSsl\s*=\s*False\b/i,
    'Mail credentials and content are sent in clear text.',
    'Set EnableSsl = True so the SMTP session uses TLS.',
    ['smtp.EnableSsl = False'],
    ['smtp.EnableSsl = True'],
    { ...VB, category: 'Insecure Transport', owasp: CRYPTO }),
  r('vb-cookie-flags-disabled', 'Cookie without Secure or HttpOnly', 'CWE-614', 'medium', 'high',
    /\.Secure\s*=\s*False\b|\.HttpOnly\s*=\s*False\b/i,
    'The cookie is sent over plain HTTP or readable by scripts, exposing it to network attackers or XSS.',
    'Set Secure = True and HttpOnly = True on authentication and session cookies.',
    ['authCookie.Secure = False', 'cookie.HttpOnly = False'],
    ['authCookie.Secure = True', 'cookie.HttpOnly = True'],
    { ...VB, category: 'Insecure Cookie / Session', owasp: MISCONF }),
  r('vb-ldap-anonymous', 'LDAP bind without authentication', 'CWE-287', 'medium', 'medium',
    /\bAuthenticationTypes\.(?:None|Anonymous)\b/i,
    'Anonymous directory access can expose user data or make authentication checks meaningless.',
    'Bind with a service account using AuthenticationTypes.Secure Or AuthenticationTypes.Sealing.',
    ['Dim entry As New DirectoryEntry(path, Nothing, Nothing, AuthenticationTypes.Anonymous)'],
    ['Dim entry As New DirectoryEntry(path, user, pass, AuthenticationTypes.Secure Or AuthenticationTypes.Sealing)'],
    { ...VB, category: 'Broken Authentication', owasp: AUTH }),
  ...makeRuleSet({ ...VB, category: 'Improper Error Handling', owasp: DESIGN }, [
    r('vb-exception-to-response', 'Exception details written to the response', 'CWE-209', 'medium', 'medium',
      /\bResponse\.Write\s*\([^)\n]*\b(?:ex|e|exc|err)\.(?:ToString\s*\(\s*\)|(?:StackTrace|Message)\b)/i,
      'Exception text reveals internal paths, SQL and versions to visitors.',
      'Log the exception and show a generic error page.',
      ['Response.Write(ex.ToString())', 'Response.Write("Error: " & ex.Message)'],
      ['Response.Write("An error occurred.")']),
    r('vb-on-error-resume-next', 'Errors silently ignored with On Error Resume Next', 'CWE-391', 'low', 'low',
      /^\s*On\s+Error\s+Resume\s+Next\b/i,
      'Every runtime error after this line is ignored, so a failed security check (authentication, file access, validation) can let execution continue as if it succeeded.',
      'Use Try...Catch blocks that handle specific exceptions and fail closed.',
      ['On Error Resume Next'],
      ['On Error GoTo ErrorHandler'])
  ])
];
