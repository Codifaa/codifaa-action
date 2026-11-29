'use strict';

// F#: .NET base library, ASP.NET Core, Giraffe, Saturn, Falco, Dapper,
// Npgsql.FSharp, EF Core, FSharp.Data, Newtonsoft.Json.
// These rules look at request values (ctx.Request.Query.["x"],
// ctx.TryGetQueryStringValue...) together with the sink, and string building
// (sprintf "%s", $"{x}", +) next to the sink. Values that go through variables
// first are handled by the data-flow pass (taint.js, rules in
// taint-sinks-more.js).
const { makeRuleSet, r } = require('../_builder');
const { anyCaseWords } = require('../_sql');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const FS = { languages: ['fsharp'] };
// Request values in ASP.NET Core / Giraffe / Saturn / Falco handlers.
const REQ = String.raw`(?<!GetFileName\s*\(\s*)(?:\b\w+\.Request\.(?:Query|Form|Headers|Cookies|RouteValues)\s*\.?\[|\b\w+\.Request\.(?:Path|QueryString|Body)\b|\b\w+\.(?:TryGetQueryStringValue|GetQueryStringValue|TryGetRequestHeader|GetRequestHeader|GetFormValue|TryGetFormValue|GetCookieValue|TryGetCookieValue)\b)`;
// string built from values: sprintf with %s/%A/%O, $"..{x}..", "..." +
// x, String.Format
const STR = String.raw`(?:[^"\\\n]|\\.)*`;
const BUILT = String.raw`(?:sprintf\s+"${STR}%[sAO]|\$@?"[^"\n]*\{|\$"""[^\n]*\{|"[^"\n]*"\s*\+\s*[\w(]|String\.Format\s*\(|String\.Concat\s*\()`;
// in a query API call or next to a request value, SQL keywords in any case
const SQL_KW = String.raw`\b${anyCaseWords(['select', 'insert', 'update', 'delete', 'where', 'from', 'into', 'values', 'order by', 'exec'])}\b`;
const BUILT_SQL = String.raw`(?:sprintf\s+"[^"\n]*${SQL_KW}[^"\n]*%[sAO]|\$@?"[^"\n]*${SQL_KW}[^"\n]*\{|"[^"\n]*${SQL_KW}[^"\n]*"\s*\+\s*[\w(]|String\.Format\s*\(\s*"[^"\n]*${SQL_KW})`;

module.exports = [
  // ================================================================ SQL injection
  ...makeRuleSet({ ...FS, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('fs-sql-request', 'SQL text combined with a request value', 'CWE-89', 'critical', 'high',
      new RegExp(String.raw`(?:sprintf\s+"[^"\n]*${SQL_KW}[^"\n]*"|"[^"\n]*${SQL_KW}[^"\n]*"\s*\+)[^\n]{0,160}?${REQ}|\$@?"[^"\n]*${SQL_KW}[^"\n]*\{[^}\n]{0,80}${REQ}`),
      'A query string or form value is pasted into SQL, so quotes and operators in it change the statement (read, modify or delete any data).',
      'Use parameters: SqlCommand("... WHERE id = @id", conn) with cmd.Parameters.AddWithValue("@id", value), or Dapper with an anonymous record.',
      [
        'let sql = sprintf "SELECT * FROM users WHERE name = \'%s\'" (ctx.Request.Query.["name"].ToString())',
        'let cmd = new SqlCommand("DELETE FROM carts WHERE id = " + ctx.Request.Form.["id"].ToString(), conn)',
        'let q = $"SELECT * FROM orders WHERE region = \'{ctx.Request.Query["region"]}\'"'
      ],
      [
        'let cmd = new SqlCommand("SELECT * FROM users WHERE name = @name", conn)\ncmd.Parameters.AddWithValue("@name", ctx.Request.Query.["name"].ToString()) |> ignore',
        'let! rows = conn.QueryAsync<Order>("SELECT * FROM orders WHERE region = @region", {| region = region |})'
      ]),
    r('fs-sql-command-built', 'ADO.NET command created from a built SQL string', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`(?<![\w.])(?:new\s+)?(?:Sql|Npgsql|MySql|Sqlite|SQLite|OleDb|Odbc|Oracle)Command\s*\(\s*\(?\s*${BUILT}|\bCommandText\s*(?:<-|=)\s*\(?\s*${BUILT}`),
      'The command text is assembled from variables. Any value that comes from a user, a file or another system can change the SQL statement.',
      'Keep the SQL constant with @parameters and add values with cmd.Parameters.AddWithValue (or Dapper / Npgsql.FSharp parameters).',
      [
        'use cmd = new SqlCommand(sprintf "SELECT * FROM items WHERE sku = \'%s\'" sku, conn)',
        'cmd.CommandText <- "UPDATE accounts SET email = \'" + email + "\' WHERE id = 1"',
        'let cmd = NpgsqlCommand($"DELETE FROM jobs WHERE owner = \'{owner}\'", conn)'
      ],
      [
        'use cmd = new SqlCommand("SELECT * FROM items WHERE sku = @sku", conn)',
        'cmd.CommandText <- "UPDATE accounts SET email = @email WHERE id = @id"'
      ]),
    r('fs-dapper-query-built', 'Dapper query built with string formatting', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`\.(?:Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|QueryMultiple\w*|Execute|ExecuteAsync|ExecuteScalar\w*|ExecuteReader\w*)(?:<[^>\n]{1,80}>)?\s*\(\s*(?:sql\s*=\s*)?${BUILT_SQL}`),
      'Dapper sends the formatted string as SQL, so interpolated values are not parameters and can inject SQL.',
      'Pass values as parameters: conn.Query<User>("SELECT * FROM users WHERE email = @email", {| email = email |}).',
      ['let users = conn.Query<User>(sprintf "SELECT * FROM users WHERE email = \'%s\'" email)', 'let! n = conn.ExecuteAsync($"DELETE FROM sessions WHERE user_id = {userId} AND token = \'{token}\'")'],
      ['let users = conn.Query<User>("SELECT * FROM users WHERE email = @email", {| email = email |})', 'let! n = conn.ExecuteAsync("DELETE FROM sessions WHERE user_id = @id", {| id = userId |})']),
    r('fs-ef-raw-sql-built', 'EF Core raw SQL built with string formatting', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`\.(?:FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw)\s*\(\s*${BUILT}`),
      'FromSqlRaw and ExecuteSqlRaw run the string as is; interpolation or concatenation puts values into the SQL text.',
      'Use FromSqlInterpolated / ExecuteSqlInterpolated (values become parameters) or pass SqlParameter objects.',
      ['let users = db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = \'{name}\'").ToList()', 'db.Database.ExecuteSqlRaw("DELETE FROM Logs WHERE Source = \'" + source + "\'") |> ignore'],
      ['let users = db.Users.FromSqlInterpolated($"SELECT * FROM Users WHERE Name = {name}").ToList()', 'db.Database.ExecuteSqlRaw("DELETE FROM Logs WHERE Source = {0}", source) |> ignore']),
    r('fs-npgsql-fsharp-query-built', 'Npgsql.FSharp query built with string formatting', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`\bSql\.query\s*\(?\s*${BUILT}`),
      'Sql.query receives SQL text that already contains the values, so they can change the statement.',
      'Keep the query constant and pass values with Sql.parameters [ "@name", Sql.text name ].',
      ['|> Sql.query (sprintf "SELECT * FROM users WHERE name = \'%s\'" name)', '|> Sql.query $"DELETE FROM jobs WHERE id = {jobId}"'],
      ['|> Sql.query "SELECT * FROM users WHERE name = @name"\n|> Sql.parameters [ "@name", Sql.text name ]'])
  ]),

  // ================================================================ Command injection
  ...makeRuleSet({ ...FS, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('fs-process-request', 'Process started with request data', 'CWE-78', 'critical', 'high',
      new RegExp(String.raw`(?:Process\.Start|ProcessStartInfo)\s*\([^\n]{0,200}?${REQ}|\b(?:Arguments|FileName)\s*(?:<-|=)\s*[^\n]{0,120}?${REQ}`),
      'The request controls the program or its arguments, so the user can run other programs or inject options on the server.',
      'Never pass request data to Process.Start. Map the request to fixed commands and pass validated values through ArgumentList.',
      ['Process.Start("ping", ctx.Request.Query.["host"].ToString()) |> ignore', 'psi.Arguments <- "-c 1 " + ctx.Request.Form.["host"].ToString()'],
      ['let psi = ProcessStartInfo("ping")\npsi.ArgumentList.Add(validatedHost)', 'Process.Start("uptime") |> ignore']),
    r('fs-process-shell-built', 'Shell command line built from variables', 'CWE-78', 'high', 'medium',
      new RegExp(String.raw`(?:Process\.Start|ProcessStartInfo)\s*\(\s*"(?:cmd(?:\.exe)?|\/bin\/(?:ba|z)?sh|bash|sh|powershell(?:\.exe)?|pwsh)"\s*,\s*${BUILT}|\bArguments\s*(?:<-|=)\s*(?:sprintf\s+"(?:\/c|-c)\s${STR}%[sAO]|\$"(?:\/c|-c)\s[^"\n]*\{|"(?:\/c|-c)\s[^"\n]*"\s*\+)`),
      'A shell (cmd /c, sh -c, PowerShell) receives a command line assembled from variables: metacharacters in any of them run extra commands.',
      'Start the target program directly and add each argument with ArgumentList.Add after validating it.',
      ['Process.Start("/bin/sh", sprintf "-c \\"tar czf %s /data\\"" archive) |> ignore', 'psi.Arguments <- $"/c dir {folder}"'],
      ['Process.Start("/bin/tar", "czf backup.tgz /data") |> ignore', 'psi.ArgumentList.Add(folder)'])
  ]),

  // ================================================================ XSS
  ...makeRuleSet({ ...FS, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('fs-raw-html-request', 'Request value written as raw HTML', 'CWE-79', 'high', 'high',
      new RegExp(String.raw`(?<![\w.])(?:htmlString|rawText|Text\.raw|Response\.ofHtmlString|setBodyFromString)\s*\(?[^\n]{0,160}?${REQ}`),
      'The request value is inserted into HTML without encoding, so a crafted link runs script in the victim\'s browser (reflected XSS).',
      'Use encodedText / Giraffe.ViewEngine text nodes (they encode), or HtmlEncoder.Default.Encode(value) before building HTML.',
      ['htmlString (sprintf "<h1>Hello %s</h1>" (ctx.Request.Query.["name"].ToString()))', 'rawText (ctx.Request.Form.["comment"].ToString())'],
      ['h1 [] [ encodedText (ctx.Request.Query.["name"].ToString()) ]', 'htmlString "<h1>Hello</h1>"']),
    r('fs-raw-html-built', 'Raw HTML built from variables', 'CWE-79', 'high', 'medium',
      new RegExp(String.raw`(?<![\w.])(?:htmlString|rawText|Text\.raw|Response\.ofHtmlString)\s*\(?\s*(?:sprintf\s+"[^"\n]*<[^"\n]*%[sAO]|\$"[^"\n]*<[^"\n]*\{|"[^"\n]*<[^"\n]*"\s*\+)`),
      'HTML is assembled from variables and sent without encoding; any value from a user or the database runs as script (stored or reflected XSS).',
      'Build markup with Giraffe.ViewEngine / Falco.Markup text nodes, or encode each value with HtmlEncoder.Default.Encode.',
      ['htmlString (sprintf "<li>%s</li>" item.Title)', 'Text.raw $"<p>{comment.Body}</p>"'],
      ['li [] [ encodedText item.Title ]', 'htmlString (sprintf "<li>%s</li>" (HtmlEncoder.Default.Encode item.Title))'],
      { skipIfFileMatches: /HtmlEncoder\.Default\.Encode|WebUtility\.HtmlEncode|HttpUtility\.HtmlEncode/ })
  ]),

  // ================================================================ Files, redirects, SSRF
  ...makeRuleSet({ ...FS, category: 'Path Traversal', owasp: BAC, cwe: 'CWE-22' }, [
    r('fs-path-request', 'File path built from a request value', 'CWE-22', 'high', 'high',
      new RegExp(String.raw`\b(?:Path\.Combine|File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|OpenRead|OpenWrite|Open|OpenText|Delete|WriteAllText|WriteAllBytes|Copy|Move|AppendAllText)|Directory\.(?:GetFiles|Delete|EnumerateFiles|CreateDirectory)|FileStream|StreamReader(?!\s*\(\s*(?:\w+\.)*Request\.Body\b)|PhysicalFile|WriteFileAsync|streamFile)\s*\(?[^\n]{0,160}?${REQ}`),
      'The request decides which file is read, written or deleted; ../ sequences or absolute paths escape the intended folder.',
      'Use Path.GetFileName on the value, check it against an allowlist, and verify Path.GetFullPath(result) starts with the base folder.',
      ['let path = Path.Combine(root, ctx.Request.Query.["file"].ToString())', 'File.Delete(ctx.Request.Form.["path"].ToString())'],
      ['let path = Path.Combine(root, Path.GetFileName(ctx.Request.Query.["file"].ToString()))', 'let path = Path.Combine(root, "terms.pdf")', 'use reader = new StreamReader(ctx.Request.Body, Encoding.UTF8)']),
    r('fs-upload-filename-path', 'Uploaded file name used in a path', 'CWE-22', 'high', 'medium',
      /\b(?:Path\.Combine|File\.\w+|FileStream)\s*\([^\n]{0,160}?(?<!GetFileName\s*\(\s*)\b\w+\.FileName\b/,
      'IFormFile.FileName is chosen by the client and can contain ../ or an absolute path, so the upload is written outside the target folder.',
      'Generate the stored name yourself (Guid plus a validated extension) or at least apply Path.GetFileName.',
      [{ lang: 'fsharp', code: 'let file = ctx.Request.Form.Files.[0]\nlet target = Path.Combine(uploadDir, file.FileName)', line: 2 }],
      ['let file = ctx.Request.Form.Files.[0]\nlet target = Path.Combine(uploadDir, Guid.NewGuid().ToString("N") + ".png")', 'let target = Path.Combine(uploadDir, Path.GetFileName(file.FileName))'],
      { requireFileMatches: /IFormFile|Form\.Files/ })
  ]),
  r('fs-redirect-request', 'Redirect to a URL from the request', 'CWE-601', 'medium', 'high',
    new RegExp(String.raw`(?:\bredirectTo\s+(?:true|false)\s+|\.Redirect\s*\(\s*|Response\.redirect(?:Temporarily|Permanently)\s+)\(?\s*${REQ}`),
    'The redirect target comes from the request, so a link on your domain can send users to a phishing site (open redirect).',
    'Redirect only to local URLs (Url.IsLocalUrl / a leading single slash check) or to an allowlist.',
    ['redirectTo false (ctx.Request.Query.["returnUrl"].ToString())', 'ctx.Response.Redirect(ctx.Request.Query.["next"].ToString())'],
    ['redirectTo false "/account"', 'if isLocal returnUrl then ctx.Response.Redirect(returnUrl)'],
    { ...FS, category: 'Open Redirect', owasp: BAC }),
  r('fs-http-request-url', 'Server-side HTTP request to a URL from the request', 'CWE-918', 'high', 'high',
    new RegExp(String.raw`\.(?:GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|PutAsync|DeleteAsync|SendAsync)\s*\(\s*(?:Uri\s*\(\s*)?${REQ}|\bHttp\.(?:Request|RequestString|AsyncRequest|AsyncRequestString|RequestStream)\s*\(?\s*${REQ}|(?:\bnew\s+)?\bUri\s*\(\s*${REQ}`),
    'The server fetches a URL chosen by the client, reaching internal services and cloud metadata endpoints (SSRF).',
    'Allow only known hosts: parse with Uri, compare Host against an allowlist and reject private addresses.',
    ['let! body = client.GetStringAsync(ctx.Request.Query.["url"].ToString())', 'let html = Http.RequestString(ctx.Request.Form.["feed"].ToString())'],
    ['let! body = client.GetStringAsync("https://api.partner.example/v1/rates")'],
    { ...FS, category: 'Server-Side Request Forgery', owasp: SSRF }),

  // ================================================================ Deserialization and XML
  ...makeRuleSet({ ...FS, category: 'Insecure Deserialization', owasp: INTEG, cwe: 'CWE-502' }, [
    r('fs-binaryformatter', 'BinaryFormatter or another unsafe .NET formatter', 'CWE-502', 'high', 'high',
      /(?<![\w.])(?:new\s+)?(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\s*\(/,
      'These formatters instantiate whatever types the payload names; deserializing untrusted data with them leads to remote code execution.',
      'Use System.Text.Json or a schema-based format (FSharp.SystemTextJson, protobuf) with explicit types.',
      ['let formatter = BinaryFormatter()', 'let obj = (new NetDataContractSerializer()).Deserialize(stream)'],
      ['let order = JsonSerializer.Deserialize<Order>(json, options)']),
    r('fs-typenamehandling', 'Json.NET TypeNameHandling enabled', 'CWE-502', 'high', 'high',
      /\bTypeNameHandling\s*(?:=|<-)\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)\b/,
      'With TypeNameHandling, the JSON chooses which .NET types are created; attacker-supplied JSON can instantiate gadget types and run code.',
      'Keep TypeNameHandling.None, or restrict types with a strict ISerializationBinder.',
      ['let settings = JsonSerializerSettings(TypeNameHandling = TypeNameHandling.Auto)', 'settings.TypeNameHandling <- TypeNameHandling.All'],
      ['let settings = JsonSerializerSettings(TypeNameHandling = TypeNameHandling.None)']),
    r('fs-javascriptserializer-type-resolver', 'JavaScriptSerializer with a type resolver', 'CWE-502', 'high', 'high',
      /\bJavaScriptSerializer\s*\(\s*(?:new\s+)?SimpleTypeResolver\s*\(/,
      'SimpleTypeResolver lets the JSON name the .NET type to create, which allows code execution through gadget types.',
      'Use JavaScriptSerializer() without a resolver, or System.Text.Json with explicit types.',
      ['let ser = JavaScriptSerializer(SimpleTypeResolver())'],
      ['let ser = JavaScriptSerializer()']),
    r('fs-fspickler-unpickle', 'FsPickler deserializes data', 'CWE-502', 'medium', 'low',
      /\.UnPickle(?:Untyped|Sifted)?\b/,
      'FsPickler can rebuild arbitrary .NET types from the payload; unpickling data an attacker can supply or modify can execute code.',
      'Only unpickle data your application wrote to storage users cannot modify; use JSON with explicit types for external input.',
      [{ lang: 'fsharp', code: 'let serializer = FsPickler.CreateBinarySerializer()\nlet state = serializer.UnPickle<State> bytes', line: 2 }],
      ['let serializer = FsPickler.CreateBinarySerializer()\nlet bytes = serializer.Pickle state'],
      { requireFileMatches: /FsPickler/ })
  ]),
  ...makeRuleSet({ ...FS, category: 'XXE', owasp: MISCONF, cwe: 'CWE-611' }, [
    r('fs-xml-dtd-parse', 'XML reader processes DTDs', 'CWE-611', 'high', 'high',
      /\bDtdProcessing\s*(?:=|<-)\s*DtdProcessing\.Parse\b|\bProhibitDtd\s*(?:=|<-)\s*false\b/,
      'DTD processing enables external entities and entity expansion: a crafted document can read local files, reach internal URLs or exhaust memory.',
      'Use DtdProcessing.Prohibit (the default) and XmlResolver = null.',
      ['let settings = XmlReaderSettings(DtdProcessing = DtdProcessing.Parse)', 'settings.DtdProcessing <- DtdProcessing.Parse'],
      ['let settings = XmlReaderSettings(DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null)']),
    r('fs-xml-url-resolver', 'XmlUrlResolver assigned to an XML parser', 'CWE-611', 'high', 'high',
      /\bXmlResolver\s*(?:=|<-)\s*(?:new\s+)?XmlUrlResolver\s*\(/,
      'XmlUrlResolver fetches external entities and DTDs from files and URLs while parsing (XXE).',
      'Set XmlResolver to null for documents you did not create.',
      ['doc.XmlResolver <- XmlUrlResolver()', 'let settings = XmlReaderSettings(XmlResolver = XmlUrlResolver())'],
      ['doc.XmlResolver <- null'])
  ]),

  // ================================================================ Cryptography
  ...makeRuleSet({ ...FS, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('fs-weak-hash', 'MD5 or SHA-1 hash used', 'CWE-328', 'medium', 'high',
      /(?<![\w.])(?:MD5|SHA1)\.(?:Create|HashData)\s*\(|(?<![\w.])(?:new\s+)?(?:MD5CryptoServiceProvider|SHA1CryptoServiceProvider|SHA1Managed|RIPEMD160Managed)\s*\(/,
      'MD5 and SHA-1 collisions are practical and they are far too fast for passwords; integrity checks and signatures built on them can be forged.',
      'Use SHA256 / SHA512 for integrity, HMACSHA256 with a key for authenticity, and PBKDF2 / Argon2 for passwords.',
      ['use md5 = MD5.Create()', 'let digest = SHA1.HashData(bytes)'],
      ['use sha = SHA256.Create()', 'let digest = SHA256.HashData(bytes)']),
    r('fs-weak-cipher', 'DES, 3DES or RC2 cipher used', 'CWE-327', 'high', 'high',
      /(?<![\w.])(?:DES|TripleDES|RC2)\.Create\s*\(|(?<![\w.])(?:new\s+)?(?:DESCryptoServiceProvider|TripleDESCryptoServiceProvider|RC2CryptoServiceProvider)\s*\(/,
      'DES and RC2 are broken and 3DES is deprecated (64-bit blocks); encrypted data can be recovered.',
      'Use AesGcm (or Aes with CBC plus HMAC) with a 256-bit random key.',
      ['use des = DES.Create()', 'let tdes = new TripleDESCryptoServiceProvider()'],
      ['use aes = new AesGcm(key)']),
    r('fs-ecb-mode', 'Block cipher in ECB mode', 'CWE-327', 'high', 'high',
      /\bCipherMode\.ECB\b|\.(?:EncryptEcb|DecryptEcb)\s*\(/,
      'ECB encrypts identical blocks to identical ciphertext, leaking patterns and allowing blocks to be swapped.',
      'Use AesGcm, or CBC with a random IV and an HMAC over the ciphertext.',
      ['aes.Mode <- CipherMode.ECB', 'let ct = aes.EncryptEcb(data, PaddingMode.PKCS7)'],
      ['aes.Mode <- CipherMode.CBC', 'aesGcm.Encrypt(nonce, data, ct, tag)']),
    r('fs-rsa-small-key', 'RSA key shorter than 2048 bits', 'CWE-326', 'high', 'high',
      /(?<![\w.])(?:new\s+)?RSACryptoServiceProvider\s*\(\s*(?:512|768|1024)\s*\)|\bRSA\.Create\s*\(\s*(?:512|768|1024)\s*\)|\bKeySize\s*(?:<-|=)\s*(?:512|768|1024)\b/,
      'RSA keys of 1024 bits or less can be factored with enough resources; signatures and encrypted keys made with them are no longer safe.',
      'Use at least 2048-bit RSA keys (3072 for long-lived keys) or ECDSA P-256.',
      ['use rsa = new RSACryptoServiceProvider(1024)', 'let rsa = RSA.Create(1024)'],
      ['use rsa = RSA.Create(3072)']),
    r('fs-static-iv', 'Encryption IV is constant', 'CWE-329', 'high', 'medium',
      /\.IV\s*(?:<-|=)\s*(?:Array\.zeroCreate|Encoding\.\w+\.GetBytes\s*\(\s*"|\[\|\s*0uy|"[^"\n]{8,}"B)/,
      'A fixed IV makes identical plaintexts encrypt identically and, with CTR or GCM, can expose the key stream.',
      'Generate a random IV for every message (aes.GenerateIV() or RandomNumberGenerator.GetBytes(16)) and store it with the ciphertext.',
      ['aes.IV <- Array.zeroCreate<byte> 16', 'aes.IV <- Encoding.UTF8.GetBytes("1234567890abcdef")'],
      ['aes.GenerateIV()', 'aes.IV <- RandomNumberGenerator.GetBytes(16)'],
      { cwe: 'CWE-329' }),
    r('fs-pbkdf2-weak', 'PBKDF2 with the default or a low iteration count', 'CWE-916', 'medium', 'medium',
      /(?<![\w.])(?:new\s+)?Rfc2898DeriveBytes\s*\(\s*(?:[^,()\n]+,\s*[^,()\n]+\)|[^,()\n]+,\s*[^,()\n]+,\s*(?:[1-9]\d{0,3}|[1-4]\d{4})\b)/,
      'With two arguments Rfc2898DeriveBytes uses 1,000 iterations of SHA-1; low iteration counts let leaked hashes be cracked quickly.',
      'Use at least 600,000 iterations with HashAlgorithmName.SHA256 (Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32)).',
      ['use kdf = new Rfc2898DeriveBytes(password, salt)', 'use kdf = new Rfc2898DeriveBytes(password, salt, 10000)'],
      ['let key = Rfc2898DeriveBytes.Pbkdf2(password, salt, 600000, HashAlgorithmName.SHA256, 32)', 'use kdf = new Rfc2898DeriveBytes(password, salt, 600000, HashAlgorithmName.SHA256)'])
  ]),
  r('fs-system-random-secret', 'System.Random used to build a secret', 'CWE-338', 'medium', 'medium',
    /\blet\s+(?:mutable\s+)?\w*(?:token|password|passwd|pwd|salt|nonce|otp|secret|apiKey|sessionId|resetCode)\w*\s*=\s*[^\n]{0,160}?(?:\bRandom\s*\(\s*[^)\n]*\)\s*\.|\bRandom\.Shared\.|\b(?:rnd|rng|random)\.)Next(?:Bytes|Int64|Double)?\s*\(/i,
    'System.Random is predictable: tokens, codes or passwords generated with it can be reproduced by an attacker.',
    'Use RandomNumberGenerator.GetBytes / GetInt32 for anything secret.',
    ['let resetCode = Random().Next(100000, 999999)', 'let token = Random.Shared.NextInt64().ToString("x")'],
    ['let resetCode = RandomNumberGenerator.GetInt32(100000, 1000000)', 'let delay = Random().Next(100, 500)'],
    { ...FS, category: 'Insecure Randomness', owasp: CRYPTO }),
  ...makeRuleSet({ ...FS, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }, [
    r('fs-cert-validation-disabled', 'TLS certificate validation disabled', 'CWE-295', 'high', 'high',
      /\b(?:ServerCertificateCustomValidationCallback|ServerCertificateValidationCallback)\s*(?:<-|=)\s*(?:\(?\s*fun\s+[^\n]{0,80}?->\s*true\b|(?:new\s+)?RemoteCertificateValidationCallback\s*\(\s*fun\s+[^\n]{0,80}?->\s*true\b|HttpClientHandler\.DangerousAcceptAnyServerCertificateValidator)/,
      'Every server certificate is accepted, so anyone on the network path can impersonate the server and read or change the traffic.',
      'Remove the callback; for a private CA, validate the chain against that CA instead of returning true.',
      ['handler.ServerCertificateCustomValidationCallback <- fun _ _ _ _ -> true', 'ServicePointManager.ServerCertificateValidationCallback <- RemoteCertificateValidationCallback(fun _ _ _ _ -> true)', 'handler.ServerCertificateCustomValidationCallback <- HttpClientHandler.DangerousAcceptAnyServerCertificateValidator'],
      ['let handler = new HttpClientHandler()']),
    r('fs-ssl-protocol-outdated', 'SSL 3, TLS 1.0 or TLS 1.1 enabled explicitly', 'CWE-326', 'high', 'high',
      /\b(?:SslProtocols|SecurityProtocolType)\.(?:Ssl2|Ssl3|Tls|Tls11)\b/,
      'Deprecated protocol versions are vulnerable to downgrade and known attacks (POODLE, BEAST).',
      'Let the OS choose (SslProtocols.None) or use SslProtocols.Tls12 ||| SslProtocols.Tls13.',
      ['options.SslProtocols <- SslProtocols.Tls ||| SslProtocols.Tls11', 'ServicePointManager.SecurityProtocol <- SecurityProtocolType.Ssl3'],
      ['options.SslProtocols <- SslProtocols.Tls12 ||| SslProtocols.Tls13'])
  ]),

  // ================================================================ Web configuration: cookies, CORS, JWT, CSRF
  ...makeRuleSet({ ...FS, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('fs-cookie-not-secure', 'Cookie sent without the Secure flag', 'CWE-614', 'medium', 'high',
      /\bCookieOptions\s*\([^\n]{0,200}\bSecure\s*=\s*false\b|\.Secure\s*<-\s*false\b|\bSecurePolicy\s*(?:<-|=)\s*CookieSecurePolicy\.(?:None|SameAsRequest)\b/,
      'The cookie is also sent over plain HTTP, where it can be read or replaced on the network.',
      'Set Secure = true (CookieSecurePolicy.Always) for every cookie.',
      ['let opts = CookieOptions(HttpOnly = true, Secure = false)', 'options.Cookie.SecurePolicy <- CookieSecurePolicy.SameAsRequest'],
      ['let opts = CookieOptions(HttpOnly = true, Secure = true, SameSite = SameSiteMode.Lax)', 'options.Cookie.SecurePolicy <- CookieSecurePolicy.Always']),
    r('fs-cookie-not-httponly', 'Cookie readable by scripts', 'CWE-1004', 'medium', 'high',
      /\bCookieOptions\s*\([^\n]{0,200}\bHttpOnly\s*=\s*false\b|\.HttpOnly\s*<-\s*false\b|\bHttpOnly\s*(?:<-|=)\s*HttpOnlyPolicy\.None\b/,
      'Without HttpOnly, injected script can read the cookie and steal the session or token it holds.',
      'Set HttpOnly = true on cookies scripts do not need.',
      ['let opts = CookieOptions(HttpOnly = false, Secure = true)', 'options.Cookie.HttpOnly <- false'],
      ['let opts = CookieOptions(HttpOnly = true, Secure = true)'])
  ]),
  ...makeRuleSet({ ...FS, category: 'CORS Misconfiguration', owasp: MISCONF, cwe: 'CWE-942' }, [
    r('fs-cors-any-origin-allowed', 'CORS policy accepts every origin through a predicate', 'CWE-942', 'high', 'medium',
      /\bSetIsOriginAllowed\s*\(\s*(?:fun\s+_\s*->\s*true|\(\s*fun\s+_\s*->\s*true\s*\))\s*\)/,
      'SetIsOriginAllowed(fun _ -> true) reflects any origin; combined with AllowCredentials every website can make authenticated calls and read the answers.',
      'Use WithOrigins with the exact trusted origins.',
      ['policy.SetIsOriginAllowed(fun _ -> true).AllowCredentials() |> ignore'],
      ['policy.WithOrigins("https://app.example.com").AllowCredentials() |> ignore']),
    r('fs-cors-allow-any-origin', 'CORS policy allows any origin', 'CWE-942', 'low', 'medium',
      /\.AllowAnyOrigin\s*\(\s*\)/,
      'Any website can call the API from a browser and read the responses; only acceptable for public, unauthenticated data.',
      'List the allowed origins with WithOrigins(...).',
      ['policy.AllowAnyOrigin().AllowAnyHeader() |> ignore'],
      ['policy.WithOrigins("https://app.example.com").AllowAnyHeader() |> ignore'])
  ]),
  ...makeRuleSet({ ...FS, category: 'JWT Misconfiguration' }, [
    r('fs-jwt-signature-not-validated', 'JWT signature or expiry not validated', 'CWE-347', 'high', 'high',
      /\b(?:ValidateIssuerSigningKey|RequireSignedTokens|ValidateLifetime|RequireExpirationTime)\s*(?:=|<-)\s*false\b/,
      'Tokens with forged signatures or past their expiry are accepted, so anyone can mint or replay credentials.',
      'Keep ValidateIssuerSigningKey, RequireSignedTokens, ValidateLifetime and RequireExpirationTime set to true.',
      ['TokenValidationParameters(ValidateIssuerSigningKey = false, IssuerSigningKey = key)', 'p.ValidateLifetime <- false'],
      ['TokenValidationParameters(ValidateIssuerSigningKey = true, ValidateLifetime = true, IssuerSigningKey = key)'],
      { owasp: CRYPTO }),
    r('fs-jwt-issuer-audience-not-validated', 'JWT issuer or audience not validated', 'CWE-287', 'medium', 'medium',
      /\b(?:ValidateIssuer|ValidateAudience)\s*(?:=|<-)\s*false\b/,
      'Tokens issued for another application or by another issuer that shares the signing key are accepted.',
      'Set ValidateIssuer and ValidateAudience to true with ValidIssuer / ValidAudience.',
      ['TokenValidationParameters(ValidateIssuer = false, ValidateAudience = false)'],
      ['TokenValidationParameters(ValidateIssuer = true, ValidIssuer = issuer, ValidateAudience = true, ValidAudience = audience)'],
      { owasp: AUTH }),
    r('fs-jwt-https-metadata-disabled', 'JWT metadata fetched over plain HTTP', 'CWE-319', 'medium', 'high',
      /\bRequireHttpsMetadata\s*(?:=|<-)\s*false\b/,
      'The signing keys are downloaded without HTTPS, so a man in the middle can substitute its own keys and forge tokens.',
      'Keep RequireHttpsMetadata = true (outside of local development).',
      ['options.RequireHttpsMetadata <- false'],
      ['options.RequireHttpsMetadata <- true'],
      { owasp: CRYPTO }),
    r('fs-jwt-hardcoded-key', 'JWT signing key written in the code', 'CWE-798', 'high', 'high',
      /\bSymmetricSecurityKey\s*\(\s*(?:Encoding\.\w+\.GetBytes\s*\(\s*"[^"\n]{8,}"|"[^"\n]{8,}"B)/,
      'Anyone with the source code can sign valid tokens for any user.',
      'Load the key from configuration backed by a secret store (Key Vault, environment) and rotate it.',
      ['let key = SymmetricSecurityKey(Encoding.UTF8.GetBytes("super-secret-signing-key-2024"))'],
      ['let key = SymmetricSecurityKey(Encoding.UTF8.GetBytes(config.["Jwt:Key"]))'],
      { owasp: AUTH })
  ]),
  r('fs-ignore-antiforgery', 'Antiforgery validation disabled for an endpoint', 'CWE-352', 'low', 'medium',
    /\[<\s*IgnoreAntiforgeryToken\s*(?:\(\s*\)\s*)?>\]|\.DisableAntiforgery\s*\(\s*\)/,
    'State-changing requests to this endpoint are accepted without an antiforgery token, so other sites can submit them with the user\'s cookies.',
    'Remove the exemption for cookie-authenticated endpoints, or authenticate them with a header token instead of cookies.',
    ['[<IgnoreAntiforgeryToken>]', 'app.MapPost("/transfer", handler).DisableAntiforgery() |> ignore'],
    ['[<ValidateAntiForgeryToken>]'],
    { ...FS, category: 'CSRF', owasp: BAC }),
  r('fs-developer-exception-page', 'Developer exception page enabled without an environment check', 'CWE-209', 'low', 'medium',
    /\.UseDeveloperExceptionPage\s*\(\s*\)/,
    'The developer page shows stack traces, source lines and configuration to anyone who triggers an error.',
    'Only call UseDeveloperExceptionPage when env.IsDevelopment() is true; use UseExceptionHandler in production.',
    ['app.UseDeveloperExceptionPage() |> ignore'],
    ['app.UseExceptionHandler("/error") |> ignore'],
    { ...FS, category: 'Improper Error Handling', owasp: MISCONF, skipIfFileMatches: /IsDevelopment\s*\(\s*\)/ }),

  // ================================================================ LDAP, XPath, regex, reflection
  r('fs-ldap-filter-built', 'LDAP filter built from variables', 'CWE-90', 'high', 'medium',
    /\b(?:Filter\s*(?:<-|=)|DirectorySearcher\s*\([^\n]{0,60}?)\s*(?:sprintf\s+"[^"\n]*\([\w-]+=[^"\n]*%[sAO]|\$"[^"\n]*\([\w-]+=[^"\n]*\{|"[^"\n]*\([\w-]+=[^"\n]*"\s*\+)/,
    'The LDAP filter contains a value without escaping; characters such as * ( ) | & change the query (login bypass, directory dump).',
    'Escape the value for LDAP filters (\\2a, \\28, \\29, \\5c, \\00) or validate it against a strict pattern.',
    ['searcher.Filter <- sprintf "(&(objectClass=user)(sAMAccountName=%s))" userName', 'let searcher = new DirectorySearcher($"(mail={email})")'],
    ['searcher.Filter <- sprintf "(&(objectClass=user)(sAMAccountName=%s))" (escapeLdap userName)', 'searcher.Filter <- "(objectClass=user)"'],
    { ...FS, category: 'LDAP Injection', owasp: INJ, skipIfFileMatches: /\bescapeLdap|LdapEncoder|EscapeLdap/ }),
  r('fs-xpath-built', 'XPath expression built from variables', 'CWE-643', 'high', 'medium',
    /\.(?:SelectNodes|SelectSingleNode|Select|Evaluate|Compile)\s*\(\s*(?:sprintf\s+"[^"\n]*(?:\/\/|\[@)[^"\n]*%[sAO]|\$"[^"\n]*(?:\/\/|\[@)[^"\n]*\{|"[^"\n]*(?:\/\/|\[@)[^"\n]*"\s*\+)/,
    'Quotes or operators in the inserted value rewrite the XPath query, exposing or bypassing other nodes.',
    'Use XsltArgumentList variables or validate the value against a strict pattern before inserting it.',
    ['let node = doc.SelectSingleNode(sprintf "//user[@name=\'%s\']" name)', 'let nodes = nav.Select($"//order[@customer=\'{customer}\']")'],
    ['let node = doc.SelectSingleNode("//user[@role=\'admin\']")'],
    { ...FS, category: 'XPath Injection', owasp: INJ }),
  r('fs-regex-request', 'Regular expression taken from the request', 'CWE-1333', 'medium', 'medium',
    new RegExp(String.raw`(?:\bRegex\s*\(\s*|\bRegex\.(?:IsMatch|Match|Matches|Replace|Split)\s*\([^,\n]{1,80},\s*)${REQ}`),
    'A user-supplied pattern runs on the backtracking .NET engine: a crafted expression hangs the request thread (ReDoS).',
    'Escape it with Regex.Escape for literal matching, or set a match timeout (Regex(pattern, RegexOptions.None, TimeSpan.FromMilliseconds 100)).',
    ['let re = Regex(ctx.Request.Query.["pattern"].ToString())', 'Regex.IsMatch(text, ctx.Request.Query.["q"].ToString())'],
    ['let re = Regex(Regex.Escape(ctx.Request.Query.["q"].ToString()))'],
    { ...FS, category: 'Regular Expression Injection (ReDoS)', owasp: INJ }),
  r('fs-type-from-request', 'Type or assembly chosen by the request', 'CWE-470', 'high', 'high',
    new RegExp(String.raw`\b(?:Type\.GetType|Activator\.CreateInstance|Assembly\.Load(?:From|File)?)\s*\([^\n]{0,60}?${REQ}`),
    'The request names the type or assembly that is loaded and instantiated, letting the user create dangerous objects on the server.',
    'Map request values to a fixed dictionary of allowed handlers.',
    ['let t = Type.GetType(ctx.Request.Query.["type"].ToString())', 'let o = Activator.CreateInstance(Type.GetType(ctx.Request.Form.["handler"].ToString()))'],
    ['let handler = handlers.[validatedName]'],
    { ...FS, category: 'Unsafe Reflection', owasp: INJ }),

  // ================================================================ Secrets
  r('fs-hardcoded-secret', 'Password or secret written as a literal', 'CWE-798', 'high', 'medium',
    /\blet\s+(?:mutable\s+|private\s+)?\w*(?:password|passwd|pwd|secret|apiKey|api_key|accessKey|token|clientSecret)\s*(?::\s*string\s*)?=\s*"(?!(?:changeme|change-me|password|secret|example\w*|placeholder|dummy\w*|test\w*|x{3,}|\*{3,})")[^"\s]{4,}"|\b(?:Password|ClientSecret|ApiKey)\s*=\s*"(?!(?:changeme|password|x{3,}|\*{3,})")[^"\s]{4,}"/i,
    'The credential is stored in the code and the compiled assembly, where anyone with access to either can read it.',
    'Read it from configuration backed by a secret store (user secrets, environment variables, Azure Key Vault).',
    ['let dbPassword = "Pr0d-Db-2024!"', 'let apiKey = "' + 'a8f5f167f44f4964e6c998dee827110c"', 'let cred = { UserName = "svc"; Password = "Winter2024!" }'],
    ['let dbPassword = Environment.GetEnvironmentVariable "DB_PASSWORD"', 'let apiKey = config.["Partner:ApiKey"]', 'let passwordLabel = "Enter your password"'],
    { ...FS, category: 'Hardcoded Secrets', owasp: AUTH })
];
