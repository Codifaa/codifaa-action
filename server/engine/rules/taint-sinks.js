'use strict';

// Taint sink groups.
//
// Each group is one kind of dangerous sink: a call that becomes exploitable
// when its args carry attacker data. These patterns don't look for a source on
// the same line, they just say "this is a sensitive place". analyzer.js matches
// each sink against the variables taint.js traced back to a request source.
//
// Per group:
//   sinks        language -> regex. A raw tainted variable is only reported
//                when it's concatenated / interpolated into the call (a bound
//                query param stays quiet).
//   directSinks  language -> regex. The raw value alone is enough (a URL
//                that gets fetched, a path that gets opened, a redirect).
//   sanitizers   regex, a sink statement matching it is skipped
//                (path.basename(...), url_has_allowed_host_and_scheme...)
//   context      language -> regex the sink line also has to match (keeps a
//                generic call like .search( to LDAP filters)
//   argIndex     language -> n or (sinkText) => n: only that arg of the call
//                counts (the pattern of a regex call, not the text)
//   cases        language -> { bad: [...], good: [...] } sink lines, each
//                prefixed with SOURCE_LINES[language] which assigns a request
//                value to `tainted`. Those become the rule's tests (see
//                rules/index.js and test/rule-tests.js).
//
// Each group + language pair is registered as a rule with id
// taint-<key>-<language>.

const INJ = 'A03:2021 – Injection';
const BAC = 'A01:2021 – Broken Access Control';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const LOG = 'A09:2021 – Security Logging and Monitoring Failures';
const DESIGN = 'A04:2021 – Insecure Design';

// one line per language assigning a request value to `tainted`
const SOURCE_LINES = {
  javascript: 'const tainted = req.query.q;',
  typescript: 'const tainted: string = req.query.q as string;',
  python:     'tainted = request.args.get("q")',
  java:       'String tainted = request.getParameter("q");',
  kotlin:     'val tainted = request.getParameter("q")',
  scala:      'val tainted = request.getQueryString("q").getOrElse("")',
  groovy:     'def tainted = params.q',
  csharp:     'string tainted = Request.Query["q"];',
  vbnet:      'Dim tainted As String = Request.QueryString("q")',
  go:         'tainted := r.URL.Query().Get("q")',
  php:        '<?php $tainted = $_GET["q"];',
  ruby:       'tainted = params[:q]',
  rust:       'async fn handler(tainted: web::Query<Params>) -> impl Responder {',
  swift:      'let tainted = req.query["q"] ?? ""',
  c_cpp:      'char *tainted = getenv("QUERY_STRING");',
  perl:       'my $tainted = $cgi->param("q");',
  lua:        'local tainted = ngx.var.arg_q',
  elixir:     'tainted = conn.params["q"]',
  powershell: '$tainted = $Request.Query.q',
  apex:       "String tainted = ApexPages.currentPage().getParameters().get('q');",
  dart:       "final tainted = request.url.queryParameters['q'];"
};

// A value built on a literal that pins the scheme, host and first "/"
// ("https://api.example.com/users/" + id) only lets the request pick the path,
// so it's not SSRF. The literal has to open the expression (maybe inside
// calls like URI(...)).
// Tokens can be tags and static calls: <cfhttp url="...",
// cl_http_client=>create_by_url( url = '...'.
const CALL_PREFIX = String.raw`^\s*(?:(?:[\w.:$@<>-]|=>)+(?:\s*\(\s*|\s+|\s*,\s*|\s*=(?!>)\s*))*[fFrRbBuUs$@]{0,2}["'\`]`;
// or a path on the client's own base URL: client.get("/items/" + id)
const SAFE_URL_BUILD = new RegExp(CALL_PREFIX + String.raw`(?:https?:\/\/[\w.-]+(?::\d+)?\/|\/[\w-])`, 'i');

// Text that is a SQL statement.
const SQL_TEXT = /\b(?:SELECT\b[\s\S]{0,200}?\bFROM|INSERT\s+INTO|UPDATE\s+[\w."`[\]]+\s+SET|DELETE\s+FROM|REPLACE\s+INTO|(?:CREATE|DROP|ALTER|TRUNCATE)\s+TABLE)\b/i;
// A Spring controller that writes what its methods return as the response body.
const SPRING_BODY = /@(?:ResponseBody|RestController)\b/;
// ...returning text: a string literal (joined with values), a variable,
// String.format(...). Not an object like a builder chain, that's written as JSON.
const SPRING_STRING_RETURN = /\breturn\s+(?=["(]|[A-Za-z_$][\w$]*(?:\.toString\(\))?\s*(?:[;+]|$)|String\.(?:format|join|valueOf)\s*\(|ResponseEntity\.ok\s*\(\s*["\w$][^.;]*?(?:[;)]|$))/;
// Text with an HTML tag inside a double-quoted string literal ("<h1>Hello ").
const HTML_IN_STRING = {
  test(text) {
    const re = /"((?:[^"\\\n]|\\.)*)"/g;
    let m;
    while ((m = re.exec(text)) !== null) if (/<\/?[a-zA-Z][\w-]*(?:[\s>/]|$)/.test(m[1])) return true;
    return false;
  }
};

// for redirects, a relative path with at least one char after the first "/"
// (not "//host") also stays on the same site
const SAFE_REDIRECT_BUILD = new RegExp(CALL_PREFIX + String.raw`(?:Location:\s*)?(?:https?:\/\/[\w.-]+(?::\d+)?\/|\/[\w-])`, 'i');

const JS_BOTH = (re) => ({ javascript: re, typescript: re });
// how many leading args in args (the text after a call's "(") match re
function leadingArgs(args, re) {
  let n = 0;
  let depth = 0;
  let start = 0;
  for (let i = 0; i < args.length; i++) {
    const ch = args[i];
    if (ch === '(' || ch === '[' || ch === '{') depth++;
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (depth === 0) break;
      depth--;
    } else if (ch === ',' && depth === 0) {
      if (!re.test(args.slice(start, i))) return n;
      n++;
      start = i + 1;
    }
  }
  return n;
}
// one call argument: text without "," or parens, or balanced (...) groups
const ONE_ARG = String.raw`[^,()]*(?:\((?:[^()]|\([^()]*\))*\)[^,()]*)*`;
const JVM = (re) => ({ java: re, kotlin: re, scala: re, groovy: re });

const TAINT_SINK_GROUPS = [
  // ------------------------------------------------------------------
  {
    key: 'sqli',
    category: 'SQL Injection',
    owasp: INJ,
    cwe: 'CWE-89',
    severity: 'critical',
    title: 'SQL query built from a request value',
    sanitizers: /\b(?:glue_sql|sqlInterpolate|dbQuoteString|dbQuoteLiteral|dbQuoteIdentifier)\s*\(|=>\s*(?:quote|escape_quotes|check_\w+)\s*\(/i,
    description: 'A value that comes from the HTTP request is concatenated or interpolated into a SQL statement. An attacker can change the meaning of the query (read other rows, bypass a login, modify or delete data).',
    remediation: 'Use a parameterized query or prepared statement and pass the value as a bound parameter; never build SQL text from request data.',
    // only the SQL text (first arg) matters, a value interpolated into a bound
    // param (cursor.execute(sql, (f"%{term}%",))) is safe
    argIndex: {
      ...Object.fromEntries(['javascript', 'typescript', 'python', 'java', 'kotlin', 'scala', 'csharp', 'vbnet', 'ruby', 'rust', 'perl', 'lua', 'apex', 'dart'].map((l) => [l, 0])),
      // mysqli_query($conn, $sql), pg_query($conn, $sql), sqlsrv_query($conn, $sql)...
      php: (sink) => (/^(?:mysqli_query|mysqli_multi_query|mysqli_real_query|pg_query|pg_send_query|sqlsrv_query|odbc_exec|oci_parse)\b/.test(sink) ? 1 : 0),
      // db.QueryContext(ctx, sql, ...), pgx pool.Query(ctx, sql), sqlx db.Select(&dest, sql),
      // db.SelectContext(ctx, &dest, sql): the SQL text follows the context and the destination.
      go: (sink, args) => leadingArgs(args || '', /^\s*(?:ctx\b|context\.\w+\(|\w+\.Context\(\)|&)/),
      // Ecto.Adapters.SQL.query!(Repo, sql, params) but Repo.query!(sql, params)
      elixir: (sink) => (/^Repo\./.test(sink) ? 0 : 1),
      // sqlite3_exec(db, sql, ...), sqlite3_prepare_v2(db, sql, ...)
      swift: (sink) => (/^sqlite3_/.test(sink) ? 1 : 0)
    },
    // method names other libraries use too (sqlite3 db.all, asyncpg
    // conn.fetch), sinks when the statement is SQL text. GORM: a column or
    // ORDER BY clause taken as is.
    fileSinks: {
      ...JS_BOTH({ sinks: /\b\w*(?:db|Db|DB|database|Database|sqlite|conn|connection)\.(?:all|get|run|each|exec|prepare)\s*\(/, context: SQL_TEXT }),
      python: { sinks: /\.(?:fetch|fetchrow|fetchval|fetch_all|fetch_one|fetch_val|iterate)\s*\(/, context: SQL_TEXT },
      go: { file: /gorm\.io\/gorm|jinzhu\/gorm/, directSinks: /\.(?:Order|Group|Select|Pluck|Distinct|Joins)\s*\((?!\s*["`])/ }
    },
    // SQL fragment taken as is: ORDER BY, GROUP BY, a raw expression
    directConfidence: 'medium',
    directSinks: {
      ...JS_BOTH(/\.(?:whereRaw|orWhereRaw|orderByRaw|havingRaw|groupByRaw|joinRaw|fromRaw)\s*\(/),
      php: /(?:->|::)(?:whereRaw|orWhereRaw|selectRaw|orderByRaw|havingRaw|orHavingRaw|groupByRaw|fromRaw)\s*\(/,
      ruby: /\bArel\.sql\s*\(|\.(?:order|reorder|group)\s*\(\s*(?!["':%{\[]|\w+:)/
    },
    sinks: {
      ...JS_BOTH(/\.(query|execute|raw|whereRaw|orderByRaw|havingRaw|\$queryRawUnsafe|\$executeRawUnsafe|literal|where|andWhere|orWhere|having|andHaving|orHaving|orderBy|addOrderBy|groupBy|addGroupBy)\s*\(/),
      python: /\.(execute|executemany|executescript|raw|extra)\s*\(|\b(text|RawSQL)\s*\(|\b(?:pd|pandas)\.read_sql(?:_query)?\s*\(/,
      java: /\b(executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|prepareCall|createQuery|createNativeQuery|createSQLQuery|queryForObject|queryForList|queryForMap|queryForRowSet)\s*\(|\b\w*(?:[tT]emplate|[jJ]dbc)\w*\.(query|update|batchUpdate)\s*\(/,
      kotlin: /\b(rawQuery|execSQL|executeQuery|executeUpdate|execute|prepareStatement|createQuery|createNativeQuery|queryForObject|queryForList|queryForMap|queryForRowSet)\s*\(|\b\w*(?:[tT]emplate|[jJ]dbc)\w*\.(query|update|batchUpdate)\s*\(/,
      scala: /\b(executeQuery|executeUpdate|execute|prepareStatement)\s*\(|\bSQL\s*\(/,
      csharp: /\bnew\s+(Sql|Npgsql|MySql|Oracle|SQLite|Sqlite|Odbc|OleDb)(?:Command|DataAdapter)\s*\(|\.CommandText\s*=|\.(FromSqlRaw|ExecuteSqlRaw|ExecuteSqlRawAsync|SqlQueryRaw|Query|QueryAsync|QueryFirst|QueryFirstAsync|QueryFirstOrDefault|QueryFirstOrDefaultAsync|QuerySingle|QuerySingleAsync|QueryMultiple|Execute|ExecuteAsync|ExecuteScalar|ExecuteScalarAsync|ExecuteReader)\s*(?:<[^<>()\n]{0,80}>)?\s*\(/,
      vbnet: /\bNew\s+(Sql|OleDb|Odbc)Command\s*\(|\.CommandText\s*=/i,
      go: /\.(Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Prepare|Raw|Select|Get|Where|Order|Having)\s*\(/,
      php: /->(query|exec|prepare|multi_query|real_query|unprepared|statement|whereRaw|selectRaw|orderByRaw|havingRaw|get_results|get_row|get_var|get_col)\s*\(|\b(mysqli?_query|mysqli_multi_query|mysqli_real_query|pg_query|pg_send_query|sqlite_query|odbc_exec|oci_parse|sqlsrv_query)\s*\(|\bDB::(select|statement|unprepared|raw|insert|update|delete)\s*\(/,
      ruby: /\.(where|find_by_sql|order|group|having|joins|pluck|count_by_sql|execute|exec_query|select_all|select_one|select_value|select_rows|from|reorder|update_all|delete_all|select|not|rewhere|lock)\s*\(|\bDB\s*\[(?=\s*(?:"[^"\n]*"|'[^'\n]*'|[\w.]+)\s*\])/,
      rust: /\.(query|execute|query_as|query_scalar|query_row|prepare|batch_execute|simple_query)\s*\(|\bsqlx::query(_as)?\s*\(|\bdiesel::sql_query\s*\(/,
      swift: /\bsqlite3_(exec|prepare(_v2|_v3)?)\s*\(|\.(execute|prepare|run)\s*\(/,
      perl: /->(do|prepare|selectrow_array|selectrow_arrayref|selectrow_hashref|selectall_arrayref|selectall_hashref|selectcol_arrayref)\s*\(/,
      lua: /[:.](query|execute)\s*\(/,
      elixir: /\b(Ecto\.Adapters\.SQL\.query!?|Repo\.query!?|SQL\.query!?)\s*\(/,
      powershell: /\bInvoke-Sqlcmd\b|\.CommandText\s*=/i,
      apex: /\bDatabase\.(query|countQuery|getQueryLocator)\s*\(|\bSearch\.query\s*\(/,
      dart: /\.(rawQuery|rawInsert|rawUpdate|rawDelete|execute)\s*\(/
    },
    cases: {
      javascript: { bad: ['const sql = "SELECT * FROM users WHERE id = " + tainted;\ndb.query(sql);', 'knex.raw("SELECT * FROM t WHERE a = \'" + tainted + "\'");'], good: ['db.query("SELECT * FROM users WHERE id = ?", [tainted]);'] },
      typescript: { bad: ['const sql = `SELECT * FROM users WHERE id = ${tainted}`;\nawait db.query(sql);'], good: ['await db.query("SELECT * FROM users WHERE id = $1", [tainted]);'] },
      python: { bad: ['sql = "SELECT * FROM users WHERE name = \'%s\'" % tainted\ncursor.execute(sql)', 'db.session.execute(text("SELECT * FROM t WHERE a = " + tainted))'], good: ['cursor.execute("SELECT * FROM users WHERE name = %s", (tainted,))'] },
      java: { bad: ['String sql = "SELECT * FROM users WHERE id = " + tainted;\nResultSet rs = stmt.executeQuery(sql);', 'Query q = em.createQuery("FROM User WHERE name = \'" + tainted + "\'");'], good: ['PreparedStatement ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?");\nps.setString(1, tainted);'] },
      kotlin: { bad: ['val sql = "SELECT * FROM users WHERE id = $tainted"\ndb.rawQuery(sql, null)'], good: ['db.rawQuery("SELECT * FROM users WHERE id = ?", arrayOf(tainted))'] },
      scala: { bad: ['val sql = "SELECT * FROM users WHERE id = " + tainted\nval rs = stmt.executeQuery(sql)'], good: ['val ps = conn.prepareStatement("SELECT * FROM users WHERE id = ?")\nps.setString(1, tainted)'] },
      csharp: { bad: ['var sql = "SELECT * FROM Users WHERE Name = \'" + tainted + "\'";\nvar cmd = new SqlCommand(sql, conn);', 'var users = db.Users.FromSqlRaw($"SELECT * FROM Users WHERE Name = \'{tainted}\'").ToList();'], good: ['var cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn);\ncmd.Parameters.AddWithValue("@name", tainted);'] },
      vbnet: { bad: ['Dim sql As String = "SELECT * FROM Users WHERE Name = \'" & tainted & "\'"\nDim cmd As New SqlCommand(sql, conn)'], good: ['Dim cmd As New SqlCommand("SELECT * FROM Users WHERE Name = @name", conn)\ncmd.Parameters.AddWithValue("@name", tainted)'] },
      go: { bad: ['query := "SELECT * FROM users WHERE id = " + tainted\nrows, err := db.Query(query)', 'db.Where(fmt.Sprintf("name = \'%s\'", tainted)).Find(&users)'], good: ['rows, err := db.Query("SELECT * FROM users WHERE id = $1", tainted)'] },
      php: { bad: ['$sql = "SELECT * FROM users WHERE id = " . $tainted;\n$result = $pdo->query($sql);', '$rows = DB::select("SELECT * FROM users WHERE name = \'$tainted\'");'], good: ['$stmt = $pdo->prepare("SELECT * FROM users WHERE id = ?");\n$stmt->execute([$tainted]);'] },
      ruby: { bad: ['q = "name = \'#{tainted}\'"\nusers = User.where(q)', 'User.find_by_sql("SELECT * FROM users WHERE name = \'" + tainted + "\'")'], good: ['users = User.where(name: tainted)', 'users = User.where("name = ?", tainted)'] },
      rust: { bad: ['    let sql = format!("SELECT * FROM users WHERE id = {}", tainted.id);\n    conn.execute(&sql, [])?;'], good: ['    sqlx::query("SELECT * FROM users WHERE id = $1").bind(&tainted.id).fetch_one(&pool).await?;'] },
      swift: { bad: ['let sql = "SELECT * FROM users WHERE name = \'\\(tainted)\'"\nsqlite3_exec(db, sql, nil, nil, nil)'], good: ['sqlite3_prepare_v2(db, "SELECT * FROM users WHERE name = ?", -1, &stmt, nil)\nsqlite3_bind_text(stmt, 1, tainted, -1, nil)'] },
      perl: { bad: ['my $sql = "SELECT * FROM users WHERE name = \'$tainted\'";\nmy $sth = $dbh->prepare($sql);'], good: ['my $sth = $dbh->prepare("SELECT * FROM users WHERE name = ?");\n$sth->execute($tainted);'] },
      lua: { bad: ['local sql = "SELECT * FROM users WHERE name = \'" .. tainted .. "\'"\nlocal res = db:query(sql)'], good: ['local res = db:query("SELECT * FROM users WHERE name = " .. ngx.quote_sql_str(tainted))'] },
      elixir: { bad: ['sql = "SELECT * FROM users WHERE name = \'#{tainted}\'"\nEcto.Adapters.SQL.query!(Repo, sql, [])'], good: ['Ecto.Adapters.SQL.query!(Repo, "SELECT * FROM users WHERE name = $1", [tainted])'] },
      powershell: { bad: ['$query = "SELECT * FROM Users WHERE Name = \'$tainted\'"\nInvoke-Sqlcmd -ServerInstance "db01" -Query $query'], good: ['Invoke-Sqlcmd -ServerInstance "db01" -Query "SELECT * FROM Users WHERE Name = $(Name)" -Variable "Name=safe"'] },
      apex: { bad: ["String soql = 'SELECT Id FROM Account WHERE Name = \\'' + tainted + '\\'';\nList<Account> accts = Database.query(soql);"], good: ["List<Account> accts = [SELECT Id FROM Account WHERE Name = :tainted];"] },
      dart: { bad: ["final sql = 'SELECT * FROM users WHERE name = \\'$tainted\\'';\nawait db.rawQuery(sql);"], good: ["await db.rawQuery('SELECT * FROM users WHERE name = ?', [tainted]);"] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'xss',
    category: 'XSS',
    owasp: INJ,
    cwe: 'CWE-79',
    severity: 'high',
    title: 'Request value written into an HTML response without escaping',
    description: 'A value that comes from the HTTP request reaches an HTML output sink without being escaped. An attacker can inject script that runs in the victim\'s browser (session theft, actions on their behalf).',
    remediation: 'Render through a template engine with automatic escaping, or escape for the HTML context before writing (e.g. html.escape, htmlspecialchars, HtmlEncoder, ERB::Util.h). Set a Content-Security-Policy as defense in depth.',
    directConfidence: 'medium',
    // res.send(req.query): Express writes an object as JSON.
    jsonObjects: JS_BOTH(/^(?:req|request|ctx\.request|ctx)\s*\.\s*(?:query|params|body|headers|cookies|signedCookies)$/),
    // PrintWriter out = response.getWriter(); out.println(x)
    receivers: {
      java: [{ init: /\.getWriter\s*\(\s*\)/, methods: 'print|println|printf|format|write|append', direct: true }]
    },
    sanitizers: /\b\w*(escape|Escape|encode|Encode|sanitize|Sanitize|purify|Purify)\w*\s*\(|\b(htmlspecialchars|htmlentities|Encode\.for\w+|esc_\w+|DOMPurify\.sanitize|bleach\.clean|strip_tags|Jsoup\.clean|xss|filterXSS|JSON\.stringify|json\.dumps|jsonify|json_encode|h|e)\s*\(|\bERB::Util\.h\b|\(\s*(?:int|float|bool)\s*\)\s*\$/,
    sinks: {
      // Koa sends a string body as HTML when it looks like HTML
      ...JS_BOTH(/\bctx\.body\s*=(?!=)/),
      perl: /\bprint\b/,
      c_cpp: /\bprintf\s*\(/
    },
    // sinks that only exist in some frameworks: a Flask/Bottle view returning a
    // string or building Response(...) answers with HTML. FastAPI and Starlette
    // return strings and dicts as JSON, and Flask returns a dict or list
    // as JSON too.
    fileSinks: {
      python: { file: /^\s*(?:from|import)\s+(?:flask|bottle|quart)\b|@\w+\.route\s*\(/m, sinks: /\breturn\b(?!\s*(?:[{[]|dict\s*\())/, directSinks: /\bResponse\s*\(/ },
      // Spring @ResponseBody / @RestController method returning text with HTML
      // in it: the browser gets it as text/html
      java: { file: SPRING_BODY, sinks: SPRING_STRING_RETURN, context: HTML_IN_STRING },
      kotlin: { file: SPRING_BODY, sinks: SPRING_STRING_RETURN, context: HTML_IN_STRING }
    },
    directSinks: {
      ...JS_BOTH(/\bres(?:ponse)?\.(send|write|end)\s*\(|\.(innerHTML|outerHTML)\s*[+]?=(?!=)|\bdocument\.write(ln)?\s*\(|\.insertAdjacentHTML\s*\(|\.(?:type|header)\s*\(\s*(?:["']Content-Type["']\s*,\s*)?["']text\/html[^"']*["']\s*\)\s*\.send\s*\(/),
      python: /\b(make_response|HttpResponse|HTMLResponse|Markup|mark_safe)\s*\(/,
      php: /\b(echo|print)\b|\b(printf|vprintf)\s*\(|<\?=/,
      java: /\.getWriter\(\)\.(print|println|write|append|printf|format)\s*\(|\.getOutputStream\(\)\.(print|println|write)\s*\(/,
      kotlin: /\.getWriter\(\)\.(print|println|write)\s*\(|\bcall\.respondText\s*\([^)]*ContentType\.Text\.Html/,
      csharp: /\bHtml\.Raw\s*\(|\bResponse\.Write(?:Async)?\s*\(|\bnew\s+HtmlString\s*\(|\(MarkupString\)|\bContent\s*\([^)]*"text\/html"/,
      vbnet: /\bResponse\.Write\s*\(|\bHtml\.Raw\s*\(/i,
      ruby: /(?<![\w.])raw\s*\(?|\.html_safe\b/,
      go: /\bw\.Write\s*\(|\bfmt\.Fprint(f|ln)?\s*\(\s*w\s*,|\bio\.WriteString\s*\(\s*w\s*,|\btemplate\.(HTML|JS|URL|HTMLAttr)\s*\(|\bc\.Data\s*\([^)]*text\/html/,
      scala: /\bHtml\s*\(|\bHttpEntity\s*\(\s*ContentTypes\.`text\/html/,
      rust: /\bHtml\s*\(|\bRawHtml\s*\(|\.content_type\s*\(\s*"text\/html[^"]*"\s*\)\s*\.body\s*\(/,
      swift: /\.loadHTMLString\s*\(|\.evaluateJavaScript\s*\(/,
      lua: /\bngx\.(say|print)\s*\(/,
      elixir: /\b(Phoenix\.HTML\.)?raw\s*\(|\bhtml\s*\(\s*conn\s*,/
    },
    cases: {
      javascript: { bad: ['res.send(tainted);', 'document.body.insertAdjacentHTML("beforeend", tainted);'], good: ['res.send(escapeHtml(tainted));', 'el.textContent = tainted;'] },
      typescript: { bad: ['const page = "<p>" + tainted + "</p>";\nres.send(page);'], good: ['res.json({ q: tainted });'] },
      python: { bad: ['return make_response(tainted)', 'from flask import Flask\nhtml = "<h1>" + tainted + "</h1>"\nreturn html', 'from flask import Response\nreturn Response("<p>" + tainted + "</p>")'], good: ['return make_response(escape(tainted))', 'return render_template("page.html", q=tainted)', 'from fastapi import FastAPI\nreturn {"message": f"Hello {tainted}"}', 'from flask import Flask\nreturn {"message": f"Hello {tainted}"}', 'from flask import Flask\nreturn [tainted], 200'] },
      java: { bad: ['response.getWriter().println(tainted);', '@ResponseBody\npublic String hello() {\n    return "<h1>Hello " + tainted + "</h1>";\n}'], good: ['response.getWriter().println(Encode.forHtml(tainted));', '@ResponseBody\npublic String hello() {\n    return "<h1>Hello " + HtmlUtils.htmlEscape(tainted) + "</h1>";\n}', '@ResponseBody\npublic String status() {\n    return "status: " + tainted;\n}'] },
      kotlin: { bad: ['response.getWriter().println(tainted)', '@ResponseBody\nfun hello(): String {\n    return "<h1>Hello $tainted</h1>"\n}'], good: ['response.getWriter().println(Encode.forHtml(tainted))', '@ResponseBody\nfun hello(): String {\n    return "<h1>Hello ${HtmlUtils.htmlEscape(tainted)}</h1>"\n}'] },
      scala: { bad: ['Ok(Html(tainted))'], good: ['Ok(views.html.page(tainted))'] },
      csharp: { bad: ['Response.Write(tainted);', 'return Content("<p>" + tainted + "</p>", "text/html");', 'await Response.WriteAsync("<p>" + tainted + "</p>");'], good: ['Response.Write(HtmlEncoder.Default.Encode(tainted));', 'await Response.WriteAsync(HtmlEncoder.Default.Encode(tainted));'] },
      vbnet: { bad: ['Response.Write(tainted)'], good: ['Response.Write(HttpUtility.HtmlEncode(tainted))'] },
      go: { bad: ['w.Write([]byte(tainted))', 'io.WriteString(w, tainted)'], good: ['w.Write([]byte(html.EscapeString(tainted)))'] },
      php: { bad: ['echo $tainted;', 'print "Hello " . $tainted;'], good: ['echo htmlspecialchars($tainted, ENT_QUOTES, "UTF-8");', '<p><?= e($tainted) ?></p>', 'echo (int) $tainted;', '$order = $repo->findOrder($tainted);\necho $order;', '$n = (int) ($_GET["n"] ?? 0);\necho $n;'] },
      ruby: { bad: ['<%= raw tainted %>'], good: ['render plain: tainted', '<%= tainted %>'] },
      rust: { bad: ['    HttpResponse::Ok().content_type("text/html").body(format!("<p>{}</p>", tainted.q))'], good: ['    HttpResponse::Ok().json(&tainted.q)'] },
      swift: { bad: ['webView.loadHTMLString(tainted, baseURL: nil)'], good: ['label.text = tainted'] },
      perl: { bad: ['print "<p>Hello $tainted</p>";'], good: ['print "<p>Hello " . encode_entities($tainted) . "</p>";'] },
      c_cpp: { bad: ['printf("<p>%s</p>", tainted);'], good: ['printf("<p>%s</p>", html_escape(tainted));'] },
      lua: { bad: ['ngx.say(tainted)'], good: ['ngx.say(ngx.escape_uri(tainted))'] },
      elixir: { bad: ['html(conn, tainted)', 'raw(tainted)'], good: ['text(conn, tainted)'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'command-injection',
    category: 'Command Injection',
    owasp: INJ,
    cwe: 'CWE-78',
    severity: 'critical',
    title: 'OS command built from a request value',
    description: 'A value that comes from the HTTP request reaches an operating-system command. Through a shell, characters like ; | & $( ) let an attacker run any command on the server.',
    remediation: 'Avoid the shell: call the program directly with an argument array, validate the value against a strict allowlist, and never pass request data to a shell string.',
    sanitizers: /\b(shlex\.quote|pipes\.quote|escapeshellarg|escapeshellcmd|Shellwords\.escape|shellescape|quote|shQuote)\s*\(|\bFilename\.quote(?:_command)?\b/,
    // Runtime r = Runtime.getRuntime(); r.exec(cmd)
    receivers: {
      java: [{ type: /^(?:java\.lang\.)?Runtime$/, init: /\bRuntime\.getRuntime\s*\(\s*\)/, methods: 'exec', direct: true }]
    },
    sinks: {
      ...JS_BOTH(/\b(execFile|execFileSync|spawn|spawnSync|fork)\s*\(/),
      python: /\bsubprocess\.(run|call|check_call|check_output|Popen)\s*\(|\bos\.(exec|spawn)\w*\s*\(/,
      java: /\bnew\s+ProcessBuilder\s*\(|\.command\s*\(/,
      kotlin: /\bProcessBuilder\s*\(/,
      groovy: /\b(sh|bat|powershell)\s*\(?\s*(script\s*:\s*)?["']/,
      csharp: /\bArguments\s*=(?!=)|\bnew\s+ProcessStartInfo\s*\(/,
      elixir: /\bSystem\.cmd\s*\(/,
      ruby: /\b(?:system|exec|spawn|IO\.popen|Open3\.\w+)\b(?:\s*\(|\s+["'])/,
      go: /\bexec\.Command(?:Context)?\s*\(/
    },
    directSinks: {
      ...JS_BOTH(/(?<![\w.$])exec(Sync)?\s*\(|\b(child_process|cp|childProcess)\.exec(Sync)?\s*\(|\bshell\.exec\s*\(|\bspawn(Sync)?\s*\([^)]*shell\s*:\s*true|\bexeca(?:Command|CommandSync)\s*\(|\bexeca\.command(?:Sync)?\s*\(/),
      python: /\bos\.(system|popen|popen2|popen3|popen4)\s*\(|\bcommands\.(getoutput|getstatusoutput)\s*\(|\bsubprocess\.\w+\s*\([^)]*shell\s*=\s*True|\bsubprocess\.(?:getoutput|getstatusoutput)\s*\(|\bpexpect\.(?:spawn|spawnu|run)\s*\(|\bcreate_subprocess_shell\s*\(|\bpty\.spawn\s*\(/,
      java: /\bRuntime\.getRuntime\(\)\.exec\s*\(|\bCommandLine\.parse\s*\(/,
      kotlin: /\bRuntime\.getRuntime\(\)\.exec\s*\(/,
      scala: /\bRuntime\.getRuntime\(\)\.exec\s*\(|\bProcess\s*\(|\.!!?(?!=)/,
      groovy: /\.execute\s*\(\s*\)|\bRuntime\.getRuntime\(\)\.exec\s*\(/,
      csharp: /\bProcess\.Start\s*\(/,
      vbnet: /\bProcess\.Start\s*\(|\bShell\s*\(/i,
      // exec.Command runs no shell, so a value passed as one more arg of a
      // fixed program can't add commands. The program itself, or the script
      // given to sh -c / cmd /c, can.
      go: /\bexec\.Command\s*\(\s*(?:(?![\s"`])|(?:"(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh"\s*,\s*"-c"|"(?:cmd|cmd\.exe)"\s*,\s*"\/[cCkK]"|"(?:powershell|pwsh)(?:\.exe)?"\s*,)\s*,?)|\bexec\.CommandContext\s*\(\s*[\w.()]+\s*,\s*(?:(?![\s"`])|(?:"(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh"\s*,\s*"-c"|"(?:cmd|cmd\.exe)"\s*,\s*"\/[cCkK]"|"(?:powershell|pwsh)(?:\.exe)?"\s*,)\s*,?)/,
      php: /\b(shell_exec|system|passthru|exec|proc_open|popen|pcntl_exec)\s*\(|`[^`]*`/,
      // system/exec/spawn/Open3 with the program and args listed separately, or
      // IO.popen with an array, run no shell (see sinks)
      ruby: /`[^`]*`|%x[({[]|\b(?:system|exec|spawn|IO\.popen|Open3\.\w+)\b(?:\s*\(\s*|\s+)(?!["'[\s])|(?<![.\w])open\s*\(\s*(?!["'])|(?<![.\w])open\s*\(\s*["']\|/,
      // the program, or the script given to a shell:
      // Command::new("sh").arg("-c").arg(script)
      rust: /\bCommand::new\s*\((?!\s*"(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh"|\s*"(?:cmd|cmd\.exe|powershell|pwsh)")|\bCommand::new\s*\(\s*"(?:(?:\/(?:usr\/)?bin\/)?(?:ba|z|da|k)?sh|cmd|cmd\.exe|powershell|pwsh)"\s*\)(?:\s*\.\s*args?\s*\([^()]*\))*\s*\.\s*args?\s*\(/,
      c_cpp: /\b(system|popen|execl|execlp|execle|execv|execvp|execvpe|WinExec|ShellExecute[AW]?|CreateProcess[AW]?)\s*\(/,
      perl: /(?<![\w$>:])(system|exec)\b\s*\(?|`[^`]*`|\bqx\s*[({/|]/,
      lua: /\b(os\.execute|io\.popen)\s*\(/,
      elixir: /:os\.cmd\s*\(|\bSystem\.shell\s*\(/,
      powershell: /\bStart-Process\b|(?<![\w-])&\s*\$|\bcmd(\.exe)?\s+\/c\b/i,
      dart: /\bProcess\.(run|start|runSync)\s*\(/
    },
    cases: {
      javascript: { bad: ['const cmd = "ping -c 1 " + tainted;\nexec(cmd);', 'child_process.exec(tainted);'], good: ['execFile("ping", ["-c", "1", tainted]);', 'const m = /^[a-z]+$/.exec(tainted);'] },
      typescript: { bad: ['execSync(tainted);'], good: ['execFileSync("git", ["log", tainted]);'] },
      python: { bad: ['os.system(tainted)', 'subprocess.Popen(["sh", "-c", "ping " + tainted])'], good: ['subprocess.run(["ping", "-c", "1", tainted])', 'os.system("ping -c 1 " + shlex.quote(tainted))'] },
      java: { bad: ['Process p = Runtime.getRuntime().exec(new String[]{"sh", "-c", tainted});', 'ProcessBuilder pb = new ProcessBuilder("sh", "-c", "ping " + tainted);'], good: ['ProcessBuilder pb = new ProcessBuilder("ping", "-c", "1", "example.com");'] },
      kotlin: { bad: ['val pb = ProcessBuilder("sh", "-c", "ping " + tainted)'], good: ['val pb = ProcessBuilder("ls", "-l")'] },
      scala: { bad: ['val out = Process(tainted).!!'], good: ['val out = Process(Seq("ls", "-l")).!!'] },
      groovy: { bad: ['sh "git checkout ${tainted}"', 'def out = tainted.execute()'], good: ['sh "git checkout main"'] },
      csharp: { bad: ['Process.Start(tainted);', 'psi.Arguments = "/c ping " + tainted;'], good: ['Process.Start("notepad.exe");'] },
      vbnet: { bad: ['Process.Start(tainted)', 'Shell("cmd /c " & tainted)'], good: ['Process.Start("notepad.exe")'] },
      go: { bad: ['out, _ := exec.Command(tainted, "--version").Output()', 'out, _ := exec.Command("sh", "-c", "ping -c 1 "+tainted).Output()', 'out, _ := exec.Command("bash", "-c", tainted).Output()', 'cmd := exec.CommandContext(ctx, "cmd", "/C", tainted)'], good: ['out, _ := exec.Command("ls", "-l").Output()', 'out, _ := exec.Command("ping", "-c", "1", tainted).Output()', 'cmd := exec.CommandContext(ctx, "git", "log", tainted)'] },
      php: { bad: ['system("ping -c 1 " . $tainted);', '$out = shell_exec($tainted);'], good: ['system("ping -c 1 " . escapeshellarg($tainted));'] },
      ruby: { bad: ['system("ping -c 1 #{tainted}")', 'IO.popen("ls " + tainted)', 'system(tainted)', 'output = `ping -c 1 #{tainted}`', 'Open3.capture2("convert #{tainted} out.png")'], good: ['system("ping", "-c", "1", "example.com")', 'system("ping", "-c", "1", tainted)', "output, _ = Open3.capture2('ping', '-c', '1', tainted)", 'IO.popen(["ls", tainted])'] },
      rust: { bad: ['    let out = Command::new(&tainted.bin).output()?;', '    let out = Command::new("sh").arg("-c").arg(format!("ping {}", tainted.host)).output()?;'], good: ['    let out = Command::new("ls").arg("-l").output()?;', '    let out = Command::new("ping").arg("-c").arg("1").arg(&tainted.host).output()?;'] },
      c_cpp: { bad: ['FILE *p = popen(tainted, "r");'], good: ['FILE *p = popen("ls -l", "r");'] },
      perl: { bad: ['system("ping -c 1 $tainted");'], good: ['system("ping", "-c", "1", "example.com");'] },
      lua: { bad: ['os.execute("ping -c 1 " .. tainted)'], good: ['os.execute("uptime")'] },
      elixir: { bad: [':os.cmd(String.to_charlist(tainted))', 'System.cmd("sh", ["-c", "ping " <> tainted])'], good: ['System.cmd("ping", ["-c", "1", "example.com"])'] },
      powershell: { bad: ['Start-Process -FilePath $tainted'], good: ['Start-Process -FilePath "notepad.exe"'] },
      dart: { bad: ["await Process.run('sh', ['-c', tainted]);"], good: ["await Process.run('ls', ['-l']);"] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'path-traversal',
    category: 'Path Traversal',
    owasp: BAC,
    cwe: 'CWE-22',
    severity: 'high',
    title: 'File path taken from a request value',
    description: 'A value that comes from the HTTP request is used as a file path. With "../" sequences (or an absolute path) an attacker can read or overwrite files outside the intended directory.',
    remediation: 'Keep only the file name (basename), resolve the full path and check it still starts with the allowed base directory, or map user choices to server-side ids.',
    // Express sendFile with a root option refuses paths that leave it
    sanitizers: /\b(path\.basename|basename|os\.path\.basename|secure_filename|safe_join|filepath\.Base|Path\.GetFileName|FilenameUtils\.getName|File\.basename|getName|GetFileName|GetBaseName|getFileFromPath|safe_relative_path)\s*\(|\bFilename\.basename\b|\bPath\s*\([^()]*\)\.(?:name|stem)\b|\bsendFile\s*\([^;]*\broot\s*:\s*[\w$."'`]/,
    // Node file functions: the path is the first arg, writeFile's second is the
    // text written. rename and copyFile take two paths.
    argIndex: {
      ...JS_BOTH((sinkText) => (/\b(?:rename|copyFile)(?:Sync)?\s*\($/.test(sinkText) ? -1 : 0))
    },
    directSinks: {
      ...JS_BOTH(/\bfs\.(readFile|readFileSync|createReadStream|writeFile|writeFileSync|appendFile|appendFileSync|unlink|unlinkSync|readdir|readdirSync|createWriteStream|open|openSync|rm|rmSync|copyFile|copyFileSync|rename|renameSync)\s*\(|\bfs\.promises\.(readFile|writeFile|unlink|open|rm)\s*\(|\bres\.(sendFile|download)\s*\(|(?<![\w.$])require\s*\(/),
      python: /(?<![\w.])open\s*\(|\bos\.(remove|unlink|rmdir|listdir|makedirs|mkdir|rename|scandir)\s*\(|\bshutil\.(copy|copyfile|copy2|copytree|move|rmtree)\s*\(|\bsend_file\s*\(|\bFileResponse\s*\(|\bio\.open\s*\(|\bcodecs\.open\s*\(|(?<![\w.])(?:pathlib\.)?(?:Pure)?Path\s*\(/,
      java: /\bnew\s+(?:java\.io\.)?File(InputStream|OutputStream|Reader|Writer)?\s*\(|\bnew\s+(?:FileSystemResource|FileUrlResource|UrlResource|PrintWriter|PrintStream)\s*\((?!\s*(?:response|resp|res|System|socket)\b)|\bPaths\.get\s*\(|\bPath\.of\s*\(|\bFiles\.(readAllBytes|readAllLines|readString|write|writeString|newInputStream|newOutputStream|newBufferedReader|newBufferedWriter|delete|deleteIfExists|copy|move|lines)\s*\(|\bnew\s+RandomAccessFile\s*\(|\bFileUtils\.\w+\s*\(/,
      kotlin: /\bFile\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(|\bFileInputStream\s*\(|\bFileOutputStream\s*\(/,
      scala: /\bnew\s+File\s*\(|\bSource\.fromFile\s*\(|\bPaths\.get\s*\(|\bFiles\.\w+\s*\(/,
      groovy: /\bnew\s+File\s*\(|\breadFile\s*\(|\bwriteFile\s*\(/,
      csharp: /\bFile\.(ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|Open|OpenRead|OpenWrite|OpenText|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|Delete|Copy|Move|Create)\s*\(|\bnew\s+(?:FileStream|FileInfo)\s*\(|\bnew\s+(?:StreamReader|StreamWriter)\s*\((?!\s*[\w.]*(?:Body|Stream|stream|BaseStream|InputStream|OutputStream)\b)|\bDirectory\.(GetFiles|Delete|EnumerateFiles)\s*\(|\bPhysicalFile\s*\(/,
      vbnet: /\bFile\.(ReadAllText|ReadAllBytes|Open|OpenRead|WriteAllText|Delete|Copy|Move)\s*\(|\bNew\s+FileStream\s*\(|\bNew\s+(?:StreamReader|StreamWriter)\s*\((?!\s*[\w.]*(?:Body|Stream|BaseStream|InputStream|OutputStream)\b)|\bResponse\.(WriteFile|TransmitFile)\s*\(/i,
      go: /\bos\.(Open|OpenFile|ReadFile|WriteFile|Create|Remove|RemoveAll|ReadDir|Mkdir|MkdirAll|Rename)\s*\(|\bioutil\.(ReadFile|WriteFile|ReadDir)\s*\(|\bhttp\.ServeFile\s*\(|\bc\.(File|FileAttachment)\s*\(/,
      php: /\b(include|include_once|require|require_once)\b|\b(fopen|file_get_contents|file_put_contents|readfile|file|unlink|opendir|scandir|copy|rename|mkdir|rmdir|parse_ini_file|highlight_file|show_source)\s*\(/,
      ruby: /\bFile\.(read|open|write|readlines|foreach|binread|new|delete|unlink|rename)\s*\(|\bIO\.(read|readlines|write|binread)\s*\(|\bsend_file\b|\bFileUtils\.\w+\s*\(|\bPathname\.new\s*\(|\brender\s*\(?\s*file:/,
      rust: /\b(std::)?fs::(read|read_to_string|write|remove_file|remove_dir_all|create_dir_all|copy|rename|read_dir)\s*\(|\bFile::(open|create)\s*\(|\bNamedFile::open\s*\(/,
      swift: /\bFileManager\.default\.(contents|createFile|removeItem|copyItem|moveItem)\s*\(|\bString\s*\(\s*contentsOfFile:|\bURL\s*\(\s*fileURLWithPath:/,
      c_cpp: /\b(fopen|freopen|open|unlink|remove|rename|opendir|creat|rmdir|chmod|chown)\s*\(|\bstd::(ifstream|ofstream|fstream)\s+\w+\s*\(/,
      perl: /\b(open|unlink|sysopen|opendir)\s*\(?/,
      lua: /\bio\.(open|lines)\s*\(|\bos\.(remove|rename)\s*\(|\b(dofile|loadfile)\s*\(/,
      elixir: /\bFile\.(read!?|write!?|rm!?|rm_rf|open|stream!|cp|ls)\s*\(|\bsend_file\s*\(|\bsend_download\s*\(/,
      powershell: /\b(Get-Content|Set-Content|Add-Content|Remove-Item|Copy-Item|Move-Item|Out-File|Get-ChildItem)\b|\[System\.IO\.File\]::\w+\s*\(/i,
      dart: /\bFile\s*\(|\bDirectory\s*\(/
    },
    cases: {
      javascript: { bad: ['fs.readFile(tainted, "utf8", cb);', 'const file = path.join(__dirname, "uploads", tainted);\nres.sendFile(file);', 'fs.renameSync(TMP_FILE, path.join(UPLOADS, tainted));'], good: ['fs.readFile(path.join(DIR, path.basename(tainted)), cb);', 'fs.readFile("/etc/app.conf", cb);', 'fs.writeFileSync(NOTES_FILE, tainted);', 'res.sendFile(tainted, { root: PUBLIC_DIR });'] },
      typescript: { bad: ['const data = await fs.promises.readFile(tainted);'], good: ['const data = await fs.promises.readFile(path.basename(tainted));', 'await fs.promises.writeFile(LOG_FILE, tainted);'] },
      python: { bad: ['with open(tainted) as f:', 'full = os.path.join(BASE_DIR, tainted)\nreturn send_file(full)'], good: ['with open(os.path.join(BASE_DIR, secure_filename(tainted))) as f:', 'return send_from_directory(BASE_DIR, tainted)'] },
      java: { bad: ['File f = new File(tainted);', 'byte[] data = Files.readAllBytes(Paths.get("/data", tainted));'], good: ['File f = new File(DIR, FilenameUtils.getName(tainted));'] },
      kotlin: { bad: ['val text = File(tainted).readText()'], good: ['val text = File(DIR, FilenameUtils.getName(tainted)).readText()'] },
      scala: { bad: ['val lines = Source.fromFile(tainted).getLines()'], good: ['val lines = Source.fromFile("/etc/app.conf").getLines()'] },
      groovy: { bad: ['def text = new File(tainted).text'], good: ['def text = new File("config.txt").text'] },
      csharp: { bad: ['var text = File.ReadAllText(tainted);', 'return PhysicalFile(Path.Combine(root, tainted), "application/pdf");'], good: ['var text = File.ReadAllText(Path.Combine(root, Path.GetFileName(tainted)));'] },
      vbnet: { bad: ['Dim text = File.ReadAllText(tainted)'], good: ['Dim text = File.ReadAllText(Path.Combine(root, Path.GetFileName(tainted)))'] },
      go: { bad: ['data, err := os.ReadFile(tainted)', 'http.ServeFile(w, r, filepath.Join("static", tainted))'], good: ['data, err := os.ReadFile(filepath.Join("static", filepath.Base(tainted)))'] },
      php: { bad: ['include($tainted . ".php");', 'echo file_get_contents("/var/data/" . $tainted);'], good: ['echo file_get_contents("/var/data/" . basename($tainted));'] },
      ruby: { bad: ['data = File.read(tainted)', 'send_file Rails.root.join("files", tainted)'], good: ['data = File.read(File.join(DIR, File.basename(tainted)))'] },
      rust: { bad: ['    let data = std::fs::read_to_string(&tainted.path)?;'], good: ['    let data = std::fs::read_to_string("config.toml")?;'] },
      swift: { bad: ['let data = FileManager.default.contents(atPath: tainted)'], good: ['let data = FileManager.default.contents(atPath: "/tmp/app.log")'] },
      c_cpp: { bad: ['FILE *f = fopen(tainted, "r");'], good: ['FILE *f = fopen("/etc/app.conf", "r");'] },
      perl: { bad: ['open(my $fh, "<", $tainted) or die;'], good: ['open(my $fh, "<", "/etc/app.conf") or die;'] },
      lua: { bad: ['local f = io.open(tainted, "r")'], good: ['local f = io.open("/etc/app.conf", "r")'] },
      elixir: { bad: ['content = File.read!(tainted)'], good: ['content = File.read!("priv/data.json")'] },
      powershell: { bad: ['Get-Content -Path $tainted'], good: ['Get-Content -Path "C:\\app\\config.json"'] },
      dart: { bad: ['final text = await File(tainted).readAsString();'], good: ["final text = await File('config.json').readAsString();"] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'ssrf',
    category: 'Server-Side Request Forgery',
    owasp: SSRF,
    cwe: 'CWE-918',
    severity: 'high',
    title: 'Server fetches a URL taken from a request value',
    description: 'The server makes an outbound request to an address that comes from the HTTP request. An attacker can make it call internal services, cloud metadata endpoints (169.254.169.254) or other hosts the attacker cannot reach directly.',
    remediation: 'Allow only known hosts (allowlist), resolve the host and reject private, loopback and link-local addresses, and disable redirects or re-validate after each one.',
    directConfidence: 'medium',
    safeBuild: SAFE_URL_BUILD,
    // the address is the first arg (restTemplate.postForEntity(url, body,
    // ...)), or the second after an HTTP method (requests.request("GET", url),
    // new HttpRequestMessage(method, url))
    argIndex: {
      ...JVM(0),
      ...JS_BOTH(0),
      python: (sink) => (/\b(?:request|stream)\s*\($/.test(sink) ? 1 : 0),
      csharp: (sink) => (/HttpRequestMessage/.test(sink) ? 1 : 0),
      go: (sink) => (/NewRequest/.test(sink) ? 1 : 0),
      ruby: 0,
      dart: 0
    },
    // PHP file functions open URLs too (allow_url_fopen): SSRF when the value
    // is an address, path traversal either way
    fileSinks: {
      php: { directSinks: /(?<![\w>$:])(?:file_get_contents|fopen|readfile|file|getimagesize|simplexml_load_file|imagecreatefrom(?:jpeg|png|gif|webp))\s*\(/, context: /url|\buri\b|link|href|endpoint|webhook|callback|feed|remote|proxy|https?:\/\//i },
      // HTTP client sessions: aiohttp.ClientSession(), httpx.AsyncClient(), requests.Session()
      python: { file: /\b(?:aiohttp|httpx|requests)\b/, directSinks: /\b(?:session|sess|client|http|http_client|async_client|s)\.(?:get|post|put|patch|delete|head|options|request|stream|ws_connect)\s*\(/ }
    },
    directSinks: {
      ...JS_BOTH(/(?<![\w.$])(fetch|axios|got|needle|superagent)\s*\(|\b(?:axios|needle|superagent|undici|ky)\.(get|post|put|patch|delete|head|request)\s*\(|\bgot\.(get|post|stream)\s*\(|\bhttps?\.(get|request)\s*\(|\brequest\.(get|post)\s*\(/),
      python: /\brequests\.(get|post|put|patch|delete|head|options|request)\s*\(|\burllib\.request\.(urlopen|Request)\s*\(|(?<![\w.])urlopen\s*\(|\bhttpx\.(get|post|put|delete|request|stream)\s*\(|\burllib3\.PoolManager\(\)\.request\s*\(/,
      java: /\bnew\s+URL\s*\(|\bURI\.create\s*\(|\bHttpRequest\.newBuilder\s*\(|\.(?:url|uri|baseUrl)\s*\((?!\s*\))|\brestTemplate\.(getForObject|getForEntity|postForObject|postForEntity|exchange|execute)\s*\(|\bWebClient\.create\s*\(|\bnew\s+Http(Get|Post|Put|Delete)\s*\(|\bJsoup\.connect\s*\(/,
      kotlin: /\bURL\s*\(|\bHttpRequest\.newBuilder\s*\(|\brestTemplate\.\w+\s*\(|\bclient\.(get|post)\s*\(/,
      scala: /\bSource\.fromURL\s*\(|\bnew\s+URL\s*\(|\bws\.url\s*\(/,
      groovy: /\bnew\s+URL\s*\(|\.toURL\s*\(\s*\)/,
      csharp: /\.(GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|PutAsync|DeleteAsync)\s*\(|\b(Http)?WebRequest\.Create\s*\(|\.(DownloadString|DownloadData|DownloadFile|OpenRead|UploadString)\s*\(|\bnew\s+HttpRequestMessage\s*\(/,
      vbnet: /\bWebRequest\.Create\s*\(|\.(DownloadString|DownloadData|GetAsync|GetStringAsync)\s*\(/i,
      go: /\bhttp\.(Get|Head|Post|PostForm|NewRequest|NewRequestWithContext)\s*\(|\b\w*[cC]lient\.(Get|Post|Head)\s*\(/,
      php: /\bcurl_init\s*\(|\bCURLOPT_URL\b|\bfsockopen\s*\(|\bget_headers\s*\(|\bHttp::(get|post|put|delete)\s*\(|\$(client|http|guzzle)\w*->(get|post|request|send)\s*\(/,
      ruby: /\bNet::HTTP\.(get|get_response|post_form|start)\s*\(|\bURI\.open\s*\(|\bHTTParty\.(get|post|put|delete)\s*\(|\bFaraday\.(get|post|new)\s*\(|\bRestClient\.(get|post|put|delete)\s*\(|\bExcon\.(get|post)\s*\(/,
      rust: /\breqwest::(blocking::)?get\s*\(|\bClient::new\(\)\.(get|post)\s*\(|\bureq::(get|post)\s*\(|\bsurf::get\s*\(/,
      swift: /\bURLSession\.shared\.(dataTask|data|downloadTask)\s*\(|\bURL\s*\(\s*string:|\bData\s*\(\s*contentsOf:/,
      c_cpp: /\bcurl_easy_setopt\s*\([^,]+,\s*CURLOPT_URL\b/,
      perl: /\bLWP::Simple::get\s*\(|(?<![\w>$])get\s*\(\s*\$|\$ua->(get|post|request)\s*\(|\bHTTP::Request->new\s*\(/,
      lua: /:request_uri\s*\(|\bhttp\.request\s*\(/,
      elixir: /\bHTTPoison\.(get|post|request)!?\s*\(|\bReq\.(get|post)!?\s*\(|\bTesla\.(get|post)\s*\(|:httpc\.request\s*\(/,
      powershell: /\b(Invoke-WebRequest|Invoke-RestMethod|iwr|irm|Start-BitsTransfer)\b|\.Download(String|File)\s*\(/i,
      apex: /\.setEndpoint\s*\(/,
      dart: /\bhttp\.(get|post|put|delete|read)\s*\(|\bHttpClient\(\)\.(getUrl|postUrl|openUrl)\s*\(|\bdio\.(get|post)\s*\(/
    },
    cases: {
      javascript: { bad: ['const resp = await fetch(tainted);', 'axios.get(tainted).then(r => res.send(r.data));'], good: ['const resp = await fetch("https://api.example.com/v1/status");'] },
      typescript: { bad: ['const resp = await axios.get(tainted);'], good: ['const resp = await axios.get(`https://api.example.com/items/${encodeURIComponent(id)}`);'] },
      python: { bad: ['r = requests.get(tainted, timeout=5)', 'data = urllib.request.urlopen(tainted).read()', 'r = requests.get("https://" + tainted + "/status", timeout=5)', 'url = f"https://{tainted}/v1/items"\nr = requests.get(url, timeout=5)'], good: ['r = requests.get("https://api.example.com/status", timeout=5)', 'r = requests.get(f"https://api.example.com/users/{tainted}", timeout=5)'] },
      java: { bad: ['URLConnection c = new URL(tainted).openConnection();', 'String body = restTemplate.getForObject(tainted, String.class);'], good: ['URLConnection c = new URL("https://api.example.com/status").openConnection();'] },
      kotlin: { bad: ['val text = URL(tainted).readText()'], good: ['val text = URL("https://api.example.com/status").readText()'] },
      scala: { bad: ['val body = Source.fromURL(tainted).mkString'], good: ['val body = Source.fromURL("https://api.example.com/status").mkString'] },
      groovy: { bad: ['def body = new URL(tainted).text'], good: ['def body = new URL("https://api.example.com/status").text'] },
      csharp: { bad: ['var body = await client.GetStringAsync(tainted);'], good: ['var body = await client.GetStringAsync("https://api.example.com/status");'] },
      vbnet: { bad: ['Dim body = wc.DownloadString(tainted)'], good: ['Dim body = wc.DownloadString("https://api.example.com/status")'] },
      go: { bad: ['resp, err := http.Get(tainted)'], good: ['resp, err := http.Get("https://api.example.com/status")'] },
      php: { bad: ['$ch = curl_init($tainted);', 'curl_setopt($ch, CURLOPT_URL, $tainted);', '$url = $tainted;\n$body = file_get_contents($url);'], good: ['$ch = curl_init("https://api.example.com/status");', '$feed = file_get_contents("https://example.com/feed.xml");', '$body = file_get_contents("https://api.example.com/items/" . (int) $tainted);'] },
      ruby: { bad: ['body = Net::HTTP.get(URI(tainted))', 'resp = HTTParty.get(tainted)', 'resp = HTTParty.get("https://api.example.com#{tainted}")'], good: ['resp = HTTParty.get("https://api.example.com/status")', 'uri = URI("https://rates.example.com/v1/#{tainted}")\nresp = Net::HTTP.get_response(uri)'] },
      rust: { bad: ['    let body = reqwest::get(&tainted.url).await?.text().await?;'], good: ['    let body = reqwest::get("https://api.example.com/status").await?.text().await?;'] },
      swift: { bad: ['let data = try Data(contentsOf: URL(string: tainted)!)'], good: ['let data = try Data(contentsOf: URL(string: "https://api.example.com/status")!)'] },
      c_cpp: { bad: ['curl_easy_setopt(curl, CURLOPT_URL, tainted);'], good: ['curl_easy_setopt(curl, CURLOPT_URL, "https://api.example.com/status");'] },
      perl: { bad: ['my $resp = $ua->get($tainted);'], good: ['my $resp = $ua->get("https://api.example.com/status");'] },
      lua: { bad: ['local res, err = httpc:request_uri(tainted)'], good: ['local res, err = httpc:request_uri("https://api.example.com/status")'] },
      elixir: { bad: ['{:ok, resp} = HTTPoison.get(tainted)'], good: ['{:ok, resp} = HTTPoison.get("https://api.example.com/status")'] },
      powershell: { bad: ['Invoke-WebRequest -Uri $tainted'], good: ['Invoke-WebRequest -Uri "https://api.example.com/status"'] },
      apex: { bad: ['req.setEndpoint(tainted);'], good: ["req.setEndpoint('callout:Example_API/status');"] },
      dart: { bad: ['final resp = await http.get(Uri.parse(tainted));'], good: ["final resp = await http.get(Uri.parse('https://api.example.com/status'));"] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'open-redirect',
    category: 'Open Redirect',
    owasp: BAC,
    cwe: 'CWE-601',
    severity: 'medium',
    title: 'Redirect target taken from a request value',
    description: 'The response redirects the browser to an address that comes from the HTTP request. Attackers use such links for convincing phishing ("login.example.com/?next=evil.site") and to steal OAuth tokens.',
    remediation: 'Redirect only to relative paths or to an allowlist of hosts (e.g. Django url_has_allowed_host_and_scheme, ASP.NET Url.IsLocalUrl / LocalRedirect, Rails redirect_to with allow_other_host: false).',
    sanitizers: /\b(url_has_allowed_host_and_scheme|is_safe_url|IsLocalUrl|isLocalUrl|url_for|isSafeRedirect|safe_redirect|allow_other_host:\s*false|only_path:\s*true|wp_validate_redirect|getSESBaseURL|getHTMLBaseURL|buildLink)\b/,
    safeBuild: SAFE_REDIRECT_BUILD,
    // A Location header set by hand: res.writeHead(302, { Location: url }).
    fileSinks: {
      ...JS_BOTH({ directSinks: /\.writeHead\s*\(|\.(?:setHeader|set|header|append)\s*\(\s*["']Location["']/, context: /\bLocation\b/ })
    },
    directSinks: {
      ...JS_BOTH(/\bres\.redirect\s*\(|\bres\.location\s*\(|\bctx\.redirect\s*\(|\b(?:NextResponse|Response)\.redirect\s*\(|\b(?:reply|h)\.redirect\s*\(/),
      python: /\bredirect\s*\(|\bHttpResponse(Permanent)?Redirect\s*\(|\bRedirectResponse\s*\(|\bweb\.HTTPFound\s*\(/,
      java: /\.sendRedirect\s*\(|"redirect:"\s*\+|\bnew\s+RedirectView\s*\(|\.(?:location|setLocation)\s*\(/,
      kotlin: /\.sendRedirect\s*\(|"redirect:\$|\bRedirectView\s*\(|\bcall\.respondRedirect\s*\(/,
      scala: /\bRedirect\s*\(/,
      groovy: /\bredirect\s*\(?\s*(url|uri)\s*:/,
      csharp: /(?<!Local)\bRedirect(Permanent)?\s*\(|\bResponse\.Redirect\s*\(|\bnew\s+RedirectResult\s*\(/,
      vbnet: /\bResponse\.Redirect\s*\(|(?<!Local)\bRedirect\s*\(/i,
      go: /\bhttp\.Redirect\s*\(|\bc\.Redirect\s*\(/,
      php: /\bheader\s*\(\s*["']Location\s*:|->redirect(To)?\s*\(|\bredirect\s*\(\s*\)\s*->\s*(?:to|away|intended|guest)\s*\(|\bRedirect::(?:to|away)\s*\(|\bredirect\s*\(|\bwp_redirect\s*\(/,
      ruby: /\bredirect_to\b|\bredirect\s*\(|(?<![\w.])redirect\s+(?=[\w@$"'(])/,
      rust: /\bRedirect::(to|temporary|permanent|see_other)\s*\(/,
      swift: /\.redirect\s*\(\s*to:/,
      perl: /->redirect\s*\(|\bredirect\s*\(/,
      lua: /\bngx\.redirect\s*\(/,
      elixir: /\bredirect\s*\([^)]*external\s*:/,
      apex: /\bnew\s+PageReference\s*\(/
    },
    cases: {
      javascript: { bad: ['res.redirect(tainted);', 'res.redirect("/" + tainted);', 'res.redirect(tainted + "/welcome");'], good: ['res.redirect("/dashboard");', 'res.redirect("/users/" + tainted);'] },
      typescript: { bad: ['ctx.redirect(tainted);'], good: ['ctx.redirect("/home");'] },
      python: { bad: ['return redirect(tainted)'], good: ['return redirect(url_for("index"))', 'if url_has_allowed_host_and_scheme(tainted, allowed_hosts=None): return redirect(tainted)'] },
      java: { bad: ['response.sendRedirect(tainted);'], good: ['response.sendRedirect("/home");'] },
      kotlin: { bad: ['response.sendRedirect(tainted)'], good: ['response.sendRedirect("/home")'] },
      scala: { bad: ['Redirect(tainted)'], good: ['Redirect(routes.Application.index())'] },
      groovy: { bad: ['redirect(url: tainted)'], good: ['redirect(action: "index")'] },
      csharp: { bad: ['return Redirect(tainted);'], good: ['return LocalRedirect(tainted);', 'if (Url.IsLocalUrl(tainted)) return Redirect(tainted);'] },
      vbnet: { bad: ['Response.Redirect(tainted)'], good: ['Response.Redirect("~/Default.aspx")'] },
      go: { bad: ['http.Redirect(w, r, tainted, http.StatusFound)'], good: ['http.Redirect(w, r, "/home", http.StatusFound)'] },
      php: { bad: ['header("Location: " . $tainted);'], good: ['header("Location: /home");'] },
      ruby: { bad: ['redirect_to tainted'], good: ['redirect_to root_path', 'redirect_to tainted, allow_other_host: false'] },
      rust: { bad: ['    Redirect::to(&tainted.next)'], good: ['    Redirect::to("/home")'] },
      swift: { bad: ['return req.redirect(to: tainted)'], good: ['return req.redirect(to: "/home")'] },
      perl: { bad: ['print $cgi->redirect($tainted);'], good: ['print $cgi->redirect("/home");'] },
      lua: { bad: ['return ngx.redirect(tainted)'], good: ['return ngx.redirect("/home")'] },
      elixir: { bad: ['redirect(conn, external: tainted)'], good: ['redirect(conn, to: "/home")'] },
      apex: { bad: ['return new PageReference(tainted);'], good: ["return new PageReference('/apex/Home');"] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'code-injection',
    category: 'Code Injection',
    owasp: INJ,
    cwe: 'CWE-95',
    severity: 'critical',
    title: 'Request value evaluated as code',
    description: 'A value that comes from the HTTP request is evaluated as program code (eval, script engines, expression languages). An attacker can run arbitrary code with the application\'s privileges.',
    remediation: 'Never evaluate request data. Parse the expected format (JSON, numbers) or map the input to a fixed set of allowed operations.',
    // setTimeout("doIt(" + x + ")", 100): a string is evaluated as code.
    sinks: {
      ...JS_BOTH(/\bset(?:Timeout|Interval)\s*\(\s*(?=["'`])/)
    },
    directSinks: {
      ...JS_BOTH(/(?<![\w.$])eval\s*\(|\bnew\s+Function\s*\(|\bvm\.(runInNewContext|runInThisContext|runInContext|compileFunction)\s*\(|\bnew\s+vm\.Script\s*\(|\bset(Timeout|Interval)\s*\(\s*(?!function\b|async\b|\()[\w$.]+\s*[,)]/),
      python: /(?<![\w.])(eval|exec|compile)\s*\(/,
      // preg_replace with /e evaluates the replacement (PHP < 7)
      php: /(?<![\w>$])(eval|assert)\s*\(|\bcreate_function\s*\(|\bpreg_replace\s*\(\s*["']([^\w\s\\])[^"']*\2[a-zA-Z]*e[a-zA-Z]*["']/,
      ruby: /(?<![\w.])eval\s*\(?|\.(instance_eval|class_eval|module_eval|instance_exec)\s*\(?|\bbinding\.eval\s*\(/,
      java: /\b\w*[eE]ngine\.eval\s*\(|\.getEngineBy(?:Name|Extension|MimeType)\s*\([^)]*\)\s*\.eval\s*\(|\.parseExpression\s*\(|\bnew\s+GroovyShell\s*\([^)]*\)\.evaluate\s*\(|\bOgnl\.(getValue|setValue|parseExpression)\s*\(|\bMVEL\.eval\s*\(|\.createExpression\s*\(|\.createValueExpression\s*\(/,
      kotlin: /\b\w*[eE]ngine\.eval\s*\(|\.parseExpression\s*\(/,
      scala: /\btoolbox\.eval\s*\(|\b\w*[eE]ngine\.eval\s*\(/,
      groovy: /\bEval\.(me|x|xy|xyz)\s*\(|\bnew\s+GroovyShell\s*\([^)]*\)\.evaluate\s*\(|(?<![\w.])evaluate\s*\(/,
      csharp: /\bCSharpScript\.(EvaluateAsync|RunAsync|Create)\s*\(|\bCompileAssemblyFromSource\s*\(|\bDynamicExpressionParser\.Parse\w*\s*\(|\.Compute\s*\(/,
      lua: /(?<![\w.])(load|loadstring|dostring)\s*\(/,
      perl: /(?<![\w>])eval\s*(?!\{)[\s("$]/,
      elixir: /\bCode\.(eval_string|eval_quoted|compile_string)\s*\(|\bEEx\.eval_string\s*\(/,
      powershell: /\b(Invoke-Expression|iex)\b|\[ScriptBlock\]::Create\s*\(|\.InvokeScript\s*\(|\bAdd-Type\b/i,
      swift: /\.evaluateScript\s*\(/
    },
    cases: {
      javascript: { bad: ['const result = eval(tainted);', 'const fn = new Function("a", tainted);'], good: ['const result = JSON.parse(tainted);', 'const m = pattern.exec(tainted);'] },
      typescript: { bad: ['vm.runInNewContext(tainted, sandbox);'], good: ['const n: number = Number(tainted);'] },
      python: { bad: ['result = eval(tainted)', 'exec(tainted)'], good: ['result = ast.literal_eval(tainted)', 'm = re.compile(r"^[a-z]+$").match(tainted)'] },
      php: { bad: ['eval("return " . $tainted . ";");'], good: ['$n = intval($tainted);'] },
      ruby: { bad: ['result = eval(tainted)', 'obj.instance_eval(tainted)'], good: ['result = Integer(tainted)'] },
      java: { bad: ['Object r = engine.eval(tainted);', 'Expression e = parser.parseExpression(tainted);'], good: ['Object r = engine.eval("1 + 1");'] },
      kotlin: { bad: ['val r = engine.eval(tainted)'], good: ['val r = engine.eval("1 + 1")'] },
      scala: { bad: ['val r = toolbox.eval(toolbox.parse(tainted))'], good: ['val r = toolbox.eval(toolbox.parse("1 + 1"))'] },
      groovy: { bad: ['def r = Eval.me(tainted)', 'def r = evaluate(tainted)'], good: ['def r = Eval.me("1 + 1")'] },
      csharp: { bad: ['var r = await CSharpScript.EvaluateAsync(tainted);', 'var v = new DataTable().Compute(tainted, "");'], good: ['var r = int.Parse(tainted);'] },
      lua: { bad: ['local f = loadstring(tainted)'], good: ['local n = tonumber(tainted)'] },
      perl: { bad: ['my $r = eval $tainted;'], good: ['my $r = eval { risky_call() };'] },
      elixir: { bad: ['{result, _} = Code.eval_string(tainted)'], good: ['{n, _} = Integer.parse(tainted)'] },
      powershell: { bad: ['Invoke-Expression $tainted', 'iex "Get-Item $tainted"'], good: ['Get-Item -LiteralPath "C:\\app"'] },
      swift: { bad: ['let r = context.evaluateScript(tainted)'], good: ['let r = context.evaluateScript("1 + 1")'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'deserialization',
    category: 'Insecure Deserialization',
    owasp: INTEG,
    cwe: 'CWE-502',
    severity: 'critical',
    title: 'Request value deserialized with an unsafe deserializer',
    description: 'Data that comes from the HTTP request is deserialized with a format that can instantiate arbitrary types (pickle, Java serialization, BinaryFormatter, PHP unserialize, Marshal, unsafe YAML). Crafted input can run code on the server.',
    remediation: 'Accept a data-only format (JSON with a fixed schema), or use the safe loader (yaml.safe_load, YAML.safe_load, unserialize with allowed_classes => false), and sign data that must round-trip.',
    sanitizers: /\ballowed_classes["']?\s*=>\s*false|\bSafeLoader\b|\bsafe_load\s*\(|\bpermitted_classes\s*:|\[\s*:?safe\s*\]/,
    directSinks: {
      python: /\b(c|_)?[pP]ickle\.loads?\s*\(|\bdill\.loads?\s*\(|\bshelve\.open\s*\(|\bmarshal\.loads?\s*\(|\bjsonpickle\.decode\s*\(|\byaml\.(load|load_all|unsafe_load|full_load)\s*\(|\bjoblib\.load\s*\(|\b(pd|pandas)\.read_pickle\s*\(|\btorch\.load\s*\(/,
      php: /\b(maybe_)?unserialize\s*\(/,
      ...JVM(/\bnew\s+ObjectInputStream\s*\(|\bnew\s+XMLDecoder\s*\(|\.fromXML\s*\(|\bnew\s+Yaml\s*\([^)]*\)\.load\w*\s*\(|\bSerializationUtils\.deserialize\s*\(|\bJSON\.parseObject\s*\(|\bJsonReader\.jsonToJava\s*\(|\bnew\s+HessianInput\s*\(/),
      csharp: /\b(BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\s*\(\s*\)\s*\.Deserialize\s*\(|\b\w*[fF]ormatter\.Deserialize\s*\(|\bJsonConvert\.DeserializeObject\s*\([^)]*TypeNameHandling/,
      vbnet: /\b\w*[fF]ormatter\.Deserialize\s*\(/,
      ruby: /\bMarshal\.(load|restore)\s*\(|\bYAML\.(load|unsafe_load|load_documents)\s*\(|\bPsych\.(load|unsafe_load)\s*\(|\bOj\.(load|object_load)\s*\(/,
      ...JS_BOTH(/\b(serialize|nodeSerialize|serializeJs)\.unserialize\s*\(|(?<![\w.])unserialize\s*\(|\b(yaml|jsyaml|YAML)\.load\s*\(|\bfuncster\.\w+\s*\(|\bcryo\.parse\s*\(/),
      elixir: /:erlang\.binary_to_term\s*\(/,
      perl: /\b(Storable::)?(thaw|retrieve|fd_retrieve)\s*\(|\bYAML::(Load|LoadFile)\s*\(/,
      swift: /\bNSKeyedUnarchiver\.unarchiveObject\s*\(|\bunarchiveTopLevelObjectWithData\s*\(/,
      powershell: /\[System\.Management\.Automation\.PSSerializer\]::Deserialize|\bImport-Clixml\b/i
    },
    cases: {
      python: { bad: ['obj = jsonpickle.decode(tainted)', 'data = marshal.loads(tainted)'], good: ['cfg = yaml.safe_load(tainted)', 'obj = json.loads(tainted)'] },
      php: { bad: ['$obj = unserialize($tainted);'], good: ['$obj = unserialize($tainted, ["allowed_classes" => false]);', '$obj = json_decode($tainted, true);'] },
      java: { bad: ['XMLDecoder d = new XMLDecoder(new ByteArrayInputStream(tainted.getBytes()));', 'Object o = xstream.fromXML(tainted);'], good: ['User u = mapper.readValue(tainted, User.class);'] },
      kotlin: { bad: ['val o = xstream.fromXML(tainted)'], good: ['val u = mapper.readValue(tainted, User::class.java)'] },
      scala: { bad: ['val o = xstream.fromXML(tainted)'], good: ['val u = Json.parse(tainted).as[User]'] },
      groovy: { bad: ['def cfg = new Yaml().load(tainted)'], good: ['def cfg = new JsonSlurper().parseText(tainted)'] },
      csharp: { bad: ['var obj = new BinaryFormatter().Deserialize(new MemoryStream(Convert.FromBase64String(tainted)));', 'var o = JsonConvert.DeserializeObject(tainted, new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All });'], good: ['var o = JsonSerializer.Deserialize<Order>(tainted);'] },
      vbnet: { bad: ['Dim obj = formatter.Deserialize(New MemoryStream(Convert.FromBase64String(tainted)))'], good: ['Dim o = JsonSerializer.Deserialize(Of Order)(tainted)'] },
      ruby: { bad: ['obj = Marshal.load(Base64.decode64(tainted))', 'obj = Oj.load(tainted)'], good: ['cfg = YAML.safe_load(tainted)', 'obj = JSON.parse(tainted)'] },
      javascript: { bad: ['const obj = serialize.unserialize(tainted);'], good: ['const obj = JSON.parse(tainted);'] },
      typescript: { bad: ['const cfg = yaml.load(tainted);'], good: ['const cfg = JSON.parse(tainted);'] },
      elixir: { bad: ['term = :erlang.binary_to_term(Base.decode64!(tainted))'], good: ['term = Jason.decode!(tainted)'] },
      perl: { bad: ['my $obj = thaw(decode_base64($tainted));'], good: ['my $obj = decode_json($tainted);'] },
      swift: { bad: ['let obj = NSKeyedUnarchiver.unarchiveObject(with: Data(tainted.utf8))'], good: ['let obj = try JSONDecoder().decode(User.self, from: Data(tainted.utf8))'] },
      powershell: { bad: ['$obj = [System.Management.Automation.PSSerializer]::Deserialize($tainted)'], good: ['$obj = $tainted | ConvertFrom-Json'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'ssti',
    category: 'Server-Side Template Injection',
    owasp: INJ,
    cwe: 'CWE-1336',
    severity: 'critical',
    title: 'Template compiled from a request value',
    description: 'A value that comes from the HTTP request is compiled as a template (not merely passed as data to a fixed template). Template languages can reach objects and methods, so this usually leads to remote code execution.',
    remediation: 'Load templates only from files you control and pass user input as template variables (render_template("page.html", name=value)), never as template source.',
    argIndex: {
      python: 0, javascript: 0, typescript: 0, lua: 0, ruby: 0, php: 0, go: 0, csharp: 0, elixir: 0, rust: 0, groovy: 0,
      java: (sink) => (/evaluate/.test(sink) ? 3 : /putTemplate/.test(sink) ? 1 : 0),
      kotlin: (sink) => (/evaluate/.test(sink) ? 3 : 0)
    },
    // from django.template import Template; Template(text): a template made from the value
    fileSinks: {
      python: { file: /^\s*from\s+(?:django\.template|jinja2|mako\.template)\s+import\s+[^\n]*\bTemplate\b/m, directSinks: /(?<![\w.])Template\s*\(/ }
    },
    directSinks: {
      python: /\brender_template_string\s*\(|\bjinja2\.Template\s*\(|\bEnvironment\s*\([^)]*\)\.from_string\s*\(|\.from_string\s*\(|\bmako\.template\.Template\s*\(|\bdjango\.template\.Template\s*\(/,
      ...JS_BOTH(/\bejs\.(render|compile)\s*\(|\b(pug|jade)\.(render|compile)\s*\(|\b[hH]andlebars\.compile\s*\(|\bnunjucks\.renderString\s*\(|\b(_|lodash)\.template\s*\(|\bdot\.template\s*\(|\b[mM]ustache\.render\s*\(|\beta\.renderString\s*\(|\bliquid\.parseAndRender\s*\(/),
      java: /\bVelocity\.evaluate\s*\(|\bvelocityEngine\.evaluate\s*\(|\bnew\s+Template\s*\([^,]*,\s*new\s+StringReader\s*\(|\.putTemplate\s*\(|\.getLiteralTemplate\s*\(|\bjinjava\.render\s*\(/,
      kotlin: /\bVelocity\.evaluate\s*\(|\.getLiteralTemplate\s*\(/,
      groovy: /\bSimpleTemplateEngine\s*\(\s*\)\.createTemplate\s*\(|\.createTemplate\s*\(/,
      ruby: /\bERB\.new\s*\(|\bLiquid::Template\.parse\s*\(|\bHaml::(Engine|Template)\.new\s*\(|\bSlim::Template\.new\s*\(|\brender\s*\(?\s*inline:/,
      php: /->createTemplate\s*\(|->fetch\s*\(\s*["'](string|eval):|->renderString\s*\(|\bBlade::render\s*\(/,
      go: /\btemplate\.New\s*\([^)]*\)\.Parse\s*\(/,
      csharp: /\bRazor\.Parse\s*\(|\.RunCompile\s*\(|\b(Scriban\.)?Template\.Parse\s*\(|\b(DotLiquid\.)?Template\.Parse\s*\(|\bHandlebars\.Compile\s*\(/,
      elixir: /\bEEx\.(eval_string|compile_string)\s*\(/,
      lua: /\btemplate\.(render|compile)\s*\(/,
      rust: /\bTera::one_off\s*\(|\.add_raw_template\s*\(|\.render_template\s*\(/
    },
    cases: {
      python: { bad: ['return render_template_string(tainted)', 'tpl = jinja2.Template(tainted)'], good: ['return render_template("page.html", q=tainted)'] },
      javascript: { bad: ['const html = ejs.render(tainted, data);', 'const tpl = Handlebars.compile(tainted);'], good: ['res.render("page", { q: tainted });'] },
      typescript: { bad: ['const out = nunjucks.renderString(tainted, ctx);'], good: ['const out = nunjucks.render("page.njk", { q: tainted });'] },
      java: { bad: ['Velocity.evaluate(context, writer, "tpl", tainted);'], good: ['Template t = velocityEngine.getTemplate("page.vm");'] },
      kotlin: { bad: ['Velocity.evaluate(context, writer, "tpl", tainted)'], good: ['val t = velocityEngine.getTemplate("page.vm")'] },
      groovy: { bad: ['def tpl = new SimpleTemplateEngine().createTemplate(tainted)'], good: ['def tpl = engine.createTemplate(new File("page.tpl"))'] },
      ruby: { bad: ['html = ERB.new(tainted).result(binding)', 'render inline: tainted'], good: ['render template: "pages/show", locals: { q: tainted }'] },
      php: { bad: ['$tpl = $twig->createTemplate($tainted);'], good: ['echo $twig->render("page.html.twig", ["q" => $tainted]);'] },
      go: { bad: ['t, err := template.New("page").Parse(tainted)'], good: ['t, err := template.New("page").Parse(pageTemplate)'] },
      csharp: { bad: ['var template = Template.Parse(tainted);'], good: ['var template = Template.Parse(File.ReadAllText("page.liquid"));'] },
      elixir: { bad: ['html = EEx.eval_string(tainted, assigns: [])'], good: ['html = EEx.eval_file("page.eex", assigns: [])'] },
      lua: { bad: ['template.render(tainted, { name = "x" })'], good: ['template.render("page.html", { name = tainted })'] },
      rust: { bad: ['    let html = Tera::one_off(&tainted.tpl, &ctx, true)?;'], good: ['    let html = tera.render("page.html", &ctx)?;'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'ldap-injection',
    category: 'LDAP Injection',
    owasp: INJ,
    cwe: 'CWE-90',
    severity: 'high',
    title: 'LDAP filter built from a request value',
    description: 'A value that comes from the HTTP request is concatenated into an LDAP search filter. Characters like * ( ) | & let an attacker change the filter, list the directory or bypass an authentication check.',
    remediation: 'Escape the value for LDAP filters (e.g. ldap3.utils.conv.escape_filter_chars, Spring LdapEncoder.filterEncode, ldap_escape with LDAP_ESCAPE_FILTER) or use a filter builder that encodes values.',
    sanitizers: /\b(escape_filter_chars|filterEncode|ldap_escape|escapeLDAPSearchFilter|LdapEncoder|Rfc2254Encoder|escapeFilter|encodeForLDAP)\s*\(/,
    context: /\(\s*[&|!]?\s*\(?\s*[\w-]+\s*=/,
    sinks: {
      ...JVM(/\.search\s*\(|\bnew\s+SearchRequest\s*\(/),
      ...JS_BOTH(/\.search\s*\(|\bfilter\s*:/),
      python: /\.search(_s|_st|_ext|_ext_s)?\s*\(|\bsearch_filter\s*=/,
      csharp: /\bnew\s+DirectorySearcher\s*\(|\.Filter\s*=|\bnew\s+SearchRequest\s*\(/,
      vbnet: /\bNew\s+DirectorySearcher\s*\(|\.Filter\s*=/i,
      php: /\bldap_(search|list|read)\s*\(/,
      go: /\bldap\.NewSearchRequest\s*\(|\bfilter\s*:=/,
      ruby: /\.search\s*\(|\bNet::LDAP::Filter\.construct\s*\(/,
      perl: /->search\s*\(/
    },
    cases: {
      java: { bad: ['String filter = "(&(uid=" + tainted + ")(objectClass=person))";\nNamingEnumeration<SearchResult> r = ctx.search("ou=people", filter, controls);'], good: ['NamingEnumeration<SearchResult> r = ctx.search("ou=people", "(uid={0})", new Object[]{tainted}, controls);'] },
      kotlin: { bad: ['val filter = "(uid=$tainted)"\nval r = ctx.search("ou=people", filter, controls)'], good: ['val r = ctx.search("ou=people", "(uid={0})", arrayOf(tainted), controls)'] },
      scala: { bad: ['val filter = "(uid=" + tainted + ")"\nval r = ctx.search("ou=people", filter, controls)'], good: ['val r = ctx.search("ou=people", "(uid={0})", Array[AnyRef](tainted), controls)'] },
      groovy: { bad: ['def r = ctx.search("ou=people", "(uid=" + tainted + ")", controls)'], good: ['def r = ctx.search("ou=people", "(uid={0})", [tainted] as Object[], controls)'] },
      javascript: { bad: ['client.search("ou=people", { filter: "(uid=" + tainted + ")" }, cb);'], good: ['client.search("ou=people", { filter: new EqualityFilter({ attribute: "uid", value: tainted }) }, cb);'] },
      typescript: { bad: ['client.search("ou=people", { filter: `(uid=${tainted})` }, cb);'], good: ['client.search("ou=people", { filter: new EqualityFilter({ attribute: "uid", value: tainted }) }, cb);'] },
      python: { bad: ['conn.search("ou=people,dc=example,dc=com", "(uid=" + tainted + ")")'], good: ['conn.search("ou=people,dc=example,dc=com", "(uid=" + escape_filter_chars(tainted) + ")")'] },
      csharp: { bad: ['var filter = "(sAMAccountName=" + tainted + ")";\nsearcher.Filter = filter;'], good: ['searcher.Filter = "(sAMAccountName=" + LdapEncoder.FilterEncode(tainted) + ")";'] },
      vbnet: { bad: ['searcher.Filter = "(sAMAccountName=" & tainted & ")"'], good: ['searcher.Filter = "(objectClass=user)"'] },
      php: { bad: ['$sr = ldap_search($ds, "ou=people", "(uid=" . $tainted . ")");'], good: ['$sr = ldap_search($ds, "ou=people", "(uid=" . ldap_escape($tainted, "", LDAP_ESCAPE_FILTER) . ")");'] },
      go: { bad: ['req := ldap.NewSearchRequest("ou=people", ldap.ScopeWholeSubtree, 0, 0, 0, false, "(uid="+tainted+")", nil, nil)'], good: ['req := ldap.NewSearchRequest("ou=people", ldap.ScopeWholeSubtree, 0, 0, 0, false, "(uid="+ldap.EscapeFilter(tainted)+")", nil, nil)'] },
      ruby: { bad: ['ldap.search(base: "ou=people", filter: Net::LDAP::Filter.construct("(uid=#{tainted})"))'], good: ['ldap.search(base: "ou=people", filter: Net::LDAP::Filter.eq("uid", tainted))'] },
      perl: { bad: ['my $mesg = $ldap->search(base => "ou=people", filter => "(uid=$tainted)");'], good: ['my $mesg = $ldap->search(base => "ou=people", filter => "(objectClass=person)");'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'xpath-injection',
    category: 'XPath Injection',
    owasp: INJ,
    cwe: 'CWE-643',
    severity: 'high',
    title: 'XPath expression built from a request value',
    description: 'A value that comes from the HTTP request is concatenated into an XPath expression. A quote character lets an attacker rewrite the expression (e.g. \' or \'1\'=\'1) and read nodes they should not see.',
    remediation: 'Use parameterized XPath (XPathVariableResolver in Java, XsltArgumentList / custom context in .NET, lxml variables $name) or strictly validate the value.',
    context: /["'`][^"'`]*(\/\/|\/\w|\[@|\[\w+\s*=)/,
    // XPath xp = XPathFactory.newInstance().newXPath(); xp.compile(expr)
    receivers: {
      java: [{ type: /^(?:javax\.xml\.xpath\.)?XPath$/, init: /\.newXPath\s*\(\s*\)/, methods: 'compile|evaluate' }]
    },
    sinks: {
      ...JVM(/\bxpath\.(compile|evaluate)\s*\(|\bXPath\w*\.(compile|evaluate)\s*\(|\.selectNodes\s*\(|\.selectSingleNode\s*\(/),
      python: /\.xpath\s*\(|\.find(all)?\s*\(|\.iterfind\s*\(|\bXPath\s*\(/,
      csharp: /\.(SelectNodes|SelectSingleNode|Evaluate|Compile)\s*\(|\bXPathExpression\.Compile\s*\(/,
      vbnet: /\.(SelectNodes|SelectSingleNode|Evaluate)\s*\(/i,
      php: /->(query|evaluate|xpath)\s*\(/,
      ...JS_BOTH(/\bxpath\.(select|select1|evaluate|parse)\s*\(|\bdocument\.evaluate\s*\(/),
      go: /\b(xmlquery|htmlquery)\.(Find|FindOne|Query|QueryAll)\s*\(|\bxpath\.(Compile|MustCompile)\s*\(/,
      ruby: /\.(at_)?xpath\s*\(|\bREXML::XPath\.(first|match|each)\s*\(/,
      perl: /->(findnodes|findvalue|find)\s*\(/
    },
    cases: {
      java: { bad: ['String expr = "//user[@name=\'" + tainted + "\']";\nNodeList n = (NodeList) xpath.evaluate(expr, doc, XPathConstants.NODESET);'], good: ['xpath.setXPathVariableResolver(resolver);\nNodeList n = (NodeList) xpath.evaluate("//user[@name=$name]", doc, XPathConstants.NODESET);'] },
      kotlin: { bad: ['val n = xpath.evaluate("//user[@name=\'$tainted\']", doc, XPathConstants.NODESET)'], good: ['val n = xpath.evaluate("//user[@name=\\$name]", doc, XPathConstants.NODESET)'] },
      scala: { bad: ['val n = xpath.evaluate("//user[@name=\'" + tainted + "\']", doc, XPathConstants.NODESET)'], good: ['val n = xpath.evaluate("//user[@name=$name]", doc, XPathConstants.NODESET)'] },
      groovy: { bad: ['def n = xpath.evaluate("//user[@name=\'" + tainted + "\']", doc, XPathConstants.NODESET)'], good: ['def n = xpath.evaluate("//user", doc, XPathConstants.NODESET)'] },
      python: { bad: ['nodes = root.xpath("//user[@name=\'" + tainted + "\']")'], good: ['nodes = root.xpath("//user[@name=$name]", name=tainted)'] },
      csharp: { bad: ['var expr = "//user[@name=\'" + tainted + "\']";\nvar nodes = doc.SelectNodes(expr);'], good: ['var nodes = doc.SelectNodes("//user");'] },
      vbnet: { bad: ['Dim nodes = doc.SelectNodes("//user[@name=\'" & tainted & "\']")'], good: ['Dim nodes = doc.SelectNodes("//user")'] },
      php: { bad: ['$nodes = $xp->query("//user[@name=\'" . $tainted . "\']");'], good: ['$nodes = $xp->query("//user");'] },
      javascript: { bad: ['const nodes = xpath.select("//user[@name=\'" + tainted + "\']", doc);'], good: ['const nodes = xpath.select("//user", doc);'] },
      typescript: { bad: ['const nodes = xpath.select(`//user[@name=\'${tainted}\']`, doc);'], good: ['const nodes = xpath.select("//user", doc);'] },
      go: { bad: ['nodes := xmlquery.Find(doc, "//user[@name=\'"+tainted+"\']")'], good: ['nodes := xmlquery.Find(doc, "//user")'] },
      ruby: { bad: ['nodes = doc.xpath("//user[@name=\'#{tainted}\']")'], good: ['nodes = doc.xpath("//user[@name=$name]", nil, name: tainted)'] },
      perl: { bad: ['my @nodes = $doc->findnodes("//user[\\@name=\'$tainted\']");'], good: ['my @nodes = $doc->findnodes("//user");'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'nosql-injection',
    category: 'NoSQL Injection',
    owasp: INJ,
    cwe: 'CWE-943',
    severity: 'high',
    title: 'NoSQL query built from a request value',
    description: 'A value that comes from the HTTP request is placed in a MongoDB-style query. If the value can be an object (JSON body, parsed query string like ?user[$ne]=x) an attacker can inject operators ($ne, $gt, $regex) and bypass checks; inside $where it is JavaScript injection.',
    remediation: 'Cast the value to the expected primitive type (String(value)), reject objects, enable query sanitization (mongo-sanitize, Mongoose sanitizeFilter) and never build $where from input.',
    directConfidence: 'medium',
    sanitizers: /\b(String|sanitize|mongoSanitize|escape|str|int|parseInt|Number)\s*\(|\(\s*(string|int)\s*\)/,
    sinks: {
      ...JS_BOTH(/\$where\b/),
      python: /\$where\b/,
      java: /\$where\b|\bBasicQuery\s*\(/,
      csharp: /\$where\b|\bBsonDocument\.Parse\s*\(/,
      php: /\$where\b/,
      ruby: /\$where\b/,
      go: /\$where\b/
    },
    directSinks: {
      // a query object, or one parsed from request text: find(JSON.parse(q))
      ...JS_BOTH(/\.(find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments)\s*\(\s*(?:\{|(?:JSON|EJSON)\.parse\s*\()|\.aggregate\s*\(/),
      python: /\.(find|find_one|find_one_and_update|update_one|update_many|delete_one|delete_many|count_documents)\s*\(\s*(?:\{|(?:json\.|json_util\.)?loads\s*\()|\.aggregate\s*\(/,
      java: /\b(?:Document|BasicDBObject|BsonDocument)\.parse\s*\(/,
      php: /->(find|findOne|updateOne|deleteOne|count|aggregate)\s*\(\s*(\[|array\s*\(|json_decode\s*\()/
    },
    cases: {
      javascript: { bad: ['const user = await User.findOne({ name: tainted, active: true });', 'db.users.find({ $where: "this.name == \'" + tainted + "\'" });'], good: ['const user = await User.findOne({ name: String(tainted) });'] },
      typescript: { bad: ['await col.deleteOne({ owner: tainted });'], good: ['await col.deleteOne({ owner: String(tainted) });'] },
      python: { bad: ['user = db.users.find_one({"name": tainted})'], good: ['user = db.users.find_one({"name": str(tainted)})'] },
      java: { bad: ['Query q = new BasicQuery("{ $where: \'this.name == \\"" + tainted + "\\"\' }");'], good: ['Query q = new Query(Criteria.where("name").is(tainted));'] },
      csharp: { bad: ['var filter = BsonDocument.Parse("{ name: \'" + tainted + "\' }");'], good: ['var filter = Builders<User>.Filter.Eq(u => u.Name, tainted);'] },
      php: { bad: ['$user = $collection->findOne(["name" => $tainted]);'], good: ['$user = $collection->findOne(["name" => (string) $tainted]);'] },
      ruby: { bad: ['User.where("$where" => "this.name == \'#{tainted}\'")'], good: ['User.where(name: tainted.to_s)'] },
      go: { bad: ['err := coll.FindOne(ctx, bson.M{"$where": "this.name == \'" + tainted + "\'"}).Decode(&u)'], good: ['err := coll.FindOne(ctx, bson.M{"name": tainted}).Decode(&u)'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'log-injection',
    category: 'Log Injection',
    owasp: LOG,
    cwe: 'CWE-117',
    severity: 'low',
    confidence: 'medium',
    title: 'Request value written to a log without neutralizing line breaks',
    description: 'A value that comes from the HTTP request is written to a log as is. With CR/LF characters an attacker can forge extra log entries, hide their activity, or attack log viewers.',
    remediation: 'Strip or encode CR and LF (and other control characters) before logging request data, or use structured logging that escapes values (JSON logs).',
    // %r and .inspect print the value with CR/LF escaped
    sanitizers: /\b(sanitize\w*|encodeForLog|escape\w*|strip|JSON\.stringify|json\.dumps|repr)\s*\(|\b(replace|replaceAll|gsub|tr|str_replace|Replace|reReplace)\s*\([^)]*\\[rn]|%q|%r\b|!r\}|\.inspect\b|\b(?:logger|error_logger|lager|io):\w+\s*\(\s*"(?:[^"~\\]|\\.|~[pPwWn~])*"/,
    // Microsoft.Extensions.Logging, Serilog and NLog take a message template
    // plus structured values: LogInformation("Order {Id} for {Customer}", id,
    // customer) stores the values as properties. Only text built into the
    // message itself counts (Log(level, message, ...) is arg 1).
    // Console.WriteLine("{0}", x) and Trace write the value as text, so
    // every arg counts.
    argIndex: {
      csharp: (sink) => (/\b(?:Console|Trace)\./.test(sink) ? -1 : /\.Log\s*\($/.test(sink) ? 1 : 0),
      vbnet: (sink) => (/\bConsole\./i.test(sink) ? -1 : 0)
    },
    directSinks: {
      ...JS_BOTH(/\bconsole\.(log|info|warn|error|debug)\s*\(|\b(logger|log|winston|pino|bunyan)\.(log|info|warn|error|debug|trace|fatal)\s*\(/),
      python: /\blogging\.(info|warning|warn|error|debug|critical|exception|log)\s*\(|\b(logger|log|LOGGER|LOG|app\.logger|current_app\.logger)\.(info|warning|warn|error|debug|critical|exception|log)\s*\(/,
      ...JVM(/\b(log|logger|LOG|LOGGER|Log|Logger)\.(info|warn|warning|error|debug|trace|fatal|severe|fine|log)\s*\(|\bSystem\.(out|err)\.print(ln)?\s*\(/),
      csharp: /\b_?[lL]og(ger)?\.(Log|LogInformation|LogWarning|LogError|LogDebug|LogCritical|LogTrace|Info|Warn|Error|Debug|Fatal|Information|Warning)\s*\(|\bConsole\.WriteLine\s*\(|\bTrace\.(WriteLine|TraceInformation)\s*\(/,
      vbnet: /\b_?[lL]og(ger)?\.(Info|Warn|Error|Debug|LogInformation|LogWarning|LogError)\s*\(|\bConsole\.WriteLine\s*\(/i,
      go: /\blog\.(Print|Printf|Println|Fatal|Fatalf|Panic|Panicf)\s*\(|\b(logger|zap|logrus|slog)\.(Info|Infof|Warn|Warnf|Error|Errorf|Debug|Debugf|Print|Printf)\s*\(/,
      php: /\berror_log\s*\(|\bsyslog\s*\(|\$(logger|log)->(info|warning|error|debug|notice|critical|log)\s*\(|\bLog::(info|warning|error|debug|notice|critical)\s*\(/,
      ruby: /\b(logger|Rails\.logger)\.(info|warn|error|debug|fatal|unknown)\b/,
      rust: /\b(info|warn|error|debug|trace)!\s*\(|\be?println!\s*\(/,
      swift: /\bNSLog\s*\(|\bos_log\s*\(|\blogger\.(info|error|debug|warning|notice)\s*\(/,
      elixir: /\bLogger\.(info|warn|warning|error|debug)\s*\(/,
      perl: /\$log->(info|warn|error|debug)\s*\(|\bprint\s+STDERR\b/,
      lua: /\bngx\.log\s*\(/,
      powershell: /\b(Write-Host|Write-Output|Write-Verbose|Write-Warning|Write-Error|Write-Information)\b/i,
      apex: /\bSystem\.debug\s*\(/,
      c_cpp: /\bsyslog\s*\(|\bfprintf\s*\(\s*stderr\b/
    },
    cases: {
      javascript: { bad: ['console.log("login attempt for " + tainted);'], good: ['console.log("login attempt for " + JSON.stringify(tainted));'] },
      typescript: { bad: ['logger.info(`search: ${tainted}`);'], good: ['logger.info("search received");'] },
      python: { bad: ['logger.info("login attempt for %s", tainted)'], good: ['logger.info("login attempt for %r", tainted.replace("\\n", ""))'] },
      java: { bad: ['logger.info("login attempt for " + tainted);'], good: ['logger.info("login attempt for {}", tainted.replaceAll("[\\r\\n]", "_"));'] },
      kotlin: { bad: ['logger.info("login attempt for $tainted")'], good: ['logger.info("login attempt received")'] },
      scala: { bad: ['logger.info(s"login attempt for $tainted")'], good: ['logger.info("login attempt received")'] },
      groovy: { bad: ['log.info("login attempt for ${tainted}")'], good: ['log.info("login attempt received")'] },
      csharp: { bad: ['_logger.LogInformation("Login attempt for " + tainted);', '_logger.LogWarning($"Login attempt for {tainted}");', 'Console.WriteLine("Login attempt for {0}", tainted);', '_logger.Log(LogLevel.Warning, "Login attempt for " + tainted);'], good: ['_logger.LogInformation("Login attempt for {User}", tainted.Replace("\\n", ""));', '_logger.LogInformation("Login attempt for {User}", tainted);', 'Log.Information("Search {Query} returned {Count} rows", tainted, rows.Count);'] },
      vbnet: { bad: ['Console.WriteLine("Login attempt for " & tainted)'], good: ['Console.WriteLine("Login attempt received")'] },
      go: { bad: ['log.Printf("login attempt for %s", tainted)'], good: ['log.Printf("login attempt for %q", tainted)'] },
      php: { bad: ['error_log("Login attempt for " . $tainted);'], good: ['error_log("Login attempt for " . str_replace(["\\r", "\\n"], "", $tainted));'] },
      ruby: { bad: ['logger.info "login attempt for #{tainted}"'], good: ['logger.info "login attempt for #{tainted.to_s.gsub(/[\\r\\n]/, "")}"'] },
      rust: { bad: ['    info!("login attempt for {}", tainted.user);'], good: ['    info!("login attempt received");'] },
      swift: { bad: ['NSLog("login attempt for \\(tainted)")'], good: ['NSLog("login attempt received")'] },
      elixir: { bad: ['Logger.info("login attempt for #{tainted}")'], good: ['Logger.info("login attempt received")'] },
      perl: { bad: ['$log->info("login attempt for $tainted");'], good: ['$log->info("login attempt received");'] },
      lua: { bad: ['ngx.log(ngx.ERR, "login attempt for ", tainted)'], good: ['ngx.log(ngx.ERR, "login attempt received")'] },
      powershell: { bad: ['Write-Host "Login attempt for $tainted"'], good: ['Write-Host "Login attempt received"'] },
      apex: { bad: ["System.debug('login attempt for ' + tainted);"], good: ["System.debug('login attempt received');"] },
      c_cpp: { bad: ['syslog(LOG_INFO, "query: %s", tainted);'], good: ['syslog(LOG_INFO, "query received");'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'header-injection',
    category: 'CRLF / Header Injection',
    owasp: INJ,
    cwe: 'CWE-113',
    severity: 'medium',
    confidence: 'medium',
    title: 'Request value written into an HTTP response header',
    description: 'A value that comes from the HTTP request is written into a response header or cookie. On servers that do not reject CR/LF, an attacker can split the response and inject headers or content.',
    remediation: 'Reject or strip CR and LF characters, validate the value against the expected format, and prefer framework APIs that encode header values.',
    sanitizers: /\b(sanitize\w*|encode\w*|escape\w*|URLEncoder\.encode|Uri\.EscapeDataString)\s*\(|\b(replace|replaceAll|Replace)\s*\([^)]*\\[rn]/,
    directSinks: {
      java: /\.(setHeader|addHeader)\s*\(|\bnew\s+Cookie\s*\(/,
      kotlin: /\.(setHeader|addHeader)\s*\(|\bCookie\s*\(/,
      csharp: /\bResponse\.(AddHeader|AppendHeader|Headers\.Add|Headers\.Append|Cookies\.Append)\s*\(|\bResponse\.Headers\[[^\]]+\]\s*=/,
      vbnet: /\bResponse\.(AddHeader|AppendHeader|Headers\.Add)\s*\(|\bNew\s+HttpCookie\s*\(/i
    },
    cases: {
      java: { bad: ['response.setHeader("X-Next", tainted);', 'Cookie c = new Cookie("lang", tainted);'], good: ['response.setHeader("X-Next", URLEncoder.encode(tainted, StandardCharsets.UTF_8));'] },
      kotlin: { bad: ['response.setHeader("X-Next", tainted)'], good: ['response.setHeader("X-Next", "home")'] },
      csharp: { bad: ['Response.Headers.Add("X-Next", tainted);'], good: ['Response.Headers.Add("X-Next", Uri.EscapeDataString(tainted));'] },
      vbnet: { bad: ['Response.AddHeader("X-Next", tainted)'], good: ['Response.AddHeader("X-Next", "home")'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'unsafe-reflection',
    category: 'Unsafe Reflection',
    owasp: INJ,
    cwe: 'CWE-470',
    severity: 'high',
    confidence: 'medium',
    title: 'Class, method or module chosen by a request value',
    description: 'A value that comes from the HTTP request selects which class to load, which method to call or which module to import. An attacker can reach code paths the developer never meant to expose, sometimes leading to code execution.',
    remediation: 'Map the request value to a fixed allowlist of classes or handlers (a dictionary / switch), and never pass it to reflection or dynamic imports.',
    argIndex: { python: (sink) => (/getattr/.test(sink) ? 1 : 0), ruby: 0, php: 0 },
    directSinks: {
      ...JVM(/\bClass\.forName\s*\(|\.loadClass\s*\(|\.getMethod\s*\(|\.getDeclaredMethod\s*\(/),
      csharp: /\bType\.GetType\s*\(|\bActivator\.CreateInstance\s*\(|\bAssembly\.(Load|LoadFrom|LoadFile)\s*\(|\.GetMethod\s*\(|\.InvokeMember\s*\(/,
      vbnet: /\bType\.GetType\s*\(|\bActivator\.CreateInstance\s*\(|\bCallByName\s*\(/i,
      python: /\bgetattr\s*\(|\bimportlib\.import_module\s*\(|\b__import__\s*\(/,
      php: /\bcall_user_func(_array)?\s*\(|\bnew\s+\$|\bnew\s+ReflectionClass\s*\(/,
      ruby: /\.constantize\b|\.safe_constantize\b|\.const_get\s*\(|\.(public_)?send\s*\(|\.__send__\s*\(/,
      ...JS_BOTH(/\bimport\s*\(/),
      go: /\.MethodByName\s*\(|\.FieldByName\s*\(/
    },
    cases: {
      java: { bad: ['Class<?> c = Class.forName(tainted);'], good: ['Class<?> c = Class.forName("com.example.Handler");'] },
      kotlin: { bad: ['val c = Class.forName(tainted)'], good: ['val c = Class.forName("com.example.Handler")'] },
      scala: { bad: ['val c = Class.forName(tainted)'], good: ['val c = Class.forName("com.example.Handler")'] },
      groovy: { bad: ['def c = Class.forName(tainted)'], good: ['def c = Class.forName("com.example.Handler")'] },
      csharp: { bad: ['var t = Type.GetType(tainted);'], good: ['var t = Type.GetType("App.Handlers.Default");'] },
      vbnet: { bad: ['Dim t = Type.GetType(tainted)'], good: ['Dim t = Type.GetType("App.Handlers.Default")'] },
      python: { bad: ['handler = getattr(module, tainted)', 'mod = importlib.import_module(tainted)'], good: ['handler = getattr(module, "default_handler")', 'value = getattr(tainted, "strip")'] },
      php: { bad: ['call_user_func($tainted);', '$obj = new $tainted();'], good: ['call_user_func("default_handler", $tainted);'] },
      ruby: { bad: ['klass = tainted.constantize', 'obj.send(tainted)'], good: ['obj.send(:default_action, tainted)'] },
      javascript: { bad: ['const mod = await import(tainted);'], good: ['const mod = await import("./handlers/default.js");'] },
      typescript: { bad: ['const mod = await import(tainted);'], good: ['const mod = await import("./handlers/default.js");'] },
      go: { bad: ['m := reflect.ValueOf(svc).MethodByName(tainted)'], good: ['m := reflect.ValueOf(svc).MethodByName("Default")'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'regex-injection',
    category: 'Regular Expression Injection (ReDoS)',
    owasp: INJ,
    cwe: 'CWE-1333',
    severity: 'medium',
    confidence: 'medium',
    title: 'Regular expression pattern taken from a request value',
    description: 'A value that comes from the HTTP request is compiled as a regular expression. On backtracking engines an attacker can send a pattern that takes exponential time (ReDoS) or match far more than intended.',
    remediation: 'Escape the value before inserting it into a pattern (re.escape, Pattern.quote, Regex.Escape, preg_quote, escapeRegExp), or set a match timeout / use a linear-time engine (RE2).',
    sanitizers: /\b(escapeRegExp|escape_regex|escapeRegex|re\.escape|Pattern\.quote|Regexp\.(escape|quote)|preg_quote|quotemeta|RegExp\.escape|fixed)\s*\(|\\Q|\bfixed\s*=\s*TRUE\b|\bStr\.quote\b|\bRegex\.[Ee]scape\b/,
    argIndex: {
      javascript: 0, typescript: 0, python: 0, java: 0, kotlin: 0, scala: 0, groovy: 0, php: 0, dart: 0,
      csharp: (sink) => (/^Regex\./.test(sink) ? 1 : 0),
      vbnet: (sink) => (/^Regex\./i.test(sink) ? 1 : 0)
    },
    directSinks: {
      ...JS_BOTH(/\bnew\s+RegExp\s*\(|(?<![\w.$])RegExp\s*\(/),
      python: /\bre\.(compile|match|search|fullmatch|findall|finditer|sub|subn|split)\s*\(/,
      // String.matches(regex) has one arg, replaceAll/replaceFirst two.
      // validator.matches(a, b, c) is some other method.
      ...JVM(new RegExp(String.raw`\bPattern\.(compile|matches)\s*\(|\.matches\s*\((?=${ONE_ARG}\))|\.(?:replaceAll|replaceFirst)\s*\((?=${ONE_ARG},${ONE_ARG}\))`)),
      csharp: /\bnew\s+Regex\s*\(|\bRegex\.(IsMatch|Match|Matches|Replace|Split)\s*\(/,
      vbnet: /\bNew\s+Regex\s*\(|\bRegex\.(IsMatch|Match|Matches|Replace)\s*\(/i,
      php: /\bpreg_(match|match_all|replace|replace_callback|split|grep)\s*\(/,
      ruby: /\bRegexp\.(new|compile)\s*\(|\/[^/\n]*#\{/,
      perl: /=~\s*m?\/|\bqr\//,
      elixir: /\bRegex\.compile!?\s*\(/,
      dart: /\bRegExp\s*\(/
    },
    cases: {
      javascript: { bad: ['const re = new RegExp(tainted);'], good: ['const re = new RegExp(escapeRegExp(tainted));', 'const ok = /^[a-z]+$/.test(tainted);'] },
      typescript: { bad: ['const re = new RegExp("^" + tainted + "$");'], good: ['const re = new RegExp("^[a-z]+$");'] },
      python: { bad: ['m = re.search(tainted, text)'], good: ['m = re.search(re.escape(tainted), text)', 'm = re.search(r"^[a-z]+$", tainted)'] },
      java: { bad: ['Pattern p = Pattern.compile(tainted);'], good: ['Pattern p = Pattern.compile(Pattern.quote(tainted));', 'boolean ok = tainted.matches("^[a-z]+$");'] },
      kotlin: { bad: ['val p = Pattern.compile(tainted)'], good: ['val ok = tainted.matches(Regex("^[a-z]+$"))'] },
      scala: { bad: ['val p = Pattern.compile(tainted)'], good: ['val p = Pattern.compile(Pattern.quote(tainted))'] },
      groovy: { bad: ['def p = Pattern.compile(tainted)'], good: ['def p = Pattern.compile("^[a-z]+$")'] },
      csharp: { bad: ['var re = new Regex(tainted);', 'bool ok = Regex.IsMatch(input, tainted);'], good: ['bool ok = Regex.IsMatch(tainted, "^[a-z]+$");', 'var re = new Regex(Regex.Escape(tainted));'] },
      vbnet: { bad: ['Dim re As New Regex(tainted)'], good: ['Dim ok = Regex.IsMatch(tainted, "^[a-z]+$")'] },
      php: { bad: ['preg_match("/" . $tainted . "/", $text);'], good: ['preg_match("/" . preg_quote($tainted, "/") . "/", $text);', 'preg_match("/^[a-z]+$/", $tainted);'] },
      ruby: { bad: ['re = Regexp.new(tainted)', 'text =~ /#{tainted}/'], good: ['re = Regexp.new(Regexp.escape(tainted))'] },
      perl: { bad: ['if ($text =~ /$tainted/) { print "match"; }'], good: ['if ($text =~ /\\Q$tainted\\E/) { print "match"; }'] },
      elixir: { bad: ['{:ok, re} = Regex.compile(tainted)'], good: ['{:ok, re} = Regex.compile(Regex.escape(tainted))'] },
      dart: { bad: ['final re = RegExp(tainted);'], good: ["final re = RegExp(r'^[a-z]+$');"] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'trust-boundary',
    category: 'Trust Boundary Violation',
    owasp: DESIGN,
    cwe: 'CWE-501',
    severity: 'low',
    confidence: 'medium',
    title: 'Request value stored in the server-side session',
    description: 'A value that comes from the HTTP request is stored in the session, where other code will later treat it as trusted server-side state. Unvalidated data crossing that boundary is a common source of privilege and logic flaws.',
    remediation: 'Validate the value (type, range, allowlist) before storing it in the session, and never store identity or role information taken from the request.',
    directSinks: {
      java: /\.getSession\(\s*\w*\s*\)\.(setAttribute|putValue)\s*\(|\bsession\.(setAttribute|putValue)\s*\(/,
      kotlin: /\bsession\.setAttribute\s*\(/,
      csharp: /\bSession\[[^\]]+\]\s*=|\bSession\.(SetString|SetInt32|Set)\s*\(/,
      vbnet: /\bSession\s*\(\s*"[^"]+"\s*\)\s*=/i,
      php: /\$_SESSION\s*\[[^\]]+\]\s*=/,
      python: /\bsession\s*\[[^\]]+\]\s*=/,
      ...JS_BOTH(/\breq\.session\.\w+\s*=(?!=)|\breq\.session\s*\[[^\]]+\]\s*=(?!=)/),
      ruby: /(?<![\w.@])session\s*\[[^\]]+\]\s*=(?!=)/
    },
    cases: {
      java: { bad: ['request.getSession().setAttribute("role", tainted);'], good: ['request.getSession().setAttribute("lastLogin", Instant.now());'] },
      kotlin: { bad: ['session.setAttribute("role", tainted)'], good: ['session.setAttribute("lastLogin", Instant.now())'] },
      csharp: { bad: ['HttpContext.Session.SetString("role", tainted);'], good: ['HttpContext.Session.SetString("lastLogin", DateTime.UtcNow.ToString("o"));'] },
      vbnet: { bad: ['Session("role") = tainted'], good: ['Session("lastLogin") = DateTime.UtcNow'] },
      php: { bad: ['$_SESSION["role"] = $tainted;'], good: ['$_SESSION["last_login"] = time();'] },
      python: { bad: ['session["role"] = tainted'], good: ['session["last_login"] = datetime.utcnow().isoformat()'] },
      javascript: { bad: ['req.session.role = tainted;'], good: ['req.session.lastLogin = Date.now();'] },
      typescript: { bad: ['req.session.role = tainted;'], good: ['req.session.lastLogin = Date.now();'] },
      ruby: { bad: ['session[:role] = tainted'], good: ['session[:last_login] = Time.now'] }
    }
  },
  // ------------------------------------------------------------------
  {
    key: 'mail-header-injection',
    category: 'Email Header Injection',
    owasp: INJ,
    cwe: 'CWE-93',
    severity: 'medium',
    confidence: 'medium',
    title: 'Request value placed in e-mail headers',
    description: 'A value that comes from the HTTP request is used in the headers or recipient of an outgoing e-mail. With CR/LF characters an attacker can add recipients (Bcc) and turn the form into a spam relay.',
    remediation: 'Validate e-mail addresses strictly, reject CR/LF in any header value, and use a mail library that builds headers for you.',
    sanitizers: /\b(filter_var\s*\([^)]*FILTER_VALIDATE_EMAIL|sanitize\w*|str_replace\s*\(\s*\[?\s*["']\\r)/,
    directSinks: {
      php: /\bmail\s*\(|\bmb_send_mail\s*\(/,
      python: /\.sendmail\s*\(/,
      perl: /\bopen\s*\(?[^,]*,\s*["']?\|\s*\/usr\/(s)?bin\/sendmail/
    },
    cases: {
      php: { bad: ['mail("admin@example.com", "Contact", $body, "From: " . $tainted);'], good: ['mail("admin@example.com", "Contact", $body, "From: noreply@example.com");'] },
      python: { bad: ['server.sendmail(tainted, ["admin@example.com"], msg)'], good: ['server.sendmail("noreply@example.com", ["admin@example.com"], msg)'] },
      perl: { bad: ['open(my $mail, "| /usr/sbin/sendmail -t $tainted");'], good: ['open(my $mail, "| /usr/sbin/sendmail -t");'] }
    }
  }
];

// ------------------------------------------------------------------
// Prompt injection: a request value in a language model's instructions.
// Messages with the "system" or "developer" role, LangChain system messages,
// and the system / instructions arg of the model APIs. Only the value of that
// key or arg counts (valueAfter), the user's own message is supposed to come
// from the request.
const LLM_FILE_PY = /^[ \t]*(?:from|import)[ \t]+(?:openai|anthropic|google\.genai|google\.generativeai|vertexai|langchain\w*|langgraph|llama_index|litellm|ollama|mistralai|cohere|groq|together|agents|pydantic_ai|smolagents|crewai\w*|autogen\w*|semantic_kernel|instructor|dspy)\b/m;
const LLM_FILE_JS = /\bfrom\s+["'](?:ai|@ai-sdk\/[\w-]+|openai|@anthropic-ai\/sdk|@google\/genai|@google\/generative-ai|@langchain\/[\w-]+|langchain(?:\/[\w/-]+)?|ollama(?:\/browser)?|@mistralai\/[\w-]+|cohere-ai|groq-sdk|@openai\/agents[\w/-]*|llamaindex)["']|\brequire\s*\(\s*["'](?:ai|openai|@anthropic-ai\/sdk|@google\/genai|@google\/generative-ai|langchain[\w/-]*|@langchain\/[\w-]+|ollama|@openai\/agents)["']\s*\)/;
const PY_SYSTEM_MESSAGE = /["']role["']\s*:\s*["'](?:system|developer)["']\s*,\s*["']content["']\s*:\s*|\bSystemMessage\s*\(\s*(?:content\s*=\s*)?|\bSystemMessagePromptTemplate\.from_template\s*\(\s*(?:template\s*=\s*)?|\.add_system_message\s*\(\s*/;
// a ("system", text) tuple, not a call like add("system", value)
const PY_SYSTEM_ARG = /(?<=[(,]\s{0,40})(?:system|system_prompt|system_message|system_instruction|instructions)\s*=(?!=)\s*|(?<![\w)\]]\s{0,10})\(\s*["'](?:system|developer)["']\s*,\s*/;
const JS_SYSTEM_MESSAGE = /\brole\s*:\s*["'`](?:system|developer)["'`]\s*,\s*(?:content\s*:\s*|(?=content\s*[,}]))|\bnew\s+SystemMessage\s*\(\s*|\bSystemMessagePromptTemplate\.fromTemplate\s*\(\s*/;
// system: value, or the shorthand { model, system, prompt }
const JS_SYSTEM_ARG = /(?<=[{,]\s{0,40})(?:(?:system|instructions|systemInstruction|systemPrompt)\s*:\s*|(?=(?:system|instructions|systemPrompt)\s*[,}]))|(?<![\w$)\]]\s{0,10})\[\s*["'`](?:system|developer)["'`]\s*,\s*/;
TAINT_SINK_GROUPS.push({
  key: 'prompt-injection',
  category: 'Prompt Injection',
  owasp: INJ,
  cwe: 'CWE-1427',
  severity: 'medium',
  confidence: 'medium',
  title: 'Request value placed in the instructions of a language model',
  description: 'A value that comes from the HTTP request becomes part of the system prompt (or the developer instructions) sent to a language model. That is where the application sets the rules the model follows: text the user controls there can override them, reveal the rest of the prompt or make the model misuse the tools it has (prompt injection, OWASP Top 10 for LLM Applications 2025: LLM01).',
  remediation: 'Keep the system prompt fixed in code and put what the user writes in a user message. Turn a per-user setting into a value chosen from an allowlist before it reaches the prompt, and never rely on the prompt alone to enforce a permission: check it in code before a tool runs.',
  valueAfter: true,
  directSinks: {
    python: PY_SYSTEM_MESSAGE,
    ...JS_BOTH(JS_SYSTEM_MESSAGE)
  },
  fileSinks: {
    python: { file: LLM_FILE_PY, directSinks: PY_SYSTEM_ARG },
    ...JS_BOTH({ file: LLM_FILE_JS, directSinks: JS_SYSTEM_ARG })
  },
  cases: {
    python: {
      bad: [
        'messages = [{"role": "system", "content": f"You are the support agent of {tainted}."}]',
        'prompt = ChatPromptTemplate.from_messages([SystemMessage(content=tainted), ("human", "{question}")])',
        'from openai import OpenAI\nresp = client.responses.create(model="gpt-4.1", instructions=tainted, input=question)',
        'from anthropic import Anthropic\nmsg = client.messages.create(model="claude-sonnet-4-5", max_tokens=500, system="You help " + tainted, messages=history)'
      ],
      good: [
        'messages = [{"role": "system", "content": SYSTEM_PROMPT}, {"role": "user", "content": tainted}]',
        'from anthropic import Anthropic\nmsg = client.messages.create(model="claude-sonnet-4-5", max_tokens=500, system=SYSTEM_PROMPT, messages=[{"role": "user", "content": tainted}])',
        'platform_info = dict(system=tainted)',
        'from openai import OpenAI\nadd("system", tainted)'
      ]
    },
    javascript: {
      bad: [
        'const messages = [{ role: "system", content: `You are the support agent of ${tainted}.` }];',
        'import { generateText } from "ai";\nconst { text } = await generateText({ model, system: tainted, prompt: question });',
        'import { generateText } from "ai";\nconst system = "You help " + tainted;\nconst { text } = await generateText({ model, system, prompt: question });'
      ],
      good: [
        'const messages = [{ role: "system", content: SYSTEM_PROMPT }, { role: "user", content: tainted }];',
        'import { generateText } from "ai";\nconst { text } = await generateText({ model, system: SYSTEM_PROMPT, prompt: tainted });',
        'const info = { system: tainted, release: os.release() };'
      ]
    },
    typescript: {
      bad: ['const msgs = [new SystemMessage(tainted), new HumanMessage(question)];'],
      good: ['const msgs = [new SystemMessage(SYSTEM_PROMPT), new HumanMessage(tainted)];']
    }
  }
});

// Classic ASP / VB6, CFML, R, F#, OCaml, Erlang and ABAP.
require('./taint-sinks-more').mergeInto(TAINT_SINK_GROUPS, SOURCE_LINES);

// VB.NET, VB6, ABAP and CFML ignore case (response.write is Response.Write), so
// their sink patterns do too
const CASE_INSENSITIVE = ['vbnet', 'vb6', 'abap', 'coldfusion'];
const withI = (re) => (re instanceof RegExp && !re.flags.includes('i') ? new RegExp(re.source, re.flags + 'i') : re);
for (const group of TAINT_SINK_GROUPS) {
  for (const key of ['sinks', 'directSinks', 'context']) {
    const table = group[key];
    if (!table || table instanceof RegExp) continue;
    for (const lang of CASE_INSENSITIVE) if (table[lang]) table[lang] = withI(table[lang]);
  }
  if (group.fileSinks) {
    for (const lang of CASE_INSENSITIVE) {
      for (const fs of [].concat(group.fileSinks[lang] || [])) for (const k of Object.keys(fs)) fs[k] = withI(fs[k]);
    }
  }
}

// builds each group's bad/good test samples from its cases
for (const group of TAINT_SINK_GROUPS) {
  group.tests = {};
  for (const [lang, sample] of Object.entries(group.cases || {})) {
    const prefix = SOURCE_LINES[lang];
    if (!prefix) throw new Error(`taint-sinks.js: no SOURCE_LINES entry for ${lang}`);
    group.tests[lang] = {
      bad: sample.bad.map((line) => ({ lang, code: `${prefix}\n${line}\n` })),
      good: sample.good.map((line) => ({ lang, code: `${prefix}\n${line}\n` }))
    };
  }
}

module.exports = { TAINT_SINK_GROUPS, SOURCE_LINES };
