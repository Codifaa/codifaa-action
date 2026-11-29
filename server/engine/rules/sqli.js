'use strict';

module.exports = [
  {
    id: 'sqli-js-string-concat',
    title: 'SQL query built via string concatenation or template literal',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    spansLines: true,
    windowSize: 10,
    // anchored on the window's first line, the SQL text can continue on the
    // next lines. Concatenation has to reach a non-literal operand (static
    // multi-line concatenation is fine), and numeric conversions or driver
    // escaping of that operand aren't reported.
    pattern: /(?:\b(?:query|execute)\s*\(\s*`[^`]{0,1000}?\$\{|\b(?:query|execute|exec|raw|prepare)\s*\(\s*(?:`\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WITH)\b[^`]{0,1000}?\$\{|(?:"\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE)\b[^"\n]*"|'\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE)\b[^'\n]*')\s*\+\s*(?:(?:"[^"\n]*"|'[^'\n]*')\s*\+\s*){0,8}(?=[\w$(])(?!(?:Number|parseInt|parseFloat|[\w$.]*escape\w*)\s*\()))/i,
    description: 'The SQL query passed to the driver is built by concatenation or a template literal with interpolated values instead of bound parameters. Any user input that reaches it can change the query (SQL Injection): data theft, authentication bypass, data destruction.',
    remediation: 'Use parameterized queries through the driver (`db.query("SELECT * FROM users WHERE id = ?", [id])`, `$1` placeholders for pg) or a query builder; never build the SQL text from values.'
  },
  {
    id: 'sqli-python-format-string',
    title: 'SQL query formatted with f-string, %, .format or +',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['python'],
    pattern: /\.execute(?:many|script)?\s*\(\s*(?:(?:sqlalchemy\.)?text\s*\(\s*)?(?:\b(?:[rR][fF]|[fF][rR]?)["']|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\()|[\w.]+\s*\+\s*(?:"[^"\n]*"|'[^'\n]*')\s*\+\s*[\w(])/,
    description: 'A SQL query built with an f-string, `%`, `.format()` or concatenation inserts values directly into the SQL text, allowing SQL injection if any value comes from the user.',
    remediation: 'Pass parameters separately to the driver: `cursor.execute("SELECT * FROM t WHERE id = %s", (user_id,))` (or `?` / named placeholders, `text(...).bindparams()` with SQLAlchemy).'
  },
  {
    id: 'sqli-python-orm-raw',
    title: 'Raw Django query (.raw/.extra/RawSQL) built from a formatted string',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'high',
    languages: ['python'],
    pattern: /(?:\.raw|\bRawSQL)\s*\(\s*(?:\b(?:[rR][fF]|[fF][rR]?)["']|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\())|\.extra\s*\([^)\n]{0,200}?\b(?:where|select|tables|order_by)\s*=\s*[\[({]?\s*(?:['"][\w ]{1,40}['"]\s*:\s*)?(?:\b(?:[rR][fF]|[fF][rR]?)["']|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\())/,
    description: 'The ORM\'s raw SQL entry points (`.raw()`, `.extra()`, `RawSQL()`) receive a string built with an f-string, `%`, `.format()` or concatenation, which bypasses the ORM\'s protection against SQL injection.',
    remediation: 'Pass values through the `params` argument (`Model.objects.raw("... WHERE name = %s", [name])`, `RawSQL("... = %s", (value,))`) instead of embedding them in the string.'
  },
  {
    id: 'sqli-java-statement-concat',
    title: 'JDBC query built via string concatenation',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['java'],
    spansLines: true,
    windowSize: 6,
    // anchored on the window's first line. Concatenation has to reach a
    // non-constant operand, "..." + "..." across lines and UPPER_CASE constants
    // aren't reported.
    pattern: /\b(?:executeQuery|executeUpdate|executeLargeUpdate|execute|addBatch|prepareStatement|prepareCall|(?:\w*[jJ]dbc\w*|jdbcTemplate|template)\.(?:query\w*|update|batchUpdate|execute))\s*\(\s*(?:"[^"\n]*"\s*\+\s*(?:(?:"[^"\n]*"|[A-Z][A-Z0-9_]{1,40})\s*\+\s*){0,8}(?=[\w(])(?![A-Z][A-Z0-9_]{1,40}\s*[)+;,])(?!(?:Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf))\s*\()|String\.format\s*\(\s*"[^"\n]*%s|[\w.]+\s*\+\s*"[^"\n]*"\s*\+\s*[\w(])/,
    description: 'The SQL text given to `Statement.executeQuery`/`execute`, `prepareStatement` or `JdbcTemplate` is concatenated (or `String.format`-ted) with variables. A `PreparedStatement` built from a concatenated string is just as injectable as a `Statement`: user input can rewrite the query.',
    remediation: 'Use a constant SQL string with `?` placeholders and bind values (`PreparedStatement.setString(...)`, or the `args` of `JdbcTemplate.query`).'
  },
  {
    id: 'sqli-php-mysqli-concat',
    title: 'PHP SQL query built with a superglobal',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['php'],
    pattern: /(?:\b(?:mysqli_query|mysql_query|pg_query|pg_send_query|sqlite_query|mssql_query|odbc_exec|db2_exec)|->(?:query|exec|prepare|real_query|multi_query))\s*\([^;\n]{0,400}?(?<!\b(?:intval|floatval|abs|mysqli_real_escape_string|mysql_real_escape_string|pg_escape_string|pg_escape_literal)\s*\(\s*(?:[^()\n]{0,40},\s*)?|\(\s*(?:int|float)\s*\)\s*|->(?:quote|real_escape_string|escape_string|escape)\s*\(\s*)\$_(?:GET|POST|REQUEST|COOKIE)\b/,
    description: 'A `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` value is inserted directly into the SQL passed to `mysqli_query`, `pg_query` or a PDO/mysqli `query`/`exec`/`prepare` call, with no escaping or bound parameter.',
    remediation: 'Use prepared statements with bound parameters (`$pdo->prepare("... WHERE id = ?")->execute([$id])`, or mysqli `prepare` + `bind_param`) instead of concatenating user input.'
  },
  {
    id: 'sqli-csharp-sqlcommand-concat',
    title: 'ADO.NET command text built via concatenation or interpolation',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['csharp'],
    spansLines: true,
    windowSize: 6,
    pattern: /(?:\bnew\s+(?:Sql|OleDb|Odbc|MySql|Npgsql|SQLite|Sqlite|Oracle)(?:Command|DataAdapter)\s*\(\s*|\bCommandText\s*=\s*)(?:(?:\$@?|@\$|@)?"[^"\n]*"\s*\+\s*(?:(?:"[^"\n]*"|[A-Z][A-Z0-9_]{1,40})\s*\+\s*){0,8}(?=[\w(])(?![A-Z][A-Z0-9_]{1,40}\s*[)+;,])(?!(?:int|long|short|Guid)\.Parse\s*\(|Convert\.ToInt(?:16|32|64)\s*\()|(?:\$@?|@\$)"(?:[^"\\\n]|\\.){0,300}?(?<!\{)\{(?!\{)|(?:string|String)\.Format\s*\(\s*"[^"\n]*\{0)/,
    description: 'Building a `SqlCommand` (or any ADO.NET command / `CommandText`) from a concatenated, interpolated or `string.Format` string lets an attacker alter the executed SQL query.',
    remediation: 'Keep the command text constant with `@name` placeholders and add values through `cmd.Parameters.Add(...)` / `AddWithValue(...)`.'
  },
  {
    id: 'sqli-go-fmt-sprintf-query',
    title: 'SQL query built with fmt.Sprintf or string concatenation',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['go'],
    pattern: /\.(?:Query|QueryRow|Exec|Prepare)(?:Context|x|Rowx)?\s*\(\s*(?:\w+\s*,\s*)?(?:fmt\.Sprintf\s*\(|"[^"\n]*"\s*\+(?!\s*(?:strconv\.Itoa|strconv\.FormatInt)\s*\()|`[^`\n]*`\s*\+)|\.(?:Get|Select)(?:Context)?\s*\(\s*(?:\w+\s*,\s*)?&?\w+\s*,\s*(?:fmt\.Sprintf\s*\(|"[^"\n]*"\s*\+)/,
    description: 'Generating the SQL text with `fmt.Sprintf` or `+` before executing it (`database/sql`, sqlx) inserts values directly into the query: user input can alter it.',
    remediation: 'Pass values as arguments with placeholders: `db.Query("SELECT ... WHERE id = $1", id)` (`?` for MySQL/SQLite).'
  },
  {
    id: 'sqli-ruby-where-interpolation',
    title: 'ActiveRecord query with string interpolation or concatenation',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['ruby'],
    pattern: /\.(?:where|not|having|order|reorder|group|joins|select|pluck|from|find_by|find_by_sql|count_by_sql|exists\?|delete_all|update_all|execute|exec_query|select_all|select_one|select_value|select_values|select_rows)\s*\(?\s*(?:"[^"\n]*#\{(?!\s*(?:Integer\s*\(|[\w.\[\]:]+\.to_[if]\s*\}|(?:[\w:]*\.)?(?:quote|sanitize\w*|connection\.quote)\b))|(?:"[^"\n]*"|'[^'\n]*')\s*\+\s*(?:params\[|[a-z_]\w*\b(?!\s*\()))/,
    description: 'Interpolating (`#{...}`) or concatenating a value into the SQL string given to `.where`, `.order`, `find_by_sql`, `connection.execute` and similar ActiveRecord methods bypasses ActiveRecord\'s escaping and allows SQL injection.',
    remediation: 'Use the hash or placeholder forms: `.where(name: params[:name])`, `.where("name = ?", params[:name])`, `sanitize_sql_array`, and allowlist column names for `.order`.'
  },
  {
    id: 'sqli-c-sprintf-query',
    title: 'SQL query assembled with sprintf',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'high',
    languages: ['c_cpp'],
    pattern: /\b(?:(?:s|sn|as|vs|vsn)printf|g_strdup_printf)\s*\([^;"\n]{0,160}"\s*(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|select|insert|update|delete|replace)\s[^"\n]*%[-+ #0-9.*]{0,8}s/,
    description: 'Building a SQL query with `sprintf`/`snprintf` and a `%s` argument before executing it (libmysqlclient, `sqlite3_exec`, libpq...) allows SQL injection if the inserted string comes from the user.',
    remediation: 'Use the library\'s prepared statements (e.g. `sqlite3_prepare_v2` + `sqlite3_bind_text`, `mysql_stmt_bind_param`, `PQexecParams`).'
  },
  {
    id: 'sqli-kotlin-rawquery-concat',
    title: 'Kotlin SQL query built with concatenation or a string template',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'high',
    languages: ['kotlin'],
    pattern: /\b(?:rawQuery|execSQL|executeQuery|executeUpdate|execute|compileStatement|prepareStatement)\s*\(\s*(?:"[^"\n]*"\s*\+\s*(?=[\w(])|"(?:"")?(?:[^"\\\n]|\\.){0,400}\$(?:\{|[a-zA-Z_]))/,
    description: 'Concatenating a variable into a raw SQL query, or interpolating it with a `$name` / `${...}` string template (`rawQuery`, `execSQL`, JDBC `Statement`), bypasses bound-parameter protection and allows SQL injection.',
    remediation: 'Use placeholders and arguments (`rawQuery("... WHERE id = ?", arrayOf(id))`, `execSQL(sql, arrayOf(...))`) or Room-generated DAOs.'
  },
  {
    id: 'sqli-rust-format-macro',
    title: 'SQL query built with format! inside the query call',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['rust'],
    pattern: /(?:\.|::)(?:query|query_as|query_scalar|execute|batch_execute|prepare|query_row|query_one|query_opt|query_map)(?:::<[^>\n]{0,80}>)?\s*\(\s*(?:&\s*)?format!\s*\(/,
    description: 'Building the SQL string with `format!` inside the query call (sqlx, rusqlite, postgres) inserts values directly into the SQL text: the same risk as string concatenation in any other language.',
    remediation: 'Use the driver\'s bind parameters (sqlx `query("... WHERE id = $1").bind(id)` or `query!`, rusqlite `params![...]`) instead of formatting the SQL string.'
  },
  {
    id: 'sqli-rust-format-then-query',
    title: 'SQL string built with format! on one line, executed on another',
    category: 'SQL Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-89',
    severity: 'critical',
    languages: ['rust'],
    spansLines: true,
    windowSize: 8,
    pattern: /\blet\s+(?:mut\s+)?(\w+)\s*(?::\s*String\s*)?=\s*format!\s*\([^;]{0,400}\)\s*;[\s\S]{0,400}?(?:\.|::)(?:query|query_as|query_scalar|execute|batch_execute|prepare|query_row|query_one|query_opt|query_map)(?:::<[^>\n]{0,80}>)?\s*\(\s*&?\s*\1\b/,
    description: 'The query string is assembled with `format!` into a variable, then passed to the query call a few lines later. Because `format!` interpolates values directly into the text (not as bound parameters), this is SQL injection even though the call and the string-building are on different lines.',
    remediation: 'Use the driver\'s bind parameters (sqlx `query("... WHERE id = $1").bind(id)`, rusqlite `params![...]`) instead of building the SQL text with `format!`, even in a separate variable.'
  }
];
