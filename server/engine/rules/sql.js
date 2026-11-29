'use strict';

const { makeRuleSet } = require('./_builder');

// .sql scripts aren't analyzed like the other languages, there's no request
// object to trace from. These rules look at standalone .sql scripts (stored
// procedures, migrations, seed and admin scripts) for things that are dangerous
// inside SQL itself: SQL built and run dynamically in the database, dangerous
// system procedures, over-broad grants, and credentials hardcoded in
// provisioning scripts.

// A single-quoted SQL literal ('' is an escaped quote).
const SQ = "'(?:[^'\\n]|'')*'";

const dynamicSqlRules = makeRuleSet(
  { category: 'SQL Injection', owasp: 'A03:2021 – Injection', cwe: 'CWE-89', languages: ['sql'] },
  [
    {
      id: 'sql-tsql-exec-concat',
      title: 'T-SQL EXEC() with a concatenated string',
      severity: 'critical',
      confidence: 'medium',
      pattern: /\bEXEC(?:UTE)?\s*\(\s*(?:@\w+\s*\)|(?:N?'[^'\n]*'|@\w+)\s*\+)/i,
      description: 'Running a SQL string held in a variable (or concatenated in place) with `EXEC(...)` executes that text as a new, unparameterized statement: the classic dynamic-SQL injection pattern inside a stored procedure when the string was built from parameters.',
      remediation: 'Use `sp_executesql` with a parameter list (`sp_executesql @sql, N\'@id INT\', @id`) instead of plain `EXEC` on a concatenated string, and `QUOTENAME()` for identifiers.'
    },
    {
      id: 'sql-tsql-sp-executesql-no-params',
      title: 'sp_executesql called with no bound parameters',
      severity: 'high',
      // Not reported when the variable was built a few lines above from
      // literals and QUOTENAME()d identifiers only (nothing to bind).
      pattern: /\bsp_executesql\s+@?(\w+)\s*(?:;|$)(?<!\b(?:SET\s+@\1|DECLARE\s+@\1\s+N?VARCHAR\s*\(\s*(?:\d+|MAX)\s*\))\s*=\s*(?:N?'(?:[^'\n]|'')*'|QUOTENAME\s*\(\s*@\w+\s*(?:,\s*N?'[^'\n]{1,2}'\s*)?\))(?:\s*\+\s*(?:N?'(?:[^'\n]|'')*'|QUOTENAME\s*\(\s*@\w+\s*(?:,\s*N?'[^'\n]{1,2}'\s*)?\)))*\s*;?[ \t]*\n(?:[^\n]*\n){0,12}[^\n]*)/i,
      spansLines: true,
      windowSize: 14,
      description: '`sp_executesql` supports parameterization, but calling it with only a SQL string variable and no parameter list gains none of that protection if the string itself was built by concatenation.',
      remediation: 'Pass a parameter definition string and the actual parameter values as additional arguments to `sp_executesql`, rather than concatenating values into the SQL text beforehand.'
    },
    {
      id: 'sql-oracle-execute-immediate-concat',
      title: 'Oracle PL/SQL EXECUTE IMMEDIATE with concatenation',
      severity: 'critical',
      pattern: new RegExp('\\b(?:EXECUTE\\s+IMMEDIATE|OPEN\\s+\\w+\\s+FOR)\\s+' + SQ + '\\s*\\|\\|(?![^\\n]*DBMS_ASSERT)', 'i'),
      description: 'Concatenating a value into the string passed to `EXECUTE IMMEDIATE` (or a dynamic `OPEN ... FOR` cursor) executes attacker-influenced SQL text directly, the PL/SQL equivalent of classic dynamic-SQL injection.',
      remediation: 'Use bind variables with `EXECUTE IMMEDIATE ... USING value` instead of concatenating values, and `DBMS_ASSERT` for identifiers that cannot be bound.'
    },
    {
      id: 'sql-mysql-prepare-concat',
      title: 'MySQL prepared statement text built with CONCAT(...)',
      severity: 'critical',
      pattern: /\bPREPARE\s+\w+\s+FROM\s+CONCAT\s*\(|\bSET\s+@\w+\s*=\s*CONCAT\s*\(\s*'[^'\n]*\b(?:SELECT|INSERT|UPDATE|DELETE|WHERE|FROM)\b(?![^\n]*\bQUOTE\s*\()/i,
      description: 'Building the prepared statement text itself with `CONCAT()` (directly or through a `SET @sql = CONCAT(...)` user variable) defeats the purpose of prepared statements: the SQL text is still assembled from values before being parsed.',
      remediation: 'Keep the statement text a fixed literal with `?` placeholders, and pass values separately via `EXECUTE ... USING`.'
    },
    {
      id: 'sql-postgres-execute-format-concat',
      title: "PL/pgSQL EXECUTE with concatenated text or format('%s')",
      severity: 'high',
      pattern: new RegExp('\\bEXECUTE\\s+' + SQ + "\\s*\\|\\|(?![^\\n]*\\bquote_(?:ident|literal|nullable)\\s*\\()|\\bEXECUTE\\s+format\\s*\\(\\s*'(?:[^'\\n]|'')*%s", 'i'),
      description: 'Concatenating a value into the string passed to `EXECUTE` in a PL/pgSQL function (or formatting it with `%s`, which does no quoting) builds and runs attacker-influenced SQL text.',
      remediation: 'Use `EXECUTE format(\'... WHERE id = %L\', value)` (`%L` quotes literals, `%I` identifiers) or a parameterized `EXECUTE ... USING`.'
    },
    {
      id: 'sql-linked-server-openquery-concat',
      title: 'OPENQUERY/OPENROWSET with a concatenated query string',
      severity: 'medium',
      pattern: /\bOPEN(?:QUERY|ROWSET)\s*\([^\n]{0,300}?'\s*\+\s*@\w+/i,
      description: 'Concatenating a variable into the query text sent to a linked server via `OPENQUERY`/`OPENROWSET` (usually inside a dynamic SQL string) can inject SQL that executes with the linked server\'s own permissions.',
      remediation: 'Use `EXEC (...) AT LinkedServer` with `?` parameters, or validate the value strictly (and double its quotes) before building the remote query.'
    },
    {
      id: 'sql-postgres-dblink-concat',
      title: 'dblink_exec/dblink with a concatenated query string',
      severity: 'high',
      pattern: new RegExp('\\bdblink(?:_exec)?\\s*\\(\\s*(?:(?:' + SQ + '|\\w+)\\s*,\\s*)?' + SQ + '\\s*\\|\\|(?![^\\n]*\\bquote_(?:literal|ident|nullable)\\s*\\()', 'i'),
      description: 'Concatenating a value into the query text passed to `dblink`/`dblink_exec` allows SQL injection against the remote database the link connects to.',
      remediation: 'Use `format()` with `%L` (literal-quoting) to safely build the remote query string, or `quote_literal()` on every value.'
    }
  ]
);

const privilegeRules = makeRuleSet(
  { category: 'Excessive Privileges', owasp: 'A01:2021 – Broken Access Control', cwe: 'CWE-732', languages: ['sql'], severity: 'high' },
  [
    {
      id: 'sql-grant-all-privileges',
      title: 'GRANT ALL PRIVILEGES issued',
      pattern: /\bGRANT\s+ALL(?:\s+PRIVILEGES)?\s+ON\b/i,
      description: 'Granting all privileges on a database object goes far beyond what almost any application account needs, and turns a single compromised credential into full control over that object.',
      remediation: 'Grant only the specific privileges the account actually requires (e.g. `SELECT, INSERT` instead of `ALL`), following the principle of least privilege.'
    },
    {
      id: 'sql-grant-to-public',
      title: 'GRANT ... TO PUBLIC',
      severity: 'critical',
      pattern: /\bGRANT\s[^\n;]{0,200}?\bTO\s+PUBLIC\b/i,
      description: 'Granting privileges `TO PUBLIC` gives EVERY user and role in the database that access, including accounts created long after this script ran and never intended to have it.',
      remediation: 'Grant privileges to a specific, named role or user instead of `PUBLIC`.'
    },
    {
      id: 'sql-xp-cmdshell',
      title: 'xp_cmdshell enabled or invoked',
      category: 'Command Injection',
      owasp: 'A03:2021 – Injection',
      cwe: 'CWE-78',
      severity: 'critical',
      confidence: 'medium',
      pattern: /^(?![^\n]*\b(?:DENY|REVOKE)\b)[^\n]*?\bxp_cmdshell\b(?!['"]\s*,\s*0\b)/i,
      description: '`xp_cmdshell` runs operating-system commands directly from SQL Server with the privileges of the SQL Server service account. Enabling or calling it gives any SQL injection a direct path to full command execution on the database host.',
      remediation: 'Keep `xp_cmdshell` disabled (`sp_configure \'xp_cmdshell\', 0`) unless there is no alternative, and if it must be enabled, restrict its use to a tightly controlled, non-user-facing context.'
    }
  ]
);

const credentialRules = makeRuleSet(
  { category: 'Hardcoded Secrets', owasp: 'A07:2021 – Identification and Authentication Failures', cwe: 'CWE-798', languages: ['sql'], severity: 'high' },
  [
    {
      id: 'sql-create-login-password-literal',
      title: 'CREATE/ALTER LOGIN or USER with a literal password',
      pattern: /\b(?:CREATE|ALTER)\s+(?:LOGIN|USER|ROLE)\s+(?:\w+|'[^'\n]*'(?:@'[^'\n]*')?|"[^"\n]*"|\[[^\]\n]*\])[^;\n]{0,80}?(?:\bPASSWORD\s*=?\s*(?:N?'(?![$&:%{<]|md5[0-9a-f]{32}'|SCRAM-SHA-256\$)[^'\n]{3,}'|"(?![$&:%{<])[^"\n]{3,}")|\bIDENTIFIED\s+(?:WITH\s+\w+\s+)?BY\s+(?:'(?![$&:%{<])[^'\n]{3,}'|"(?![$&:%{<])[^"\n]{3,}"|(?!VALUES\b|PASSWORD\b|RANDOM\s+PASSWORD\b)[A-Za-z_]\w{2,}\b))/i,
      description: 'A plaintext password embedded in a provisioning script ends up in source control history and in the shell/CI logs of whatever ran the script, readable long after the account\'s password may have changed.',
      remediation: 'Generate the password at deploy time (e.g. from a secrets manager) and inject it as a variable (`$(APP_PASSWORD)` in sqlcmd, `:\'password\'` in psql), never as a literal in a committed script.'
    },
    {
      id: 'sql-connection-string-password',
      title: 'Connection string with an embedded plaintext password',
      pattern: /^(?=[^\n]*\b(?:Server|Data\s+Source|Initial\s+Catalog|Database|User\s*ID|UID|Driver|Provider|dbname|host|hostaddr)\s*=\s*[^\s;'"=])[^\n]*?\b(?:Password|Pwd)\s*=\s*(?![@:$&{%])[^;'"\s]{3,}/i,
      description: 'A password embedded directly in a connection string (linked server, OPENDATASOURCE, dblink...) is exposed to anyone who can read the script, its logs, or its process listing.',
      remediation: 'Reference credentials via a stored credential object (`CREATE CREDENTIAL`, `sp_addlinkedsrvlogin`, `.pgpass`), a managed identity, or a secrets manager instead of embedding them literally.'
    }
  ]
);

module.exports = [...dynamicSqlRules, ...privilegeRules, ...credentialRules];
