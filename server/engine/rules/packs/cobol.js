'use strict';

// COBOL (IBM Enterprise COBOL, Micro Focus, GnuCOBOL) with embedded SQL (EXEC
// SQL ... END-EXEC) and CICS (EXEC CICS ... END-EXEC). Fixed-format comment
// lines (* or / in column 7) and *> comments get blanked before matching.
// COBOL ignores case.
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';

const CB = { languages: ['cobol'] };
// The field name ends with the secret word (WS-DB-PASSWORD, not WS-PASSWORD-PROMPT).
const SECRET_FIELD = String.raw`(?<![\w-])[\w-]{0,30}(?:PASSWORD|PASSWD|PWD|PASSWRD|SECRET|API-KEY|APIKEY|TOKEN)(?![\w-])`;

module.exports = [
  // ================================================================ SQL and dynamic execution
  ...makeRuleSet({ ...CB, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('cobol-dynamic-sql-built', 'SQL statement built with STRING and then prepared', 'CWE-89', 'high', 'medium',
      /\bSTRING\b[\s\S]{0,600}?\bINTO\s+([\w-]+)[\s\S]{0,2000}?\b(?:PREPARE\s+[\w-]+\s+FROM|EXECUTE\s+IMMEDIATE)\s+:\1\b/i,
      'The SQL text is concatenated with STRING from fields (often screen or file input) and then executed; a quote in a field changes the statement.',
      'Use static SQL with host variables (WHERE CUST-ID = :WS-CUST-ID), or PREPARE a statement with ? markers and EXECUTE ... USING the values.',
      [{ lang: 'cobol', code: "           STRING 'SELECT BALANCE FROM ACCOUNTS WHERE NAME = '''\n                  WS-NAME DELIMITED BY SPACE\n                  '''' DELIMITED BY SIZE\n                  INTO WS-SQL-TEXT\n           END-STRING\n           EXEC SQL PREPARE STMT1 FROM :WS-SQL-TEXT END-EXEC", line: 1 }],
      ["           MOVE 'SELECT BALANCE FROM ACCOUNTS WHERE NAME = ?' TO WS-SQL-TEXT\n           EXEC SQL PREPARE STMT1 FROM :WS-SQL-TEXT END-EXEC\n           EXEC SQL EXECUTE STMT1 USING :WS-NAME END-EXEC", "           STRING WS-FIRST DELIMITED BY SPACE ' ' WS-LAST DELIMITED BY SPACE\n                  INTO WS-FULL-NAME\n           END-STRING"],
      { spansLines: true, windowSize: 30, prefilter: /\bSTRING\b/i }),
    r('cobol-dynamic-sql-execute', 'Dynamic SQL executed from a host variable', 'CWE-89', 'medium', 'low',
      /\bEXEC\s+SQL\s+(?:EXECUTE\s+IMMEDIATE|PREPARE\s+[\w-]+\s+FROM)\s+:[\w-]+/i,
      'The statement text comes from a variable at run time. If any part of it is built from input, it can be changed; static SQL is checked at bind time and is safer.',
      'Prefer static SQL with host variables; for dynamic SQL use parameter markers (?) and EXECUTE ... USING.',
      ['           EXEC SQL EXECUTE IMMEDIATE :WS-SQL-TEXT END-EXEC', '           EXEC SQL PREPARE S1 FROM :WS-STMT END-EXEC'],
      ['           EXEC SQL SELECT BALANCE INTO :WS-BAL FROM ACCOUNTS WHERE ACCT-ID = :WS-ACCT END-EXEC'],
      { skipIfFileMatches: /\b(?:EXECUTE|OPEN)\s+[\w-]+\s+USING\b/i })
  ]),
  ...makeRuleSet({ ...CB, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('cobol-call-system', 'Operating system command run with CALL \'SYSTEM\'', 'CWE-78', 'high', 'medium',
      /\bCALL\s+['"](?:SYSTEM|C\$SYSTEM|CBL_EXEC_RUN_UNIT)['"]\s+USING\b/i,
      'The program runs a shell command; if the command field is built from input (STRING, MOVE from a screen or file), an attacker can run arbitrary commands.',
      'Avoid shelling out; if unavoidable, use a fixed command and validate every variable part against a strict pattern.',
      ["           CALL 'SYSTEM' USING WS-COMMAND", '           CALL "SYSTEM" USING BY REFERENCE WS-CMD-LINE'],
      ["           CALL 'CEEDATM' USING WS-LILIAN WS-PICSTR WS-OUT WS-FC"])
  ]),
  ...makeRuleSet({ ...CB, category: 'Unsafe Reflection', owasp: INJ, cwe: 'CWE-470' }, [
    r('cobol-dynamic-call', 'Program called by a name held in a variable', 'CWE-470', 'medium', 'low',
      /\bCALL\s+(?!['"])(?!(?:SYSTEM|CBL_\w+)\b)[A-Z][\w-]*(?=\s+(?:USING|ON\s+(?:OVERFLOW|EXCEPTION)|END-CALL)\b|\s*\.)/i,
      'The called program name is resolved at run time; if the field can be influenced by input, another (possibly attacker-supplied) load module runs with this program\'s authority.',
      'Call programs by literal name, or validate the name against a fixed list before the dynamic CALL.',
      ['           CALL WS-PROGRAM-NAME USING WS-COMMAREA', '           CALL WS-ROUTINE.'],
      ["           CALL 'ACCTUPD' USING WS-COMMAREA", '           CALL "CBL_CHECK_FILE_EXIST" USING WS-FILE WS-INFO']),
    r('cobol-cics-dynamic-program', 'CICS program or transaction started by a variable name', 'CWE-470', 'medium', 'low',
      /\bEXEC\s+CICS\s+(?:LINK|XCTL|LOAD)\s+PROGRAM\s*\(\s*(?!['"])[\w-]+\s*\)|\bEXEC\s+CICS\s+START\s+TRANSID\s*\(\s*(?!['"])[\w-]+\s*\)/i,
      'The CICS program or transaction comes from a field; if the field is filled from terminal or COMMAREA input, the user can start programs they should not reach.',
      'Use literal program and transaction names, or check the value against an allowlist and rely on CICS resource security.',
      ['           EXEC CICS LINK PROGRAM(WS-TARGET-PGM) COMMAREA(WS-AREA) END-EXEC', '           EXEC CICS START TRANSID(WS-TRAN) END-EXEC'],
      ["           EXEC CICS LINK PROGRAM('ACCTINQ') COMMAREA(WS-AREA) END-EXEC"])
  ]),

  // ================================================================ Error handling
  ...makeRuleSet({ ...CB, category: 'Improper Error Handling', owasp: LOGGING, cwe: 'CWE-391' }, [
    r('cobol-cics-nohandle', 'CICS command errors ignored with NOHANDLE', 'CWE-391', 'low', 'medium',
      /\bEXEC\s+CICS\b(?:(?!END-EXEC)[\s\S]){0,400}?\bNOHANDLE\b/i,
      'NOHANDLE suppresses every error condition of the command; unless RESP is checked, failures (NOTAUTH, LENGERR) go unnoticed and processing continues on bad data.',
      'Use RESP(WS-RESP) and test it after the command, handling NOTAUTH and other conditions explicitly.',
      ['           EXEC CICS READ FILE(\'ACCTS\') INTO(WS-REC) RIDFLD(WS-KEY) NOHANDLE END-EXEC'],
      ["           EXEC CICS READ FILE('ACCTS') INTO(WS-REC) RIDFLD(WS-KEY) RESP(WS-RESP) END-EXEC"],
      { spansLines: true, windowSize: 6, prefilter: /NOHANDLE/i, skipIfFileMatches: /\bRESP\s*\(/i }),
    r('cobol-sqlerror-continue', 'SQL errors set to CONTINUE', 'CWE-391', 'low', 'low',
      /\bEXEC\s+SQL\s+WHENEVER\s+SQLERROR\s+CONTINUE\b/i,
      'With WHENEVER SQLERROR CONTINUE every failing statement is ignored unless SQLCODE is tested after it; missed checks hide authorization failures and corrupt data flows.',
      'Test SQLCODE after each statement, or use WHENEVER SQLERROR GO TO an error paragraph that logs and stops.',
      ['           EXEC SQL WHENEVER SQLERROR CONTINUE END-EXEC'],
      ['           EXEC SQL WHENEVER SQLERROR GO TO 9999-SQL-ERROR END-EXEC'])
  ]),

  // ================================================================ Secrets and sensitive data
  ...makeRuleSet({ ...CB, category: 'Hardcoded Secrets', owasp: AUTH, cwe: 'CWE-798' }, [
    r('cobol-hardcoded-password-field', 'Password or secret field initialized with a literal', 'CWE-798', 'high', 'medium',
      new RegExp(String.raw`\b\d{2}\s+${SECRET_FIELD}\s+PIC(?:TURE)?\s+X+(?:\s*\(\s*\d+\s*\))?\s+VALUE\s+(['"])(?!(?:SPACES?|LOW-VALUES?|HIGH-VALUES?|CHANGEME|PASSWORD)\s*\1)[^'"\s]{3,}\s*\1|\bMOVE\s+(['"])[^'"\s]{3,}\s*\2\s+TO\s+${SECRET_FIELD}`, 'i'),
      'The credential is compiled into the load module and stored in the source library, where anyone with read access to either can recover it.',
      'Read credentials at run time from a protected dataset, RACF PassTickets or a secrets service, never from source.',
      ["       01  WS-DB-PASSWORD        PIC X(8) VALUE 'PAYR0LL1'.", "           MOVE 'S3CRET99' TO WS-FTP-PASSWORD"],
      ["       01  WS-DB-PASSWORD        PIC X(8) VALUE SPACES.", "           MOVE WS-INPUT-PWD TO WS-DB-PASSWORD", "       01  WS-PASSWORD-PROMPT    PIC X(20) VALUE 'ENTER PASSWORD:'."]),
    r('cobol-sql-connect-literal', 'Database CONNECT with a literal password', 'CWE-798', 'high', 'high',
      /\bCONNECT\s+(?:TO\s+[\w-]+\s+)?USER\s+(?::[\w-]+|'[^'\n]*')\s+USING\s+'[^'\n]{3,}'|\bCONNECT\s+(?::[\w-]+|'[^'\n]*')\s+IDENTIFIED\s+BY\s+'[^'\n]{3,}'/i,
      'The database password is embedded in the program source and load module.',
      'Use host variables filled at run time from a protected source (or trusted contexts / RACF) instead of literals.',
      ["           EXEC SQL CONNECT TO PAYDB USER :WS-USER USING 'Pay#2024' END-EXEC", "           EXEC SQL CONNECT :WS-USER IDENTIFIED BY 'tiger' END-EXEC"],
      ['           EXEC SQL CONNECT TO PAYDB USER :WS-USER USING :WS-PASSWORD END-EXEC'])
  ]),
  r('cobol-display-sensitive-field', 'Password or card data written with DISPLAY', 'CWE-532', 'medium', 'medium',
    /\bDISPLAY\b[^.\n]{0,120}\b[\w-]*(?:PASSWORD|PASSWD|PWD|SECRET|CVV|CVC|CARD-NUM\w*|CARD-NO|PAN|PIN-BLOCK|PIN)\b(?!\s*-)/i,
    'DISPLAY output goes to SYSOUT / the job log, which operators and many other users can read; secrets and card data must never be logged.',
    'Remove the field from DISPLAY statements or mask it (show only the last four digits).',
    ['           DISPLAY \'LOGIN FAILED FOR \' WS-USER \' PWD=\' WS-PASSWORD', '           DISPLAY \'CARD: \' WS-CARD-NUMBER'],
    ['           DISPLAY \'LOGIN FAILED FOR \' WS-USER', "           DISPLAY 'CARD ENDING ' WS-CARD-LAST4"],
    { ...CB, category: 'Sensitive Data Exposure', owasp: LOGGING }),

  // ================================================================ Cryptography and randomness
  ...makeRuleSet({ ...CB, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('cobol-icsf-des-encipher', 'ICSF DES encipher or decipher service called', 'CWE-327', 'high', 'medium',
      /\bCALL\s+['"](?:CSNBENC|CSNBDEC|CSNBENC1|CSNBDEC1|CSNBEN1|CSNBDE1)['"]/i,
      'The ICSF Encipher / Decipher callable services use DES or Triple DES, which no longer protect data adequately.',
      'Use the symmetric algorithm services with AES (CSNBSAE / CSNBSAD) and 256-bit keys.',
      ["           CALL 'CSNBENC' USING WS-RC WS-REASON WS-EXIT-LEN WS-EXIT"],
      ["           CALL 'CSNBSAE' USING WS-RC WS-REASON WS-EXIT-LEN WS-EXIT"]),
    r('cobol-icsf-weak-hash-rule', 'ICSF hash rule array set to MD5 or SHA-1', 'CWE-328', 'medium', 'medium',
      /(?<![\w-])[\w-]{0,30}RULE[\w-]{0,30}\s+PIC(?:TURE)?\s+X+(?:\s*\(\s*\d+\s*\))?\s+VALUE\s+['"](?:MD5|SHA-1|RPMD-160)\s*['"]/i,
      'The one-way hash rule selects MD5, SHA-1 or RIPEMD-160, which are broken or deprecated for integrity and password protection.',
      'Use SHA-256 or stronger (rule array value \'SHA-256 \').',
      ["       01  WS-HASH-RULE-ARRAY   PIC X(8) VALUE 'MD5     '.", "       01  WS-RULE               PIC X(8) VALUE 'SHA-1   '."],
      ["       01  WS-HASH-RULE-ARRAY   PIC X(8) VALUE 'SHA-256 '."])
  ]),
  r('cobol-random-for-secret', 'FUNCTION RANDOM used to build a secret', 'CWE-338', 'medium', 'medium',
    /\bCOMPUTE\s+[\w-]*(?:PASSWORD|PWD|PIN|TOKEN|OTP|SALT|NONCE|KEY)[\w-]*\s*(?:ROUNDED\s*)?=\s*[^.\n]{0,160}?\bFUNCTION\s+RANDOM\b/i,
    'FUNCTION RANDOM is a predictable pseudo-random generator; PINs, tokens or keys derived from it can be reproduced.',
    'Generate secrets with a cryptographic service (ICSF CSNBRNG / CSFRNG, or the platform\'s secure generator).',
    ['           COMPUTE WS-TEMP-PIN = FUNCTION RANDOM(WS-SEED) * 10000', '           COMPUTE WS-RESET-TOKEN = FUNCTION RANDOM * 99999999'],
    ["           CALL 'CSNBRNG' USING WS-RC WS-REASON WS-EXIT-LEN WS-EXIT WS-FORM WS-RANDOM", '           COMPUTE WS-SAMPLE-IDX = FUNCTION RANDOM * 100 + 1'],
    { ...CB, category: 'Insecure Randomness', owasp: CRYPTO }),

  // ================================================================ Privileges and files
  r('cobol-sql-grant-public', 'Embedded SQL grants privileges to PUBLIC', 'CWE-732', 'high', 'medium',
    /\bEXEC\s+SQL\s+GRANT\b[^;]{0,300}?\bTO\s+PUBLIC\b/i,
    'Every user of the database receives the privilege, including accounts unrelated to this application.',
    'Grant privileges to specific roles or authorization IDs.',
    ['           EXEC SQL GRANT SELECT ON PAYROLL.SALARY TO PUBLIC END-EXEC'],
    ['           EXEC SQL GRANT SELECT ON PAYROLL.SALARY TO PAYRPT END-EXEC'],
    { ...CB, category: 'Excessive Privileges', owasp: BAC }),
  r('cobol-dynamic-file-assign', 'File name assigned dynamically from a field', 'CWE-73', 'low', 'low',
    /\bASSIGN\s+(?:TO\s+)?(?:DYNAMIC|USING)\s+[\w-]+/i,
    'The data set or path is taken from a field at run time; if the field comes from input, the program can read or overwrite files it should not.',
    'Use fixed DD names / paths, or validate the field against an allowlist before OPEN.',
    ['           SELECT REPORT-FILE ASSIGN TO DYNAMIC WS-REPORT-PATH', '           SELECT IN-FILE ASSIGN USING WS-FILE-NAME'],
    ['           SELECT REPORT-FILE ASSIGN TO RPTOUT'],
    { ...CB, category: 'Path Traversal', owasp: BAC })
];
