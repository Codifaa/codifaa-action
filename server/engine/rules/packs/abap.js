'use strict';

// ABAP (SAP NetWeaver / S/4HANA): Open SQL, ADBC, ICF / BSP handlers, file and
// OS command interfaces, authorization checks. Statements end with a period and
// keywords ignore case. These rules look at the dangerous statement together
// with the evidence (string templates or && building, request fields, missing
// checks). Values that go through variables first are handled by the data-flow
// pass (taint.js, rules in taint-sinks-more.js).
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

const AB = { languages: ['abap'] };
// Values read from an HTTP request in ICF / BSP handlers.
const REQ = String.raw`(?:->|=>)\s*(?:get_form_field|get_form_fields|get_header_field|get_uri_parameter|get_query_string|get_cdata)\s*\(`;
// A value inserted into a string without cl_abap_dyn_prg escaping.
const RAW_VALUE = String.raw`(?!\s*(?:cl_abap_dyn_prg=>|escape\s*\(|sy-))`;
// statement keyword where a statement starts (line start, or after another
// statement's "." or ":"), not inside a literal or a keyword list
const STMT = String.raw`(?<=(?:^|[.:])[ \t]{0,40})`;

module.exports = [
  // ================================================================ SQL
  ...makeRuleSet({ ...AB, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('abap-dynamic-where-built', 'Dynamic WHERE condition built from a value', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`(?<![\w-])[\w-]{0,40}?(?:where|cond|clause|filter|sql)[\w-]{0,40}\s*=\s*(?:\|[^|\n]*'\s*\{${RAW_VALUE}\s*[\w-]+(?:->[\w-]+)?\s*\}\s*'|(?:\`[^\`\n]*'\`|'[^'\n]*''')\s*&&${RAW_VALUE}\s*[\w-]+)|\bCONCATENATE\b[^.]{0,200}'[^'\n]*'''\s+(?!cl_abap_dyn_prg)[\w-]+[^.]{0,200}\bINTO\s+[\w-]*(?:where|cond|clause|filter)[\w-]*`, 'i'),
      'A WHERE condition is assembled from a value placed between quotes. A value containing a quote extends the condition (OR 1 = 1) or reads other rows when the string is used in WHERE (dynamic).',
      'Prefer static WHERE clauses with host variables (WHERE name = @lv_name); if a dynamic condition is unavoidable, escape values with cl_abap_dyn_prg=>quote( ) or escape_quotes( ).',
      [
        "lv_where = |NAME = '{ lv_name }'|.",
        "lv_cond = `CARRID = '` && lv_carrid && `'`.",
        "CONCATENATE 'BUKRS = ''' lv_bukrs '''' INTO lv_where."
      ],
      [
        "lv_where = |NAME = { cl_abap_dyn_prg=>quote( lv_name ) }|.",
        "SELECT * FROM scarr WHERE carrid = @lv_carrid INTO TABLE @DATA(lt_carriers).",
        "lv_text = |Hello { lv_name }|."
      ]),
    r('abap-dynamic-where-clause', 'SELECT with a dynamic WHERE clause', 'CWE-89', 'medium', 'low',
      /\bWHERE\s*\(\s*[\w-]+(?:->[\w-]+)?\s*\)/i,
      'The WHERE condition is a string evaluated at run time. If any part of it comes from user input without escaping, the query can be widened to other rows or tables.',
      'Build the condition only from fixed fragments and values escaped with cl_abap_dyn_prg=>quote( ) or check_whitelist_str( ); prefer static WHERE clauses.',
      ['SELECT * FROM vbak WHERE (lv_where) INTO TABLE @lt_orders.', "SELECT carrid connid FROM spfli WHERE (lt_conditions) INTO TABLE @DATA(lt_flights)."],
      ['SELECT * FROM vbak WHERE vbeln = @lv_vbeln INTO TABLE @lt_orders.'],
      { skipIfFileMatches: /cl_abap_dyn_prg=>(?:quote|escape_quotes|check_whitelist|check_column_name)/i }),
    r('abap-dynamic-table-name', 'SELECT from a dynamic table name', 'CWE-89', 'medium', 'low',
      /\bFROM\s*\(\s*[\w-]+(?:->[\w-]+)?\s*\)/i,
      'The table name is chosen at run time. A user-controlled name reads any table the program can access, bypassing the authorization checks tied to the intended table.',
      'Validate the name with cl_abap_dyn_prg=>check_table_name_str( ) against an allowlist (and check S_TABU_DIS / S_TABU_NAM).',
      ['SELECT * FROM (lv_table) INTO TABLE @<lt_data>.', 'DELETE FROM (iv_tabname) WHERE (lv_where).'],
      ['SELECT * FROM scarr INTO TABLE @DATA(lt_scarr).'],
      { skipIfFileMatches: /cl_abap_dyn_prg=>check_table_name/i }),
    r('abap-adbc-sql-built', 'ADBC native SQL built from values', 'CWE-89', 'high', 'high',
      new RegExp(String.raw`->\s*(?:execute_query|execute_update|execute_ddl|execute_procedure|prepare_statement)\s*\(\s*(?:statement\s*=\s*)?(?:\|[^|\n]*\{${RAW_VALUE}|[\w-]+\s*&&|\`[^\`\n]*\`\s*&&|'[^'\n]*'\s*&&)`, 'i'),
      'Native SQL sent through ADBC (cl_sql_statement) contains values pasted into the text, so they can change the statement on the database directly.',
      'Use ADBC with ? placeholders and set_param( ) / set_param_table( ), or switch to Open SQL with host variables.',
      ["lo_result = lo_stmt->execute_query( |SELECT * FROM ZORDERS WHERE CUSTOMER = '{ lv_customer }'| ).", "lv_rows = NEW cl_sql_statement( )->execute_update( `DELETE FROM ZLOG WHERE USR = '` && lv_user && `'` )."],
      ["lo_stmt->set_param( REF #( lv_customer ) ).\nlo_result = lo_stmt->execute_query( `SELECT * FROM ZORDERS WHERE CUSTOMER = ?` )."]),
    r('abap-client-specified', 'Cross-client database access', 'CWE-284', 'medium', 'medium',
      /\bCLIENT\s+SPECIFIED\b|\bUSING\s+(?:CLIENT\s+(?!@?sy-mandt\b)|ALL\s+CLIENTS\b|CLIENTS\s+IN\b)/i,
      'The statement reads or changes data of other clients, breaking the separation between clients (often different companies or test and production data).',
      'Remove CLIENT SPECIFIED / USING CLIENT and let the system restrict access to the current client.',
      ['SELECT * FROM usr02 CLIENT SPECIFIED INTO TABLE @lt_users.', "SELECT * FROM zorders USING CLIENT '800' INTO TABLE @lt_orders."],
      ['SELECT * FROM zorders INTO TABLE @lt_orders.', 'SELECT * FROM zorders USING CLIENT @sy-mandt INTO TABLE @lt_orders.'],
      { category: 'Broken Access Control', owasp: BAC })
  ]),

  // ================================================================ OS commands and code generation
  ...makeRuleSet({ ...AB, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('abap-call-system', 'Operating system command run through CALL \'SYSTEM\'', 'CWE-78', 'high', 'high',
      /\bCALL\s+'SYSTEM'\s+ID\s+'COMMAND'/i,
      'The kernel call runs any operating system command as the SAP service user, with no logging or authorization check; with a variable command it is direct command injection.',
      'Define the command in SM69 and run it with SXPG_COMMAND_EXECUTE (authorization S_LOG_COM), without additional parameters from users.',
      ["CALL 'SYSTEM' ID 'COMMAND' FIELD lv_command ID 'TAB' FIELD lt_result."],
      ["CALL FUNCTION 'SXPG_COMMAND_EXECUTE' EXPORTING commandname = 'ZCLEANUP_TMP' TABLES exec_protocol = lt_protocol."]),
    r('abap-sxpg-dynamic-parameters', 'External OS command with dynamic additional parameters', 'CWE-78', 'high', 'medium',
      /\bCALL\s+FUNCTION\s+'(?:SXPG_COMMAND_EXECUTE|SXPG_CALL_SYSTEM)'[^.]{0,600}?\badditional_parameters\s*=\s*(?!['`])[\w-]/i,
      'Parameters appended to an SM69 command are passed to the operating system; built from user input they can add arguments or chain commands.',
      'Avoid additional_parameters, or validate them against a strict pattern and keep the SM69 command\'s "additional parameters allowed" flag off.',
      [{ lang: 'abap', code: "CALL FUNCTION 'SXPG_COMMAND_EXECUTE'\n  EXPORTING\n    commandname           = 'ZCOPY_FILE'\n    additional_parameters = lv_params\n  TABLES\n    exec_protocol         = lt_protocol.", line: 1 }],
      ["CALL FUNCTION 'SXPG_COMMAND_EXECUTE'\n  EXPORTING\n    commandname = 'ZCOPY_FILE'\n  TABLES\n    exec_protocol = lt_protocol."],
      { spansLines: true, windowSize: 12, prefilter: /SXPG_/i }),
    r('abap-open-dataset-filter', 'OPEN DATASET with a dynamic FILTER command', 'CWE-78', 'high', 'high',
      /\bOPEN\s+DATASET\b[^.]{0,300}?\bFILTER\s+(?!['`])[\w-]/i,
      'The FILTER addition runs an operating system command on the file stream; a command held in a variable can be replaced with any command.',
      'Remove FILTER or use a fixed literal command; process the file content in ABAP instead.',
      ['OPEN DATASET lv_file FOR OUTPUT IN TEXT MODE ENCODING DEFAULT FILTER lv_filter.'],
      ["OPEN DATASET lv_file FOR OUTPUT IN TEXT MODE ENCODING DEFAULT."],
      { spansLines: true, windowSize: 4, prefilter: /FILTER/i }),
    r('abap-frontend-execute-dynamic', 'Program on the user PC started with dynamic values', 'CWE-78', 'medium', 'medium',
      /\bcl_gui_frontend_services=>execute\s*\([^.]{0,400}?\b(?:application|parameter|document)\s*=\s*(?!['`])[\w-]/i,
      'The SAP GUI starts a program or document on the user\'s computer chosen at run time; manipulated values run other programs there.',
      'Start only fixed applications and validate any document path or parameter against an allowlist.',
      [{ lang: 'abap', code: "cl_gui_frontend_services=>execute(\n  EXPORTING\n    application = lv_program\n    parameter   = lv_args ).", line: 1 }],
      ["cl_gui_frontend_services=>execute(\n  EXPORTING\n    document = 'https://help.example.com/manual.pdf' )."],
      { spansLines: true, windowSize: 8, prefilter: /cl_gui_frontend_services/i })
  ]),
  ...makeRuleSet({ ...AB, category: 'Code Injection', owasp: INJ, cwe: 'CWE-94' }, [
    r('abap-generate-subroutine-pool', 'ABAP code generated at run time', 'CWE-94', 'high', 'medium',
      new RegExp(String.raw`${STMT}GENERATE\s+SUBROUTINE\s+POOL\b`, 'i'),
      'Source code built at run time is compiled and executed; any user value that reaches the generated lines runs as ABAP with the program\'s authorizations.',
      'Replace generated code with dynamic calls on fixed objects, or build the source only from constants and strictly validated identifiers.',
      ['GENERATE SUBROUTINE POOL lt_source NAME lv_prog MESSAGE lv_msg.'],
      ["PERFORM (lv_form) IN PROGRAM zfixed_forms IF FOUND."]),
    r('abap-insert-report', 'Program source written with INSERT REPORT', 'CWE-94', 'high', 'medium',
      new RegExp(String.raw`${STMT}INSERT\s+REPORT\b`, 'i'),
      'The program writes ABAP source into the repository, bypassing transport and code review; injected lines persist as executable code.',
      'Remove run-time source changes; deliver code through the transport system.',
      ['INSERT REPORT lv_name FROM lt_source.'],
      ['READ REPORT lv_name INTO lt_source.']),
    r('abap-system-call', 'Internal SYSTEM-CALL used', 'CWE-676', 'high', 'medium',
      new RegExp(String.raw`${STMT}SYSTEM-CALL\b`, 'i'),
      'SYSTEM-CALL statements are kernel internals reserved for SAP; they bypass the usual checks and can change system state.',
      'Use released APIs instead of SYSTEM-CALL.',
      ['SYSTEM-CALL OBJMGR CLONE lo_source TO lo_copy.'],
      ['lo_copy = lo_source->clone( ).'],
      { cwe: 'CWE-676' })
  ]),
  ...makeRuleSet({ ...AB, category: 'Unsafe Reflection', owasp: INJ, cwe: 'CWE-470' }, [
    r('abap-dynamic-submit', 'Report started by a dynamic name', 'CWE-470', 'medium', 'medium',
      new RegExp(String.raw`${STMT}SUBMIT\s*\(\s*[\w-]+\s*\)`, 'i'),
      'The program to run is chosen at run time; a manipulated name starts any report the user would not be allowed to start directly.',
      'Map the value to a fixed list of reports and check S_PROGRAM / the report\'s authorization group before SUBMIT.',
      ['SUBMIT (lv_report) AND RETURN.'],
      ['SUBMIT zsales_report WITH p_bukrs = lv_bukrs AND RETURN.']),
    r('abap-dynamic-function-call', 'Function module called by a dynamic name', 'CWE-470', 'medium', 'low',
      new RegExp(String.raw`${STMT}CALL\s+FUNCTION\s+(?!['\`])[\w-]+(?:->[\w-]+)?\s`, 'i'),
      'The function module name is computed at run time; if users can influence it they can call any remote-enabled or internal module.',
      'Resolve the name from a fixed mapping table and validate it before the call.',
      ['CALL FUNCTION lv_function EXPORTING iv_input = lv_input.'],
      ["CALL FUNCTION 'BAPI_USER_GET_DETAIL' EXPORTING username = lv_user."]),
    r('abap-dynamic-transformation', 'XSLT transformation chosen at run time', 'CWE-470', 'medium', 'low',
      /\bCALL\s+TRANSFORMATION\s*\(\s*[\w-]+\s*\)/i,
      'The transformation program is selected by a variable; XSLT programs can call ABAP methods, so a manipulated name runs unexpected code.',
      'Call fixed transformations (CALL TRANSFORMATION zmy_transform) or validate the name against an allowlist.',
      ['CALL TRANSFORMATION (lv_xslt) SOURCE XML lv_xml RESULT data = ls_data.'],
      ['CALL TRANSFORMATION zorder_xml SOURCE XML lv_xml RESULT data = ls_data.'])
  ]),

  // ================================================================ Authorization
  ...makeRuleSet({ ...AB, category: 'Broken Access Control', owasp: BAC }, [
    r('abap-call-transaction-without-check', 'CALL TRANSACTION explicitly skips the authorization check', 'CWE-862', 'high', 'high',
      /\bCALL\s+TRANSACTION\b[^.]{0,300}?\bWITHOUT\s+AUTHORITY-CHECK\b/i,
      'The transaction is started without checking S_TCODE, so users reach functions their roles do not grant.',
      'Use CALL TRANSACTION ... WITH AUTHORITY-CHECK.',
      ["CALL TRANSACTION 'SU01' WITHOUT AUTHORITY-CHECK."],
      ["CALL TRANSACTION 'SU01' WITH AUTHORITY-CHECK."]),
    r('abap-call-transaction-no-check-clause', 'CALL TRANSACTION without WITH AUTHORITY-CHECK', 'CWE-862', 'medium', 'medium',
      /\bCALL\s+TRANSACTION\s+(?:'[^'\n]+'|[\w-]+)(?![^.]{0,300}?\bWITH(?:OUT)?\s+AUTHORITY-CHECK\b)[^.]{0,300}\./i,
      'Without the addition, the start authorization (S_TCODE) of the called transaction is not checked in all cases, so the call can bypass role restrictions.',
      'Add WITH AUTHORITY-CHECK to every CALL TRANSACTION.',
      ["CALL TRANSACTION 'VA03' AND SKIP FIRST SCREEN.", 'CALL TRANSACTION lv_tcode USING lt_bdc MODE \'N\'.'],
      ["CALL TRANSACTION 'VA03' WITH AUTHORITY-CHECK AND SKIP FIRST SCREEN."],
      { spansLines: true, windowSize: 4, prefilter: /CALL\s+TRANSACTION/i }),
    r('abap-authority-check-dummy', 'AUTHORITY-CHECK with a DUMMY field', 'CWE-863', 'medium', 'medium',
      /\bAUTHORITY-CHECK\s+OBJECT\b[^.]{0,500}?\bDUMMY\b/i,
      'DUMMY skips the check of that field, so the user passes the check with any value of it (for example any company code or activity).',
      'Check every relevant field with the actual value (ID \'BUKRS\' FIELD lv_bukrs, ID \'ACTVT\' FIELD \'03\').',
      [{ lang: 'abap', code: "AUTHORITY-CHECK OBJECT 'F_BKPF_BUK'\n  ID 'BUKRS' DUMMY\n  ID 'ACTVT' FIELD '03'.", line: 1 }],
      ["AUTHORITY-CHECK OBJECT 'F_BKPF_BUK'\n  ID 'BUKRS' FIELD lv_bukrs\n  ID 'ACTVT' FIELD '03'."],
      { spansLines: true, windowSize: 6, prefilter: /AUTHORITY-CHECK/i }),
    r('abap-authority-check-result-ignored', 'AUTHORITY-CHECK result not evaluated', 'CWE-862', 'high', 'medium',
      /\bAUTHORITY-CHECK\s+OBJECT\b[^.]{0,500}\.(?![\s\S]{0,250}?\bsy-subrc\b)/i,
      'The check runs but sy-subrc is never tested, so the program continues even when the user lacks the authorization.',
      'Test sy-subrc immediately after AUTHORITY-CHECK and stop (MESSAGE ... TYPE \'E\' or RETURN) when it is not 0.',
      [{ lang: 'abap', code: "AUTHORITY-CHECK OBJECT 'S_TCODE' ID 'TCD' FIELD 'ZPAY'.\nPERFORM pay_out USING lv_amount.", line: 1 }],
      ["AUTHORITY-CHECK OBJECT 'S_TCODE' ID 'TCD' FIELD 'ZPAY'.\nIF sy-subrc <> 0.\n  MESSAGE e001(zpay).\nENDIF."],
      { spansLines: true, windowSize: 8, prefilter: /AUTHORITY-CHECK/i }),
    r('abap-hardcoded-user-check', 'Behavior tied to a hardcoded user name', 'CWE-284', 'high', 'high',
      /\bsy-uname\s*(?:=|EQ|<>|NE)\s*'[A-Z0-9_.@-]+'|'[A-Z0-9_.@-]+'\s*(?:=|EQ|<>|NE)\s*sy-uname\b/i,
      'Comparing sy-uname with a literal grants or denies access by user name in the code: a hidden backdoor that bypasses roles and survives user changes.',
      'Use authorization objects (AUTHORITY-CHECK) and roles instead of user names in code.',
      ["IF sy-uname = 'JSMITH'.\n  lv_admin = abap_true.\nENDIF.", "CHECK 'ADMIN01' EQ sy-uname."],
      ["AUTHORITY-CHECK OBJECT 'ZPAY_ADMIN' ID 'ACTVT' FIELD '16'.", 'ls_log-user = sy-uname.'],
      { cwe: 'CWE-284' })
  ]),

  // ================================================================ Files, web handlers, outbound HTTP
  r('abap-dataset-dynamic-path', 'Server file opened or deleted by a dynamic path without validation', 'CWE-22', 'medium', 'low',
    /\b(?:OPEN|DELETE)\s+DATASET\s+(?!['`])[\w-]+(?:->[\w-]+)?\b/i,
    'The file name is computed at run time and the program never validates it; a user-influenced name reads or deletes other files on the application server (../ or absolute paths).',
    'Validate the path with FILE_VALIDATE_NAME (logical file names) and check AUTHORITY_CHECK_DATASET before OPEN DATASET.',
    ['OPEN DATASET lv_filename FOR INPUT IN TEXT MODE ENCODING DEFAULT.', 'DELETE DATASET iv_path.'],
    ["CALL FUNCTION 'FILE_VALIDATE_NAME'\n  EXPORTING logical_filename = 'ZINTERFACE_IN'\n  CHANGING physical_filename = lv_filename.\nOPEN DATASET lv_filename FOR INPUT IN TEXT MODE ENCODING DEFAULT.", "OPEN DATASET '/usr/sap/trans/data/export.csv' FOR INPUT IN TEXT MODE ENCODING DEFAULT."],
    { ...AB, category: 'Path Traversal', owasp: BAC, skipIfFileMatches: /FILE_VALIDATE_NAME|AUTHORITY_CHECK_DATASET|FILE_GET_NAME/i }),
  ...makeRuleSet({ ...AB, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('abap-http-response-request-value', 'Request field written into the HTTP response', 'CWE-79', 'high', 'high',
      new RegExp(String.raw`->\s*(?:set_cdata|append_cdata)\s*\((?![^.]{0,300}?\bescape\s*\()[^.]{0,300}?${REQ}`, 'i'),
      'A form or query field is sent back in the response body without encoding, so a crafted link runs script in the user\'s browser.',
      'Escape values with escape( val = lv_value format = cl_abap_format=>e_xss_ml ) (or e_xss_attr / e_xss_js for the context).',
      ["server->response->set_cdata( data = |<p>Hello { server->request->get_form_field( 'name' ) }</p>| ).", "mo_response->append_cdata( mo_request->get_form_field( 'comment' ) )."],
      ["server->response->set_cdata( data = |<p>Hello { escape( val = server->request->get_form_field( 'name' ) format = cl_abap_format=>e_xss_ml ) }</p>| )."]),
    r('abap-http-response-template-unescaped', 'HTML response built with unescaped values', 'CWE-79', 'medium', 'medium',
      new RegExp(String.raw`->\s*(?:set_cdata|append_cdata)\s*\(\s*(?:data\s*=\s*)?\|[^|\n]*<[^|\n]*\{${RAW_VALUE}\s*[\w-]+(?:->[\w-]+)?\s*\}`, 'i'),
      'Values are placed into HTML without escaping; data that came from users or the database runs as script in the browser (stored or reflected XSS).',
      'Escape each value with escape( val = ... format = cl_abap_format=>e_xss_ml ), or produce JSON and render it client side.',
      ["server->response->set_cdata( data = |<td>{ ls_order-note }</td>| )."],
      ["server->response->set_cdata( data = |<td>{ escape( val = ls_order-note format = cl_abap_format=>e_xss_ml ) }</td>| )."])
  ]),
  r('abap-redirect-request-value', 'Redirect to a URL taken from the request', 'CWE-601', 'medium', 'high',
    new RegExp(String.raw`->\s*redirect\s*\(\s*(?:url\s*=\s*)?[^.]{0,120}?${REQ}`, 'i'),
    'The redirect target comes from the request, turning the service into an open redirect for phishing links.',
    'Redirect only to relative URLs of the application or to an allowlist of known targets.',
    ["server->response->redirect( url = server->request->get_form_field( 'target' ) )."],
    ["server->response->redirect( url = '/sap/bc/ui5_ui5/sap/zapp/index.html' )."],
    { ...AB, category: 'Open Redirect', owasp: BAC }),
  r('abap-http-client-request-url', 'Outbound HTTP client created from a request value', 'CWE-918', 'high', 'high',
    new RegExp(String.raw`\bcl_http_client=>create_by_url\s*\([^.]{0,300}?\burl\s*=\s*[^.]{0,120}?${REQ}`, 'i'),
    'The SAP system connects to a URL chosen by the caller, reaching internal hosts or cloud metadata from the application server (SSRF).',
    'Use RFC destinations (SM59) with fixed hosts (cl_http_client=>create_by_destination) and validate any path segment.',
    [{ lang: 'abap', code: "cl_http_client=>create_by_url(\n  EXPORTING url = server->request->get_form_field( 'feed' )\n  IMPORTING client = lo_client )." , line: 1 }],
    ["cl_http_client=>create_by_destination(\n  EXPORTING destination = 'Z_PARTNER_API'\n  IMPORTING client = lo_client )."],
    { ...AB, category: 'Server-Side Request Forgery', owasp: SSRF, spansLines: true, windowSize: 6, prefilter: /create_by_url/i }),
  r('abap-http-client-plain-http', 'Outbound HTTP connection without TLS', 'CWE-319', 'medium', 'medium',
    /\bcl_http_client=>create_by_url\s*\([^.]{0,300}?\burl\s*=\s*'http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i,
    'Data and credentials sent to this URL travel unencrypted and can be read or modified on the network.',
    'Use https:// URLs (with an SSL client PSE in STRUST) or an SM59 destination with SSL active.',
    [{ lang: 'abap', code: "cl_http_client=>create_by_url(\n  EXPORTING url = 'http://partner.example.com/api/orders'\n  IMPORTING client = lo_client ).", line: 1 }],
    ["cl_http_client=>create_by_url(\n  EXPORTING url = 'https://partner.example.com/api/orders' ssl_id = 'ANONYM'\n  IMPORTING client = lo_client )."],
    { ...AB, category: 'Insecure Transport', owasp: CRYPTO, spansLines: true, windowSize: 6, prefilter: /create_by_url/i }),
  r('abap-rfc-dynamic-destination', 'Remote function call to a dynamic destination', 'CWE-918', 'medium', 'low',
    /\bCALL\s+FUNCTION\s+'[^'\n]+'\s+(?:STARTING\s+NEW\s+TASK\s+\S+\s+)?DESTINATION\s+(?!['`]|IN\s+GROUP\b|'NONE')[\w-]+/i,
    'The RFC destination is chosen at run time; if users influence it, calls (and their data or trusted credentials) go to systems the developer did not intend.',
    'Use fixed destination names, or validate the value against a list of allowed SM59 destinations.',
    ['CALL FUNCTION \'Z_POST_INVOICE\' DESTINATION lv_dest EXPORTING is_invoice = ls_invoice.'],
    ["CALL FUNCTION 'Z_POST_INVOICE' DESTINATION 'ERP_PROD' EXPORTING is_invoice = ls_invoice."],
    { ...AB, category: 'Server-Side Request Forgery', owasp: SSRF }),

  // ================================================================ Cryptography, randomness, secrets
  ...makeRuleSet({ ...AB, category: 'Weak Cryptography', owasp: CRYPTO, cwe: 'CWE-328' }, [
    r('abap-hash-function-weak', 'Hash function module with MD5, SHA-1 or the SHA-1 default', 'CWE-328', 'medium', 'high',
      /\bCALL\s+FUNCTION\s+'CALCULATE_HASH_FOR_(?:CHAR|RAW)'(?![^.]{0,500}?\balg\s*=\s*'(?:SHA256|SHA384|SHA512)')/i,
      'CALCULATE_HASH_FOR_CHAR / RAW default to SHA-1 (or are given MD5); both are broken for integrity and far too fast for passwords.',
      'Pass alg = \'SHA256\' (or use cl_abap_message_digest with SHA256) and a salted slow KDF for passwords.',
      [{ lang: 'abap', code: "CALL FUNCTION 'CALCULATE_HASH_FOR_CHAR'\n  EXPORTING\n    data = lv_password\n  IMPORTING\n    hash = lv_hash.", line: 1 }, "CALL FUNCTION 'CALCULATE_HASH_FOR_RAW' EXPORTING alg = 'MD5' data = lv_xdata IMPORTING hash = lv_hash."],
      ["CALL FUNCTION 'CALCULATE_HASH_FOR_CHAR'\n  EXPORTING\n    alg  = 'SHA256'\n    data = lv_payload\n  IMPORTING\n    hash = lv_hash."],
      { spansLines: true, windowSize: 10, prefilter: /CALCULATE_HASH_FOR/i }),
    r('abap-message-digest-weak', 'cl_abap_message_digest with MD5 or SHA-1', 'CWE-328', 'medium', 'high',
      /\bcl_abap_(?:message_digest|hmac)=>\w+\s*\([^.]{0,400}?\bif_algorithm\s*=\s*'(?:MD5|SHA1)'/i,
      'MD5 and SHA-1 collisions are practical; digests built on them cannot protect integrity or signatures.',
      'Use if_algorithm = \'SHA256\' (or SHA512).',
      [{ lang: 'abap', code: "cl_abap_message_digest=>calculate_hash_for_char(\n  EXPORTING if_algorithm = 'MD5'\n            if_data      = lv_text\n  IMPORTING ef_hashstring = lv_hash ).", line: 1 }],
      ["cl_abap_message_digest=>calculate_hash_for_char(\n  EXPORTING if_algorithm = 'SHA256'\n            if_data      = lv_text\n  IMPORTING ef_hashstring = lv_hash )."],
      { spansLines: true, windowSize: 6, prefilter: /cl_abap_(?:message_digest|hmac)/i })
  ]),
  r('abap-random-for-secret', 'cl_abap_random used to build a secret', 'CWE-338', 'medium', 'medium',
    /(?<![\w-])[\w-]{0,40}?(?:password|passwd|pwd|token|pin|otp|salt|nonce|secret|code)[\w-]{0,40}\s*=\s*[^.]{0,200}?\bcl_abap_random(?:_int|_packed|_float|_decfloat\d*)?=>/i,
    'cl_abap_random is a pseudo-random generator for simulations; passwords, tokens and codes built with it can be predicted.',
    'Use the function module GENERATE_SEC_RANDOM (or cl_sec_random) for secret values.',
    ['lv_pin = cl_abap_random_int=>create( seed = lv_seed min = 1000 max = 9999 )->get_next( ).', 'lv_token = cl_abap_random=>create( lv_seed )->int( ).'],
    ["CALL FUNCTION 'GENERATE_SEC_RANDOM' EXPORTING length = 32 IMPORTING random = lv_token.", 'lv_index = cl_abap_random_int=>create( seed = lv_seed min = 1 max = 10 )->get_next( ).'],
    { ...AB, category: 'Insecure Randomness', owasp: CRYPTO }),
  r('abap-hardcoded-password', 'Password or secret written as a literal', 'CWE-798', 'high', 'medium',
    /\b(?:DATA|CONSTANTS)\s*:?\s*[\w-]*(?:password|passwd|pwd|secret|apikey|api_key|token)[\w-]*\s+TYPE\s+[\w-]+\s+VALUE\s+(['`])(?!(?:changeme|password|secret|x{3,}|\*{3,})\1)[^'`\n]{4,}\1|(?<![\w-])[\w-]*(?:password|passwd|pwd|secret|apikey|api_key)\s*=\s*(['`])(?!(?:changeme|password|secret|x{3,}|\*{3,})\2)[^'`\s]{4,}\2/i,
    'A credential is stored in the program source, readable by anyone with display access to the repository or a transport.',
    'Store secrets in the Secure Store (SSF / SECSTORE), an SM59 destination, or a protected customizing table read at run time.',
    ["CONSTANTS lc_password TYPE string VALUE 'Sap#Prod2024'.", "lo_client->authenticate( username = 'RFC_USER' password = 'Init1234!' ).", "DATA lv_api_key TYPE string VALUE `k3y-8f5f167f44f49`."],
    ["lo_client->authenticate( username = lv_user password = lv_password ).", "DATA lv_password TYPE string.", "CONSTANTS lc_password_field TYPE fieldname VALUE 'PASSWORD'."],
    { ...AB, category: 'Hardcoded Secrets', owasp: AUTH }),

  // ================================================================ Debugging and error handling
  r('abap-break-point', 'Break point left in the code', 'CWE-489', 'low', 'medium',
    new RegExp(String.raw`${STMT}(?:BREAK-POINT\b|BREAK\s+[\w-]+\s*\.)`, 'i'),
    'Break points stop processing and open the debugger for the users they target, exposing data and allowing variables to be changed at run time.',
    'Remove BREAK-POINT / BREAK user statements; use checkpoint groups (BREAK-POINT ID) that are inactive in production if needed.',
    ['BREAK-POINT.', 'BREAK jsmith.'],
    ['LOG-POINT ID zorders SUBKEY lv_key FIELDS ls_order.'],
    { ...AB, category: 'Sensitive Data Exposure', owasp: MISCONF }),
  r('abap-empty-catch-cx-root', 'All exceptions caught and ignored', 'CWE-396', 'low', 'medium',
    /\bCATCH\s+cx_root\b(?![^.]*##NO_HANDLER)[^.]*\.\s*(?:ENDTRY|CATCH|CLEANUP)\b/i,
    'Every exception (including authorization and database errors) is swallowed without logging, hiding failures and attacks and leaving data half-processed.',
    'Catch the specific exception classes you can handle, log the rest (cl_bali / application log) and re-raise.',
    [{ lang: 'abap', code: 'TRY.\n    lo_api->post( ls_doc ).\n  CATCH cx_root.\nENDTRY.', line: 3 }],
    ['TRY.\n    lo_api->post( ls_doc ).\n  CATCH cx_root INTO DATA(lx_error).\n    lo_log->add_exception( lx_error ).\n    RAISE EXCEPTION lx_error.\nENDTRY.'],
    { ...AB, category: 'Improper Error Handling', owasp: LOGGING, spansLines: true, windowSize: 3, prefilter: /cx_root/i })
];
