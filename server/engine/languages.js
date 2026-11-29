'use strict';

// Language registry.
//
// Answers one question: what language is this file or snippet in? Everything
// downstream (which rules apply, how comments get stripped, which taint sources
// are tracked) keys off the id returned here, so this is the one list of
// languages the engine understands.
//
// Groups:
// - general-purpose languages (JavaScript ... Dart). "c_cpp" covers C and C++
//   together since the memory-safety patterns are basically the same.
// - "sql" is for standalone .sql scripts (stored procedures, migrations, seed
//   files), checked for dynamic SQL, dangerous grants and hardcoded
//   credentials.
// - infra as code and config: Dockerfile, Terraform, YAML (Kubernetes, Docker
//   Compose, GitHub Actions, GitLab CI, CloudFormation), XML
//   (AndroidManifest.xml, web.config, Maven), HTML, JSON (package.json,
//   CloudFormation/ARM templates, IAM policies, appsettings.json), and
//   key=value config files (.properties, .env, .ini, .conf, .toml, .npmrc,
//   sshd_config...).
const LANGUAGES = [
  { id: 'javascript', label: 'JavaScript', icon: 'JS' },
  { id: 'typescript', label: 'TypeScript', icon: 'TS' },
  { id: 'python',     label: 'Python',     icon: 'PY' },
  { id: 'java',       label: 'Java',       icon: 'JV' },
  { id: 'php',        label: 'PHP',        icon: 'PHP' },
  { id: 'csharp',     label: 'C#',         icon: 'C#' },
  { id: 'go',         label: 'Go',         icon: 'GO' },
  { id: 'ruby',       label: 'Ruby',       icon: 'RB' },
  { id: 'c_cpp',      label: 'C / C++',    icon: 'C++' },
  { id: 'kotlin',     label: 'Kotlin',     icon: 'KT' },
  { id: 'swift',      label: 'Swift',      icon: 'SW' },
  { id: 'rust',       label: 'Rust',       icon: 'RS' },
  { id: 'sql',        label: 'SQL',        icon: 'SQL' },
  { id: 'shell',      label: 'Shell / Bash', icon: 'SH' },
  { id: 'scala',      label: 'Scala',      icon: 'SC' },
  { id: 'objc',       label: 'Objective-C', icon: 'OC' },
  { id: 'dart',       label: 'Dart / Flutter', icon: 'DT' },
  { id: 'vbnet',      label: 'VB.NET',     icon: 'VB' },
  { id: 'groovy',     label: 'Groovy / Jenkinsfile', icon: 'GR' },
  { id: 'perl',       label: 'Perl',       icon: 'PL' },
  { id: 'lua',        label: 'Lua',        icon: 'LUA' },
  { id: 'elixir',     label: 'Elixir',     icon: 'EX' },
  { id: 'powershell', label: 'PowerShell', icon: 'PS' },
  { id: 'solidity',   label: 'Solidity',   icon: 'SOL' },
  { id: 'apex',       label: 'Apex (Salesforce)', icon: 'APX' },
  { id: 'coldfusion', label: 'ColdFusion (CFML)', icon: 'CF' },
  { id: 'abap',       label: 'ABAP (SAP)', icon: 'ABP' },
  { id: 'cobol',      label: 'COBOL',      icon: 'CBL' },
  { id: 'vb6',        label: 'VB6 / VBA / VBScript / classic ASP', icon: 'VB6' },
  { id: 'r',          label: 'R',          icon: 'R' },
  { id: 'clojure',    label: 'Clojure',    icon: 'CLJ' },
  { id: 'erlang',     label: 'Erlang',     icon: 'ERL' },
  { id: 'fsharp',     label: 'F#',         icon: 'F#' },
  { id: 'ocaml',      label: 'OCaml',      icon: 'ML' },
  { id: 'dockerfile', label: 'Dockerfile', icon: 'DKR' },
  { id: 'terraform',  label: 'Terraform (HCL)', icon: 'TF' },
  { id: 'bicep',      label: 'Bicep (Azure)', icon: 'BCP' },
  { id: 'yaml',       label: 'YAML (Kubernetes, Compose, CI)', icon: 'YML' },
  { id: 'xml',        label: 'XML (Android, .NET, Maven)', icon: 'XML' },
  { id: 'html',       label: 'HTML',       icon: 'HTML' },
  { id: 'json',       label: 'JSON (package.json, CloudFormation, ARM)', icon: 'JSN' },
  { id: 'config',     label: 'Config (.properties, .env, .ini, .conf, .toml)', icon: 'CFG' }
];

// extension -> language id. Fast and reliable: when we have a file name, it
// wins over guessing from content.
const EXTENSION_MAP = {
  '.js': 'javascript', '.jsx': 'javascript', '.mjs': 'javascript', '.cjs': 'javascript', '.vue': 'javascript', '.svelte': 'javascript',
  '.ts': 'typescript', '.tsx': 'typescript', '.mts': 'typescript', '.cts': 'typescript',
  '.py': 'python', '.pyw': 'python',
  '.java': 'java', '.jsp': 'java',
  '.php': 'php', '.phtml': 'php',
  '.cs': 'csharp', '.cshtml': 'csharp', '.razor': 'csharp',
  '.go': 'go',
  '.rb': 'ruby', '.erb': 'ruby', '.rake': 'ruby', '.gemspec': 'ruby', '.ru': 'ruby', '.jbuilder': 'ruby', '.rbw': 'ruby', '.thor': 'ruby', '.podspec': 'ruby',
  '.c': 'c_cpp', '.h': 'c_cpp', '.cpp': 'c_cpp', '.cc': 'c_cpp', '.cxx': 'c_cpp', '.hpp': 'c_cpp', '.hh': 'c_cpp',
  '.kt': 'kotlin', '.kts': 'kotlin',
  '.swift': 'swift',
  '.rs': 'rust',
  '.sql': 'sql', '.ddl': 'sql', '.dml': 'sql', '.pgsql': 'sql', '.psql': 'sql', '.plsql': 'sql', '.pls': 'sql', '.pkb': 'sql', '.pks': 'sql',
  '.pck': 'sql', '.prc': 'sql', '.fnc': 'sql', '.trg': 'sql', '.tps': 'sql', '.tpb': 'sql',
  '.sh': 'shell', '.bash': 'shell', '.zsh': 'shell', '.ksh': 'shell',
  '.scala': 'scala', '.sc': 'scala',
  '.m': 'objc', '.mm': 'objc',
  '.dart': 'dart',
  '.vb': 'vbnet',
  '.groovy': 'groovy', '.gvy': 'groovy', '.gradle': 'groovy',
  '.pl': 'perl', '.pm': 'perl', '.cgi': 'perl',
  '.lua': 'lua',
  '.ex': 'elixir', '.exs': 'elixir', '.eex': 'elixir', '.heex': 'elixir',
  '.ps1': 'powershell', '.psm1': 'powershell', '.psd1': 'powershell',
  '.sol': 'solidity',
  '.cls': 'apex', '.trigger': 'apex',
  '.cfm': 'coldfusion', '.cfml': 'coldfusion', '.cfc': 'coldfusion',
  '.abap': 'abap',
  '.cbl': 'cobol', '.cob': 'cobol', '.cpy': 'cobol',
  '.bas': 'vb6', '.frm': 'vb6', '.vba': 'vb6', '.vbs': 'vb6', '.ctl': 'vb6', '.dsr': 'vb6', '.asp': 'vb6', '.asa': 'vb6',
  '.r': 'r',
  '.clj': 'clojure', '.cljs': 'clojure', '.cljc': 'clojure', '.edn': 'clojure',
  '.erl': 'erlang', '.hrl': 'erlang',
  '.fs': 'fsharp', '.fsx': 'fsharp', '.fsi': 'fsharp',
  '.ml': 'ocaml', '.mli': 'ocaml',
  '.bicep': 'bicep', '.bicepparam': 'bicep',
  '.dockerfile': 'dockerfile',
  '.tf': 'terraform', '.tfvars': 'terraform', '.hcl': 'terraform',
  '.yaml': 'yaml', '.yml': 'yaml',
  '.xml': 'xml', '.config': 'xml', '.plist': 'xml', '.xsl': 'xml', '.xslt': 'xml', '.csproj': 'xml', '.vbproj': 'xml', '.xaml': 'xml',
  '.html': 'html', '.page': 'html', '.component': 'html', '.cmp': 'html', '.htm': 'html', '.xhtml': 'html',
  '.ejs': 'html', '.hbs': 'html', '.handlebars': 'html', '.mustache': 'html', '.njk': 'html', '.twig': 'html', '.jinja': 'html', '.jinja2': 'html', '.j2': 'html', '.liquid': 'html',
  '.json': 'json', '.jsonc': 'json', '.json5': 'json',
  '.properties': 'config', '.env': 'config', '.ini': 'config', '.cfg': 'config', '.conf': 'config', '.cnf': 'config', '.toml': 'config'
};

// whole file name rules for files without a useful extension
const FILENAME_PATTERNS = [
  [/^(docker|container)file$/i, 'dockerfile'],
  [/\.tf\.json$/i, 'json'],
  [/^dockerfile[.-][\w.-]+$/i, 'dockerfile'],
  [/^jenkinsfile([.-][\w.-]+)?$/i, 'groovy'],
  [/^\.env([.-][\w.-]+)?$/i, 'config'],
  [/^[\w.-]+\.env(?:\.(?:example|sample|template|dist|local|dev|development|prod|production|test|staging))?$/i, 'config'],
  [/\.(?:properties|ini|conf|cfg|toml)\.(?:example|sample|template|dist)$/i, 'config'],
  [/^\.(npmrc|yarnrc|pypirc|htaccess|htpasswd|netrc|git-credentials|gitconfig|pgpass|s3cfg|dockercfg|boto|curlrc|wgetrc)$/i, 'config'],
  [/^(sshd_config|ssh_config|sudoers|pg_hba\.conf|my\.cnf|php\.ini|redis\.conf)$/i, 'config'],
  [/^(nginx|httpd|apache2?)\.conf$/i, 'config'],
  [/^(gemfile|rakefile|guardfile|podfile|fastfile|vagrantfile|berksfile|capfile)$/i, 'ruby'],
  [/^makefile$/i, 'shell'],
  [/^(rebar\.config|sys\.config|vm\.args)$|\.app\.src$/i, 'erlang'],
  [/^(project\.clj|build\.boot)$/i, 'clojure'],
  [/^\.rprofile$/i, 'r']
];

// Guessing from content, only when there's no file name (code pasted into the
// editor). Each language has a few regexes typical of its syntax, we count how
// many match and the highest score wins. Simple voting, not a parser, but good
// enough to tell Python from Go without a big detection library.
// test/rule-tests.js checks it against every example snippet.
const HEURISTICS = {
  php:        [/<\?php/i, /\$_(GET|POST|REQUEST|SESSION|COOKIE|SERVER)\b/, /->\s*\w+\s*\(/, /\becho\b/, /\$\w+\s*=/],
  python:     [/^\s*def\s+\w+\s*\(.*\):/m, /^\s*import\s+\w+/m, /^\s*from\s+[\w.]+\s+import/m, /:\s*$/m, /\bself\b/, /^\s*@\w+(\.\w+)*(\(.*\))?\s*$/m],
  java:       [/public\s+class\s+\w+/, /System\.out\.println/, /public\s+static\s+void\s+main/, /import\s+java(x)?\./, /\bnew\s+\w+\s*\(.*\)\s*;/, /@(Override|RequestMapping|GetMapping|PostMapping|Autowired)\b/,
               /\bthrows\s+[A-Z]\w*/, /\b(public|private|protected)\s+(static\s+)?(final\s+)?[\w<>[\],]+\s+[a-z]\w*\s*\([^)]*\)\s*(throws\s+[\w., ]+)?\s*\{/, /\bString\s+\w+\s*=/, /\b(ResultSet|PreparedStatement|HttpServletRequest|HttpServletResponse|ArrayList|HashMap)\b/],
  csharp:     [/using\s+System/, /namespace\s+[\w.]+/, /Console\.WriteLine/, /public\s+class\s+\w+\s*:?\s*\w*\s*\{/, /\[(HttpGet|HttpPost|ApiController|Route)\b/, /\bvar\s+\w+\s*=\s*new\s+\w+/,
               /\b(public|private|protected|internal)\s+(static\s+|async\s+|override\s+|virtual\s+)*[\w<>[\],?]+\s+[A-Z]\w*\s*\([^)]*\)\s*\{/, /\bstring\s+\w+\s*=/, /\b(IActionResult|ActionResult|HttpRequest|HttpContext|SqlCommand|SqlConnection)\b/],
  go:         [/package\s+main/, /func\s+main\s*\(/, /import\s*\(/, /:=/, /^package\s+\w+\s*$/m, /\bfunc\s+\(\w+\s+\*?\w+\)\s+\w+\s*\(/, /\bfunc\s+\w+\s*\([^):]*\)\s*(\w+|\([^)]*\))?\s*\{/],
  ruby:       [/^\s*def\s+\w+/m, /^\s*end\s*$/m, /\bputs\b/, /require\s+['"]/, /\bdo\s*\|\w+(,\s*\w+)*\|/, /^\s*class\s+\w+\s*<\s*[\w:]+/m],
  c_cpp:      [/#include\s*<.*>/, /int\s+main\s*\(/, /std::/, /printf\s*\(/, /malloc\s*\(/, /#include\s*"[\w./]+\.h"/,
               /\bchar\s*\*\s*\w+/, /\bchar\s+\w+\s*\[\s*\w*\s*\]/, /\b(strcpy|strcat|strncpy|memcpy|memset|sprintf|snprintf|fgets|sizeof)\s*\(/, /^(static\s+)?(void|int|char|size_t|unsigned|long|double|float|bool|struct\s+\w+)\s+\**\w+\s*\([^)]*\)\s*\{?\s*$/m],
  kotlin:     [/fun\s+main\s*\(/, /\bval\s+\w+\s*=/, /\bvar\s+\w+\s*:/, /println\s*\(/, /\bfun\s+\w+\s*\(/, /\bdata\s+class\b/],
  typescript: [/:\s*(string|number|boolean|any|void|unknown|never)\b/, /\binterface\s+\w+\s*(extends\s+[\w, ]+)?\{/, /export\s+type\s+/, /\bas\s+(string|number|any|unknown|const|[A-Z]\w*)\b/, /\bimport\s+type\b/,
               /\([^()]*\w\s*:\s*[\w.]+(<[^<>()]*>)?(\[\])?\s*[,)][^()]*\)?\s*(:\s*[\w<>[\]|.]+\s*)?=>/, /\b(private|public|readonly)\s+\w+\s*:\s*\w/],
  javascript: [/\bfunction\s*\(/, /=>\s*{?/, /\bconst\s+\w+\s*=/, /\blet\s+\w+\s*=/, /require\s*\(/, /console\.log/],
  swift:      [/\bfunc\s+\w+\s*\(/, /\bimport\s+(UIKit|Foundation|SwiftUI)\b/, /\bguard\s+let\b/, /\bvar\s+\w+\s*:\s*\w+/, /\bprint\s*\(/, /\bif\s+let\b/,
               /\bfunc\s+\w+\s*\(\s*(_\s+)?\w+\s*:\s*[A-Z\[]/, /\blet\s+\w+\s*=\s*"/],
  rust:       [/\bfn\s+\w+\s*\(/, /\blet\s+(mut\s+)?\w+/, /::/, /\buse\s+std::/, /\bimpl\b/, /\bmatch\s+\w+\s*\{/, /\bpub\s+fn\b/],
  // SQL gets a higher bar (see below) since SELECT / WHERE style keywords also
  // show up in other languages' comments and strings
  sql:        [/^\s*(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM|CREATE\s+(OR\s+REPLACE\s+)?(TABLE|PROCEDURE|VIEW|FUNCTION|USER|LOGIN)|ALTER\s+(TABLE|LOGIN|USER))\b/im, /\bFROM\s+\w+/i, /;\s*$/m, /\bGRANT\b/i, /^\s*(DECLARE|BEGIN|EXEC(UTE)?)\b/im],
  shell:      [/^#!\s*\/(bin|usr\/bin)\/(env\s+)?(bash|sh|zsh|ksh)/m, /^\s*(if|elif)\s*\[/m, /^\s*fi\s*$/m, /\$\{?[0-9@*]\}?/, /^\s*esac\s*$/m, /^\s*(export|echo|sudo|apt-get|curl|chmod)\s+/m],
  scala:      [/\bobject\s+\w+\s+extends\s+App\b/, /\bdef\s+main\s*\(/, /\bcase\s+class\b/, /\bimport\s+scala\./, /\bval\s+\w+\s*[:=]/, /\bdef\s+\w+\s*\([^)]*\)\s*:\s*\w+\s*=/],
  objc:       [/#import\s+[<"]/, /@interface\s+\w+/, /@implementation\s+\w+/, /\[\[?\w+\s+\w+[\]:]/, /\bNS(String|Data|URL|Dictionary|Array)\s*\*/, /@property\s*\(/],
  dart:       [/\bimport\s+'package:/, /\bvoid\s+main\s*\(\s*\)/, /\bWidget\s+build\s*\(/, /\bfinal\s+\w+\s*=/, /\bFuture<\w+>/, /\b(StatelessWidget|StatefulWidget)\b/],
  vbnet:      [/^\s*Imports\s+System/im, /\bDim\s+\w+\s+As\s+/i, /\bEnd\s+(Sub|Function|Class|Module|If)\b/i, /\b(Public|Private|Protected)\s+(Sub|Function)\s+/i],
  groovy:     [/\bpipeline\s*\{/, /\bstage\s*\(\s*['"]/, /\bdef\s+\w+\s*=/, /\bnode\s*(\(\s*['"][^'"]*['"]\s*\))?\s*\{/, /\bsh\s+['"]/, /\bsteps\s*\{/],
  perl:       [/^#!.*\bperl\b/m, /\bmy\s+[$@%]\w+/, /\buse\s+strict\s*;/, /\bsub\s+\w+\s*\{/, /\$\w+\s*=~\s*[ms]?\//],
  lua:        [/\blocal\s+\w+\s*=/, /\bfunction\s+[\w.:]+\s*\(/, /^\s*end\s*$/m, /\brequire\s*\(?\s*["']/, /~=/, /\bthen\s*$/m],
  elixir:     [/\bdefmodule\s+[\w.]+\s+do\b/, /\bdefp?\s+\w+.*\bdo\s*$/m, /\|>/, /%\{/, /\bdef\s+\w+\(.*\),\s*do:/],
  powershell: [/\$\w+\s*=\s*(Get|New|Invoke)-\w+/i, /\b(Get|Set|New|Invoke|Write|Remove|Start)-[A-Z]\w+/, /^\s*param\s*\(/im, /\$(PSScriptRoot|env:\w+|true|false|null)\b/i, /-(ErrorAction|Force|Path)\b/],
  solidity:   [/pragma\s+solidity/, /\bcontract\s+\w+(\s+is\s+[\w, ]+)?\s*\{/, /\bfunction\s+\w+\s*\([^)]*\)\s*(public|external|internal|private)/, /\bmsg\.(sender|value)\b/, /\bmapping\s*\(/],
  apex:       [/\b(public|global|private)\s+(with|without|inherited)\s+sharing\s+class\b/i, /\bDatabase\.(query|insert|update)\s*\(/i, /\bSystem\.debug\s*\(/i, /\b(ApexPages|Schema\.SObjectType|Trigger\.new)\b/, /@(AuraEnabled|RemoteAction|isTest)\b/i],
  coldfusion: [/<cf(query|output|set|if|function|component|param|include|location|file|execute|http)\b/i, /#(url|form|cgi|cookie|session|arguments|variables)\.\w+#/i, /<\/cf\w+>/i, /\bcfqueryparam\b/i],
  abap:       [/^\s*REPORT\s+\w+\s*\./im, /\bDATA\s*:?\s+\w+\s+TYPE\b/i, /\bENDMETHOD\s*\./i, /\bCALL\s+FUNCTION\s+'/i, /\bMETHOD\s+\w+\s*\./i, /\bSELECT\s+[\s\S]{0,200}?\bINTO\s+(TABLE\s+)?@?\w+/i],
  cobol:      [/\bIDENTIFICATION\s+DIVISION\b/i, /\bPROCEDURE\s+DIVISION\b/i, /\bWORKING-STORAGE\s+SECTION\b/i, /\bPIC(TURE)?\s+[X9S]/i, /\bMOVE\s+\S+\s+TO\b/i, /\bEXEC\s+(SQL|CICS)\b/i],
  vb6:        [/\bAttribute\s+VB_\w+/i, /^\s*(Public\s+|Private\s+)?(Sub|Function)\s+\w+/im, /\bEnd\s+(Sub|Function)\b/i, /\bDim\s+\w+\s+As\s+/i, /\bCreateObject\s*\(/i, /\bWScript\./i, /\bOn\s+Error\s+Resume\s+Next\b/i],
  r:          [/^\s*[\w.]+\s*<-\s*/m, /\blibrary\s*\(\s*[\w.]+\s*\)/, /\bfunction\s*\([^)]*\)\s*\{/, /\b(data\.frame|paste0?|sapply|lapply)\s*\(/, /\b(shinyServer|fluidPage|renderUI|renderText)\s*\(/],
  clojure:    [/^\s*\(ns\s+[\w.-]+/m, /\(defn-?\s+[\w-]+/, /\(def\s+[\w-]+/, /\(let\s+\[/, /\(require\s+'\[/, /\(:require\s+\[/],
  erlang:     [/^-module\(\w+\)\./m, /^-export\(\[/m, /->\s*$/m, /\bio:format\s*\(/, /\bend\.\s*$/m, /^\w+\(.*\)\s*->/m],
  fsharp:     [/^\s*open\s+System/m, /\bprintfn\s+"/, /\|>\s*\w/, /^\s*(module|namespace)\s+[\w.]+\s*$/m, /\[<\w+>\]/, /\blet\s+(mutable\s+)?\w+\s*(:\s*\w+\s*)?=/],
  ocaml:      [/;;\s*$/m, /\blet\s+rec\s+\w+/, /\bPrintf\.printf\b/, /\bmodule\s+\w+\s*=\s*struct\b/, /\bmatch\s+\w+\s+with\b/, /\blet\s+\(\)\s*=/],
  bicep:      [/\bresource\s+\w+\s+'[\w.\/-]+@\d{4}-\d{2}-\d{2}(-preview)?'/, /\bparam\s+\w+\s+(string|int|bool|object|array)\b/, /@secure\(\)/, /\btargetScope\s*=/, /\boutput\s+\w+\s+(string|int|bool|object|array)\s*=/],
  dockerfile: [/^\s*FROM\s+[\w./:@-]+/im, /^\s*(RUN|COPY|ADD|ENTRYPOINT|CMD|WORKDIR|EXPOSE|ENV|ARG|USER)\s+/m, /^\s*(RUN|CMD)\s+\[?\s*["']?(apt-get|apk|yum|pip|npm)\b/m],
  terraform:  [/\bresource\s+"[\w-]+"\s+"[\w-]+"\s*\{/, /\bprovider\s+"[\w-]+"\s*\{/, /\bvariable\s+"[\w-]+"\s*\{/, /=\s*var\.\w+/, /\bmodule\s+"[\w-]+"\s*\{/],
  yaml:       [/^apiVersion:\s*\S+/m, /^kind:\s*\w+/m, /^\s*-\s*name:\s*\S/m, /^services:\s*$/m, /^jobs:\s*$/m, /^on:\s*(\[|\w|$)/m, /^\s{2,}\w[\w-]*:\s+\S/m],
  xml:        [/^\s*<\?xml\s+version/m, /<manifest\s+xmlns:android/, /<configuration>/, /<project\s+xmlns=/, /<\/\w+>\s*$/m],
  html:       [/<!doctype\s+html/i, /<html[\s>]/i, /<(div|script|body|head|form|input|meta|link)\b/i, /<\/(div|body|html|script)>/i],
  json:       [/^\s*[{[]/, /"[\w$.-]+"\s*:\s*["{[\dtfn-]/, /^\s*[}\]]\s*$/m, /"(AWSTemplateFormatVersion|\$schema|dependencies|compilerOptions|Resources)"\s*:/],
  config:     [/^\s*[\w-]+(\.[\w-]+)+\s*[=:]/m, /^\s*\[[\w .:-]+\]\s*$/m, /^[A-Z][A-Z0-9_]+=\S*/m, /^\s*(server|location|listen)\b[^;]*[;{]\s*$/m]
};

// these need at least 2 matching signals to win, their single patterns are
// generic enough to show up in other languages' code too
const MIN_SCORE = { sql: 2, config: 2, yaml: 2, xml: 2, html: 2, lua: 2, dockerfile: 2, json: 3, coldfusion: 2, abap: 2, cobol: 2, vb6: 2, r: 2, clojure: 2, erlang: 2, fsharp: 2, ocaml: 2, bicep: 2 };

// score only counts with this marker present: a SQL script has statements at
// the start of a line, SQL text inside a Java or C# string never starts a
// line of code
const REQUIRED = {
  sql: /^\s*(SELECT|INSERT|UPDATE|DELETE|CREATE|ALTER|DROP|GRANT|REVOKE|DECLARE|BEGIN|EXEC(UTE)?|WITH|SET|USE|TRUNCATE|MERGE|CALL)\b/im,
  coldfusion: /<cf\w+|\bcfscript\b|#(?:url|form|cgi|cookie|session)\.\w+#/i,
  abap: /\.\s*$/m,
  cobol: /\b(?:IDENTIFICATION|PROCEDURE|ENVIRONMENT|DATA)\s+DIVISION\b|\bWORKING-STORAGE\b|\bPIC(?:TURE)?\s+[X9S]/i,
  vb6: /\bAttribute\s+VB_|\bWScript\.|\bCreateObject\s*\(|\bOn\s+Error\s+Resume\s+Next\b|\bADODB\./i,
  r: /<-|\blibrary\s*\(/,
  clojure: /^\s*\((?:ns|defn-?|def|let|require|defroutes)\b/m,
  erlang: /^-(?:module|export)\(/m,
  fsharp: /^\s*open\s+[\w.]+\s*$|\bprintfn\b|\|>/m,
  ocaml: /;;|\bstruct\b|\bPrintf\.printf\b/,
  bicep: /\bresource\s+\w+\s+'[^'\n]+@|\bparam\s+\w+\s+(?:string|int|bool|object|array)\b/
};

function detectFromExtension(filename) {
  if (!filename) return null;
  const base = String(filename).trim().split(/[\\/]/).pop().toLowerCase();
  for (const [pattern, lang] of FILENAME_PATTERNS) {
    if (pattern.test(base)) return lang;
  }
  const match = /\.[^.]+$/.exec(base);
  if (!match) return null;
  return EXTENSION_MAP[match[0]] || null;
}

function detectFromContent(code) {
  const scores = {};
  for (const [lang, patterns] of Object.entries(HEURISTICS)) {
    let score = 0;
    for (const pattern of patterns) {
      if (pattern.test(code)) score += 1;
    }
    if (score < (MIN_SCORE[lang] || 1)) score = 0;
    if (REQUIRED[lang] && !REQUIRED[lang].test(code)) score = 0;
    scores[lang] = score;
  }

  let best = null;
  let bestScore = 0;
  for (const [lang, score] of Object.entries(scores)) {
    if (score > bestScore) {
      best = lang;
      bestScore = score;
    }
  }

  // TS is a superset of JS, so when JS wins prefer TS as soon as there's real
  // type annotation evidence
  if (best === 'javascript' && scores.typescript >= 1) best = 'typescript';
  // Objective-C is mostly C, prefer objc once its own markers show up (#import,
  // @interface, NSString...)
  if (best === 'c_cpp' && scores.objc >= 2) best = 'objc';

  return bestScore > 0 ? best : null;
}

function detectLanguage(code, filename) {
  const byName = detectFromExtension(filename);
  // .cls is an Apex class, or a VB6/VBA class module (which starts with
  // `VERSION 1.0 CLASS` / `Attribute VB_Name`).
  if (byName === 'apex' && /\.cls$/i.test(String(filename)) && /^\s*(?:VERSION\s+1\.0\s+CLASS\b|Attribute\s+VB_)/im.test(code || '')) return 'vb6';
  return byName || detectFromContent(code || '') || 'javascript';
}

function isSupported(langId) {
  return LANGUAGES.some((l) => l.id === langId);
}

module.exports = { LANGUAGES, EXTENSION_MAP, FILENAME_PATTERNS, detectLanguage, detectFromExtension, detectFromContent, isSupported };
