'use strict';

// R: base R, DBI / RODBC / sqldf, Shiny, plumber, httr / httr2 / curl / RCurl,
// digest / openssl, yaml, xml2 / XML.
//
// Request values (Shiny input$x, plumber req$args...) are matched together with
// the sink, and string building (paste, sprintf, glue) counts as evidence next
// to the sink. Values that go through variables first are handled by the
// data-flow pass (taint.js, rules in taint-sinks-more.js).
const { makeRuleSet, r } = require('../_builder');
const { anyCaseWords } = require('../_sql');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const SSRF = 'A10:2021 – Server-Side Request Forgery (SSRF)';

const R = { languages: ['r'] };
// Shiny inputs (an upload's $datapath is a server-side temp file, not
// client text), plumber request fields and the page query string.
const REQ = String.raw`(?<![\w.$])(?<!basename\s*\(\s*)(?:input\$(?!\w+\$datapath\b)\w+|input\[\[\s*["'][^"'\n]{1,60}["']\s*\]\]|req\$(?:args|argsQuery|argsBody|argsPath|body|postBody|QUERY_STRING|HTTP_[A-Z_]+|cookies)\b|session\$clientData\$url_search)`;
// paste/sprintf/glue building a string (glue_sql and sqlInterpolate quote values).
const BUILD = String.raw`(?<![\w.])(?:paste0?|sprintf|glue::glue|glue|str_c|stringr::str_c|str_glue|stringr::str_glue)\s*\(`;
const SQL_SINK = String.raw`(?<![\w.])(?:DBI::)?(?:dbGetQuery|dbExecute|dbSendQuery|dbSendStatement|dbGetQueryAsync)\s*\(|(?<![\w.])(?:RODBC::)?(?:sqlQuery|sqlExecute)\s*\(|(?<![\w.])(?:sqldf::)?sqldf\s*\(`;
// A SQL string handed to a builder with evidence that values are pasted
// in: paste(" ... ", x), sprintf(" ... %s ", x), glue(" ... {x} ").
const sqlBuilt = (kw) =>
  String.raw`(?:(?<![\w.])(?:paste0?|str_c|stringr::str_c)\s*\(\s*(?:"[^"\n]*${kw}[^"\n]*"|'[^'\n]*${kw}[^'\n]*')\s*,|(?<![\w.])sprintf\s*\(\s*(?:fmt\s*=\s*)?(?:"[^"\n]*${kw}[^"\n]*%s|'[^'\n]*${kw}[^'\n]*%s)|(?<![\w.])(?:glue::glue|glue|str_glue|stringr::str_glue)\s*\(\s*(?:"[^"\n]*${kw}[^"\n]*\{[^}\n]+\}|'[^'\n]*${kw}[^'\n]*\{[^}\n]+\}))`;
// inside a DBI / sqldf call, SQL keywords in any case
const SQL_KW = String.raw`\b${anyCaseWords(['select', 'insert', 'update', 'delete', 'where', 'from', 'into', 'values', 'order by', 'join'])}\b`;
const SQL_STATEMENT = String.raw`\b(?:SELECT\b[^"'\n]*\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b`;

module.exports = [
  // ================================================================ SQL injection
  ...makeRuleSet({ ...R, category: 'SQL Injection', owasp: INJ, cwe: 'CWE-89' }, [
    r('r-sql-request-built', 'SQL built from a Shiny or plumber input', 'CWE-89', 'critical', 'high',
      new RegExp(String.raw`(?:${SQL_SINK})[^\n]{0,120}?${BUILD}[^\n]{0,200}?${REQ}`),
      'The user input is pasted into the SQL text, so quotes and operators in it change the query (read or modify any table).',
      'Pass values as parameters: dbGetQuery(con, "SELECT * FROM t WHERE id = ?", params = list(input$id)), or build SQL with glue_sql().',
      [
        'res <- dbGetQuery(con, paste0("SELECT * FROM users WHERE name = \'", input$name, "\'"))',
        'dbExecute(con, sprintf("DELETE FROM jobs WHERE id = %s", req$args$id))',
        'out <- DBI::dbGetQuery(pool, glue("SELECT * FROM orders WHERE region = \'{input$region}\'"))'
      ],
      [
        'res <- dbGetQuery(con, "SELECT * FROM users WHERE name = ?", params = list(input$name))',
        'out <- dbGetQuery(pool, glue_sql("SELECT * FROM orders WHERE region = {input$region}", .con = pool))',
        'dbExecute(con, "DELETE FROM jobs WHERE id = $1", params = list(req$args$id))'
      ]),
    r('r-sql-string-built', 'Query text built with paste, sprintf or glue', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`(?:${SQL_SINK})[^\n]{0,120}?${sqlBuilt(SQL_KW)}`),
      'The SQL statement is assembled from variables. When one of them holds user or file data, it can rewrite the query.',
      'Use parameters (params = list(...)) or DBI::sqlInterpolate / glue::glue_sql, which quote values for the target database.',
      ['dbGetQuery(con, paste0("SELECT * FROM sales WHERE region = \'", region, "\'"))', 'sqldf(sprintf("SELECT * FROM df WHERE name = \'%s\'", who))', 'dbExecute(con, glue("UPDATE t SET flag = 1 WHERE id = {id}"))'],
      ['dbGetQuery(con, "SELECT * FROM sales WHERE region = ?", params = list(region))', 'dbExecute(con, glue_sql("UPDATE t SET flag = 1 WHERE id = {id}", .con = con))', 'dbGetQuery(con, sprintf("SELECT * FROM t LIMIT %d", 10L))']),
    r('r-sql-assignment-built', 'SQL statement assembled into a variable with paste, sprintf or glue', 'CWE-89', 'high', 'medium',
      new RegExp(String.raw`(?<![\w.])[\w.]+\s*(?:<-|=)\s*${sqlBuilt(SQL_STATEMENT)}`, 'i'),
      'A SQL string is built from variables and executed later; any user-controlled part becomes SQL code.',
      'Keep the SQL constant with ? or $1 placeholders and pass the values with params = list(...).',
      ['sql <- paste0("SELECT * FROM users WHERE email = \'", email, "\'")', 'query <- sprintf("DELETE FROM cache WHERE key = \'%s\'", key)'],
      ['sql <- "SELECT * FROM users WHERE email = ?"', 'query <- glue_sql("DELETE FROM cache WHERE key = {key}", .con = con)', 'msg <- paste0("Selected ", n, " rows")'])
  ]),

  // ================================================================ Command and code execution
  ...makeRuleSet({ ...R, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('r-system-request', 'Shell command containing a Shiny or plumber input', 'CWE-78', 'critical', 'high',
      new RegExp(String.raw`(?<![\w.])(?:system|system2|shell|shell\.exec|pipe)\s*\([^\n]{0,200}?${REQ}`),
      'The input reaches a shell command line: characters such as ; | $( ) run arbitrary commands on the server.',
      'Do not pass input to the shell. Use processx::run(command, args = c(...)) with validated arguments, never sh -c.',
      ['system(paste("convert", input$file, "out.png"))', 'out <- system2("ping", c("-c", "1", req$args$host), stdout = TRUE)'],
      ['out <- processx::run("ping", c("-c", "1", validated_host))', 'system("uptime")']),
    r('r-system-string-built', 'Shell command built with paste, sprintf or glue', 'CWE-78', 'high', 'medium',
      new RegExp(String.raw`^(?![^\n]*\bshQuote\s*\()[^\n]*?(?<![\w.])(?:system|shell|pipe)\s*\(\s*(?:command\s*=\s*)?${BUILD}|(?<![\w.])system2\s*\(\s*["'](?:sh|bash|zsh|cmd(?:\.exe)?|powershell)["']\s*,\s*(?:args\s*=\s*)?c\s*\(\s*["'](?:-c|\/c)["']\s*,\s*${BUILD}`),
      'The command line is assembled from variables and run through the shell; metacharacters in any variable start extra commands.',
      'Call processx::run() with an argument vector, or at least wrap every variable with shQuote().',
      ['system(paste0("gzip -9 ", path))', 'system2("sh", c("-c", paste("tar czf", out, src)))'],
      ['system(paste("gzip -9", shQuote(path)))', 'processx::run("gzip", c("-9", path))'])
  ]),
  ...makeRuleSet({ ...R, category: 'Code Injection', owasp: INJ, cwe: 'CWE-95' }, [
    r('r-eval-request', 'R code from a Shiny or plumber input evaluated', 'CWE-95', 'critical', 'high',
      new RegExp(String.raw`(?<![\w.])(?:eval|evalq|eval\.parent)\s*\([^\n]{0,120}?(?:parse\s*\(\s*text\s*=\s*|str2lang\s*\(|str2expression\s*\()[^\n]{0,80}?${REQ}`),
      'The input is parsed and evaluated as R code: the user can call system(), read files or exfiltrate data from the server.',
      'Never evaluate input. Map it to allowed operations with switch() or match.arg().',
      ['result <- eval(parse(text = input$expr))', 'eval(str2lang(req$args$formula))'],
      ['result <- switch(input$op, sum = sum(x), mean = mean(x))', 'result <- eval(parse(text = "1 + 1"))']),
    r('r-eval-parse-dynamic', 'eval(parse(text = ...)) of a computed string', 'CWE-95', 'high', 'medium',
      /(?<![\w.])(?:eval|evalq)\s*\(\s*(?:base::)?(?:parse\s*\(\s*text\s*=(?!\s*["'][^"'\n]*["']\s*\))|str2lang\s*\((?!\s*["'][^"'\n]*["']\s*\))|str2expression\s*\((?!\s*["'][^"'\n]*["']\s*\)))/,
      'A string is turned into code and evaluated. If any part of it comes from a user, a file or a database, it executes as R.',
      'Replace evaluation with explicit logic (switch(), function lookups in a named list, rlang::sym for column names).',
      ['value <- eval(parse(text = paste0("df$", column)))', 'eval(str2lang(expr_text))'],
      ['value <- df[[column]]', 'eval(parse(text = "x <- 1"))']),
    r('r-source-remote', 'R code sourced from a URL or from the request', 'CWE-494', 'high', 'high',
      new RegExp(String.raw`(?<![\w.])(?:source|sys\.source|devtools::source_url|source_url)\s*\(\s*(?:file\s*=\s*)?(?:["']https?:\/\/|url\s*\(|${REQ})`),
      'The script runs code downloaded at run time (or chosen by the user): whoever controls the URL, the network or the input controls the code.',
      'Vendor the code into the project or install it as a pinned package; never source remote or user-chosen files.',
      ['source("https://raw.githubusercontent.com/org/tools/main/helpers.R")', 'source(url("http://intranet/scripts/setup.R"))', 'source(input$script)'],
      ['source("R/helpers.R")', 'source(here::here("R", "setup.R"))']),
    r('r-yaml-eval-expr', 'YAML loaded with eval.expr = TRUE', 'CWE-95', 'high', 'high',
      /(?<![\w.])(?:yaml::)?(?:yaml\.load|yaml\.load_file|read_yaml)\s*\([^\n]{0,200}\beval\.expr\s*=\s*(?:TRUE|T)\b/,
      'With eval.expr = TRUE, values tagged !expr in the YAML are evaluated as R code, so a crafted file runs commands.',
      'Load YAML with the default eval.expr = FALSE and convert values explicitly.',
      ['cfg <- yaml::read_yaml(path, eval.expr = TRUE)', 'x <- yaml.load(text, eval.expr = TRUE)'],
      ['cfg <- yaml::read_yaml(path)', 'x <- yaml.load(text, eval.expr = FALSE)']),
    r('r-render-request', 'R Markdown or knitr renders a file chosen by the request', 'CWE-94', 'high', 'high',
      new RegExp(String.raw`(?<![\w.])(?:rmarkdown::render|render|knitr::knit|knit|quarto::quarto_render)\s*\(\s*(?:input\s*=\s*)?${REQ}`),
      'Rendering runs every R chunk in the document; a user-chosen document (or path) executes arbitrary code.',
      'Render only templates shipped with the app and pass user values through params = list(...).',
      ['rmarkdown::render(input$template, output_dir = tempdir())', 'knitr::knit(req$args$doc)'],
      ['rmarkdown::render("reports/summary.Rmd", params = list(region = input$region))'])
  ]),
  r('r-dynamic-function-request', 'Function chosen by a Shiny or plumber input', 'CWE-470', 'high', 'high',
    new RegExp(String.raw`(?<![\w.])(?:do\.call|match\.fun|get|get0|getFunction|mget|exists)\s*\(\s*(?:what\s*=\s*|FUN\s*=\s*|x\s*=\s*)?${REQ}`),
    'The input names the function or object that is called or read, so the user can run system(), file functions or read any variable.',
    'Look the name up in a named list of allowed functions: handlers[[match.arg(input$op, names(handlers))]].',
    ['result <- do.call(input$fun, list(df))', 'f <- match.fun(req$args$agg)', 'value <- get(input$var)'],
    ['f <- handlers[[match.arg(input$fun, names(handlers))]]', 'result <- do.call("summary", list(df))'],
    { ...R, category: 'Unsafe Reflection', owasp: INJ }),

  // ================================================================ Deserialization
  ...makeRuleSet({ ...R, category: 'Insecure Deserialization', owasp: INTEG, cwe: 'CWE-502' }, [
    r('r-deserialize-remote', 'R objects deserialized from a URL', 'CWE-502', 'high', 'high',
      /(?<![\w.])(?:readRDS|load|unserialize|qs::qread|qread|readr::read_rds|read_rds)\s*\(\s*(?:file\s*=\s*)?(?:gzcon\s*\(\s*)?url\s*\(/,
      'RDS and RData files can contain closures and promises that execute when used; loading them from the network runs whatever the server (or a man in the middle) sends.',
      'Exchange data as CSV, JSON or Parquet and validate it; only load RDS files your own code produced.',
      ['model <- readRDS(gzcon(url("http://models.example.com/latest.rds")))', 'load(url(cache_url))'],
      ['model <- readRDS("models/latest.rds")', 'df <- jsonlite::fromJSON(httr::content(resp, "text"))']),
    r('r-deserialize-request', 'R object deserialized from request data', 'CWE-502', 'critical', 'high',
      new RegExp(String.raw`(?<![\w.])(?:readRDS|load|unserialize|qs::qread|qread|qs::qdeserialize|qdeserialize)\s*\([^\n]{0,80}?${REQ}`),
      'The client supplies serialized R data; unserializing it can execute code embedded in closures or promises.',
      'Accept JSON or CSV from clients and validate fields explicitly.',
      ['obj <- unserialize(req$body)', 'state <- readRDS(input$restore_path)'],
      ['obj <- jsonlite::fromJSON(req$postBody)', 'state <- readRDS(input$restore$datapath)'])
  ]),

  // ================================================================ XSS in Shiny / plumber
  ...makeRuleSet({ ...R, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('r-shiny-html-request', 'Shiny input rendered as raw HTML', 'CWE-79', 'high', 'high',
      new RegExp(String.raw`(?<![\w.])(?:htmltools::|shiny::)?HTML\s*\([^\n]{0,200}?${REQ}`),
      'HTML() marks the text as safe markup, so the user input is rendered without escaping and its script runs in every viewer\'s session.',
      'Render text with p(), span() or renderText(), which escape it; if markup is required, sanitize it with an allowlist first.',
      ['output$greeting <- renderUI(HTML(paste0("<b>Hello ", input$name, "</b>")))', 'tags$div(HTML(input$comment))'],
      ['output$greeting <- renderUI(tags$b(paste("Hello", input$name)))', 'tags$div(HTML("<hr>"))']),
    r('r-html-built', 'HTML() applied to a string built from variables', 'CWE-79', 'medium', 'medium',
      new RegExp(String.raw`(?<![\w.])(?:htmltools::|shiny::)?HTML\s*\(\s*${BUILD}`),
      'Text assembled from variables is declared safe HTML; values coming from users or the database are rendered unescaped (stored XSS).',
      'Build the UI with tags$ functions (they escape text) or escape values with htmltools::htmlEscape() before HTML().',
      ['HTML(paste0("<li>", row$title, "</li>"))', 'HTML(sprintf("<a href=\'%s\'>%s</a>", link, label))'],
      ['tags$li(row$title)', 'HTML(paste0("<li>", htmltools::htmlEscape(row$title), "</li>"))'],
      { skipIfFileMatches: /htmlEscape\s*\(/ }),
    r('r-dt-escape-false', 'DT table rendered without HTML escaping', 'CWE-79', 'medium', 'medium',
      /(?<![\w.])(?:DT::)?datatable\s*\([^\n]{0,300}\bescape\s*=\s*(?:FALSE|F)\b/,
      'escape = FALSE renders every cell as HTML; any user-provided value in the data runs script in the browser.',
      'Keep escape = TRUE (the default) or escape only the columns you generate yourself (escape = -c(3)).',
      ['DT::datatable(df, escape = FALSE)', 'output$tbl <- renderDT(datatable(comments, escape = FALSE, rownames = FALSE))'],
      ['DT::datatable(df)', 'DT::datatable(df, escape = TRUE)'])
  ]),
  r('r-shiny-sanitize-errors-off', 'Shiny error sanitizing turned off', 'CWE-209', 'medium', 'high',
    /\bshiny\.sanitize\.errors\s*=\s*(?:FALSE|F)\b/,
    'Full R error messages (file paths, SQL, package internals) are shown to users of the app.',
    'Keep options(shiny.sanitize.errors = TRUE) in production and log the details server side.',
    ['options(shiny.sanitize.errors = FALSE)'],
    ['options(shiny.sanitize.errors = TRUE)'],
    { ...R, category: 'Improper Error Handling', owasp: MISCONF }),

  // ================================================================ Files, SSRF, redirects
  r('r-file-request-path', 'File read or written at a path from the request', 'CWE-22', 'high', 'high',
    new RegExp(String.raw`(?<![\w.])(?:file\.path|readLines|readRDS|read\.csv|read\.table|read\.delim|readr::read_csv|read_csv|data\.table::fread|fread|readBin|file|unlink|file\.remove|file\.rename|file\.copy|writeLines|write\.csv|saveRDS|list\.files|dir\.create|readxl::read_excel|read_excel|includeHTML|includeMarkdown|normalizePath)\s*\([^\n]{0,160}?(?<!\b(?:header|sep|skip|nrows?|n_max|encoding|quote|dec|stringsAsFactors|col_names|col_types|na|delim|sheet|range|overwrite|recursive|showWarnings|append|row\.names|fileEncoding)\s*=\s*)${REQ}`),
    'The path comes from the client, so ../ sequences or absolute paths read, overwrite or delete files outside the app folder.',
    'Use basename() on the name, check it against an allowlist or pattern, and build the path under a fixed directory.',
    ['df <- read.csv(file.path("data", input$dataset))', 'readLines(req$args$path)', 'unlink(paste0("cache/", input$key))'],
    ['df <- read.csv(file.path("data", basename(input$dataset)))', 'df <- read.csv(input$upload$datapath)', 'df <- read.csv(file.path("data", "sales.csv"))', 'df <- read.csv(inFile$datapath, header = input$header, sep = input$sep)'],
    { ...R, category: 'Path Traversal', owasp: BAC }),
  r('r-archive-extract-upload', 'Uploaded archive extracted with unzip or untar', 'CWE-22', 'medium', 'low',
    new RegExp(String.raw`(?<![\w.])(?:utils::)?(?:unzip|untar)\s*\((?![^\n]*\blist\s*=\s*(?:TRUE|T)\b)[^\n]{0,200}?(?:${REQ}|input\$\w+\$datapath)`),
    'Entries of an uploaded archive can carry ../ or absolute paths and overwrite files outside the extraction folder (zip slip).',
    'List entries first (unzip(f, list = TRUE)), reject names containing .. or starting with /, then extract into a fresh temporary directory.',
    ['unzip(input$bundle$datapath, exdir = "data")', 'untar(req$args$archive, exdir = "/srv/app/plugins")'],
    ['entries <- unzip(input$bundle$datapath, list = TRUE)'],
    { ...R, category: 'Zip Slip / Archive Path Traversal', owasp: BAC }),
  r('r-http-request-url', 'Server-side HTTP request to a URL from the request', 'CWE-918', 'high', 'high',
    new RegExp(String.raw`(?<![\w.])(?:httr::)?(?:GET|POST|PUT|DELETE|HEAD|PATCH|VERB)\s*\(\s*(?:url\s*=\s*)?${REQ}|(?<![\w.])(?:httr2::)?request\s*\(\s*(?:base_url\s*=\s*)?${REQ}|(?<![\w.])(?:curl::)?(?:curl_fetch_memory|curl_fetch_disk|curl_download|curl)\s*\(\s*(?:url\s*=\s*)?${REQ}|(?<![\w.])(?:utils::)?download\.file\s*\(\s*(?:url\s*=\s*)?${REQ}|(?<![\w.])(?:RCurl::)?getURL\s*\(\s*${REQ}|(?<![\w.])url\s*\(\s*(?:description\s*=\s*)?${REQ}`),
    'The server fetches a URL chosen by the client: internal services, cloud metadata (169.254.169.254) and local files become reachable.',
    'Allow only known hosts: parse the URL with httr::parse_url(), check scheme and hostname against an allowlist, and block private ranges.',
    ['resp <- httr::GET(input$url)', 'download.file(req$args$src, destfile = tmp)', 'resp <- httr2::request(input$endpoint) |> httr2::req_perform()'],
    ['resp <- httr::GET("https://api.example.com/v1/rates", query = list(base = input$currency))', 'download.file("https://cran.r-project.org/src/contrib/PACKAGES", tmp)'],
    { ...R, category: 'Server-Side Request Forgery', owasp: SSRF }),
  r('r-plumber-redirect-request', 'plumber redirect to a URL from the request', 'CWE-601', 'medium', 'high',
    new RegExp(String.raw`\bres\$setHeader\s*\(\s*["']Location["']\s*,\s*${REQ}`),
    'The Location header is taken from the request, turning the API into an open redirect for phishing links.',
    'Redirect only to relative paths you validate or to entries of an allowlist.',
    ['res$setHeader("Location", req$args$next)'],
    ['res$setHeader("Location", "/login")'],
    { ...R, category: 'Open Redirect', owasp: BAC }),
  r('r-plumber-cors-wildcard', 'plumber response allows any origin', 'CWE-942', 'medium', 'medium',
    /\bres\$setHeader\s*\(\s*["'][Aa][Cc][Cc][Ee][Ss][Ss]-[Cc][Oo][Nn][Tt][Rr][Oo][Ll]-[Aa][Ll][Ll][Oo][Ww]-[Oo][Rr][Ii][Gg][Ii][Nn]["']\s*,\s*["']\*["']/,
    'Every website can call the API from a browser and read its responses.',
    'Return Access-Control-Allow-Origin only for an allowlist of origins.',
    ['res$setHeader("Access-Control-Allow-Origin", "*")'],
    ['res$setHeader("Access-Control-Allow-Origin", "https://dashboard.example.com")'],
    { ...R, category: 'CORS Misconfiguration', owasp: MISCONF }),

  // ================================================================ TLS, transport, supply chain
  r('r-tls-verification-disabled', 'TLS certificate verification disabled', 'CWE-295', 'high', 'high',
    /\bssl[._]?verify(?:peer|host)\s*=\s*(?:0L?|FALSE|F)\b/,
    'httr, RCurl or curl accept any certificate, so a man in the middle can read or change the traffic (including credentials).',
    'Remove ssl_verifypeer = 0 / ssl.verifypeer = FALSE; if the server uses a private CA, pass its bundle with cainfo.',
    ['httr::set_config(httr::config(ssl_verifypeer = 0L))', 'RCurl::getURL(u, ssl.verifypeer = FALSE)', 'curl::handle_setopt(h, ssl_verifyhost = 0)'],
    ['httr::set_config(httr::config(cainfo = "certs/corp-ca.pem"))', 'RCurl::getURL(u, ssl.verifypeer = TRUE)'],
    { ...R, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }),
  ...makeRuleSet({ ...R, category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-494' }, [
    r('r-packages-over-http', 'R packages installed from an http:// repository', 'CWE-494', 'high', 'high',
      /(?<![\w.])(?:install\.packages\s*\([^\n]{0,200}\brepos\s*=|options\s*\(\s*repos\s*=)\s*(?:c\s*\([^)\n]{0,120}?)?["']http:\/\//,
      'Packages are downloaded over plain HTTP, so anyone on the network path can replace them with code that runs on install and on load.',
      'Use an https:// CRAN mirror (https://cloud.r-project.org) or a pinned internal repository over HTTPS.',
      ['install.packages("dplyr", repos = "http://cran.us.r-project.org")', 'options(repos = c(CRAN = "http://cran.rstudio.com"))'],
      ['install.packages("dplyr", repos = "https://cloud.r-project.org")']),
    r('r-install-remote-unpinned', 'Package installed from a repository head without a pinned ref', 'CWE-829', 'low', 'low',
      /(?<![\w.])(?:remotes::|devtools::|pak::)?install_(?:github|gitlab|bitbucket)\s*\(\s*["'][\w.-]+\/[\w.-]+["']\s*\)/,
      'The latest commit of the branch is installed, so a compromised or changed repository silently changes the code you run.',
      'Pin a tag or commit: remotes::install_github("org/pkg@v1.2.3") (or ref = "<sha>"), or use renv to lock versions.',
      ['remotes::install_github("someuser/helpers")'],
      ['remotes::install_github("someuser/helpers@v1.4.0")', 'remotes::install_github("someuser/helpers", ref = "3f2c9e1")'],
      { cwe: 'CWE-829' }),
    r('r-download-over-http', 'File downloaded over plain HTTP', 'CWE-319', 'medium', 'medium',
      /(?<![\w.])(?:utils::)?download\.file\s*\(\s*(?:url\s*=\s*)?["']http:\/\/(?!localhost\b|127\.0\.0\.1\b)/,
      'The file travels unencrypted and can be replaced in transit; data or code downloaded this way cannot be trusted.',
      'Download over https:// and verify a checksum (tools::md5sum is not enough: use digest(file = f, algo = "sha256")).',
      ['download.file("http://example.com/data/latest.csv", "latest.csv")'],
      ['download.file("https://example.com/data/latest.csv", "latest.csv")'],
      { category: 'Insecure Transport', owasp: CRYPTO, cwe: 'CWE-319' })
  ]),

  // ================================================================ Cryptography and randomness
  ...makeRuleSet({ ...R, category: 'Weak Cryptography', owasp: CRYPTO }, [
    r('r-password-weak-hash', 'Password hashed with MD5, SHA-1 or a default digest', 'CWE-328', 'high', 'high',
      /(?<![\w.])(?:digest::)?digest\s*\((?=[^\n]{0,120}\b\w*(?:password|passwd|pwd)\w*)(?![^\n]{0,200}\balgo\s*=\s*["'](?:sha256|sha512|blake3)["'])[^\n]{0,200}\)|(?<![\w.])(?:openssl::)?(?:md5|sha1)\s*\(\s*[\w.$]*(?:password|passwd|pwd)/i,
      'digest() defaults to MD5; MD5 and SHA-1 password hashes are cracked at billions of guesses per second when the table leaks.',
      'Hash passwords with sodium::password_store() / password_verify() or bcrypt::hashpw().',
      ['hash <- digest(password)', 'h <- digest::digest(input$password, algo = "md5", serialize = FALSE)', 'stored <- openssl::sha1(user_pwd)'],
      ['hash <- sodium::password_store(password)', 'checksum <- digest(file = path, algo = "sha256")']),
    r('r-digest-weak-algorithm', 'MD5 or SHA-1 used through digest()', 'CWE-328', 'low', 'medium',
      /(?<![\w.])(?:digest::)?digest\s*\((?![^\n]{0,120}\b\w*(?:password|passwd|pwd)\w*)[^\n]{0,200}\balgo\s*=\s*["'](?:md5|sha1)["']/i,
      'MD5 and SHA-1 collisions are practical; they must not protect signatures, tokens or integrity checks an attacker can influence.',
      'Use algo = "sha256" (or sha512 / blake3) and HMAC (digest::hmac with sha256) when a key is involved.',
      ['sig <- digest(payload, algo = "md5", serialize = FALSE)'],
      ['sig <- digest(payload, algo = "sha256", serialize = FALSE)'])
  ]),
  r('r-random-for-secret', 'sample() or runif() used to build a secret', 'CWE-338', 'medium', 'medium',
    /(?<![\w.])[\w.]*(?:token|password|passwd|pwd|salt|nonce|otp|secret|api_?key|session_?id|reset_?code|verification_?code|pin_?code)[\w.]*\s*(?:<-|=)\s*[^\n]{0,150}?(?<![\w.])(?:sample|sample\.int|runif|rnorm|rbinom)\s*\(/i,
    'R\'s default generator (Mersenne Twister) is predictable from its outputs or seed, so tokens and passwords built with sample() or runif() can be guessed.',
    'Use openssl::rand_bytes() or sodium::random() and encode the bytes (openssl::base64_encode).',
    ['token <- paste(sample(c(letters, 0:9), 32, replace = TRUE), collapse = "")', 'reset_code <- floor(runif(1, 100000, 999999))'],
    ['token <- openssl::base64_encode(openssl::rand_bytes(32))', 'idx <- sample(nrow(df), 100)'],
    { ...R, category: 'Insecure Randomness', owasp: CRYPTO }),

  // ================================================================ Secrets
  ...makeRuleSet({ ...R, category: 'Hardcoded Secrets', owasp: AUTH, cwe: 'CWE-798' }, [
    r('r-hardcoded-secret', 'Password or secret written as a literal', 'CWE-798', 'high', 'medium',
      /(?<![\w.])[\w.]*(?:password|passwd|pwd|secret|api_?key|access_?key|token)\s*(?:<-|=)\s*(["'])(?!(?:changeme|change_me|password|passwd|secret|example\w*|placeholder|dummy\w*|test\w*|x{3,}|\*{3,})\1)[^"'\s]{4,}\1/i,
      'The credential is stored in the script, where everyone with the file, the repository or a shared notebook can read it.',
      'Read it at run time: Sys.getenv("DB_PASSWORD"), keyring::key_get("db"), or config files kept out of version control.',
      ['con <- dbConnect(RPostgres::Postgres(), dbname = "sales", user = "app", password = "S4les-2024!")', 'api_key <- "a8f5f167f44f4964e6c998dee827110c"', 'odbcConnect("dw", uid = "etl", pwd = "Etl#Load99")'],
      ['con <- dbConnect(RPostgres::Postgres(), dbname = "sales", user = "app", password = Sys.getenv("DB_PASSWORD"))', 'api_key <- keyring::key_get("partner_api")', 'password_label <- "Enter your password"']),
    r('r-httr-authenticate-literal', 'HTTP basic credentials written as literals', 'CWE-798', 'high', 'high',
      /(?<![\w.])(?:httr::)?authenticate\s*\(\s*(?:user\s*=\s*)?["'][^"'\n]+["']\s*,\s*(?:password\s*=\s*)?(["'])(?!(?:changeme|password|x{3,}|\*{3,})\1)[^"'\s]{4,}\1/,
      'The user name and password of the remote service are stored in the code.',
      'Pass them from the environment: authenticate(Sys.getenv("API_USER"), Sys.getenv("API_PASSWORD")).',
      ['resp <- GET(u, authenticate("svc_report", "R3port!2024"))'],
      ['resp <- GET(u, authenticate(Sys.getenv("API_USER"), Sys.getenv("API_PASSWORD")))']),
    r('r-sys-setenv-secret', 'Secret written into an environment variable in code', 'CWE-798', 'high', 'high',
      /(?<![\w.])Sys\.setenv\s*\([^\n]{0,120}\b\w*(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|_PAT)\b\s*=\s*["'][^"'\n]{6,}["']/,
      'The script sets a credential from a literal, so the secret lives in the source file even though the code reads it from the environment later.',
      'Keep the secret in .Renviron (not committed) or a secrets manager and remove Sys.setenv() with literals.',
      ['Sys.setenv(AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMIK7MDENGbPxRfiCYEXAMPLE")', 'Sys.setenv(GITHUB_PAT = "ghp_placeholder_value_123456")'],
      ['Sys.setenv(TZ = "UTC")', 'Sys.setenv(R_CONFIG_ACTIVE = "production")'])
  ]),

  // ================================================================ Files, XML, regex
  r('r-world-writable-permissions', 'File or folder made world-writable', 'CWE-732', 'medium', 'high',
    /(?<![\w.])(?:Sys\.chmod|dir\.create|file\.create)\s*\([^\n]{0,160}?["']0?[0-7]{2}[2367]["']|(?<![\w.])Sys\.umask\s*\(\s*(?:mode\s*=\s*)?["']?0{1,4}["']?\s*\)/,
    'Every local user can modify the file or folder (or every new file, with umask 0), so another account can plant data or code the app will use.',
    'Use owner-only permissions such as "0700" for folders and "0600" for files.',
    ['Sys.chmod("output/report.csv", mode = "0666")', 'dir.create("cache", mode = "0777")', 'Sys.umask("000")'],
    ['Sys.chmod("output/report.csv", mode = "0640")', 'dir.create("cache", mode = "0700")'],
    { ...R, category: 'Insecure File Permissions', owasp: BAC }),
  r('r-predictable-temp-file', 'Fixed file name written under /tmp', 'CWE-377', 'low', 'medium',
    /(?<![\w.])(?:writeLines|write\.csv|write\.table|saveRDS|save|cat|sink|file\.create|download\.file|readr::write_csv|write_csv)\s*\([^\n]{0,160}?["']\/tmp\/[\w.-]+["']/,
    'A shared /tmp path with a fixed name can be pre-created or linked by another user to read or redirect what the script writes.',
    'Use tempfile() / tempdir(), which create unique, private paths.',
    ['write.csv(df, "/tmp/export.csv")', 'saveRDS(model, file = "/tmp/model.rds")'],
    ['write.csv(df, tempfile(fileext = ".csv"))'],
    { ...R, category: 'Insecure Temporary File', owasp: BAC }),
  r('r-xml-entity-expansion', 'XML parsed with entity substitution or DTD loading enabled', 'CWE-611', 'high', 'high',
    /(?<![\w.])(?:xml2::)?read_xml\s*\([^\n]{0,200}\boptions\s*=\s*[^\n]{0,80}["'](?:NOENT|DTDLOAD|DTDATTR)["']|(?<![\w.])(?:XML::)?(?:xmlParse|xmlTreeParse|xmlInternalTreeParse|htmlParse)\s*\([^\n]{0,200}\breplaceEntities\s*=\s*(?:TRUE|T)\b/,
    'Entity substitution with DTD loading lets a crafted document read local files or reach internal URLs (XXE) and expand entities exponentially.',
    'Parse untrusted XML with the defaults (no NOENT / DTDLOAD, replaceEntities = FALSE).',
    ['doc <- xml2::read_xml(body, options = c("NOBLANKS", "NOENT"))', 'doc <- XML::xmlParse(txt, replaceEntities = TRUE)'],
    ['doc <- xml2::read_xml(body, options = "NOBLANKS")', 'doc <- XML::xmlParse(txt)'],
    { ...R, category: 'XXE', owasp: MISCONF }),
  r('r-regex-from-request', 'Regular expression taken from the request', 'CWE-1333', 'medium', 'medium',
    new RegExp(String.raw`(?<![\w.])(?:grepl?|regexpr|gregexpr|sub|gsub)\s*\(\s*(?:pattern\s*=\s*)?${REQ}(?=[^\n]{0,200}\bperl\s*=\s*(?:TRUE|T)\b)|(?<![\w.])(?:stringr::)?str_(?:detect|replace(?:_all)?|extract(?:_all)?|match|split|count|subset|which|locate)\s*\([^,\n]{1,80},\s*(?:pattern\s*=\s*)?${REQ}`),
    'A user-supplied pattern runs on a backtracking engine (PCRE or ICU); a crafted expression can hang the R session (ReDoS) or match more than intended.',
    'Match user text literally with fixed = TRUE or stringr::fixed(), or validate the pattern against a small allowed syntax.',
    ['hits <- grepl(input$pattern, df$text, perl = TRUE)', 'df[str_detect(df$name, input$q), ]'],
    ['hits <- grepl(input$pattern, df$text, fixed = TRUE)', 'df[str_detect(df$name, fixed(input$q)), ]'],
    { ...R, category: 'Regular Expression Injection (ReDoS)', owasp: INJ })
];
