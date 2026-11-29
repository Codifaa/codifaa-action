'use strict';

// Taint sinks for the second wave of languages: Classic ASP / VBScript / VB6,
// ColdFusion (CFML), R (Shiny, plumber), F# (ASP.NET Core, Giraffe, Saturn,
// Falco), OCaml (Dream), Erlang (Cowboy) and ABAP (ICF / BSP handlers, reports).
//
// Same format as the groups in taint-sinks.js (see the comment there), each
// entry is merged into the group with the same key. These languages are read
// through their language view (taint.js), so the sink patterns match the view:
// - CFML: #x# in a string reads " & x & ", <cfset x = y> reads x = y, and a
//   <cfoutput> block is checked on its own view (viewSinks)
// - ABAP: "." ending a statement reads ";", string templates |a{ x }b| read `a`
//   && x && `b`
// - Erlang: binaries <<a, b>> read <{a, b}>
// - F# / OCaml: ' and ` are blanks
//
// Every case is prefixed with SOURCE_LINES[language] (a request value in
// `tainted`, `Tainted` in Erlang).

const SOURCE_LINES = {
  vb6:        'tainted = Request.QueryString("q")',
  coldfusion: '<cfset tainted = url.q>',
  r:          'tainted <- input$q',
  fsharp:     'let tainted = ctx.Request.Query.["q"].ToString()',
  ocaml:      'let tainted = Dream.param request "q" in',
  erlang:     'Tainted = cowboy_req:binding(q, Req0),',
  abap:       "DATA(tainted) = server->request->get_form_field( 'q' )."
};

const GROUPS = {
  // ------------------------------------------------------------------
  sqli: {
    // ADODB .Open also opens XMLHTTP requests, only SQL text counts
    context: { vb6: /\b(?:SELECT|INSERT|UPDATE|DELETE|EXEC|EXECUTE|FROM|WHERE|MERGE|CALL)\b/i },
    argIndex: {
      coldfusion: 0,
      fsharp: 0,
      r: (sink) => (/^sqldf/.test(sink) ? 0 : 1),
      erlang: (sink) => (/^pgo:/.test(sink) ? 0 : 1)
    },
    sinks: {
      vb6: /(?<!\bServer)\.(?:Execute|Open|OpenRecordset)\b|\.CommandText\s*=|\bDoCmd\.RunSQL\b/i,
      coldfusion: /\bqueryExecute\s*\(|\.setSQL\s*\(|\bnew\s+Query\s*\(|\bormExecuteQuery\s*\(/i,
      r: /\b(?:DBI::)?(?:dbGetQuery|dbSendQuery|dbExecute|dbSendStatement)\s*\(|\b(?:RODBC::)?sqlQuery\s*\(|\bsqldf\s*\(/,
      fsharp: /\bnew\s+(?:Sql|Npgsql|MySql|SQLite|Sqlite|Odbc|OleDb|Oracle)Command\s*\(|(?<![\w.])(?:Sql|Npgsql|MySql|SQLite|Sqlite|Odbc|OleDb|Oracle)Command\s*\(|\.CommandText\s*<-|\.(?:Query|QueryAsync|QueryFirst\w*|QuerySingle\w*|Execute|ExecuteAsync|ExecuteScalar\w*|FromSqlRaw|ExecuteSqlRaw\w*|SqlQueryRaw)\s*(?:<[^<>()\n]{0,80}>)?\s*\(|\bSql\.query\b/,
      ocaml: /#exec\b|\bSqlite3\.(?:exec|exec_no_headers|exec_not_null|prepare)\b|\bMysql\.exec\b|\bPostgresql\.\w*exec\w*\b|\bCaqti_(?:request|query)\.\w+|\bPgx\.execute\w*\b/,
      erlang: /\bepgsql:(?:squery|equery|prepared_query|parse)\s*\(|\bpgo:query\s*\(|\bmysql:query\s*\(|\bodbc:(?:sql_query|param_query)\s*\(|\bemysql:execute\s*\(|\besqlite3:(?:q|exec|prepare)\s*\(/
    },
    directSinks: {
      // Dynamic tokens: SELECT ... FROM (lv_table) WHERE (lv_where), ADBC.
      abap: /(?<![\w>-])(?:FROM|JOIN|WHERE|ORDER\s+BY|GROUP\s+BY|HAVING|SET|UPDATE|MODIFY|FIELDS|DELETE\s+FROM|INSERT\s+INTO)\s*\(\s*[\w>-]+\s*\)|\bEXEC\s+SQL\b|->\s*execute_(?:query|update|ddl)\s*\(/i
    },
    cases: {
      vb6: {
        bad: ['sql = "SELECT * FROM users WHERE name = \'" & tainted & "\'"\nSet rs = conn.Execute(sql)', 'q = "DELETE FROM cart WHERE id = " & tainted\ncmd.CommandText = q', 'strSQL = "SELECT * FROM t WHERE a = \'" & Trim(tainted) & "\'"\nSet rs = conn.Execute(strSQL)'],
        good: ['Set rs = conn.Execute("SELECT * FROM items WHERE id = " & CLng(tainted))', 'cmd.CommandText = "SELECT * FROM users WHERE name = ?"\ncmd.Parameters.Append cmd.CreateParameter("name", 200, 1, 50, tainted)', 'u = "https://api.example.com/q?s=" & tainted\nxhr.Open "GET", u, False']
      },
      coldfusion: {
        bad: ['<cfset sql = "SELECT * FROM users WHERE name = \'#tainted#\'">\n<cfset rs = queryExecute(sql)>', '<cfscript>\n  sql = "DELETE FROM cart WHERE id = " & tainted;\n  queryExecute(sql);\n</cfscript>'],
        good: ['<cfset rs = queryExecute("SELECT * FROM users WHERE name = :name", {name: {value: tainted, cfsqltype: "cf_sql_varchar"}})>', '<cfset rs = queryExecute("SELECT * FROM t WHERE id = " & val(tainted))>']
      },
      r: {
        bad: ['sql <- paste0("SELECT * FROM users WHERE name = \'", tainted, "\'")\nres <- dbGetQuery(con, sql)', 'res <- dbGetQuery(con, sprintf("SELECT * FROM t WHERE id = %s", tainted))'],
        good: ['res <- dbGetQuery(con, "SELECT * FROM users WHERE name = ?", params = list(tainted))', 'res <- dbGetQuery(con, glue_sql("SELECT * FROM users WHERE name = {tainted}", .con = con))', 'res <- dbGetQuery(con, paste0("SELECT * FROM t WHERE id = ", as.integer(tainted)))']
      },
      fsharp: {
        bad: ['let sql = "SELECT * FROM Users WHERE Name = \'" + tainted + "\'"\nuse cmd = new SqlCommand(sql, conn)', 'let users = conn.Query<User>($"SELECT * FROM Users WHERE Name = \'{tainted}\'")'],
        good: ['use cmd = new SqlCommand("SELECT * FROM Users WHERE Name = @name", conn)\ncmd.Parameters.AddWithValue("@name", tainted) |> ignore', 'let users = conn.Query<User>("SELECT * FROM Users WHERE Name = @Name", {| Name = tainted |})']
      },
      ocaml: {
        bad: ['let sql = "SELECT id FROM notes WHERE owner = \'" ^ tainted ^ "\'" in\nlet res = conn#exec sql in', 'let _ = Sqlite3.exec db (Printf.sprintf "DELETE FROM notes WHERE id = \'%s\'" tainted) in'],
        good: ['let res = conn#exec ~params:[| tainted |] "SELECT id FROM notes WHERE owner = $1" in', 'let res = conn#exec (Printf.sprintf "SELECT id FROM notes LIMIT %d" (int_of_string tainted)) in']
      },
      erlang: {
        bad: ['Sql = "SELECT id FROM orders WHERE customer = \'" ++ binary_to_list(Tainted) ++ "\'",\n{ok, _, Rows} = epgsql:squery(C, Sql),', '{ok, _, Rows} = epgsql:squery(C, <<"SELECT id FROM orders WHERE customer = \'", Tainted/binary, "\'">>),'],
        good: ['{ok, _, Rows} = epgsql:equery(C, "SELECT id FROM orders WHERE customer = $1", [Tainted]),']
      },
      abap: {
        bad: ["DATA(lv_where) = |name = '{ tainted }'|.\nSELECT * FROM zusers WHERE (lv_where) INTO TABLE @DATA(lt_users).", 'SELECT * FROM (tainted) INTO TABLE @DATA(lt_rows).'],
        good: ['SELECT * FROM zusers WHERE name = @tainted INTO TABLE @DATA(lt_users).', 'DATA(lv_where) = |name = { cl_abap_dyn_prg=>quote( tainted ) }|.\nSELECT * FROM zusers WHERE (lv_where) INTO TABLE @DATA(lt_users).']
      }
    }
  },
  // ------------------------------------------------------------------
  xss: {
    directSinks: {
      vb6: /\bResponse\.Write\b|<%=/i,
      coldfusion: /\bwriteOutput\s*\(|\bwriteDump\s*\((?![^;]*\boutput\s*=\s*["'](?!browser\b))/i,
      r: /(?<![\w.$])HTML\s*\(|\bhtmltools::HTML\s*\(/,
      fsharp: /\b(?:htmlString|rawText|WriteHtmlStringAsync)\b|\bText\.raw\b|\bResponse\.ofHtml(?:String)?\b|\bHtml\.Raw\s*\(|(?<![\w.])HtmlString\s*\(/,
      ocaml: /\bDream\.html\b|\b(?:Tyxml\.)?Html\.Unsafe\.data\b/,
      erlang: /\bcowboy_req:reply\s*\([^)]*text\/html/,
      abap: /->\s*(?:set_cdata|append_cdata)\s*\(/i
    },
    // The text a <cfoutput> block writes to the page: #expr# is printed.
    viewSinks: {
      coldfusion: {
        view: 'output',
        directSinks: /#[^#\s][^#\n]*#/,
        unless: /<cfcontent\b[^>]*\btype\s*=\s*["'](?:application\/json|text\/plain|text\/csv|application\/xml|text\/xml)/i
      }
    },
    cases: {
      vb6: {
        bad: ['Response.Write "<p>Hello " & tainted & "</p>"', '%>\n<p>Hello <%= tainted %></p>'],
        good: ['Response.Write Server.HTMLEncode(tainted)', 'Response.Write CLng(tainted)', '%>\n<p><%= Server.HTMLEncode(tainted) %></p>']
      },
      coldfusion: {
        bad: ['<cfoutput><p>Hello #tainted#</p></cfoutput>', '<cfoutput>\n  <a href="search.cfm?q=#tainted#">again</a>\n</cfoutput>', '<cfscript>\n  writeOutput("<p>Hello " & tainted & "</p>");\n</cfscript>'],
        good: ['<cfoutput><p>Hello #encodeForHTML(tainted)#</p></cfoutput>', '<cfoutput><p>Length: #len(tainted)#</p></cfoutput>', '<p>Hello #tainted#</p>']
      },
      r: {
        bad: ['output$greeting <- renderUI(HTML(paste0("<p>Hello ", tainted, "</p>")))', 'msg <- paste0("<b>", tainted, "</b>")\noutput$m <- renderUI(HTML(msg))'],
        good: ['output$greeting <- renderUI(HTML(paste0("<p>Hello ", htmlEscape(tainted), "</p>")))', 'output$greeting <- renderText(paste("Hello", tainted))']
      },
      fsharp: {
        bad: ['htmlString ("<p>Hello " + tainted + "</p>") next ctx', 'let page = $"<h1>{tainted}</h1>"\nreturn! ctx.WriteHtmlStringAsync page'],
        good: ['text tainted next ctx', 'htmlString ("<p>Hello " + WebUtility.HtmlEncode tainted + "</p>") next ctx']
      },
      ocaml: {
        bad: ['Dream.html ("<p>Hello " ^ tainted ^ "</p>")', 'let page = Printf.sprintf "<h1>%s</h1>" tainted in\nDream.html page'],
        good: ['Dream.html ("<p>Hello " ^ Dream.html_escape tainted ^ "</p>")', 'Dream.respond ~headers:[ ("Content-Type", "text/plain") ] tainted']
      },
      erlang: {
        bad: ['Body = <<"<p>Hello ", Tainted/binary, "</p>">>,\nReq = cowboy_req:reply(200, #{<<"content-type">> => <<"text/html">>}, Body, Req0),'],
        good: ['Req = cowboy_req:reply(200, #{<<"content-type">> => <<"application/json">>}, jsx:encode(#{q => Tainted}), Req0),', 'Req = cowboy_req:reply(200, #{<<"content-type">> => <<"text/html">>}, <<"<p>Hello</p>">>, Req0),']
      },
      abap: {
        bad: ['DATA(lv_html) = |<p>Hello { tainted }</p>|.\nserver->response->set_cdata( data = lv_html ).'],
        good: ['DATA(lv_html) = |<p>Hello { escape( val = tainted format = cl_abap_format=>e_xss_ml ) }</p>|.\nserver->response->set_cdata( data = lv_html ).']
      }
    }
  },
  // ------------------------------------------------------------------
  'command-injection': {
    sinks: {
      fsharp: /\.Arguments\s*<-|(?<![\w.])(?:new\s+)?ProcessStartInfo\s*\(/
    },
    directSinks: {
      vb6: /(?<![.\w])Shell\b(?=\s*\(?\s*[\w"])|(?<=\w)(?<!Application)\.(?:Run|Exec)\b(?=\s*\(?\s*[\w"])|\bShellExecute[AW]?\b/i,
      coldfusion: /<cfexecute\b|\bcfexecute\s*\(|\.getRuntime\s*\(\s*\)\s*\.exec\s*\(/i,
      r: /(?<![\w.$])(?:system|system2|shell|pipe)\s*\(/,
      fsharp: /\bProcess\.Start\s*\(/,
      ocaml: /\b(?:Sys\.command|Unix\.system|Unix\.open_process(?:_in|_out|_full)?|Lwt_process\.shell)\b/,
      erlang: /\bos:cmd\s*\(|\bopen_port\s*\(\s*\{\s*spawn\s*,/,
      abap: /\bCALL\s+'SYSTEM'|\bSXPG_(?:COMMAND_EXECUTE|CALL_SYSTEM|COMMAND_EXECUTE_LONG)\b|=>\s*execute\s*\(|\bOPEN\s+DATASET\b[^;\n]*\bFILTER\b/i
    },
    cases: {
      vb6: {
        bad: ['cmd = "nslookup " & tainted\nSet sh = CreateObject("WScript.Shell")\nsh.Run cmd, 0, True', 'Shell "cmd /c ping " & tainted, vbHide'],
        good: ['Set sh = CreateObject("WScript.Shell")\nsh.Run "cmd /c ping -n 1 127.0.0.1", 0, True', 'Application.Run "Macro1", tainted']
      },
      coldfusion: {
        bad: ['<cfexecute name="#tainted#" timeout="10"></cfexecute>', '<cfset args = "/c nslookup " & tainted>\n<cfexecute name="cmd.exe" arguments="#args#" timeout="10"></cfexecute>'],
        good: ['<cfexecute name="C:\\tools\\report.exe" arguments="--daily" timeout="10"></cfexecute>']
      },
      r: {
        bad: ['system(paste("convert", tainted, "out.png"))', 'cmd <- paste0("ping -c 1 ", tainted)\nout <- system(cmd, intern = TRUE)'],
        good: ['system(paste("convert", shQuote(tainted), "out.png"))', 'out <- processx::run("ping", c("-c", "1", tainted))']
      },
      fsharp: {
        bad: ['Process.Start(tainted) |> ignore', 'let psi = ProcessStartInfo("cmd.exe", "/c ping " + tainted)'],
        good: ['Process.Start("notepad.exe") |> ignore', 'let psi = ProcessStartInfo("ping", "-n 1 example.com")']
      },
      ocaml: {
        bad: ['let code = Sys.command ("convert " ^ tainted ^ " out.png") in', 'let cmd = "nslookup " ^ tainted in\nlet ic = Unix.open_process_in cmd in'],
        good: ['let code = Sys.command "uptime" in', 'let ic = Unix.open_process_in (Filename.quote_command "nslookup" [ tainted ]) in']
      },
      erlang: {
        bad: ['Cmd = "nslookup " ++ binary_to_list(Tainted),\nOut = os:cmd(Cmd),'],
        good: ['Out = os:cmd("uptime"),']
      },
      abap: {
        bad: ["CALL FUNCTION 'SXPG_COMMAND_EXECUTE'\n  EXPORTING\n    commandname           = 'ZPING'\n    additional_parameters = tainted."],
        good: ["CALL FUNCTION 'SXPG_COMMAND_EXECUTE'\n  EXPORTING\n    commandname = 'ZPING'."]
      }
    }
  },
  // ------------------------------------------------------------------
  'path-traversal': {
    // Only the path argument counts (file:write_file(Path, Data), writeLines(text, path)).
    argIndex: {
      erlang: 0,
      fsharp: 0,
      coldfusion: 0,
      r: (sink) => (/^(?:readr::)?(?:writeLines|saveRDS|write\.csv)/.test(sink) ? 1 : 0)
    },
    directSinks: {
      vb6: /\.(?:OpenTextFile|CreateTextFile|DeleteFile|DeleteFolder|CopyFile|MoveFile|CopyFolder|MoveFolder|GetFile|GetFolder|LoadFromFile|SaveToFile)\b|\bServer\.MapPath\b|\bResponse\.WriteFile\b|^\s*Open\s+\S[^\n]*\bFor\s+(?:Input|Output|Append|Binary|Random)\b/i,
      coldfusion: /<cfinclude\b|<cfmodule\b|<cffile\b|<cfcontent\b|<cfdirectory\b|\bfile(?:Read|ReadBinary|Write|Append|Delete|Move|Copy|Open|SetAttribute)\s*\(|\bdirectory(?:List|Delete|Create|Rename)\s*\(|\bspreadsheetRead\s*\(|\bimageRead\s*\(|\bexpandPath\s*\(/i,
      r: /(?<![\w.$])(?:readr::)?(?:readLines|readRDS|read\.csv2?|read\.table|read\.delim|read_csv|read_tsv|read_lines|read_file|load|source|file|unlink|file\.remove|file\.copy|file\.rename|writeLines|saveRDS|write\.csv|includeHTML|includeMarkdown|includeText|readBin|include_file)\s*\(/,
      fsharp: /\bFile\.(?:ReadAllText|ReadAllBytes|ReadAllLines|ReadLines|Open|OpenRead|OpenWrite|OpenText|WriteAllText|WriteAllBytes|WriteAllLines|AppendAllText|Delete|Copy|Move|Create)\b|(?<![\w.])(?:new\s+)?(?:FileStream|FileInfo)\s*\(|(?<![\w.])(?:new\s+)?(?:StreamReader|StreamWriter)\s*\((?!\s*[\w.]*(?:Body|Stream|stream|BaseStream|InputStream|OutputStream)\b)|\bDirectory\.(?:GetFiles|Delete|EnumerateFiles)\b|\bstreamFile\b|\bResults\.File\b|\bPhysicalFile\s*\(/,
      ocaml: /\b(?:open_in(?:_bin|_gen)?|open_out(?:_bin|_gen)?|In_channel\.(?:with_open_\w+|open_\w+)|Out_channel\.(?:with_open_\w+|open_\w+)|Sys\.remove|Sys\.rename|Unix\.unlink|Unix\.openfile|Lwt_io\.(?:with_file|open_file|lines_of_file|chars_of_file))\b/,
      erlang: /\bfile:(?:read_file|write_file|open|delete|consult|read_file_info|copy|rename|del_dir|list_dir|path_consult)\s*\(|\bfilelib:(?:wildcard|fold_files)\s*\(|\{\s*sendfile\s*,/,
      // TRANSFER data TO file: only the file after TO is the path
      abap: /\b(?:OPEN|DELETE|READ)\s+DATASET\b|(?<=\bTRANSFER\b[^;\n]{1,200})\bTO\b/i
    },
    cases: {
      vb6: {
        bad: ['p = Server.MapPath("files/" & tainted)', 'Set f = fso.OpenTextFile(tainted, 1)'],
        good: ['Set f = fso.OpenTextFile(Server.MapPath("data/" & fso.GetFileName(tainted)), 1)', 'p = Server.MapPath("files/manual.pdf")']
      },
      coldfusion: {
        bad: ['<cfinclude template="pages/#tainted#.cfm">', '<cfset content = fileRead(expandPath("./files/") & tainted)>'],
        good: ['<cfinclude template="pages/home.cfm">', '<cfset content = fileRead(expandPath("./files/") & getFileFromPath(tainted))>']
      },
      r: {
        bad: ['df <- read.csv(file.path("data", tainted))', 'txt <- readLines(tainted)'],
        good: ['df <- read.csv(file.path("data", basename(tainted)))', 'df <- read.csv("data/sales.csv")']
      },
      fsharp: {
        bad: ['let text = File.ReadAllText(Path.Combine(root, tainted))', 'let text = File.ReadAllText tainted'],
        good: ['let text = File.ReadAllText(Path.Combine(root, Path.GetFileName(tainted)))', 'let text = File.ReadAllText "config.json"']
      },
      ocaml: {
        bad: ['let ic = open_in (Filename.concat "uploads" tainted) in', 'let data = In_channel.with_open_bin tainted In_channel.input_all in'],
        good: ['let ic = open_in (Filename.concat "uploads" (Filename.basename tainted)) in', 'let ic = open_in "config.json" in']
      },
      erlang: {
        bad: ['{ok, Bin} = file:read_file(filename:join("uploads", Tainted)),'],
        good: ['{ok, Bin} = file:read_file(filename:join("uploads", filename:basename(Tainted))),']
      },
      abap: {
        bad: ['OPEN DATASET tainted FOR INPUT IN TEXT MODE ENCODING DEFAULT.'],
        good: ["OPEN DATASET '/usr/sap/trans/data/report.txt' FOR INPUT IN TEXT MODE ENCODING DEFAULT."]
      }
    }
  },
  // ------------------------------------------------------------------
  ssrf: {
    directSinks: {
      vb6: /\.Open\b\s*\(?\s*"(?:GET|POST|PUT|DELETE|HEAD|PATCH)"|\bURLDownloadToFile\w*\b/i,
      coldfusion: /<cfhttp\b|\bcfhttp\s*\(|\bnew\s+http\s*\(|\.setUrl\s*\(|<cfinvoke\b[^>\n]*\bwebservice\s*=/i,
      r: /\b(?:httr::)?(?:GET|POST|PUT|DELETE|PATCH|HEAD|VERB)\s*\(|\bhttr2::request\s*\(|\b(?:curl::)?curl(?:_fetch_\w+|_download)?\s*\(|\bdownload\.file\s*\(|\b(?:RCurl::)?getURL\s*\(|(?<![\w.$])url\s*\(|\bread_html\s*\(/,
      fsharp: /\.(?:GetAsync|GetStringAsync|GetByteArrayAsync|GetStreamAsync|PostAsync|PutAsync|DeleteAsync|SendAsync)\s*\(|\b(?:Http)?WebRequest\.Create\s*\(|\.(?:DownloadString|DownloadData|DownloadFile|OpenRead|UploadString)\s*\(|\bnew\s+HttpRequestMessage\s*\(|\bHttp\.(?:Request|RequestString|AsyncRequest|AsyncRequestString|RequestStream)\b/,
      ocaml: /\b(?:Cohttp_lwt_unix\.)?Client\.(?:get|post|put|delete|call|head)\b|\bEzcurl(?:_lwt)?\.(?:get|post)\b|\bHttp_lwt_client\.\w+|\bPiaf\.Client\.\w+/,
      erlang: /\bhttpc:request\s*\(|\bhackney:(?:request|get|post|put|delete)\s*\(|\bgun:open\s*\(|\bibrowse:send_req\s*\(/,
      abap: /=>\s*create_by_url\s*\(/i
    },
    cases: {
      vb6: {
        bad: ['xhr.Open "GET", tainted, False', 'u = "http://" & tainted & "/api"\nxhr.Open "GET", u, False'],
        good: ['xhr.Open "GET", "https://api.example.com/v1/rates", False', 'xhr.Open "GET", "https://api.example.com/v1/item?id=" & Server.URLEncode(tainted), False']
      },
      coldfusion: {
        bad: ['<cfhttp url="#tainted#" method="get" result="resp">', '<cfhttp\n    url="https://#tainted#/api"\n    method="get" result="resp">'],
        good: ['<cfhttp url="https://api.example.com/v1/rates" method="get" result="resp">', '<cfhttp url="https://api.example.com/v1/items/#tainted#" method="get" result="resp">']
      },
      r: {
        bad: ['resp <- httr::GET(tainted)', 'page <- read_html(paste0("https://", tainted, "/status"))'],
        good: ['resp <- httr::GET("https://api.example.com/v1/rates")', 'resp <- httr::GET(paste0("https://api.example.com/v1/items/", tainted))']
      },
      fsharp: {
        bad: ['let! body = client.GetStringAsync(tainted)', 'let html = Http.RequestString tainted'],
        good: ['let! body = client.GetStringAsync("https://api.example.com/status")']
      },
      ocaml: {
        bad: ['let* resp, body = Cohttp_lwt_unix.Client.get (Uri.of_string tainted) in'],
        good: ['let* resp, body = Cohttp_lwt_unix.Client.get (Uri.of_string "https://api.example.com/v1/rates") in']
      },
      erlang: {
        bad: ['{ok, Resp} = httpc:request(binary_to_list(Tainted)),'],
        good: ['{ok, Resp} = httpc:request("https://api.example.com/v1/rates"),']
      },
      abap: {
        bad: ['cl_http_client=>create_by_url( EXPORTING url = tainted IMPORTING client = DATA(lo_client) ).'],
        good: ["cl_http_client=>create_by_url( EXPORTING url = 'https://api.example.com/v1/rates' IMPORTING client = DATA(lo_client) )."]
      }
    }
  },
  // ------------------------------------------------------------------
  'open-redirect': {
    // ColdBox relocate(event = ...) goes to an event of the app, only
    // relocate(url = ...) / relocate(uri = ...) and location() leave it
    context: { coldfusion: /<cflocation\b|(?:^|[^\w.])location\s*\(|\b(?:url|uri)\s*=/i },
    directSinks: {
      vb6: /\bResponse\.Redirect\b/i,
      coldfusion: /<cflocation\b|\blocation\s*\(|\brelocate\s*\(/i,
      r: /\bsetHeader\s*\(\s*["']Location["']/i,
      fsharp: /\bredirectTo\s+(?:true|false)\b|\.Redirect\s*\(|\bResponse\.redirect(?:Temporarily|Permanently)\b|\bResults\.Redirect\s*\(/,
      ocaml: /\bDream\.redirect\b/,
      erlang: /<\{"location"\}>\s*=>|\bcowboy_req:reply\s*\(\s*30[1278]\b/i,
      abap: /->\s*redirect\s*\(/i
    },
    cases: {
      vb6: {
        bad: ['Response.Redirect tainted', 'target = "http://" & tainted & "/login"\nResponse.Redirect target'],
        good: ['Response.Redirect "/account/home.asp"', 'Response.Redirect "/login.asp?next=" & Server.URLEncode(tainted)']
      },
      coldfusion: {
        bad: ['<cflocation url="#tainted#" addtoken="false">', '<cfscript>\n  location(url = tainted, addToken = false);\n</cfscript>'],
        good: ['<cflocation url="/home.cfm" addtoken="false">']
      },
      r: { bad: ['res$setHeader("Location", tainted)'], good: ['res$setHeader("Location", "/home")'] },
      fsharp: { bad: ['redirectTo false tainted next ctx', 'ctx.Response.Redirect(tainted)'], good: ['redirectTo false "/home" next ctx'] },
      ocaml: { bad: ['Dream.redirect request tainted'], good: ['Dream.redirect request "/notes"'] },
      erlang: { bad: ['Req = cowboy_req:reply(302, #{<<"location">> => Tainted}, Req0),'], good: ['Req = cowboy_req:reply(302, #{<<"location">> => <<"/home">>}, Req0),'] },
      abap: { bad: ['server->response->redirect( url = tainted ).'], good: ["server->response->redirect( url = '/sap/bc/zapp/home' )."] }
    }
  },
  // ------------------------------------------------------------------
  'code-injection': {
    directSinks: {
      vb6: /(?<![.\w])(?:Execute|ExecuteGlobal|Eval)\b|\bServer\.(?:Execute|Transfer)\b|\.(?:ExecuteStatement|AddCode)\b/i,
      coldfusion: /\b(?:evaluate|precisionEvaluate|iif|setVariable)\s*\(/i,
      r: /(?<![\w.$])(?:eval|evalq)\s*\(|\bparse\s*\(\s*text\s*=|\bstr2(?:lang|expression)\s*\(/,
      fsharp: /\.(?:EvalExpression\w*|EvalInteraction\w*|EvalScript\w*)\s*\(/,
      ocaml: /\bToploop\.\w+|\bDynlink\.(?:loadfile|loadfile_private)\b/,
      erlang: /\berl_eval:(?:exprs|expr|expr_list)\s*\(|\berl_scan:string\s*\(|\berl_parse:parse_exprs\s*\(|\bfile:(?:script|eval)\s*\(|\bcompile:forms\s*\(/,
      abap: /\bGENERATE\s+SUBROUTINE\s+POOL\b|\bINSERT\s+REPORT\b|\bGENERATE\s+REPORT\b/i
    },
    cases: {
      vb6: {
        bad: ['code = "result = " & tainted\nExecute code', 'Server.Transfer tainted'],
        good: ['Execute "Call RunReport()"', 'result = Eval("1 + 2")']
      },
      coldfusion: {
        bad: ['<cfset result = evaluate("price * " & tainted)>', '<cfset result = evaluate(tainted)>'],
        good: ['<cfset result = val(tainted) * 2>']
      },
      r: {
        bad: ['result <- eval(parse(text = tainted))', 'expr <- paste0("x + ", tainted)\nval <- eval(parse(text = expr))'],
        good: ['val <- eval(parse(text = "1 + 1"))', 'val <- as.numeric(tainted) + 1']
      },
      fsharp: { bad: ['let result = fsi.EvalExpression(tainted)'], good: ['let result = fsi.EvalExpression("1 + 1")'] },
      ocaml: { bad: ['Dynlink.loadfile tainted'], good: ['Dynlink.loadfile "plugins/core.cmxs"'] },
      erlang: { bad: ['{ok, Tokens, _} = erl_scan:string(binary_to_list(Tainted)),'], good: ['{ok, Tokens, _} = erl_scan:string("1 + 1."),'] },
      abap: {
        bad: ['APPEND tainted TO lt_code.\nGENERATE SUBROUTINE POOL lt_code NAME DATA(lv_prog).'],
        good: ["APPEND 'FORM run. WRITE / sy-datum. ENDFORM.' TO lt_code.\nGENERATE SUBROUTINE POOL lt_code NAME DATA(lv_prog)."]
      }
    }
  },
  // ------------------------------------------------------------------
  deserialization: {
    directSinks: {
      coldfusion: /\bobjectLoad\s*\(|\bdeserialize\s*\(/i,
      r: /\bunserialize\s*\(|\breadRDS\s*\(\s*(?:gzcon\s*\(\s*)?url\s*\(/,
      fsharp: /\b(?:BinaryFormatter|SoapFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\s*\(\s*\)\s*\.Deserialize\b|\b\w*[fF]ormatter\.Deserialize\b|\.UnPickle\w*\b/,
      ocaml: /\bMarshal\.(?:from_string|from_bytes|from_channel)\b|\binput_value\b/,
      erlang: /\bbinary_to_term\s*\(/
    },
    cases: {
      coldfusion: { bad: ['<cfset obj = objectLoad(toBinary(tainted))>'], good: ['<cfset obj = deserializeJSON(tainted)>'] },
      r: { bad: ['obj <- unserialize(base64enc::base64decode(tainted))'], good: ['obj <- jsonlite::fromJSON(tainted)'] },
      fsharp: { bad: ['let obj = BinaryFormatter().Deserialize(new MemoryStream(Convert.FromBase64String(tainted)))'], good: ['let order = JsonSerializer.Deserialize<Order>(tainted)'] },
      ocaml: { bad: ['let session = Marshal.from_string tainted 0 in'], good: ['let session = Yojson.Safe.from_string tainted in'] },
      erlang: { bad: ['Term = binary_to_term(base64:decode(Tainted)),'], good: ['Term = binary_to_term(base64:decode(Tainted), [safe]),'] }
    }
  },
  // ------------------------------------------------------------------
  'ldap-injection': {
    sinks: {
      vb6: /\.Filter\s*=|\.CommandText\s*=/i,
      coldfusion: /<cfldap\b|\bcfldap\s*\(|\bnew\s+ldap\s*\(/i,
      fsharp: /(?<![\w.])(?:new\s+)?DirectorySearcher\s*\(|\.Filter\s*<-|(?<![\w.])(?:new\s+)?SearchRequest\s*\(/
    },
    cases: {
      vb6: {
        bad: ['f = "(&(objectClass=user)(sAMAccountName=" & tainted & "))"\ncmd.CommandText = "<LDAP://dc=example,dc=com>;" & f & ";cn;subtree"'],
        good: ['cmd.CommandText = "<LDAP://dc=example,dc=com>;(objectClass=user);cn;subtree"']
      },
      coldfusion: {
        bad: ['<cfldap action="query" name="r" server="ldap.example.com" start="dc=example,dc=com" filter="(uid=#tainted#)" attributes="cn">'],
        good: ['<cfldap action="query" name="r" server="ldap.example.com" start="dc=example,dc=com" filter="(objectClass=person)" attributes="cn">']
      },
      fsharp: { bad: ['searcher.Filter <- "(sAMAccountName=" + tainted + ")"'], good: ['searcher.Filter <- "(objectClass=user)"'] }
    }
  },
  // ------------------------------------------------------------------
  'xpath-injection': {
    sinks: {
      vb6: /\.(?:selectNodes|selectSingleNode)\b/i,
      coldfusion: /\bxmlSearch\s*\(/i,
      r: /\bxml_find_(?:all|first)\s*\(|\bgetNodeSet\s*\(|\bxpathS?Apply\s*\(/,
      fsharp: /\.(?:SelectNodes|SelectSingleNode|Evaluate|Compile)\s*\(|\bXPathExpression\.Compile\s*\(/
    },
    cases: {
      vb6: { bad: ['xp = "//user[@name=\'" & tainted & "\']"\nSet nodes = doc.selectNodes(xp)'], good: ['Set nodes = doc.selectNodes("//user")'] },
      coldfusion: { bad: ['<cfset nodes = xmlSearch(doc, "//user[@name=\'#tainted#\']")>'], good: ['<cfset nodes = xmlSearch(doc, "//user")>'] },
      r: { bad: ['nodes <- xml_find_all(doc, paste0("//user[@name=\'", tainted, "\']"))'], good: ['nodes <- xml_find_all(doc, "//user")'] },
      fsharp: { bad: ['let nodes = doc.SelectNodes("//user[@name=\'" + tainted + "\']")'], good: ['let nodes = doc.SelectNodes("//user")'] }
    }
  },
  // ------------------------------------------------------------------
  'log-injection': {
    directSinks: {
      vb6: /\bResponse\.AppendToLog\b/i,
      coldfusion: /<cflog\b|\bwriteLog\s*\(|\bcflog\s*\(/i,
      r: /\b(?:log_(?:info|warn|error|debug|trace|fatal|success)|flog\.(?:info|warn|error|debug|trace|fatal)|message)\s*\(/,
      fsharp: /\b_?[lL]og(?:ger)?\.(?:Log|LogInformation|LogWarning|LogError|LogDebug|LogCritical|LogTrace|Info|Warn|Error|Debug|Fatal|Information|Warning)\s*\(|\be?printfn\b/,
      ocaml: /\bDream\.(?:log|info|warning|error|debug)\b|\bLogs\.(?:info|warn|err|debug|app)\b|\bPrintf\.eprintf\b|\bprerr_endline\b/,
      erlang: /\blogger:(?:info|warning|error|notice|debug|critical|alert|emergency|log)\s*\(|\berror_logger:(?:info_msg|warning_msg|error_msg|format)\s*\(|\blager:(?:info|warning|error|debug|notice)\s*\(|\?LOG_(?:INFO|WARNING|ERROR|NOTICE|DEBUG)\s*\(/
    },
    cases: {
      vb6: { bad: ['Response.AppendToLog "login " & tainted'], good: ['Response.AppendToLog "login attempt"'] },
      coldfusion: { bad: ['<cflog file="app" text="Login attempt for #tainted#">'], good: ['<cflog file="app" text="Login attempt received">'] },
      r: { bad: ['log_info(paste("Login attempt for", tainted))'], good: ['log_info("Login attempt received")'] },
      fsharp: { bad: ['logger.LogInformation("Login attempt for " + tainted)'], good: ['logger.LogInformation("Login attempt received")'] },
      ocaml: { bad: ['Dream.log "login attempt for %s" tainted'], good: ['Dream.log "login attempt received"'] },
      erlang: { bad: ['logger:info("login attempt for ~s", [Tainted]),'], good: ['logger:info("login attempt for ~p", [Tainted]),'] }
    }
  },
  // ------------------------------------------------------------------
  'header-injection': {
    directSinks: {
      vb6: /\bResponse\.(?:AddHeader|AppendHeader)\b|\bResponse\.(?:ContentType|Charset|Status|CacheControl)\s*=/i,
      coldfusion: /<cfheader\b|\bcfheader\s*\(/i,
      fsharp: /\bsetHttpHeader\b|\.Headers\.(?:Add|Append)\s*\(|\bResponse\.withHeader\b/,
      ocaml: /\bDream\.(?:set_header|add_header)\b/,
      abap: /->\s*set_header_field\s*\(/i
    },
    cases: {
      vb6: { bad: ['Response.AddHeader "X-Next", tainted'], good: ['Response.AddHeader "X-Next", "home"'] },
      coldfusion: { bad: ['<cfheader name="X-Next" value="#tainted#">'], good: ['<cfheader name="X-Frame-Options" value="DENY">'] },
      fsharp: { bad: ['setHttpHeader "X-Next" tainted next ctx'], good: ['setHttpHeader "X-Frame-Options" "DENY" next ctx'] },
      ocaml: { bad: ['Dream.set_header response "X-Next" tainted'], good: ['Dream.set_header response "X-Frame-Options" "DENY"'] },
      abap: { bad: ["server->response->set_header_field( name = 'X-Next' value = tainted )."], good: ["server->response->set_header_field( name = 'X-Frame-Options' value = 'DENY' )."] }
    }
  },
  // ------------------------------------------------------------------
  'unsafe-reflection': {
    argIndex: { r: 0, erlang: 0 },
    directSinks: {
      vb6: /\bCallByName\s*\(|\b(?:Server\.)?CreateObject\s*\(|\bGetObject\s*\(|\bApplication\.Run\b/i,
      coldfusion: /\bcreateObject\s*\(|\binvoke\s*\(|<cfinvoke\b|<cfobject\b|\bentityNew\s*\(/i,
      r: /\bdo\.call\s*\(|(?<![\w.$])(?:get|mget|get0)\s*\(|\bmatch\.fun\s*\(|\bgetFromNamespace\s*\(/,
      fsharp: /\bType\.GetType\s*\(|\bActivator\.CreateInstance\b|\bAssembly\.(?:Load|LoadFrom|LoadFile)\s*\(|\.GetMethod\s*\(|\.InvokeMember\s*\(/,
      erlang: /\b(?:erlang:)?apply\s*\(/,
      abap: /\bCALL\s+(?:METHOD\s+\(|FUNCTION\s+(?!')\w|TRANSACTION\s+(?!')\w)|\bPERFORM\s*\(|\bSUBMIT\s*\(|\bCREATE\s+OBJECT\b[^;\n]*\bTYPE\s*\(/i
    },
    cases: {
      vb6: { bad: ['Set obj = Server.CreateObject(tainted)', 'result = CallByName(svc, tainted, VbMethod)'], good: ['Set obj = Server.CreateObject("ADODB.Connection")'] },
      coldfusion: { bad: ['<cfset obj = createObject("component", tainted)>', '<cfinvoke component="services.Api" method="#tainted#" returnvariable="r">'], good: ['<cfset obj = createObject("component", "services.OrderService")>'] },
      r: { bad: ['fn <- match.fun(tainted)', 'res <- do.call(tainted, list(x))'], good: ['res <- do.call("summary", list(tainted))'] },
      fsharp: { bad: ['let t = Type.GetType(tainted)'], good: ['let t = Type.GetType("App.Handlers.Default")'] },
      erlang: { bad: ['Result = apply(binary_to_atom(Tainted, utf8), handle, [Req0]),'], good: ['Result = apply(orders_handler, list_orders, [Tainted]),'] },
      abap: { bad: ['CALL FUNCTION tainted.', 'SUBMIT (tainted) AND RETURN.'], good: ["CALL FUNCTION 'Z_ORDER_LIST' EXPORTING iv_filter = tainted."] }
    }
  },
  // ------------------------------------------------------------------
  'regex-injection': {
    argIndex: {
      coldfusion: (sink) => (/replace/i.test(sink) ? 1 : 0),
      r: (sink) => (/^str_/.test(sink) ? 1 : 0),
      fsharp: (sink) => (/^Regex\./.test(sink) ? 1 : 0),
      erlang: (sink) => (/compile/.test(sink) ? 0 : 1)
    },
    directSinks: {
      vb6: /\.Pattern\s*=/i,
      coldfusion: /\b(?:reFind|reFindNoCase|reMatch|reMatchNoCase|reReplace|reReplaceNoCase)\s*\(/i,
      r: /\b(?:grepl?|regexpr|gregexpr|regexec|sub|gsub)\s*\(|\bstr_(?:detect|extract|extract_all|replace|replace_all|match|split)\s*\(/,
      fsharp: /(?<![\w.])(?:new\s+)?Regex\s*\(|\bRegex\.(?:IsMatch|Match|Matches|Replace|Split)\s*\(/,
      ocaml: /\bStr\.(?:regexp|regexp_case_fold)\b|\bPcre2?\.regexp\b/,
      erlang: /\bre:(?:run|compile|replace|split)\s*\(/
    },
    cases: {
      vb6: { bad: ['re.Pattern = tainted'], good: ['re.Pattern = "^[a-z]+$"'] },
      coldfusion: { bad: ['<cfset found = reFind(tainted, text)>'], good: ['<cfset found = reFind("^[a-z]+$", tainted)>'] },
      r: { bad: ['hits <- grepl(tainted, df$name, perl = TRUE)'], good: ['hits <- grepl(tainted, df$name, fixed = TRUE)', 'hits <- grepl("^[a-z]+$", tainted)'] },
      fsharp: { bad: ['let re = Regex(tainted)'], good: ['let ok = Regex.IsMatch(tainted, "^[a-z]+$")'] },
      ocaml: { bad: ['let re = Str.regexp tainted in'], good: ['let re = Str.regexp (Str.quote tainted) in'] },
      erlang: { bad: ['{match, _} = re:run(Text, Tainted),'], good: ['{match, _} = re:run(Tainted, "^[a-z]+$"),'] }
    }
  },
  // ------------------------------------------------------------------
  'trust-boundary': {
    directSinks: {
      vb6: /\bSession\s*\(\s*"[^"\n]+"\s*\)\s*=/i,
      coldfusion: /\bsession\s*(?:\.\s*\w+|\[[^\]\n]+\])\s*=(?!=)/i,
      fsharp: /\.Session\.(?:SetString|SetInt32|Set)\s*\(/
    },
    cases: {
      vb6: { bad: ['Session("role") = tainted'], good: ['Session("lastLogin") = Now()'] },
      coldfusion: { bad: ['<cfset session.role = tainted>'], good: ['<cfset session.lastLogin = now()>'] },
      fsharp: { bad: ['ctx.Session.SetString("role", tainted)'], good: ['ctx.Session.SetString("lastLogin", DateTime.UtcNow.ToString("o"))'] }
    }
  },
  // ------------------------------------------------------------------
  'mail-header-injection': {
    directSinks: {
      coldfusion: /<cfmail\b|\bcfmail\s*\(|\bnew\s+mail\s*\(/i
    },
    cases: {
      coldfusion: { bad: ['<cfmail to="support@example.com" from="#tainted#" subject="Contact form">'], good: ['<cfmail to="support@example.com" from="noreply@example.com" subject="Contact form">'] }
    }
  }
};

// adds these languages to the taint-sinks.js groups
function mergeInto(groups, sourceLines) {
  Object.assign(sourceLines, SOURCE_LINES);
  for (const group of groups) {
    const more = GROUPS[group.key];
    if (!more) continue;
    for (const field of ['sinks', 'directSinks', 'argIndex', 'viewSinks', 'cases']) {
      if (more[field]) group[field] = { ...(group[field] || {}), ...more[field] };
    }
    if (more.context) {
      // a group-wide context stays a RegExp, per-language ones get merged
      if (group.context instanceof RegExp) throw new Error(`taint-sinks-more.js: ${group.key} has a group-wide context`);
      group.context = { ...(group.context || {}), ...more.context };
    }
  }
  for (const key of Object.keys(GROUPS)) {
    if (!groups.some((g) => g.key === key)) throw new Error(`taint-sinks-more.js: unknown sink group ${key}`);
  }
}

module.exports = { mergeInto };
