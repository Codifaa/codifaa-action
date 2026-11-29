'use strict';

// Taint tracking. Lightweight, flow-aware, no real parser.
//
// Catches the classic bug a same-line regex can't see:
//
//   const id = req.query.id;              <- source (request data comes in)
//   ...
//   db.query("SELECT * WHERE id=" + id);  <- sink (used somewhere dangerous)
//
// The file is read once as a list of statements. Variables assigned from a
// source, or declared as request-bound params (Spring's @RequestParam String
// name), get tainted, and the taint follows copies, string building,
// containers, loops and local helper methods (see FLOW-AWARE PROPAGATION
// below). Then for each sink (SQL, HTML output, shell, file path, URL fetch...)
// analyzer.js asks whether a variable used there holds request data at that line.
//
// Known limits: no parser, scopes come from indentation, and a variable with no
// assignment in scope (a param, a field) counts as tainted if a variable with
// the same name is tainted anywhere in the file. Less precise, but it finds
// flows across methods without a parser per language.

// what a source looks like on an assignment line, per language
const JS_SOURCES = new RegExp([
  // Express / Next.js API routes (req), Fastify / Hapi (request), optional chaining
  String.raw`\b(?:req|request)\s*\??\.\s*(?:query|body|params|headers|cookies|signedCookies|files?|payload)\b`,
  // Express getters, the raw URL
  String.raw`\breq\.(?:get|header|param)\s*\(|\breq\.(?:originalUrl|url)\b`,
  // Next.js route handlers, Fetch API requests
  String.raw`\b(?:req|request)\.(?:json|formData|text)\s*\(|\bnextUrl\.searchParams\b`,
  // Koa
  String.raw`\bctx\.(?:query|params|querystring|headers|header|request\.(?:body|query|headers|files|querystring))\b|\bctx\.(?:get|cookies\.get)\s*\(`,
  // AWS Lambda
  String.raw`\bevent\.(?:queryStringParameters|pathParameters|body|headers|multiValueQueryStringParameters)\b`
].join('|'));
const TAINT_SOURCES = {
  // Express, Koa, Fastify, Hapi, Next.js (API routes and route handlers), AWS Lambda events.
  javascript: JS_SOURCES,
  typescript: JS_SOURCES,
  // Superglobals, Laravel, Symfony, CodeIgniter, PSR-7.
  php:        /\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER\s*\[\s*['"](HTTP_|QUERY_STRING|REQUEST_URI|PATH_INFO))|\$request->(input|get|query|post|cookie|header|all|json)\s*\(|\$request->(?:query|request|attributes|headers|cookies|files)->(?:get|all)\s*\(|\$request->(?:getContent|getQueryParams|getParsedBody|getUploadedFiles|getCookieParams|getQueryString|getRequestUri)\s*\(|\bfilter_input\s*\(|(?<![\w$>:])request\s*\(\s*(?:['"]|\)\s*->\s*(?:input|get|query|post|all|header|cookie)\s*\()|\b(?:Request|Input)::(?:input|get|query|post|all|header|cookie|json)\s*\(|\$this->input->(?:get|post|cookie|get_post|post_get|server|request_headers|get_request_header)\s*\(|\$this->request->(?:getVar|getGet|getPost|getGetPost|getPostGet|getJSON|getJsonVar|getRawInput|getHeaderLine|getCookie)\s*\(/,
  // Flask/Werkzeug, Django, FastAPI/Starlette, Tornado (self.get_argument),
  // aiohttp (request.match_info, request.query).
  // r.request.headers belongs to some other object (a `requests` response),
  // self.request is a Django class-based view.
  python:     /(?:(?<![\w.])|(?<=\bself\.))request\.(args|form|values|json|get_json|data|files|cookies|headers|GET|POST|COOKIES|META|body|query_params|path_params|arguments|query_arguments|body_arguments|match_info|query|rel_url|uri)\b|\bself\.get_(?:argument|arguments|query_argument|query_arguments|body_argument|body_arguments|cookie|secure_cookie)\s*\(/,
  java:       /\.getParameter(Values|Map|Names)?\s*\(|\.getHeaders?\s*\(|\.getHeaderNames\s*\(|\.getParts?\s*\(|\.getQueryString\s*\(|\.getCookies\s*\(|\.getInputStream\s*\(|\.getReader\s*\(|\.getPathInfo\s*\(/,
  csharp:     /\bRequest\.(QueryString|Form|Params|Cookies|Headers|Query|RouteValues|Body)\b/,
  // net/http, gorilla/mux, gin, echo, fiber.
  go:         /\b(?:r|req|request)\.(URL\.Query\(\)|FormValue\s*\(|PostFormValue\s*\(|Header\.Get\s*\(|URL\.(?:Path|RawQuery|RawPath)\b|Cookie\s*\(|(?:Form|PostForm)\.Get\s*\(|Body\b|MultipartForm\b)|\bmux\.Vars\s*\(|\bchi\.URLParam\s*\(|\bc\.(Query|Param|PostForm|DefaultQuery|DefaultPostForm|GetHeader|FormValue|QueryParam|Params|QueryArray|PostFormArray|GetQuery|GetPostForm|Cookie|Body|BodyParser|Bind|ShouldBind|ShouldBindJSON|BindJSON|Get)\s*\(/,
  ruby:       /\bparams\[|\bparams\.(require|permit|fetch|dig|slice|values_at|to_unsafe_h|to_h|except)\b|\brequest\.(params|body|headers|query_string|cookies|env|fullpath|original_url|referer|referrer|user_agent|raw_post|query_parameters|request_parameters|path_parameters|GET|POST)\b|\bcookies\[/,
  kotlin:     /\.getParameter\s*\(|\bintent\.(getStringExtra|getExtras|data)\b|\.getHeader\s*\(|\bcall\.(parameters|receive\w*)\b|\bcall\.request\.(?:queryParameters|headers|cookies|uri|path|queryString)\b/,
  scala:      /request\.getQueryString\s*\(|\.queryString\.get\s*\(|request\.body\b|\bparam\s*\(/,
  rust:       /\bweb::(Query|Json|Path|Form)\s*<|#\[(get|post|put|delete)\(/,
  swift:      /\breq\.(query|parameters|content)\b|\burl\.query(Items)?\b/,
  c_cpp:      /\bgetenv\s*\(\s*"(QUERY_STRING|REQUEST_URI|HTTP_\w+|PATH_INFO|CONTENT_TYPE)"/,
  groovy:     /\bparams\.\w+|\bparams\[|\.getParameter\s*\(/,
  perl:       /(\$\w+->|\b)param\s*\(|\$ENV\{\s*['"]?(QUERY_STRING|HTTP_\w+|REQUEST_URI)/,
  lua:        /\bngx\.req\.get_(uri|post)_args\s*\(|\bngx\.var\.arg_\w+|\bngx\.req\.get_body_data\s*\(/,
  elixir:     /\bconn\.(params|query_params|body_params|path_params)\b|\bparams\[\s*"/,
  powershell: /\$Request\.(Query|Body|Params|Headers)\b/i,
  apex:       /ApexPages\.currentPage\(\)\.getParameters\(\)\.get\s*\(|\bRestContext\.request\.(params|requestBody)\b/,
  // VB is case-insensitive: request.querystring is Request.QueryString.
  vbnet:      /\bRequest\.(QueryString|Form|Params|Cookies|Headers|Item)\b|\bRequest\s*\(\s*"/i,
  dart:       /\brequest\.(url|uri|requestedUri)\.queryParameters\b|\bcontext\.request\.uri\.queryParameters\b/,
  // Classic ASP. Server variables the client can't set (REMOTE_ADDR,
  // LOGON_USER...) aren't sources.
  vb6:        /\bRequest(?:\.(?:QueryString|Form|Cookies|Item))?\s*\(|\bRequest\.ServerVariables\s*\(\s*"(?:HTTP_|QUERY_STRING|PATH_INFO|ALL_HTTP|ALL_RAW|REQUEST_URI)|\bRequest\.(?:QueryString|Form|BinaryRead)\b/i,
  // CFML scopes, ColdBox / FW/1 request collection.
  coldfusion: /(?<![\w.])(?:url|form|cookie)\s*(?:\.\s*[A-Za-z_]|\[)|(?<![\w.])cgi\s*\.\s*(?:http_\w+|query_string|path_info|request_uri)\b|\bgetHttpRequestData\s*\(|(?<![\w.])rc\s*\.\s*[A-Za-z_]|\bevent\.getValue\s*\(/i,
  // Shiny inputs, plumber requests. input$file$datapath is the server-side copy
  // of an upload, not request text.
  r:          /(?<![\w.$@])input\s*(?:\$\s*(?!\w+\s*\$\s*datapath\b)\w+|\[\[)|\breq\s*\$\s*(?:args|argsQuery|argsBody|argsPath|body|postBody|bodyRaw|QUERY_STRING|PATH_INFO|HTTP_\w+|cookies|headers)\b|\bparseQueryString\s*\(/,
  // ASP.NET Core, Giraffe, Saturn, Falco, Suave.
  fsharp:     /\bRequest\s*\.\s*(?:Query|Form|Headers|Cookies|Body|QueryString|RouteValues)\b|\.(?:TryGetQueryStringValue|GetQueryStringValue|TryGetRequestHeader|GetRequestHeader|TryGetCookieValue|BindJsonAsync|BindFormAsync|BindQueryString|BindModelAsync|ReadBodyFromRequestAsync|ReadBodyBufferedFromRequestAsync|queryParam|formData|fieldData)\b|\bRequest\.(?:getQuery|getForm|getRoute|getHeaders|getCookies|mapJson|mapForm|mapQuery|getBodyString|bodyString)\b/,
  // Dream, Opium, Cohttp.
  ocaml:      /\bDream\.(?:param|query|queries|all_queries|form|multipart|body|header|headers|cookie|all_cookies|target)\b|\bRouter\.param\b|\bRequest\.(?:query|query_list|urlencoded|urlencoded_list|header|headers|cookie|to_json|to_plain_text|to_urlencoded|to_multipart_form_data)\b|\bUri\.(?:get_query_param'?|query)\b/,
  // Cowboy, Elli, Yaws, Mochiweb.
  erlang:     /\bcowboy_req:(?:binding|bindings|match_qs|parse_qs|qs|read_body|read_urlencoded_body|read_and_match_urlencoded_body|read_part_body|header|headers|parse_header|parse_cookies|match_cookies|path_info|path|uri)\s*\(|\belli_request:(?:get_arg|get_arg_decoded|post_arg|post_arg_decoded|get_args|get_args_decoded|post_args|post_args_decoded|body|get_header|query_str|raw_path|path)\s*\(|\byaws_api:(?:queryvar|postvar|getvar|parse_query|parse_post|find_cookie_val)\s*\(|\bReq:(?:parse_qs|parse_post|get_header_value|get_cookie_value|recv_body)\s*\(/,
  // ICF / BSP handlers and OData (Gateway) filters.
  abap:       /->\s*(?:get_form_field(?:_cs)?|get_form_fields(?:_cs)?|get_header_field|get_header_fields|get_cdata|get_uri_parameter|get_query_parameter|get_filter_string|get_filter_select_options|get_cookie)\s*\(|\biv_filter_string\b|\bit_filter_select_options\b/i
};

// Request-bound params, tainted as soon as they're declared. Each regex is
// global, group 1 = the variable name.
// Numbers, booleans, UUIDs and dates can't carry a payload, so params of those
// types stay clean.
const SAFE_JVM_TYPES = '(?:long|int|short|byte|double|float|boolean|char|Long|Integer|Short|Byte|Double|Float|Boolean|BigDecimal|BigInteger|UUID|LocalDate|LocalDateTime|Instant|Int)\\b';
const SAFE_CS_TYPES = '(?:int|long|short|byte|uint|ulong|double|float|decimal|bool|Guid|DateTime|DateOnly|DateTimeOffset)\\??\\s';
const PARAM_SOURCES = {
  java: [
    new RegExp(`@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|QueryParam|PathParam|FormParam|HeaderParam)\\b(?:\\s*\\([^)]*\\))?(?!\\s+(?:final\\s+)?${SAFE_JVM_TYPES})\\s+(?:final\\s+)?[\\w<>[\\],.? ]+?\\s+(\\w+)\\s*[,)]`, 'g'),
    // Spring MVC also binds handler args with no annotation (String name,
    // a command object)
    (code) => handlerParams(code, SPRING_HANDLERS)
  ],
  kotlin: [
    new RegExp(`@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody)\\b(?:\\s*\\([^)]*\\))?\\s+(\\w+)\\s*:(?!\\s*${SAFE_JVM_TYPES})`, 'g')
  ],
  csharp: [
    new RegExp(`\\[(?:FromQuery|FromBody|FromRoute|FromForm|FromHeader)\\b[^\\]]*\\](?!\\s*${SAFE_CS_TYPES})\\s*[\\w<>[\\],.? ]+?\\s+(\\w+)\\s*[,)=]`, 'g'),
    // ASP.NET MVC / Web API actions get their args from the query string,
    // route, form or body, no attribute needed
    (code) => handlerParams(code, CS_HANDLERS),
    // Razor Pages handlers: OnGet(string q), OnPostAsync(...)
    (code) => handlerParams(code, RAZOR_PAGE_HANDLERS),
    // Minimal APIs: app.MapGet("/x", (string q) => ...) (other types may be services)
    (code) => handlerParams(code, MINIMAL_API_HANDLERS)
  ],
  // NestJS: @Query('q') q: string, @Body() dto: CreateDto, @Param('id') id
  typescript: [/@(?:Query|Body|Param|Headers|Cookies|UploadedFiles?|Req|Request)\s*\([^)]*\)\s*(\w+)\s*[:,)]/g],
  javascript: [/@(?:Query|Body|Param|Headers|Cookies|UploadedFiles?|Req|Request)\s*\([^)]*\)\s*(\w+)\s*[:,)]/g],
  python: [
    // FastAPI: q: str = Query(None) (a parameter: after "(", "," or at the start of a line)
    /(?:^|[(,])[ \t]*(\w+)[ \t]*:(?![ \t]*(?:int|float|bool|UUID|date|datetime|Decimal)\b)[ \t]*[\w\[\], |.]+?=[ \t]*(?:Query|Body|Form|Path|Header|Cookie|File)\s*\(/gm,
    // args of a route function (FastAPI query and body params, Flask and
    // FastAPI path variables)
    (code) => routeFunctionParams(code),
    // Flask route variables @app.route("/user/<name>") and FastAPI
    // "/items/{item_id}". Typed converters like <int:id> or <uuid:id> can't
    // carry a payload.
    /@\w+\.(?:route|get|post|put|delete|patch)\s*\(\s*['"][^'"]*?<(?:(?:string|path|any):)?(\w+)>/g,
    /@\w+\.(?:get|post|put|delete|patch|api_route)\s*\(\s*['"][^'"]*?\{(\w+)\}/g
  ],
  rust: [
    /\b(\w+)\s*:\s*(?:web::)?(?:Query|Json|Path|Form)\s*<(?!\s*(?:u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64|bool|Uuid)\s*>)[^>]*>/g
  ],
  // CFML request scopes, renamed url__name... by the CFML view.
  coldfusion: [(code) => {
    const out = [];
    const seen = new Set();
    for (const m of code.matchAll(/\b(?:url|form|cookie|rc|cgi)__\w+/g)) {
      if (seen.has(m[0])) continue;
      seen.add(m[0]);
      out.push({ name: m[0], index: m.index });
    }
    return out;
  }],
  // Selection-screen input of a report: PARAMETERS p_x, chained too
  // (PARAMETERS: p_a TYPE i, p_b TYPE string). Runs on the ABAP view where "."
  // became ";". The keyword has to start a statement, `parameters TYPE
  // ty_list,` is just a structure component with that name.
  abap: [(code) => listedNames(code, /(?:^|;)[ \t]*(?:PARAMETERS|SELECT-OPTIONS)\b[ \t]*(:?)([^;]*)/gim).filter((p) => !ABAP_KEYWORD.test(p.name))],
  // plumber: args of the function under a "#* @get" (or @post...) annotation
  // come from the query string and body. The R view turns the annotation into a
  // __plumber__() marker.
  r: [(code) => {
    const out = [];
    const re = /__plumber__\(\)(?:(?!__plumber__)[\s\S]){0,600}?\bfunction\s*\(([^)]*)\)/g;
    let m;
    while ((m = re.exec(code)) !== null) {
      let offset = m.index + m[0].length - 1 - m[1].length;
      for (const part of m[1].split(',')) {
        const name = /^\s*([A-Za-z_]\w*)/.exec(part);
        if (name && !/^(?:req|res|request|response)$/.test(name[1])) out.push({ name: name[1], index: offset + part.indexOf(name[1]) });
        offset += part.length + 1;
      }
    }
    return out;
  }]
};

// Handler args the framework fills from the request with no annotation (ASP.NET
// MVC actions, Spring MVC handlers).
//   file       the file has to match (a controller)
//   method     global regex, the match ends at the ( of the param list
//   isHandler  m => is this method a handler
//   skip       types that can't carry a payload, or framework objects
const CS_HANDLERS = {
  file: /\b(?:Controller|ControllerBase|IActionResult|ActionResult)\b|\[(?:ApiController|Http(?:Get|Post|Put|Delete|Patch))\b/,
  method: /(\[Http(?:Get|Post|Put|Delete|Patch)\b[^\]\n]*\][^{};]{0,300}?)?\bpublic\s+(?:(?:async|virtual|override|new)\s+)*([\w<>[\],.? ]+?)\s+\w+\s*\(/g,
  isHandler: (m) => !!m[1] || /^(?:Task<|ValueTask<)?(?:IActionResult|IResult|ActionResult(?:<.*>)?|JsonResult|ViewResult|ContentResult|RedirectResult|PartialViewResult|FileResult|RedirectToActionResult)>?$/.test(m[2].replace(/\s+/g, '')),
  skip: /^(?:(?:int|long|short|byte|uint|ulong|double|float|decimal|bool|Guid|DateTime|DateOnly|DateTimeOffset|TimeSpan)\??|CancellationToken|HttpContext|HttpRequest|HttpResponse|ClaimsPrincipal|IFormFile)$/,
  attribute: /\[(?:FromServices|FromKeyedServices)\b/
};
const RAZOR_PAGE_HANDLERS = {
  file: /\bPageModel\b/,
  method: /\bpublic\s+(?:async\s+)?[\w<>]+\s+On(?:Get|Post|Put|Delete|Patch)\w*\s*\(/g,
  isHandler: () => true,
  skip: CS_HANDLERS.skip,
  attribute: CS_HANDLERS.attribute
};
const MINIMAL_API_HANDLERS = {
  file: /\.Map(?:Get|Post|Put|Delete|Patch)\s*\(/,
  method: /\.Map(?:Get|Post|Put|Delete|Patch)\s*\(\s*@?"[^"\n]*"\s*,\s*(?:async\s+)?\(/g,
  isHandler: () => true,
  skip: /^(?!string\??$)/,
  attribute: CS_HANDLERS.attribute
};
const SPRING_HANDLERS = {
  file: /@(?:Rest)?Controller\b/,
  method: /@((?:Get|Post|Put|Delete|Patch|Request)Mapping)\b(?:\s*\([^)]*\))?[^{};]{0,300}?\b[\w<>[\],.? ]+?\s+\w+\s*\(/g,
  isHandler: () => true,
  skip: new RegExp(`^(?:${SAFE_JVM_TYPES.slice(3, -3)}|HttpServletRequest|HttpServletResponse|HttpSession|Principal|Authentication|Model|ModelMap|BindingResult|Errors|RedirectAttributes|Pageable|Sort|Locale|SessionStatus|WebRequest|UriComponentsBuilder|ServerWebExchange|ServerHttpRequest|ServerHttpResponse|MultipartFile|Map<.*>|MultiValueMap<.*>)$`),
  // annotated params are handled by the regex above
  attribute: /@\w+/
};
// route decorators (Flask, FastAPI and the like)
const ROUTE_DECORATOR = /^[ \t]*@\w+(?:\.\w+)*\.(?:route|get|post|put|delete|patch|api_route|websocket)\s*\(/;
// route function args that aren't request values
const NOT_REQUEST_PARAM = /^(?:self|cls|request|req|response|background_tasks|db|session)$/;
const NOT_REQUEST_TYPE = /^(?:Request|Response|BackgroundTasks|WebSocket|Session|AsyncSession|HTTPConnection|int|float|bool|UUID|uuid\.UUID|date|datetime|Decimal|Optional\[(?:int|float|bool|UUID|date|datetime)\])$/;
// args of functions under a route decorator (@app.get("/x"),
// @bp.route("/<name>"))
function routeFunctionParams(code) {
  const out = [];
  const lines = code.split('\n');
  let offset = 0;
  const starts = lines.map((l) => {
    const at = offset;
    offset += l.length + 1;
    return at;
  });
  for (let i = 0; i < lines.length; i++) {
    if (!ROUTE_DECORATOR.test(lines[i])) continue;
    // the def after the decorators
    let j = i + 1;
    while (j < lines.length && j < i + 8 && !/^\s*(?:async\s+)?def\s+\w+\s*\(/.test(lines[j])) j++;
    const head = /^(\s*(?:async\s+)?def\s+\w+\s*)\(/.exec(lines[j] || '');
    if (!head) continue;
    const text = lines.slice(j, j + 12).join('\n');
    const open = head[1].length;
    const close = closingParen(text, open);
    if (close < 0) continue;
    // path variables whose converter only lets some values through: <int:id>,
    // <uuid:id>, <any(a, b):name>
    const typed = new Set();
    for (const t of lines.slice(i, j).join('\n').matchAll(/<(?:int|float|uuid|any\([^)]*\))\s*:\s*(\w+)>/g)) typed.add(t[1]);
    let at = starts[j] + open + 1;
    for (const part of splitParamList(text.slice(open + 1, close))) {
      const pm = /^\s*\*{0,2}(\w+)\s*(?::\s*([^=]+?))?\s*(?:=\s*([\s\S]*))?$/.exec(part);
      if (pm && !typed.has(pm[1]) && !NOT_REQUEST_PARAM.test(pm[1]) && !(pm[2] && NOT_REQUEST_TYPE.test(pm[2].replace(/\s+/g, ''))) && !(pm[3] && /^\s*(?:Depends|Security)\s*\(/.test(pm[3]))) {
        out.push({ name: pm[1], index: at + part.indexOf(pm[1]) });
      }
      at += part.length + 1;
    }
  }
  return out;
}

function handlerParams(code, spec) {
  if (!spec.file.test(code)) return [];
  const out = [];
  spec.method.lastIndex = 0;
  let m;
  while ((m = spec.method.exec(code)) !== null) {
    if (!spec.isHandler(m)) continue;
    const open = m.index + m[0].length - 1;
    const close = closingParen(code, open);
    if (close < 0) continue;
    let offset = open + 1;
    for (const part of splitParamList(code.slice(open + 1, close))) {
      if (!spec.attribute.test(part)) {
        const p = part.replace(/\[[^\]]*\]/g, ' ').replace(/\bfinal\s+/, '').trim();
        const pm = /^([\w.]+(?:\s*<[^>]*>)?(?:\[\])?\??)\s+(\w+)\s*(?:=[\s\S]*)?$/.exec(p);
        if (pm && !spec.skip.test(pm[1].replace(/\s+/g, ''))) out.push({ name: pm[2], index: offset + Math.max(0, part.lastIndexOf(pm[2])) });
      }
      offset += part.length + 1;
    }
  }
  return out;
}
function closingParen(text, open) {
  let depth = 0;
  for (let i = open; i < text.length && i < open + 2000; i++) {
    if (text[i] === '(') depth++;
    else if (text[i] === ')' && --depth === 0) return i;
  }
  return -1;
}
// splits a param list on the commas outside <...>, (...) and [...]
function splitParamList(text) {
  const parts = [];
  let depth = 0;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === '<' || c === '(' || c === '[') depth++;
    else if (c === '>' || c === ')' || c === ']') depth--;
    else if (c === ',' && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

const ABAP_KEYWORD = /^(?:TYPE|LIKE|REF|TO|DEFAULT|OBLIGATORY|LOWER|CASE|AS|CHECKBOX|RADIOBUTTON|GROUP|FOR|NO|INTERVALS|MATCHCODE|OBJECT|MEMORY|ID|VISIBLE|LENGTH|MODIF|VALUE|TABLE|OF)$/i;

// names declared by one statement, chained / comma-separated ones too
function listedNames(code, re) {
  const out = [];
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(code)) !== null) {
    const body = m[2];
    let offset = m.index + m[0].length - body.length;
    for (const part of m[1] ? body.split(',') : [body]) {
      const name = /^\s*([A-Za-z_]\w*)/.exec(part);
      if (name) out.push({ name: name[1], index: offset + part.indexOf(name[1]) });
      offset += part.length + 1;
    }
    if (m[0].length === 0) re.lastIndex += 1;
  }
  return out;
}

// assignment line -> variable name (group 1), per language
const ASSIGNMENT_PATTERNS = {
  javascript: /(?:const|let|var)\s+(\w+)\s*=/,
  typescript: /(?:const|let|var)\s+(\w+)\s*(?::\s*[\w<>[\]|]+\s*)?=/,
  php:        /\$(\w+)\s*=(?!=)/,
  python:     /^\s*(\w+)\s*(?::\s*[\w\[\], |]+)?=(?!=)/,
  java:       /\b[\w<>[\],.\s]+?\s+(\w+)\s*=(?!=)/,
  csharp:     /\b[\w<>[\],.?\s]+?\s+(\w+)\s*=(?!=)/,
  go:         /(\w+)(?:\s*,\s*\w+)?\s*:?=(?!=)/,
  ruby:       /(\w+)\s*=(?![=~])/,
  kotlin:     /\b(?:val|var)\s+(\w+)\s*(?::\s*[\w<>[\]?]+\s*)?=/,
  scala:      /\b(?:val|var)\s+(\w+)\s*(?::\s*[\w\[\],. ]+\s*)?=/,
  rust:       /\blet\s+(?:mut\s+)?(\w+)\s*(?::\s*[\w<>[\],&\s]+\s*)?=/,
  swift:      /\b(?:let|var)\s+(\w+)\s*(?::\s*[\w<>[\]?]+\s*)?=/,
  c_cpp:      /\b(?:const\s+)?(?:char|std::string|string|auto)\s*\*?\s*(\w+)\s*(?:\[\w*\])?\s*=/,
  groovy:     /\b(?:def|String|var|final)\s+(\w+)\s*=/,
  perl:       /(?:\bmy\s+|\bour\s+|\blocal\s+)?\$(\w+)\s*=(?![=~])/,
  lua:        /(?:\blocal\s+)?(\w+)\s*=(?!=)/,
  elixir:     /^\s*(\w+)\s*=(?!=)/,
  powershell: /\$(\w+)\s*=(?!=)/,
  apex:       /\b[\w<>.]+\s+(\w+)\s*=(?!=)/,
  vbnet:      /\bDim\s+(\w+)(?:\s+As\s+[\w.]+)?\s*=/i,
  dart:       /\b(?:final|var|String|const|dynamic)\??\s+(\w+)\s*=/,
  // the ones below run on their view (see LANGUAGE VIEWS), where a statement
  // starting with `name =` is an assignment
  vb6:        /^\s*(?:(?:Set|Let|Const|Private\s+Const|Public\s+Const)\s+)?(\w+)\s*=(?![=>])/i,
  // a scope alone isn't a variable, `url = ...` would be a tag attribute
  coldfusion: /^\s*(?:var\s+)?(?:(?:local|variables|request|this)\s*\.\s*)?(?!(?:url|form|cookie|cgi|session|application|request|variables|local|arguments|this|client|server)\b)(\w+)\s*=(?![=>])/i,
  r:          /^\s*(\w+)\s*(?:<<?-|=(?!=))/,
  fsharp:     /^\s*(?:let!?|use!?|and)\s+(?:mutable\s+|inline\s+|private\s+)?(\w+)\s*(?::\s*[^=]+?)?\s*=(?!=)/,
  ocaml:      /^\s*(?:let(?:%lwt|%bind|%map|\*|\+)?|and)\s+(?:rec\s+)?(\w+)\s*(?::\s*[^=]+?)?\s*=(?!=)/,
  erlang:     /^\s*([A-Z_]\w*)\s*=(?![=:/<])/,
  abap:       /^\s*(?:(?:DATA|FINAL)\s*\(\s*)?(\w+)\s*\)?\s*=(?![=>])/i
};

// How each language refers to a variable and builds strings:
//   sigil   prefix needed to reference a variable ($ in PHP)
//   concat  string concat operators (regex sources)
//   interp  other interpolation / formatting shapes, __V__ = the escaped variable name
const DEFAULT_SYNTAX = { sigil: '', concat: ['\\+'], interp: [] };
const SYNTAX = {
  javascript: { concat: ['\\+'], interp: ['\\$\\{[^}]*\\b__V__\\b[^}]*\\}'] },
  typescript: { concat: ['\\+'], interp: ['\\$\\{[^}]*\\b__V__\\b[^}]*\\}'] },
  python:     { concat: ['\\+'], interp: ['[fF][\'"][^\'"]*\\{[^}]*\\b__V__\\b[^}]*\\}', '[\'"]\\s*%\\s*\\(?[^)]*\\b__V__\\b', '\\.format\\s*\\([^)]*\\b__V__\\b'] },
  java:       { concat: ['\\+'], interp: ['String\\.format\\s*\\([^)]*\\b__V__\\b', '\\.formatted\\s*\\([^)]*\\b__V__\\b'] },
  kotlin:     { concat: ['\\+'], interp: ['"[^"]*\\$\\{?__V__\\b', 'String\\.format\\s*\\([^)]*\\b__V__\\b'] },
  scala:      { concat: ['\\+'], interp: ['\\b[sf]"[^"]*\\$\\{?__V__\\b'] },
  groovy:     { concat: ['\\+'], interp: ['"[^"]*\\$\\{?__V__\\b'] },
  csharp:     { concat: ['\\+'], interp: ['\\$@?"[^"]*\\{[^}]*\\b__V__\\b[^}]*\\}', '[Ss]tring\\.(Format|Concat)\\s*\\([^)]*\\b__V__\\b'] },
  go:         { concat: ['\\+'], interp: ['fmt\\.Sprintf\\s*\\([^)]*\\b__V__\\b'] },
  ruby:       { concat: ['\\+', '<<'], interp: ['#\\{[^}]*\\b__V__\\b[^}]*\\}'] },
  rust:       { concat: ['\\+'], interp: ['format!\\s*\\([^)]*\\b__V__\\b', '"[^"]*\\{__V__\\}[^"]*"'] },
  swift:      { concat: ['\\+'], interp: ['\\\\\\(\\s*__V__\\b'] },
  c_cpp:      { concat: ['\\+'], interp: ['\\bs?n?printf\\s*\\([^)]*\\b__V__\\b', '\\bstrn?cat\\s*\\([^)]*\\b__V__\\b'] },
  dart:       { concat: ['\\+'], interp: ['[\'"][^\'"]*\\$\\{?__V__\\b'] },
  php:        { sigil: '$', concat: ['\\.'], interp: ['"[^"]*\\$__V__\\b[^"]*"', '"[^"]*\\{\\$__V__\\}[^"]*"', 'sprintf\\s*\\([^)]*\\$__V__\\b'] },
  perl:       { sigil: '$', concat: ['\\.'], interp: ['"[^"]*\\$\\{?__V__\\b[^"]*"', 'sprintf\\s*\\([^)]*\\$__V__\\b'] },
  powershell: { sigil: '$', concat: ['\\+'], interp: ['"[^"]*\\$\\{?__V__\\b[^"]*"', '-f\\s+[^;]*\\$__V__\\b'] },
  lua:        { concat: ['\\.\\.'], interp: ['string\\.format\\s*\\([^)]*\\b__V__\\b'] },
  elixir:     { concat: ['<>'], interp: ['#\\{[^}]*\\b__V__\\b[^}]*\\}'] },
  vbnet:      { concat: ['&', '\\+'], interp: ['\\$"[^"]*\\{[^}]*\\b__V__\\b[^}]*\\}', 'String\\.Format\\s*\\([^)]*\\b__V__\\b'] },
  apex:       { concat: ['\\+'], interp: ['String\\.format\\s*\\([^)]*\\b__V__\\b'] },
  vb6:        { concat: ['&', '\\+'], interp: [] },
  // the view rewrites #expr# in CFML strings as " & expr & "
  coldfusion: { concat: ['&'], interp: [] },
  // R has no string operator, it's paste / sprintf / glue
  r:          { concat: [], interp: ['\\b(?:paste0?|sprintf|str_c|stringr::str_c|file\\.path)\\s*\\([^)]*\\b__V__\\b', '\\b(?:glue|glue::glue|str_glue|stringr::str_glue|glue_data)\\s*\\([^)]*\\{[^}]*\\b__V__\\b'],
                merge: /\b(?:paste0?|sprintf|str_c|stringr::str_c|glue|glue::glue|str_glue|stringr::str_glue|glue_data)\s*\(/ },
  fsharp:     { concat: ['\\+', '\\^'], interp: ['\\$@?"[^"]*\\{[^}]*\\b__V__\\b[^}]*\\}', '\\b(?:sprintf|failwithf|printfn|eprintfn|kprintf|ksprintf)\\s*\\(?\\s*"[^"]*"[^\\n]*?\\b__V__\\b', '\\bString\\.(?:Format|Concat|concat|Join)\\s*\\([^)]*\\b__V__\\b'],
                merge: /\b(?:sprintf|failwithf|kprintf|ksprintf|String\.(?:Format|Concat|concat|Join))\b/ },
  ocaml:      { concat: ['\\^'], interp: ['\\b(?:Printf\\.sprintf|Format\\.asprintf|Format\\.sprintf|Printf\\.ksprintf|sprintf)\\s+"[^"]*"[^\\n]*?\\b__V__\\b', '\\bString\\.concat\\s+"[^"]*"\\s*\\[[^\\]]*\\b__V__\\b'],
                merge: /\b(?:Printf\.sprintf|Format\.asprintf|Format\.sprintf|Printf\.ksprintf|sprintf|String\.concat)\b/ },
  // a binary joining literal text and the value, <<"SELECT ", X/binary>>, which
  // the Erlang view writes <{"SELECT ", X/binary}>
  erlang:     { concat: ['\\+\\+'], interp: ['\\bio_lib:format\\s*\\([^)]*\\b__V__\\b', '<\\{[^}]*"[^}]*\\b__V__\\b[^}]*\\}>', '<\\{[^}]*\\b__V__\\b[^}]*"[^}]*\\}>', '\\b(?:iolist_to_binary|list_to_binary|unicode:characters_to_binary|unicode:characters_to_list|lists:concat|lists:flatten|lists:append|string:join|string:concat)\\s*\\([^)]*\\b__V__\\b'],
                merge: /\bio_lib:format\s*\(|<\{\s*"(?:[^"\\]|\\.)*"\s*,|,\s*"(?:[^"\\]|\\.)*"\s*\}>|\b(?:iolist_to_binary|unicode:characters_to_binary|lists:concat|lists:flatten|string:join|string:concat)\s*\(/ },
  // the view rewrites string templates |...{ x }...| as `...` && x && `...`
  abap:       { concat: ['&&', '&'], interp: [] }
};

function syntaxFor(language) {
  return { ...DEFAULT_SYNTAX, ...(SYNTAX[language] || {}) };
}

function escapeRegex(text) {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

// regex source for a reference to varName in this language
function mentionSource(varName, language) {
  const { sigil } = syntaxFor(language);
  const escaped = escapeRegex(varName);
  // Without a sigil:
  // - a name that's the whole content of a string ("user_id" as a dict key) is
  //   just text. "...$name" in a Kotlin template still counts.
  // - right after . -> or : it's a member of something else (resp.body,
  //   self->body) or a symbol (:body)
  // - as an object key or a named argument ({ name: 'tobi' }, get(url,
  //   headers=h), f(name: x)) it's a label
  if (sigil) return `${escapeRegex(sigil)}${escaped}\\b`;
  // member of something else: x.name, self->name, :name, R x$name and x@name,
  // ABAP ls_row-name, lo_obj->name, cl_x=>name. In CFML local.name and
  // variables.name are the variable itself (scope prefixes).
  const before = MEMBER_PREFIX[language] || '(?<![.:]|->)';
  // R names can contain dots, x.y isn't x.
  // A string prefix right before its quote (Python r"...", C++ R"(...)")
  // belongs to the literal, it's not a variable.
  const prefix = STRING_PREFIXES[language] && STRING_PREFIXES[language].test(varName) ? `(?!["'#])` : '';
  const after = (language === 'r' ? '(?!\\.[A-Za-z_])' : '') + prefix;
  return `${before}\\b${escaped}\\b${after}(?!(?<=["'\`]${escaped})["'\`])(?!(?<=[{(,]\\s*${escaped})\\s*(?::(?![:=])|=(?![=>~])))`;
}

// names that double as string prefixes, per language
const STRING_PREFIXES = {
  python: /^(?:[rRbBuUfF]|[rR][bBfF]|[bBfF][rR])$/,
  c_cpp: /^(?:R|L|u8|u|U|LR|uR|UR|u8R)$/,
  rust: /^(?:r|b|br)$/,
  scala: /^(?:s|f|raw)$/
};

const MEMBER_PREFIX = {
  r: '(?<![.:$@]|->)',
  abap: '(?<![.:~>-])',
  // ~headers / ?timeout are labelled args named after the param
  ocaml: '(?<![.:~?]|->)',
  coldfusion: '(?:(?<=\\b(?:local|variables|arguments|request|this)\\s*\\.\\s*)|(?<![.:]|->))'
};

// Compiled regex caches. The keys come from the scanned code (variable and
// method names) so they're capped, and clearCaches() lets the server drop them
// after each scan.
const CACHE_LIMIT = 20000;
function remember(cache, key, value) {
  if (cache.size >= CACHE_LIMIT) cache.clear();
  cache.set(key, value);
  return value;
}

const MENTION_CACHE = new Map();
// Languages where variable names are compared without case. VB, ABAP and CFML
// ignore case too, but their editors keep one spelling per name, and matching
// without case there would mix up same-named locals from different functions.
const CASE_INSENSITIVE_NAMES = new Set(['powershell']);

function variableMentionPattern(varName, language) {
  const key = `${language}\u0000${varName}`;
  let re = MENTION_CACHE.get(key);
  if (!re) {
    re = new RegExp(mentionSource(varName, language), CASE_INSENSITIVE_NAMES.has(language) ? 'i' : '');
    remember(MENTION_CACHE, key, re);
  }
  return re;
}

const MERGE_CACHE = new Map();
// Is varName concatenated, interpolated or formatted into a string on this
// line? If not, it's passed as its own argument, which usually means it's
// parameterized. Used by propagation (does this line build a new tainted
// string?) and by analyzer.js at the sink.
function isMergedIntoString(line, varName, language) {
  const key = `${language}\u0000${varName}`;
  let re = MERGE_CACHE.get(key);
  if (!re) {
    const { concat, interp } = syntaxFor(language);
    const mention = mentionSource(varName, language);
    const ops = concat.join('|');
    const escapedName = escapeRegex(varName);
    const parts = [
      ...(ops
        ? [
            `[\`'"]\\s*(?:${ops})\\s*${mention}`, // "..." + var
            `${mention}\\s*(?:${ops})\\s*[\`'"]` // var + "..."
          ]
        : []),
      ...interp.map((p) => p.split('__V__').join(escapedName))
    ];
    re = parts.length ? new RegExp(parts.join('|'), CASE_INSENSITIVE_NAMES.has(language) ? 'i' : '') : /(?!)/;
    remember(MERGE_CACHE, key, re);
  }
  return re.test(line);
}

// Is some string being built on this line (concat next to a quote, or
// interpolation)? Used on source lines, so q = "SELECT..." + req.query.id makes
// q hot right away.
function hasMergeEvidence(line, language) {
  const { sigil, concat, merge } = syntaxFor(language);
  // the language's own formatting functions (R has no string operator at all)
  if (merge && merge.test(line)) return true;
  const ops = concat.join('|');
  if (!ops) return false;
  if (sigil === '$') {
    return new RegExp(`["'\`]\\s*(?:${ops})\\s*\\$\\w+|\\$\\w+\\s*(?:${ops})\\s*["'\`]|"[^"]*\\$\\{?\\w+[^"]*"`).test(line);
  }
  return new RegExp(`[\`'"]\\s*(?:${ops})|(?:${ops})\\s*[\`'"]|\\$\\{|#\\{|\\bf["']|\\$@?"|"[^"]*\\$\\w|%\\s*\\(|\\.format\\s*\\(|Sprintf\\s*\\(|String\\.[Ff]ormat\\s*\\(|format!\\s*\\(`).test(line);
}

// Calls that don't change anything security-wise (path joins, decoding,
// trimming...). A variable assigned from one of these stays tainted.
const TRANSPARENT_CALL = /(?:\b(?:path\.(?:join|resolve|normalize)|os\.path\.(?:join|abspath|normpath|realpath|expanduser)|Path\.(?:Combine|GetFullPath)|filepath\.(?:Join|Clean|Abs)|path\.Join|Paths\.get|Path\.of|File\.(?:join|expand_path)|Rails\.root\.join|pathlib\.Path|decodeURIComponent|decodeURI|unescape|unquote(?:_plus)?|URLDecoder\.decode|HttpUtility\.UrlDecode|WebUtility\.UrlDecode|url\.(?:QueryUnescape|PathUnescape)|CGI\.unescape|URI\.decode_www_form_component|urldecode|rawurldecode|base64_decode|b64decode|atob|Buffer\.from|String\.valueOf|String|str|trim|strip|lower|upper|concat|join|format|sprintf|Sprintf|new\s+String|Uri|URI|URL|new\s+URL|new\s+File|File|Path|Arrays\.asList|List\.of|Set\.of|Collections\.singletonList|Stream\.of)\s*\(|\.(?:trim|strip|lower|upper|toLowerCase|toUpperCase|toString|to_s|decode|join|concat|format|replace)\s*\()/;

// Calls that end the taint: type conversion, hashing, validation, escaping.
// Unescaping and Base64 / hex / byte encoders don't count, their output still
// carries the request text.
const TERMINATOR_CALL = /\b(?:int|float|bool|len|parseInt|parseFloat|Number|Boolean|Integer\.(?:parseInt|valueOf)|Long\.(?:parseLong|valueOf)|Double\.parseDouble|int\.Parse|long\.Parse|Guid\.Parse|UUID\.fromString|uuid\.UUID|strconv\.(?:Atoi|ParseInt|ParseBool|ParseFloat)|intval|floatval|boolval|abs|count|hash|hashCode|md5|sha1|sha256|hmac|bcrypt|basename|(?:filepath|path)\.Base|Path\.GetFileName|FilenameUtils\.getName|secure_filename|htmlspecialchars|htmlentities|filter_var|isValid\w*|validate\w*|isinstance|is_numeric|(?![uU]n[eE]scape)\w*[eE]scape\w*|\w*[sS]anitize\w*|(?!\w*(?:[bB]ase(?:32|64)|B64|[hH]ex(?!t)|[bB]ytes|[uU][tT][fF]))\w*[eE]ncode\w*|quote|urlencode)\s*\(|\.(?:to_i|to_f|length|size|count)\b|\(\s*(?:int|float|bool)\s*\)/;

// Calls whose result isn't the request value even if one goes in: a DB lookup
// keyed by it, a verification, a conversion. user =
// User.objects.get(pk=request.GET["id"]) is a DB object, not attacker text.
const LOOKUP_CALL = /\b(?:execute|executemany|executescript|query|raw|filter|filter_by|exclude|get|fetch|dig|first|get_object_or_404|get_or_404|find_one|find|find_by|findOne|findById|findByPk|findUnique|findFirst|fetchone|fetchall|fetchrow|fetchval|fetch_one|fetch_all|select|where|count|exists|authenticate|check_password|checkpw|verify|compare_digest|is_valid|find[A-Z_]\w*|search[A-Z_]\w*|lookup\w*|fetch[A-Z_]\w*|get\w*By[A-Z]\w*|get_\w*by_\w+|load\w*By[A-Z]\w*)\s*\(/g;

// allowlist idioms on the assignment line, the variable can only end up with a
// value that passed a membership check:
//     name = x if x in ALLOWED else "default"          (Python)
//     const col = ALLOWED.includes(x) ? x : "id"       (JS, Ruby include?, Java contains)
//     val n = call.parameters["n"]?.takeIf { it in allowed }   (Kotlin)
//     $c = in_array($x, $allowed, true) ? $x : "id";  (PHP)
//     sort = params[:sort].presence_in(SORTS)          (Rails)
const ALLOWLIST_ASSIGNMENT = /\bif\b[^\n]*\bin\s+[A-Za-z_][\w.]*\s+else\b|\.(?:includes|include\?|contains|containsKey|has|hasOwnProperty|key\?|member\?)\s*\([^()\n]*\)\s*\?(?!\.)|\bin_array\s*\([^()\n]*\)\s*\?|\.takeIf\s*\{[^}\n]*(?:\bin\b|\.(?:matches|contains|containsKey)\s*\()|\.presence_in\s*\(/;

// a numeric cast right before the source ends it too: (int) $_GET["id"], (int)
// ($_GET["id"] ?? 0)
const NUMERIC_CAST_BEFORE = /\(\s*(?:int|integer|float|double|bool|boolean|long|short)\s*\)\s*\(?\s*$/;

// HTML/XML escaping. Fine for printing in a page, but still attacker text for
// SQL, a shell, a file path or the session.
const HTML_ESCAPER = /(?:\b\w*[eE]scape_?[hH][tT][mM][lL]\w*|\b[hH]tml_?[eE]scape\w*|\bescapeXml\w*|\bencodeForHTML\w*|\bEncode\.forHtml\w*|\bhtmlspecialchars|\bhtmlentities|\bhtml\.escape|\bHtml[A-Za-z]*Encode|\bCGI\.escapeHTML|\bERB::Util\.h(?:tml_escape)?|\bHtmlUtils\.\w+|\bescape_html?)\s*\($/;

// extra calls per language, where conversions and escapers have other names
// (or ignore case):
//   transparent     keeps the request text
//   terminator      ends the taint (conversion, validation, escaping)
//   html            the terminators that only escape HTML
//   lookup          the result is a stored value, not the request text
//   juxta           terminators applied without parentheses (F#, OCaml:
//                   `int_of_string x`), tested on the text right before the value
//   juxtaHtml       the juxta terminators that only escape HTML
//   pipeTerminator  `x |> int`: the piped value is converted
//   keyed           lookups by key: the request value as the KEY (first
//                   argument) gives a stored value, as the container, its text
const LANG_CALLS = {
  vb6: {
    transparent: /\b(?:Trim|LTrim|RTrim|LCase|UCase|CStr|Left|Right|Mid|Unescape|URLDecode)\s*\(/i,
    terminator: /\b(?:CLng|CInt|CDbl|CSng|CCur|CByte|CBool|CDate|Int|Fix|Abs|Sgn|IsNumeric|IsDate|IsEmpty|IsNull|Len|LenB|InStr|InStrRev|StrComp|HTMLEncode|URLEncode|URLPathEncode|GetFileName|GetBaseName|FormatNumber|FormatCurrency)\s*\(/i,
    html: /\bHTMLEncode\s*\($/i,
    lookup: /\b(?:Execute|OpenRecordset|DLookup|DCount|DSum|DMax|DMin|GetRows|GetString|CreateObject)\s*\(/i
  },
  coldfusion: {
    transparent: /\b(?:trim|ltrim|rtrim|lcase|ucase|left|right|mid|urlDecode|canonicalize|toString|listFirst|listLast|listGetAt|listRest|listToArray|arrayToList|replace|replaceNoCase)\s*\(/i,
    terminator: /\b(?:val|int|fix|round|ceiling|abs|isNumeric|isValid|isDate|isBoolean|len|lsParseNumber|parseNumber|numberFormat|decimalFormat|dollarFormat|lsNumberFormat|encodeFor\w+|esapiEncode|htmlEditFormat|htmlCodeFormat|xmlFormat|jsStringFormat|urlEncodedFormat|hash|hmac|createUUID|getFileFromPath|listFind\w*|arrayFind\w*|structKeyExists)\s*\(/i,
    html: /\b(?:encodeForHTML\w*|encodeForXML\w*|esapiEncode|htmlEditFormat|htmlCodeFormat|xmlFormat)\s*\($/i,
    lookup: /\b(?:queryExecute|entityLoad\w*|ormExecuteQuery|fileExists|directoryExists|createObject)\s*\(/i
  },
  r: {
    transparent: /\b(?:trimws|tolower|toupper|as\.character|URLdecode|normalizePath|path\.expand|unlist|unname|enc2utf8|enc2native|str_trim|str_squish|str_to_lower|str_to_upper|list|c|setNames|data\.frame|tibble)\s*\(/,
    terminator: /\b(?:as\.(?:integer|numeric|double|logical|Date|POSIXct|POSIXlt)|is\.\w+|nchar|length|nrow|ncol|shQuote|sQuote|dQuote|dbQuote\w*|sqlInterpolate|glue_sql|match\.arg|switch|htmlEscape|URLencode|basename|digest|sha256|identical|isTRUE|isFALSE|exists)\s*\(/,
    html: /\bhtmlEscape\s*\($/,
    lookup: /\b(?:dbGetQuery|dbSendQuery|dbFetch|dbReadTable|dbExecute|dbSendStatement|sqlQuery|sqldf|tbl|collect|subset|which|match)\s*\(/
  },
  fsharp: {
    transparent: /\b(?:String\.(?:Trim|ToLower|ToUpper|Concat|Join|Format)|string|Uri\.UnescapeDataString|HttpUtility\.UrlDecode|WebUtility\.UrlDecode|Path\.Combine|Path\.GetFullPath)\s*\(/,
    terminator: /\b(?:int|int64|int32|uint32|float|double|decimal|bool|Int32\.Parse|Int64\.Parse|Guid\.Parse|Boolean\.Parse|Decimal\.Parse|DateTime\.Parse|Path\.GetFileName|\w*HtmlEncode|\w*UrlEncode|JavaScriptStringEncode|Uri\.EscapeDataString)\s*\(/,
    html: /\b\w*HtmlEncode\s*\($/,
    juxta: /\b(?:int|int64|int32|float|double|decimal|bool|Int32\.Parse|Int64\.Parse|Guid\.Parse|Path\.GetFileName|WebUtility\.HtmlEncode|HttpUtility\.HtmlEncode|HttpUtility\.HtmlAttributeEncode|WebUtility\.UrlEncode|HttpUtility\.UrlEncode|Uri\.EscapeDataString|Regex\.Escape)\s*\(?\s*$/,
    juxtaHtml: /\b(?:WebUtility|HttpUtility)\.Html\w*Encode\s*\(?\s*$/,
    pipeTerminator: /\|>\s*(?:int|int64|int32|float|double|decimal|bool|Int32\.Parse|Int64\.Parse|Guid\.Parse|Path\.GetFileName|Uri\.EscapeDataString)\b/,
    lookup: /\.(?:Query\w*|Find\w*|FirstOrDefault\w*|SingleOrDefault\w*|ExecuteScalar\w*)\s*(?:<[^<>()]*>)?\s*\(/
  },
  ocaml: {
    transparent: /\b(?:String\.(?:trim|lowercase_ascii|uppercase_ascii|concat|sub)|Uri\.pct_decode|Filename\.concat)\b/,
    terminator: /\b(?:int_of_string(?:_opt)?|float_of_string(?:_opt)?|bool_of_string(?:_opt)?|Int\.of_string(?:_opt)?|Float\.of_string(?:_opt)?|Dream\.html_escape|Dream\.to_base64url|Uri\.pct_encode|Filename\.basename|Filename\.quote(?:_command)?|String\.length|Hashtbl\.hash)\s*\(/,
    html: /\bDream\.html_escape\s*\($/,
    juxta: /\b(?:int_of_string(?:_opt)?|float_of_string(?:_opt)?|bool_of_string(?:_opt)?|Int\.of_string(?:_opt)?|Float\.of_string(?:_opt)?|Dream\.html_escape|Dream\.to_base64url|Uri\.pct_encode|Filename\.basename|Filename\.quote(?:_command)?|String\.length|Hashtbl\.hash|Digestif\.\w+\.digest_string|Digest\.string)\s*\(?\s*$/,
    juxtaHtml: /\bDream\.html_escape\s*\(?\s*$/,
    pipeTerminator: /\|>\s*(?:int_of_string(?:_opt)?|float_of_string(?:_opt)?|Int\.of_string(?:_opt)?|Filename\.basename|String\.length)\b/
  },
  erlang: {
    transparent: /\b(?:string:(?:trim|lowercase|uppercase|to_lower|to_upper|strip|concat|join|split|tokens|lexemes)|binary:split|binary_to_list|list_to_binary|unicode:characters_to_\w+|uri_string:(?:unquote|percent_decode|normalize)|http_uri:decode|filename:join|iolist_to_binary|lists:flatten)\s*\(/,
    terminator: /\b(?:binary_to_integer|list_to_integer|binary_to_float|list_to_float|binary_to_existing_atom|list_to_existing_atom|erlang:phash2|crypto:hash|crypto:mac|byte_size|length|filename:basename|filename:safe_relative_path|uri_string:quote|http_uri:encode|cow_qs:urlencode|mochiweb_html:escape|lists:member|maps:is_key)\s*\(/,
    lookup: /\b(?:epgsql:(?:equery|squery|prepared_query|execute)|mysql:query|ets:lookup|mnesia:(?:read|dirty_read|match_object))\s*\(/,
    keyed: /\b(?:maps:get|maps:find|proplists:get_value|proplists:get_all_values|lists:keyfind|orddict:fetch|orddict:find|dict:fetch|dict:find)\s*\($/
  },
  abap: {
    transparent: /\b(?:to_upper|to_lower|condense|shift_left|shift_right|substring\w*|segment|translate|unescape\w*|decode_\w+)\s*\(/i,
    terminator: /(?:\b(?:strlen|numofchar|lines|xsdbool|boolc|escape)\s*\(|=>\s*(?:check_\w+|quote\w*|escape\w*|encode\w*)\s*\()/i,
    html: /(?:=>\s*escape_xss\w*|=>\s*escape_html\w*)\s*\($/i,
    lookup: /(?:->\s*execute_query\s*\(|=>\s*get_\w+\s*\()/i
  }
};
for (const calls of Object.values(LANG_CALLS)) {
  for (const key of ['terminator', 'lookup']) {
    if (calls[key]) calls[`${key}Global`] = new RegExp(calls[key].source, `${calls[key].flags}g`);
  }
}

const TRANSPARENT_AT_END = new RegExp(`(?:${TRANSPARENT_CALL.source})$`);
// calls whose result isn't the text passed in, whatever the sink. Rails route
// helpers build a URL of the app itself: root_url(url: request.fullpath)
const LANG_TERMINATORS = {
  ruby: /\b[a-z]\w*_(?:url|path)\s*\(/g
};

// keeps the text: transparent and not a terminator
function isTransparentCall(text, calls) {
  if (!(TRANSPARENT_CALL.test(text) || (calls && calls.transparent && calls.transparent.test(text)))) return false;
  return !TERMINATOR_CALL.test(text) && !(calls && calls.terminator && calls.terminator.test(text));
}

// How the source (or variable) on the right side is wrapped:
//   'clean'  in a lookup, conversion, validation or escaping call
//   'html'   only in HTML escaping (still dangerous outside HTML)
//   null     not wrapped
// With terminatorsOnly, lookups don't count. That's for the text of a sink
// call, where the sink itself can look like a lookup.
function wrappingKind(rhs, sourcePattern, language, terminatorsOnly) {
  const src = sourcePattern.exec(rhs);
  if (!src) return null;
  const before = wrappingBefore(rhs.slice(0, src.index), language, terminatorsOnly);
  if (before) return before;
  // A conversion or test applied to the value itself: params[:id].to_i, x.length
  return convertedInChain(rhs, src.index + src[0].length, src[0]) ? 'clean' : null;
}

// members that turn the value into a number or a boolean
const SUFFIX_TERMINATOR = /(?:\.|->|::)\s*(?:to_i|to_f|to_r|to_c|to_sym|length|size|count|hash|hashCode|nil\?|empty\?|blank\?|present\?|zero\?|integer\?|is_a\?|kind_of\?|include\?|start_with\?|end_with\?|match\?|isdigit|isnumeric|isdecimal|isalpha|isalnum|startswith|endswith|toInt|toLong|toDouble|toFloat|toShort|toBoolean|toIntOrNull|toLongOrNull|toDoubleOrNull|intValue|longValue|doubleValue|equals|equalsIgnoreCase|isEmpty|isBlank|isNotEmpty|isNotBlank|startsWith|endsWith|contains|containsKey|matches|compareTo|Length|Count|Equals|StartsWith|EndsWith|Contains|IsNullOrEmpty)\b(?!\s*[=!]~)/;
// does the member/call chain after a source (from pos) turn it into a number
// or a boolean?
function convertedInChain(code, pos, matchText) {
  const end = expressionEnd(code, pos, matchText);
  return SUFFIX_TERMINATOR.test(outsideBrackets(code.slice(pos, end)));
}

// text with whatever is inside (...) and [...] blanked out, leaving the
// member chain
function outsideBrackets(text) {
  let depth = 0;
  let out = '';
  for (const ch of text) {
    if (ch === '(' || ch === '[') {
      if (depth === 0) out += ch;
      else out += ' ';
      depth++;
    } else if ((ch === ')' || ch === ']') && depth > 0) {
      depth--;
      out += depth === 0 ? ch : ' ';
    } else out += depth > 0 ? ' ' : ch;
  }
  return out;
}

// wrappingKind() for a value, given the text right before it
function wrappingBefore(before, language, terminatorsOnly) {
  if (NUMERIC_CAST_BEFORE.test(before)) return 'clean';
  if (isIndexKey(before)) return 'clean';
  const calls = LANG_CALLS[language];
  if (calls && calls.juxta && calls.juxta.test(before)) return calls.juxtaHtml && calls.juxtaHtml.test(before) ? 'html' : 'clean';
  let html = false;
  const regexes = terminatorsOnly ? [TERMINATOR_CALL_GLOBAL] : [LOOKUP_CALL, TERMINATOR_CALL_GLOBAL];
  if (calls && calls.terminatorGlobal) regexes.push(calls.terminatorGlobal);
  if (LANG_TERMINATORS[language]) regexes.push(LANG_TERMINATORS[language]);
  if (calls && calls.lookupGlobal && !terminatorsOnly) regexes.push(calls.lookupGlobal);
  for (const re of regexes) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(before)) !== null) {
      // call still open at the source?
      let depth = 0;
      for (let i = m.index + m[0].length - 1; i < before.length; i++) {
        if (before[i] === '(') depth += 1;
        else if (before[i] === ')') depth -= 1;
      }
      if (depth <= 0) continue;
      // Paths.get(dir, x) builds a path from x, not a lookup
      if (re === LOOKUP_CALL && TRANSPARENT_AT_END.test(before.slice(Math.max(0, m.index - 40), m.index + m[0].length))) continue;
      if (calls && calls.keyed && !terminatorsOnly && (re === LOOKUP_CALL || re === calls.lookupGlobal)) {
        // maps:get(Key, Map): the stored value if x is the key, the map's own
        // text if it's the map
        if (calls.keyed.test(before.slice(Math.max(0, m.index - 40), m.index + m[0].length))) {
          if (argumentIndexAt(before, m.index + m[0].length - 1, before.length) === 0) return 'clean';
          continue;
        }
      }
      const terminator = re === TERMINATOR_CALL_GLOBAL || (calls && re === calls.terminatorGlobal);
      const head = before.slice(Math.max(0, m.index - 40), m.index + m[0].length);
      if (terminator && (HTML_ESCAPER.test(head) || (calls && calls.html && calls.html.test(head)))) html = true;
      else return 'clean';
    }
  }
  return html ? 'html' : null;
}

// true when every use of the source on the right side is inside the args of a
// lookup or terminator call opened before it
function sourceIsWrappedByLookup(rhs, sourcePattern) {
  const src = sourcePattern.exec(rhs);
  if (!src) return false;
  const before = rhs.slice(0, src.index);
  if (NUMERIC_CAST_BEFORE.test(before)) return true;
  if (isIndexKey(before)) return true;
  for (const re of [LOOKUP_CALL, TERMINATOR_CALL_GLOBAL]) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(before)) !== null) {
      // call still open at the source?
      let depth = 0;
      for (let i = m.index + m[0].length - 1; i < before.length; i++) {
        if (before[i] === '(') depth += 1;
        else if (before[i] === ')') depth -= 1;
      }
      if (depth > 0) return true;
    }
  }
  return false;
}
// True when the source is inside an open index like SORTS[request.args["s"]] or
// $columns[$_GET["c"]]. The result is whatever the container holds (an
// allowlist lookup), not the request value. A [ that opens an array literal
// (after =, ( or ,) doesn't count.
function isIndexKey(before) {
  const open = [];
  let quote = null;
  for (let i = 0; i < before.length; i++) {
    const ch = before[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '[') open.push(i);
    else if (ch === ']') open.pop();
  }
  return open.some((pos) => /[\w\])]\s*$/.test(before.slice(Math.max(0, pos - 40), pos)));
}

const TERMINATOR_CALL_GLOBAL = new RegExp(TERMINATOR_CALL.source.split('|\\.(?:to_i|to_f|length|size|count)\\b|')[0], 'g');

// ===========================================================================
// FLOW-AWARE PROPAGATION
// ===========================================================================
//
// The file is cut into statements (one statement can wrap over several lines).
// Walking them in order, each assignment, container write and loop variable
// becomes an event for its variable: "from here on, bar holds a request value /
// text built from one / something clean". A later read of bar takes the latest
// event that surely ran before it in the same block (the dominating one, found
// from indentation) plus every event from nested or one-line conditional blocks
// in between, since those may have run. So bar = "safe" after bar = param
// clears the taint, and if (x) bar = param; keeps it.
//
// What it tracks without a parser:
//   - reassignments and compound ones (sql += "..." + id, $q .= $id)
//   - containers: list.add / map.put / sb.append / x[k] = v, with exact list
//     positions and literal map keys when known, so map.get("other") or
//     list.get(1) after a remove(0) isn't tainted
//   - for-each loop variables over a tainted collection
//   - branches with a constant condition (if (7 * 42 - num > 200),
//     switch (guess.charAt(2)), ternaries): the dead branch is skipped
//   - local helpers: doSomething(param) is tainted only if one of the
//     helper's returns is
//   - typed languages: a value stored in an int/long/boolean isn't text, and
//     an unknown call's result stored in a String keeps its args' taint
// A variable with no assignment in scope (a param or a field) falls back to
// "tainted if it's tainted anywhere in the file", the old name-based behavior.
// That also gives cheap cross-method tracking when names match.

const MAX_PASSES = 4;
// a literal, but not one known literal (a helper that returns different constants)
const SOME_CONSTANT = Symbol('some constant');
const MAX_STATEMENT_LINE = 4000;
const RAW = Object.freeze({ kind: 'raw' });
const CLEAN = Object.freeze({ state: null, model: null, constValue: undefined });

const TRIPLE_QUOTE_LANGS = new Set(['python', 'java', 'kotlin', 'scala', 'swift', 'dart', 'groovy', 'elixir', 'fsharp']);
// languages where a plain "..." string can run onto the next line
const MULTILINE_STRING_LANGS = new Set(['php', 'ruby', 'perl', 'powershell', 'elixir']);
const BACKTICK_STRING_LANGS = new Set(['javascript', 'typescript', 'go']);
const C_TERNARY_LANGS = new Set(['java', 'javascript', 'typescript', 'csharp', 'php', 'c_cpp', 'dart', 'groovy', 'apex', 'perl', 'swift', 'vbnet']);
const INT_DIVISION_LANGS = new Set(['java', 'csharp', 'c_cpp', 'go', 'kotlin', 'scala', 'rust', 'swift', 'apex', 'groovy', 'dart']);
// languages whose declared types are worth reading: numeric variables aren't
// text, String results of unknown calls keep the taint
const TYPED_LANGS = new Set(['java', 'csharp', 'apex', 'dart', 'groovy', 'c_cpp', 'kotlin', 'scala', 'swift', 'typescript', 'rust', 'go', 'vbnet']);
const STRING_RESULT_LANGS = new Set(['java', 'csharp', 'apex', 'dart', 'groovy', 'kotlin', 'scala', 'typescript', 'vbnet']);

// ---------------------------------------------------------------------------
// Quote-aware text helpers
// ---------------------------------------------------------------------------

// ( and [ depth at the end of text, plus the quote still open there if any
function scanState(text, language) {
  let depth = 0;
  let quote = null;
  const triple = TRIPLE_QUOTE_LANGS.has(language);
  const singleQuotes = language !== 'rust';
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (quote.length === 3) {
        if (text.startsWith(quote, i)) {
          quote = null;
          i += 2;
        }
        continue;
      }
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (triple && (ch === '"' || ch === "'") && text.startsWith(ch + ch + ch, i)) {
      quote = ch + ch + ch;
      i += 2;
      continue;
    }
    if (ch === '"' || ch === '`' || (ch === "'" && singleQuotes)) quote = ch;
    else if (ch === '(' || ch === '[') depth += 1;
    else if (ch === ')' || ch === ']') depth -= 1;
  }
  return { depth, quote };
}

// index of the bracket closing the one at open, or -1
function matchBracket(s, open) {
  const closing = { '(': ')', '[': ']', '{': '}' };
  const stack = [];
  let quote = null;
  for (let i = open; i < s.length; i++) {
    const ch = s[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (closing[ch]) stack.push(closing[ch]);
    else if (ch === ')' || ch === ']' || ch === '}') {
      if (stack.pop() !== ch) return -1;
      if (stack.length === 0) return i;
    }
  }
  return -1;
}

// Splits on sep outside quotes and brackets. braces says if { } count as
// brackets: yes for arg lists, no for statements, so `if (x) { a = 1; b = 2; }`
// still splits into its statements.
function splitTopLevel(text, sep, braces) {
  const parts = [];
  let depth = 0;
  let quote = null;
  let start = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || (braces && ch === '{')) depth += 1;
    else if (ch === ')' || ch === ']' || (braces && ch === '}')) depth = Math.max(0, depth - 1);
    else if (ch === sep && depth === 0) {
      parts.push(text.slice(start, i));
      start = i + 1;
    }
  }
  parts.push(text.slice(start));
  return parts;
}

function splitArgs(text) {
  if (!text || !text.trim()) return [];
  return splitTopLevel(text, ',', true).map((a) => a.trim());
}

// first ch outside quotes and brackets, or -1
function findTopLevelChar(text, ch, from = 0) {
  let depth = 0;
  let quote = null;
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i += 1;
      else if (c === quote) quote = null;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') quote = c;
    else if (c === ch && depth === 0) {
      if (ch === ':' && (text[i + 1] === ':' || text[i - 1] === ':')) continue;
      return i;
    } else if (c === '(' || c === '[' || c === '{') depth += 1;
    else if (c === ')' || c === ']' || c === '}') depth -= 1;
  }
  return -1;
}

// same for a keyword (Python if/else, Kotlin else)
function findTopLevelWord(text, word, from = 0) {
  const re = new RegExp(`\\b${word}\\b`, 'g');
  re.lastIndex = from;
  let m;
  while ((m = re.exec(text)) !== null) {
    const { depth, quote } = scanState(text.slice(0, m.index), 'python');
    if (depth === 0 && !quote) return m.index;
  }
  return -1;
}

// ---------------------------------------------------------------------------
// Code view: string literal text blanked, interpolations kept
// ---------------------------------------------------------------------------

const DOLLAR_INTERP_LANGS = new Set(['php', 'perl', 'powershell', 'kotlin', 'groovy', 'dart', 'scala']);
const HASH_INTERP_LANGS = new Set(['ruby', 'elixir']);

// how the string opening at start (quote q) interpolates, or null
function interpolationKind(text, start, q, language) {
  const prefix = text.slice(Math.max(0, start - 3), start);
  switch (language) {
    case 'javascript':
    case 'typescript':
      return q === '`' ? 'dollar-brace' : null;
    case 'python':
      return /(?:^|[^\w])[rRbB]?[fF][rRbB]?$/.test(prefix) ? 'brace' : null;
    case 'ruby':
    case 'elixir':
      return q === "'" ? null : 'hash-brace';
    case 'csharp':
    case 'vbnet':
    case 'fsharp':
      return /\$@?$|@\$$/.test(prefix) ? 'brace' : null;
    case 'r':
      // glue("... {name} ...") and friends interpolate, glue_sql quotes
      return /\b(?:glue|glue::glue|str_glue|stringr::str_glue|glue_data)\s*\(\s*$/.test(text.slice(Math.max(0, start - 40), start)) ? 'brace' : null;
    case 'swift':
      return q === '"' ? 'swift' : null;
    case 'rust':
      return q === '"' ? 'rust' : null;
    case 'scala':
      return /(?:^|[^\w])(?:s|f|raw)$/.test(prefix) ? 'dollar' : null;
    case 'dart':
      return 'dollar';
    default:
      if (DOLLAR_INTERP_LANGS.has(language)) return q === "'" ? null : 'dollar';
      return HASH_INTERP_LANGS.has(language) && q !== "'" ? 'hash-brace' : null;
  }
}

// end (exclusive) of the interpolation starting at i, or -1
function interpolationEnd(text, i, kind) {
  const ch = text[i];
  if (kind === 'dollar-brace' || kind === 'dollar') {
    if (ch !== '$') return -1;
    if (text[i + 1] === '{') {
      const close = matchBracket(text, i + 1);
      return close > 0 ? close + 1 : -1;
    }
    if (kind === 'dollar') {
      const m = /^\$[A-Za-z_]\w*(?:(?:->|\.)[A-Za-z_]\w*|\[[^\]"'\n]*\])*/.exec(text.slice(i, i + 200));
      return m ? i + m[0].length : -1;
    }
    return -1;
  }
  if (kind === 'hash-brace') {
    if (ch !== '#' || text[i + 1] !== '{') return -1;
    const close = matchBracket(text, i + 1);
    return close > 0 ? close + 1 : -1;
  }
  if (kind === 'brace' || kind === 'rust') {
    if (ch !== '{' || text[i + 1] === '{') return -1;
    if (kind === 'rust') {
      const m = /^\{[A-Za-z_]\w*(?::[^}]*)?\}/.exec(text.slice(i, i + 120));
      return m ? i + m[0].length : -1;
    }
    const close = matchBracket(text, i);
    return close > 0 ? close + 1 : -1;
  }
  if (kind === 'swift') {
    if (ch !== '\\' || text[i + 1] !== '(') return -1;
    const close = matchBracket(text, i + 1);
    return close > 0 ? close + 1 : -1;
  }
  return -1;
}

// Blanks the content of string literals with spaces (same length, quotes kept),
// except interpolations (${x}, f"{x}", "#{x}", "$x"...). A variable name that
// only shows up inside a string isn't a reference to it.
function codeOnly(text, language) {
  if (!text || !/["'`]/.test(text)) return text;
  const singleQuotes = language !== 'rust';
  const triple = TRIPLE_QUOTE_LANGS.has(language);
  let out = '';
  let i = 0;
  const n = text.length;
  while (i < n) {
    const ch = text[i];
    if (ch !== '"' && ch !== '`' && !(ch === "'" && singleQuotes)) {
      out += ch;
      i += 1;
      continue;
    }
    const q = triple && text.startsWith(ch + ch + ch, i) ? ch + ch + ch : ch;
    const kind = interpolationKind(text, i, ch, language);
    // find the closing quote first, an unterminated quote is left alone. An
    // interpolation hole can have its own quotes ("#{params["q"]}",
    // $"{dict["k"]}", "\(d["k"])") so it's skipped as a whole.
    let j = i + q.length;
    while (j < n && !text.startsWith(q, j)) {
      const hole = kind ? interpolationEnd(text, j, kind) : -1;
      if (hole > j) j = hole;
      else j += text[j] === '\\' ? 2 : 1;
    }
    if (j >= n) {
      out += text.slice(i);
      break;
    }
    out += q;
    let k = i + q.length;
    while (k < j) {
      const end = kind ? interpolationEnd(text, k, kind) : -1;
      if (end > k && end <= j) {
        out += text.slice(k, end);
        k = end;
        continue;
      }
      if (text[k] === '\\' && k + 1 < j) {
        out += '  ';
        k += 2;
        continue;
      }
      out += text[k] === '\n' ? '\n' : ' ';
      k += 1;
    }
    out += q;
    i = j + q.length;
  }
  return out;
}

const GLOBAL_SOURCE_CACHE = new Map();
// does pattern match text somewhere outside a string literal?
function sourceOutsideStrings(text, pattern, code) {
  if (!pattern.test(text)) return false;
  let re = GLOBAL_SOURCE_CACHE.get(pattern);
  if (!re) {
    re = new RegExp(pattern.source, pattern.flags.includes('g') ? pattern.flags : `${pattern.flags}g`);
    remember(GLOBAL_SOURCE_CACHE, pattern, re);
  }
  // with the code view (codeOnly) a source inside an interpolation counts:
  // ${req.query.q}, f"{request.args['q']}", "#{params[:q]}", "Hello $_GET[name]"
  const mask = code ? null : quoteMask(text);
  re.lastIndex = 0;
  let m;
  while ((m = re.exec(text)) !== null) {
    if (code ? code[m.index] === text[m.index] : !mask[m.index]) return true;
    if (m[0].length === 0) re.lastIndex += 1;
  }
  return false;
}

// 1 for positions inside string literals, 0 for code
function quoteMask(text) {
  const mask = new Uint8Array(text.length);
  let quote = null;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      mask[i] = 1;
      if (ch === '\\') {
        if (i + 1 < text.length) mask[i + 1] = 1;
        i += 1;
      } else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') {
      quote = ch;
      mask[i] = 1;
    }
  }
  return mask;
}

function indentOf(line) {
  let n = 0;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === ' ') n += 1;
    else if (ch === '\t') n += 4;
    else return n;
  }
  return -1; // blank line
}

// range-min over the indentation of non-blank lines (sparse table)
function buildRangeMin(indents) {
  const n = indents.length;
  const BIG = 1 << 30;
  const base = new Int32Array(n);
  for (let i = 0; i < n; i++) base[i] = indents[i] < 0 ? BIG : indents[i];
  const table = [base];
  for (let k = 1; 1 << k <= n; k++) {
    const prev = table[k - 1];
    const span = 1 << (k - 1);
    const cur = new Int32Array(n - (1 << k) + 1);
    for (let i = 0; i < cur.length; i++) cur[i] = Math.min(prev[i], prev[i + span]);
    table.push(cur);
  }
  return (a, b) => {
    if (a > b) return BIG;
    const k = 31 - Math.clz32(b - a + 1);
    return Math.min(table[k][a], table[k][b - (1 << k) + 1]);
  };
}

// ---------------------------------------------------------------------------
// Statements
// ---------------------------------------------------------------------------

const LEADING_CONTINUATION = /^\s*(?:\.(?![.\d])\s*[A-Za-z_$]|\?\.|->\s*[A-Za-z_]|\|>|&&|\|\||\+(?![+=])|(?<!\.)\.\.(?!\.))/;
const LEADING_TERNARY = /^\s*(?:\?(?![?.:])|:(?![:=]))/;
const TRAILING_CONTINUATION = /(?:[^=!<>]=|(?<!\+)\+|(?<![\d.])\.|&&|\|\||=>|->|\|>|<>|(?<!\.)\.\.|\\)\s*$/;

// per-language signs that a statement continues on the next line: VB's " _", a
// CFML or OCaml operator at the end of the line, an R pipe or assignment arrow,
// an ABAP statement without its "." yet (";" in the ABAP view)
const LINE_CONTINUATION = {
  vb6: /\s_\s*$/,
  vbnet: /\s_\s*$/,
  coldfusion: /&\s*$/,
  r: /(?:%[^%\s]*%|<<?-)\s*$/,
  fsharp: /\^\s*$/,
  ocaml: /\^\s*$/,
  abap: /[^;\s]\s*$/
};

function continues(text, next, language, state) {
  if (!next.trim()) return false;
  if (state.quote) {
    if (state.quote.length === 3) return true;
    if (state.quote === '`') return BACKTICK_STRING_LANGS.has(language);
    return MULTILINE_STRING_LANGS.has(language);
  }
  if (state.depth > 0 && !/\{\s*$/.test(text)) return true;
  if (language === 'python') return /\\\s*$/.test(text);
  // F# / OCaml: `let f x =` or `fun x ->` ends a header, and a line starting
  // with let, match... is a new statement
  if ((language === 'fsharp' || language === 'ocaml') && /^\s*(?:let|use|do|match|if|for|while|try|and|member|override|type|module|open|return|yield)\b/.test(next)) return false;
  if (LINE_CONTINUATION[language] && LINE_CONTINUATION[language].test(text)) return true;
  if (TRAILING_CONTINUATION.test(text)) return true;
  if (C_TERNARY_LANGS.has(language) && /(?<!\?)\?\s*$/.test(text)) return true;
  if (LEADING_CONTINUATION.test(next)) return true;
  return C_TERNARY_LANGS.has(language) && LEADING_TERNARY.test(next);
}

// Cuts the file into statements. Lines the formatter wrapped get joined back
// (value on the next line, open paren, .method() chain, multi-line string) and
// a line with several statements is split on its top-level ;. Each statement
// keeps the index of its first line.
function buildStatements(lines, language) {
  const out = [];
  const n = lines.length;
  for (let i = 0; i < n; ) {
    if (lines[i].length > MAX_STATEMENT_LINE || !lines[i].trim()) {
      i += 1;
      continue;
    }
    let text = lines[i];
    let j = i;
    while (j + 1 < n && lines[j + 1].length <= MAX_STATEMENT_LINE) {
      const state = scanState(text, language);
      const limit = state.quote ? 40 : 8;
      if (j - i >= limit || !continues(text, lines[j + 1], language, state)) break;
      j += 1;
      if (language === 'vb6' || language === 'vbnet') text = text.replace(/\s_\s*$/, '');
      text += ' ' + lines[j].trim();
    }
    for (const part of splitTopLevel(text, ';', false)) {
      if (!part.trim()) continue;
      // Erlang: expressions of a clause are separated by commas.
      if (language === 'erlang') {
        for (const expr of splitTopLevel(part, ',', true)) if (expr.trim()) out.push({ text: expr, line: i });
      } else out.push({ text: part, line: i });
    }
    i = j + 1;
  }
  return out;
}

// ---------------------------------------------------------------------------
// Declared types
// ---------------------------------------------------------------------------

const TYPE_KEYWORDS = new Set(['return', 'new', 'else', 'case', 'throw', 'throws', 'yield', 'await', 'typeof', 'instanceof', 'package', 'import', 'class', 'interface', 'enum', 'struct', 'extends', 'implements', 'goto', 'break', 'continue', 'do', 'in', 'is', 'as', 'using', 'namespace', 'public', 'private', 'protected', 'static', 'final', 'if', 'for', 'while', 'switch', 'catch', 'try', 'default', 'sizeof', 'delete', 'echo', 'print', 'not', 'and', 'or', 'with', 'from', 'out', 'ref', 'params', 'abstract', 'override', 'virtual', 'readonly', 'const', 'volatile', 'transient', 'internal', 'sealed', 'async', 'synchronized', 'native', 'go', 'defer', 'select', 'fallthrough', 'func', 'fun', 'def', 'let', 'val', 'var', 'mut']);
const C_STYLE_DECL = /(?:^|[\s(,;{])((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*(?:\s*<[^;(){}=]*?>)?(?:\s*\[\s*\])*[?*]?)\s+(\w+)\s*(?==(?![=>])|;|,|\)|:(?!:)|$)/g;
const COLON_DECL = /\b(?:val|var|let|const|mut)?\s*(\w+)\s*:\s*((?:[A-Za-z_&][\w.&]*)(?:<[^=;{}]*?>)?(?:\[\])?\??)\s*(?==|,|\)|$)/g;
const SAFE_DECL_TYPE = /^(?:int|long|short|byte|double|float|boolean|bool|char|Integer|Long|Short|Byte|Double|Float|Boolean|Character|BigDecimal|BigInteger|UUID|Guid|LocalDate|LocalDateTime|Instant|DateTime|DateTimeOffset|DateOnly|TimeSpan|decimal|uint|ulong|ushort|sbyte|Int|Int16|Int32|Int64|UInt|UInt16|UInt32|UInt64|Bool|u8|u16|u32|u64|u128|usize|i8|i16|i32|i64|i128|isize|f32|f64|number|bigint|size_t|ssize_t|time_t|Date|float32|float64|int8|int16|int32|int64|uint8|uint16|uint32|uint64|rune|Integer|Single)\??$/;
const STRINGISH_DECL_TYPE = /^(?:(?:java\.lang\.)?(?:String|CharSequence|Object|StringBuilder|StringBuffer)(?:\s*\[\s*\])*|string(?:\s*\[\s*\])?|object|String\??|NSString\*?|char\s*\*|std::string|&?str|(?:[\w.]*\.)?(?:List|ArrayList|LinkedList|Collection|Set|HashSet|Iterable|Optional|Map|HashMap|LinkedHashMap|TreeMap|Dictionary|IEnumerable|IList|Array|Vec)\s*<\s*(?:(?:java\.lang\.)?String|Object|string|object|&?str)\b.*)$/;

function normalizeType(type) {
  return type.replace(/^(?:java\.lang\.|System\.)/, '').replace(/\s+/g, ' ').trim();
}

function collectDeclTypes(statements, language) {
  const types = new Map();
  if (!TYPED_LANGS.has(language)) return types;
  const add = (name, type) => {
    if (!name || !type || TYPE_KEYWORDS.has(name)) return;
    const first = type.split(/[\s<.[]/)[0];
    if (TYPE_KEYWORDS.has(first)) return;
    let set = types.get(name);
    if (!set) types.set(name, (set = new Set()));
    set.add(normalizeType(type));
  };
  const colonStyle = ['kotlin', 'scala', 'swift', 'typescript', 'rust'].includes(language);
  for (const st of statements) {
    const text = st.text;
    if (colonStyle) {
      COLON_DECL.lastIndex = 0;
      let m;
      while ((m = COLON_DECL.exec(text)) !== null) add(m[1], m[2]);
    } else if (language === 'go') {
      const re = /\bvar\s+(\w+)\s+([\w.[\]*]+)/g;
      let m;
      while ((m = re.exec(text)) !== null) add(m[1], m[2]);
    } else if (language === 'vbnet') {
      const re = /\bDim\s+(\w+)\s+As\s+(?:New\s+)?([\w.]+)/gi;
      let m;
      while ((m = re.exec(text)) !== null) add(m[1], m[2]);
    } else {
      C_STYLE_DECL.lastIndex = 0;
      let m;
      while ((m = C_STYLE_DECL.exec(text)) !== null) {
        add(m[2], m[1]);
        if (m[0].length === 0) C_STYLE_DECL.lastIndex += 1;
      }
    }
  }
  return types;
}

/** 'numeric', 'string' or undefined for a declared type (or the set of types a name was declared with). */
function typeClass(typeOrSet) {
  if (!typeOrSet) return undefined;
  const list = typeof typeOrSet === 'string' ? [typeOrSet] : [...typeOrSet];
  if (!list.length) return undefined;
  if (list.every((t) => SAFE_DECL_TYPE.test(normalizeType(t)))) return 'numeric';
  if (list.every((t) => STRINGISH_DECL_TYPE.test(normalizeType(t)))) return 'string';
  return undefined;
}

// declared type in front of name on a declaration, if any
function declTypeOn(body, name, language) {
  if (!TYPED_LANGS.has(language)) return undefined;
  // name comes from the scanned code, so it's escaped ($ in a TS name is a
  // char, not an anchor) and $name isn't name
  const n = escapeRegex(name);
  if (['kotlin', 'scala', 'swift', 'typescript', 'rust'].includes(language)) {
    const m = new RegExp(`(?<![\\w$])${n}\\s*:\\s*([A-Za-z_&][\\w.&]*(?:<[^=;{}]*?>)?(?:\\[\\])?\\??)\\s*=`).exec(body);
    return m ? m[1] : undefined;
  }
  if (language === 'vbnet') {
    const m = new RegExp(`\\bDim\\s+${n}\\s+As\\s+(?:New\\s+)?([\\w.]+)`, 'i').exec(body);
    return m ? m[1] : undefined;
  }
  const m = new RegExp(`(?:^|[\\s(,;{])((?:[A-Za-z_]\\w*\\.)*[A-Za-z_]\\w*(?:\\s*<[^;(){}=]*?>)?(?:\\s*\\[\\s*\\])*[?*]?)\\s+${n}\\s*=`).exec(body);
  if (!m) return undefined;
  const first = m[1].split(/[\s<.[]/)[0];
  return TYPE_KEYWORDS.has(first) ? undefined : m[1];
}

// ---------------------------------------------------------------------------
// Constant expressions (branch conditions, switch values, list indexes)
// ---------------------------------------------------------------------------

const CONST_TOKEN = /\s*(?:(\d+(?:\.\d+)?)[lLfFdDuU]?|'((?:[^'\\]|\\.)*)'|"((?:[^"\\]|\\.)*)"|([A-Za-z_$][\w$]*)|(===|!==|==|!=|<=|>=|&&|\|\||\/\/|[-+*/%<>()!.,]))/y;
const CONST_SHAPE = /^[\s\w$'".()+\-*/%<>=!&|,]*$/;
const NOT_CONST = { notConst: true };

function unescapeLiteral(s) {
  return s.replace(/\\(.)/g, (m, c) => ({ n: '\n', t: '\t', r: '\r', 0: '\0' }[c] || c));
}

function tokenizeConst(text) {
  const tokens = [];
  let pos = 0;
  while (pos < text.length) {
    while (pos < text.length && /\s/.test(text[pos])) pos += 1;
    if (pos >= text.length) break;
    CONST_TOKEN.lastIndex = pos;
    const m = CONST_TOKEN.exec(text);
    if (!m) return null;
    pos = CONST_TOKEN.lastIndex;
    if (m[1] !== undefined) tokens.push({ t: 'num', v: Number(m[1]) });
    else if (m[2] !== undefined) tokens.push({ t: 'str', v: unescapeLiteral(m[2]) });
    else if (m[3] !== undefined) tokens.push({ t: 'str', v: unescapeLiteral(m[3]) });
    else if (m[4] !== undefined) tokens.push({ t: 'id', v: m[4] });
    else tokens.push({ t: 'op', v: m[5] });
  }
  return tokens;
}

// Evaluates a constant expression: number, string and char literals, + - * / %,
// comparisons, && || !, .charAt(n), .length(), .equals(x), and variables with a
// known constant value (resolve). Anything else gives undefined.
function evalConstExpr(text, resolve, intDivision) {
  if (!text || text.length > 300 || !CONST_SHAPE.test(text)) return undefined;
  const tokens = tokenizeConst(text);
  if (!tokens || !tokens.length) return undefined;
  let i = 0;
  const isOp = (v) => tokens[i] && tokens[i].t === 'op' && tokens[i].v === v;
  const isWord = (v) => tokens[i] && tokens[i].t === 'id' && tokens[i].v === v;
  const fail = () => {
    throw NOT_CONST;
  };
  const num = (x) => (typeof x === 'number' ? x : fail());
  const bool = (x) => (typeof x === 'boolean' ? x : fail());

  function primary() {
    const tok = tokens[i];
    if (!tok) fail();
    i += 1;
    if (tok.t === 'num' || tok.t === 'str') return tok.v;
    if (tok.t === 'op' && tok.v === '(') {
      const v = orExpr();
      if (!isOp(')')) fail();
      i += 1;
      return v;
    }
    if (tok.t === 'id') {
      if (tok.v === 'true' || tok.v === 'True') return true;
      if (tok.v === 'false' || tok.v === 'False') return false;
      if (isOp('(')) fail(); // a call
      const v = resolve(tok.v.replace(/^\$/, ''));
      return v === undefined ? fail() : v;
    }
    return fail();
  }
  function postfix() {
    let v = primary();
    while (isOp('.')) {
      i += 1;
      const name = tokens[i] && tokens[i].t === 'id' ? tokens[i].v : fail();
      i += 1;
      const args = [];
      if (isOp('(')) {
        i += 1;
        while (!isOp(')')) {
          args.push(orExpr());
          if (isOp(',')) i += 1;
          else if (!isOp(')')) fail();
        }
        i += 1;
      }
      if (typeof v !== 'string') fail();
      if (name === 'charAt' && args.length === 1) v = v.charAt(num(args[0])) || fail();
      else if (name === 'length') v = v.length;
      else if ((name === 'equals' || name === 'Equals') && args.length === 1) v = v === args[0];
      else if (name === 'equalsIgnoreCase' && args.length === 1 && typeof args[0] === 'string') v = v.toLowerCase() === args[0].toLowerCase();
      else if (name === 'toUpperCase' || name === 'upper') v = v.toUpperCase();
      else if (name === 'toLowerCase' || name === 'lower') v = v.toLowerCase();
      else if (name === 'substring' && args.length >= 1) v = v.substring(num(args[0]), args.length > 1 ? num(args[1]) : undefined);
      else fail();
    }
    return v;
  }
  function unary() {
    if (isOp('!') || isWord('not')) {
      i += 1;
      return !bool(unary());
    }
    if (isOp('-')) {
      i += 1;
      return -num(unary());
    }
    if (isOp('+')) {
      i += 1;
      return num(unary());
    }
    return postfix();
  }
  function mul() {
    let v = unary();
    for (;;) {
      if (isOp('*')) {
        i += 1;
        v = num(v) * num(unary());
      } else if (isOp('/')) {
        i += 1;
        const r = num(unary());
        if (r === 0) fail();
        v = intDivision && Number.isInteger(v) && Number.isInteger(r) ? Math.trunc(num(v) / r) : num(v) / r;
      } else if (isOp('//')) {
        i += 1;
        const r = num(unary());
        if (r === 0) fail();
        v = Math.floor(num(v) / r);
      } else if (isOp('%')) {
        i += 1;
        const r = num(unary());
        if (r === 0) fail();
        v = num(v) % r;
      } else return v;
    }
  }
  function add() {
    let v = mul();
    for (;;) {
      if (isOp('+')) {
        i += 1;
        const r = mul();
        v = typeof v === 'string' || typeof r === 'string' ? String(v) + String(r) : num(v) + num(r);
      } else if (isOp('-')) {
        i += 1;
        v = num(v) - num(mul());
      } else return v;
    }
  }
  function rel() {
    let v = add();
    for (;;) {
      const op = tokens[i] && tokens[i].t === 'op' ? tokens[i].v : null;
      if (op === '<' || op === '>' || op === '<=' || op === '>=') {
        i += 1;
        const r = add();
        if (typeof v !== typeof r || typeof v === 'boolean') fail();
        v = op === '<' ? v < r : op === '>' ? v > r : op === '<=' ? v <= r : v >= r;
      } else return v;
    }
  }
  function eq() {
    let v = rel();
    for (;;) {
      const op = tokens[i] && tokens[i].t === 'op' ? tokens[i].v : null;
      if (op === '==' || op === '!=' || op === '===' || op === '!==') {
        i += 1;
        const r = rel();
        if (typeof v !== typeof r) fail();
        v = op === '==' || op === '===' ? v === r : v !== r;
      } else return v;
    }
  }
  function andExpr() {
    let v = eq();
    while (isOp('&&') || isWord('and')) {
      i += 1;
      const r = eq();
      v = bool(v) && bool(r);
    }
    return v;
  }
  function orExpr() {
    let v = andExpr();
    while (isOp('||') || isWord('or')) {
      i += 1;
      const r = andExpr();
      v = bool(v) || bool(r);
    }
    return v;
  }
  try {
    const v = orExpr();
    return i === tokens.length ? v : undefined;
  } catch (e) {
    if (e === NOT_CONST) return undefined;
    throw e;
  }
}

// ---------------------------------------------------------------------------
// Control flow: if / else / switch, ternaries
// ---------------------------------------------------------------------------

function finishBody(res) {
  if (/^\s*\{/.test(res.body)) {
    res.opensBlock = true;
    res.body = res.body.replace(/^\s*\{\s*/, '');
  } else if (!res.body.trim()) res.opensBlock = true;
  return res;
}

function finishCondition(res, rest, language) {
  const t = rest.replace(/^\s+/, '');
  if (language === 'python') {
    const colon = findTopLevelChar(t, ':');
    if (colon < 0) return { ...res, kind: null };
    res.cond = t.slice(0, colon);
    res.body = t.slice(colon + 1);
    return finishBody(res);
  }
  if (t[0] === '(' && language !== 'ruby') {
    const close = matchBracket(t, 0);
    if (close < 0) return { ...res, kind: null };
    res.cond = t.slice(1, close);
    res.body = t.slice(close + 1);
    // if (a) || (b) { in Go, Swift, Rust: the parens were only part of
    // the condition
    if (/^\s*(?:&&|\|\||[=!<>]=?|[-+*/%])/.test(res.body)) res.cond = null;
    return finishBody(res);
  }
  const brace = findTopLevelChar(t, '{');
  if (brace >= 0) {
    res.cond = t.slice(0, brace);
    res.body = t.slice(brace);
    return finishBody(res);
  }
  const then = CONTROL.then[CASE_INSENSITIVE_LANGS.has(language) ? 1 : 0].exec(t);
  if (then) {
    res.cond = t.slice(0, then.index);
    res.body = t.slice(then.index + 4);
    return finishBody(res);
  }
  res.cond = t;
  res.body = '';
  return finishBody(res);
}

// Control-flow prefix of a statement: if (c), else if (c), else, switch (x),
// case 'A':, default: (with closing braces before them). What's left is the body.
// keywords can be any case in these (If / IF / if)
const CASE_INSENSITIVE_LANGS = new Set(['vb6', 'vbnet', 'abap', 'coldfusion']);
const CONTROL = {
  elseif: [/^\s*(?:else\s*if|elseif|elif|elsif)\b/, /^\s*(?:else\s*if|elseif|elif|elsif)\b/i],
  if: [/^\s*(?:if|unless)\b/, /^\s*(?:if|unless)\b/i],
  else: [/^\s*else\b\s*:?/, /^\s*else\b\s*:?/i],
  then: [/\bthen\b/, /\bthen\b/i]
};

function parseControl(text, language) {
  const s = text.replace(/^\s*(?:\}\s*)+/, '');
  const res = { kind: null, cond: null, labels: null, isDefault: false, body: s, opensBlock: false };
  const ci = CASE_INSENSITIVE_LANGS.has(language) ? 1 : 0;
  let m;
  if ((m = CONTROL.elseif[ci].exec(s))) {
    res.kind = 'elseif';
    return finishCondition(res, s.slice(m[0].length), language);
  }
  if ((m = CONTROL.if[ci].exec(s))) {
    res.kind = 'if';
    const out = finishCondition(res, s.slice(m[0].length), language);
    if (/^\s*unless\b/.test(s)) out.cond = null;
    return out;
  }
  if ((m = CONTROL.else[ci].exec(s))) {
    res.kind = 'else';
    res.body = s.slice(m[0].length);
    return finishBody(res);
  }
  if ((m = /^\s*switch\s*\(/.exec(s))) {
    const open = m[0].length - 1;
    const close = matchBracket(s, open);
    if (close < 0) return res;
    res.kind = 'switch';
    res.cond = s.slice(open + 1, close);
    res.body = s.slice(close + 1).replace(/^\s*\{?\s*/, '');
    return res;
  }
  if ((m = /^\s*case\s+/.exec(s))) {
    const rest = s.slice(m[0].length);
    const arrow = findTopLevelChar(rest, '-');
    const colon = findTopLevelChar(rest, ':');
    let end = colon;
    let skip = 1;
    if (arrow >= 0 && rest[arrow + 1] === '>' && (colon < 0 || arrow < colon)) {
      end = arrow;
      skip = 2;
    }
    if (end < 0) return res; // Ruby `case x`
    res.kind = 'case';
    res.labels = splitArgs(rest.slice(0, end));
    res.body = rest.slice(end + skip).replace(/^\s*\{?\s*/, '');
    return res;
  }
  if ((m = /^\s*default\s*(?::(?!:)|->)/.exec(s))) {
    res.kind = 'case';
    res.isDefault = true;
    res.body = s.slice(m[0].length).replace(/^\s*\{?\s*/, '');
  }
  return res;
}

/** `cond ? a : b`, Python `a if cond else b`, Kotlin/Scala `if (cond) a else b`. */
function splitTernary(text, language) {
  if (language === 'python') {
    const i = findTopLevelWord(text, 'if');
    if (i <= 0) return null;
    const e = findTopLevelWord(text, 'else', i);
    if (e < 0) return null;
    return { a: text.slice(0, i), cond: text.slice(i + 2, e), b: text.slice(e + 4) };
  }
  if (language === 'kotlin' || language === 'scala') {
    const m = /^\s*if\s*\(/.exec(text);
    if (!m) return null;
    const close = matchBracket(text, m[0].length - 1);
    if (close < 0) return null;
    const rest = text.slice(close + 1);
    const e = findTopLevelWord(rest, 'else');
    if (e < 0) return null;
    return { cond: text.slice(m[0].length, close), a: rest.slice(0, e), b: rest.slice(e + 4) };
  }
  if (!C_TERNARY_LANGS.has(language) && language !== 'ruby') return null;
  const mask = quoteMask(text);
  let depth = 0;
  let q = -1;
  for (let i = 0; i < text.length; i++) {
    if (mask[i]) continue;
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    else if (ch === '?' && depth === 0) {
      const next = text[i + 1];
      const prev = text[i - 1];
      if (next === '?' || next === '.' || next === ':' || prev === '?') {
        i += 1;
        continue;
      }
      if (language === 'ruby' && /\w/.test(prev || '')) continue;
      q = i;
      break;
    }
  }
  if (q < 0) return null;
  depth = 0;
  let nest = 0;
  for (let i = q + 1; i < text.length; i++) {
    if (mask[i]) continue;
    const ch = text[i];
    if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    else if (depth === 0 && ch === '?' && !'?.:'.includes(text[i + 1] || '') && text[i - 1] !== '?') nest += 1;
    else if (depth === 0 && ch === ':' && text[i + 1] !== ':' && text[i - 1] !== ':') {
      if (nest === 0) return { cond: text.slice(0, q), a: text.slice(q + 1, i), b: text.slice(i + 1) };
      nest -= 1;
    }
  }
  return null;
}

// ---------------------------------------------------------------------------
// Statement shapes
// ---------------------------------------------------------------------------

// reassigning an existing variable, compound operators too. Group 1 = name,
// group 2 = the compound operator (string append when it's +, . or <<).
const REASSIGNMENT_PATTERNS = {
  php: /^\s*\$(\w+)\s*(\.|\+|\?\?)?=(?![=>])/,
  perl: /^\s*\$(\w+)\s*(\.|\+|\|\||\/\/)?=(?![=~>])/,
  powershell: /^\s*\$(\w+)\s*(\+)?=(?!=)/i,
  // F# `x <- v` (mutable), OCaml `r := v` (reference cell), R `x <- v`.
  fsharp: /^\s*(\w+)\s*()<-(?!-)/,
  ocaml: /^\s*(\w+)\s*():=/,
  r: /^\s*(\w+)\s*()(?:<<?-|=(?!=))/,
  // Erlang variables are bound once (the assignment pattern covers them).
  erlang: /(?!)/,
  default: /^\s*(\w+)\s*(\+|\?\?|\|\|)?=(?![=>~])/
};

const FOREACH_PATTERNS = {
  c: /^\s*for(?:each)?\s*\(\s*(?:final\s+)?(?:(?:var|val|let|const|auto&?|[\w.<>[\]?]+(?:\s*<[^()]*?>)?)\s+)?&?(\w+)\s*(?::(?!:)|\bin\b|<-)\s*(.+?)\)\s*\{?\s*$/,
  js: /^\s*for\s*\(\s*(?:const|let|var)\s+(\w+)\s+(?:of|in)\s+(.+?)\)\s*\{?\s*$/,
  python: /^\s*(?:async\s+)?for\s+(\w+)(?:\s*,\s*(\w+))?\s+in\s+(.+?)\s*:\s*$/,
  php: /^\s*foreach\s*\(\s*(.+?)\s+as\s+(?:\$(\w+)\s*=>\s*)?&?\$(\w+)\s*\)/,
  ruby: /^\s*(.+?)\.each(?:_with_index|_pair|_value)?\s*(?:do\s*|\{\s*)\|\s*(\w+)(?:\s*,\s*(\w+))?\s*\|/,
  go: /^\s*for\s+(?:(\w+)\s*,\s*)?(\w+)\s*:=\s*range\s+(.+?)\s*\{?\s*$/,
  swift: /^\s*for\s+(?:\(\s*)?(\w+)(?:\s*,\s*(\w+)\s*\))?\s+in\s+(.+?)\s*\{?\s*$/
};

function matchForeach(body, language) {
  let m;
  switch (language) {
    case 'javascript':
    case 'typescript':
      m = FOREACH_PATTERNS.js.exec(body);
      return m ? { names: [m[1]], expr: m[2] } : null;
    case 'python':
      m = FOREACH_PATTERNS.python.exec(body);
      return m ? { names: [m[1], m[2]].filter(Boolean), expr: m[3] } : null;
    case 'php':
      m = FOREACH_PATTERNS.php.exec(body);
      return m ? { names: [m[2], m[3]].filter(Boolean), expr: m[1] } : null;
    case 'ruby':
      m = FOREACH_PATTERNS.ruby.exec(body);
      return m ? { names: [m[2], m[3]].filter(Boolean), expr: m[1] } : null;
    case 'go':
      m = FOREACH_PATTERNS.go.exec(body);
      return m ? { names: [m[2]], expr: m[3] } : null;
    case 'swift':
    case 'rust':
      m = FOREACH_PATTERNS.swift.exec(body);
      return m ? { names: [m[1], m[2]].filter(Boolean), expr: m[3] } : null;
    default:
      m = FOREACH_PATTERNS.c.exec(body);
      return m ? { names: [m[1]], expr: m[2] } : null;
  }
}

const MUTATION_METHODS = 'add|addAll|addElement|put|putAll|putIfAbsent|append|appendFormat|AppendFormat|Append|AppendLine|insert|Insert|push|push_back|emplace_back|unshift|offer|offerFirst|offerLast|addFirst|addLast|set|setProperty|setdefault|extend|update|Add|AddRange|TryAdd|Enqueue|Push|remove|removeAt|RemoveAt|Remove|pop|shift|poll|clear|Clear|WriteString|push_str|store|merge';
const MUTATION_HEAD = new RegExp(`^\\s*(\\$?[A-Za-z_]\\w*)\\s*(?:\\.|->)\\s*(${MUTATION_METHODS})\\s*\\(`);
const MUTATION_NEXT = new RegExp(`^\\s*(?:\\.|->)\\s*(${MUTATION_METHODS})\\s*\\(`);
const BUILDER_METHODS = {
  java: /^(?:append|insert)$/,
  kotlin: /^(?:append|insert)$/,
  scala: /^(?:append|insert)$/,
  groovy: /^(?:append|insert)$/,
  apex: /^(?:append|insert)$/,
  csharp: /^(?:Append|AppendLine|AppendFormat|Insert)$/,
  vbnet: /^(?:Append|AppendLine|AppendFormat|Insert)$/,
  go: /^(?:WriteString|Write)$/,
  rust: /^push_str$/
};

function matchMutation(body) {
  const m = MUTATION_HEAD.exec(body);
  if (!m) return null;
  const calls = [];
  let pos = m[0].length - 1;
  let method = m[2];
  for (;;) {
    const close = matchBracket(body, pos);
    if (close < 0) return null;
    calls.push({ method, args: body.slice(pos + 1, close) });
    const rest = body.slice(close + 1);
    const next = MUTATION_NEXT.exec(rest);
    if (!next) break;
    method = next[1];
    pos = close + 1 + next[0].length - 1;
  }
  return { name: m[1].replace(/^\$/, ''), calls };
}

// `x[k] = v`, `$a[] = $v`, Ruby `list << v`.
const INDEX_ASSIGNMENT = /^\s*(\$?[A-Za-z_]\w*)\s*\[\s*([^\]]*?)\s*\]\s*=(?![=>~])\s*([\s\S]*)$/;
const RUBY_APPEND = /^\s*([A-Za-z_]\w*)\s*<<(?![~-]?[A-Z_]+\b)\s*([\s\S]+)$/;

function matchAssignment(body, ctx) {
  const lang = ctx.language;
  // matched on the code view so " AND name = '" inside a string isn't an
  // assignment to name (offsets are the same as body)
  const m = ctx.declPattern.exec(codeOnly(body, lang));
  if (m && m[1] && body[m.index + m[0].length] !== '>' && body[m.index + m[0].length] !== '=') {
    const rhs = body.slice(m.index + m[0].length);
    return { name: m[1], rhs, op: '', declType: declTypeOn(body.slice(0, m.index + m[0].length), m[1], lang) };
  }
  const re = REASSIGNMENT_PATTERNS[lang] || REASSIGNMENT_PATTERNS.default;
  const r = re.exec(body);
  if (r && r[1] && !TYPE_KEYWORDS.has(r[1])) return { name: r[1], rhs: body.slice(r[0].length), op: r[2] && /^(?:\+|\.)$/.test(r[2]) ? r[2] : '', declType: undefined, orAssign: !!r[2] && !/^(?:\+|\.)$/.test(r[2]) };
  return null;
}

// literal value of an argument (string or number), or undefined
function literalValue(text) {
  if (text === undefined) return undefined;
  const t = text.trim();
  let m;
  if ((m = /^(-?\d+)[lL]?$/.exec(t))) return Number(m[1]);
  if ((m = /^"((?:[^"\\]|\\.)*)"$/.exec(t)) || (m = /^'((?:[^'\\]|\\.)*)'$/.exec(t))) return unescapeLiteral(m[1]);
  if ((m = /^:(\w+)$/.exec(t))) return m[1]; // Ruby symbol
  return undefined;
}

// ---------------------------------------------------------------------------
// Accessor chains: `x`, `(String) map.get("k")`, `x.trim().split(" ")[0]`
// ---------------------------------------------------------------------------

const TERMINATOR_STEP = /^(?:length|size|count|indexOf|lastIndexOf|equals|equalsIgnoreCase|isEmpty|isBlank|hashCode|compareTo|compareToIgnoreCase|startsWith|endsWith|contains|containsKey|containsValue|matches|hasMoreElements|hasNext|hasMore|to_i|to_f|to_r|getLength|Count|Length|Equals|StartsWith|EndsWith|Contains|ContainsKey|IndexOf|CompareTo|IsEmpty|empty\?|nil\?|blank\?|present\?|any\?|include\?|key\?|is_a\?|start_with\?|end_with\?|isdigit|isnumeric|isalpha|isalnum|isdecimal|startswith|endswith|toInt|toLong|toDouble|toFloat|toBoolean|toIntOrNull|toLongOrNull|intValue|longValue|doubleValue|booleanValue|ordinal)$/;
const ELEMENT_GET = /^(?:get|getOrDefault|opt|optString|getString|getProperty|fetch|elementAt|ElementAt|item|at|getValue|GetValueOrDefault)$/;

// member access: x.name, x?.name, x->name, X::name, R x$name / x@name, ABAP
// ls_row-name, lo_obj->name
const MEMBER_STEP = {
  default: /^\s*(?:\?\.|\.|->|::)\s*([A-Za-z_]\w*[?!]?)/,
  r: /^\s*(?:\$|@|::)\s*([A-Za-z_]\w*)/,
  abap: /^\s*(?:->|=>|-)\s*([A-Za-z_]\w*)/
};

function parseAccessor(rhs, name, language) {
  let s = rhs.trim().replace(/;\s*$/, '');
  let m;
  // Leading casts: (String) x, (T[]) x
  while ((m = /^\(\s*[A-Za-z_][\w.]*(?:\s*<[^()]*?>)?(?:\s*\[\s*\])*\s*\??\s*\)\s*(?=[\w$(])/.exec(s))) s = s.slice(m[0].length);
  s = s.replace(/^(?:await|yield)\s+/, '');
  const sigil = syntaxFor(language).sigil || '';
  const head = sigil + name;
  if (!s.startsWith(head) || /[\w$]/.test(s[head.length] || '')) return null;
  let i = head.length;
  const steps = [];
  const memberStep = MEMBER_STEP[language] || MEMBER_STEP.default;
  while (i < s.length) {
    const rest = s.slice(i);
    if ((m = memberStep.exec(rest))) {
      i += m[0].length;
      const stepName = m[1];
      const call = /^\s*\(/.exec(s.slice(i));
      if (call) {
        const open = i + call[0].length - 1;
        const close = matchBracket(s, open);
        if (close < 0) return null;
        steps.push({ kind: 'call', name: stepName, args: s.slice(open + 1, close) });
        i = close + 1;
      } else steps.push({ kind: 'member', name: stepName });
      continue;
    }
    if ((m = /^\s*\[/.exec(rest))) {
      const open = i + m[0].length - 1;
      const close = matchBracket(s, open);
      if (close < 0) return null;
      steps.push({ kind: 'index', args: s.slice(open + 1, close) });
      i = close + 1;
      continue;
    }
    if ((m = /^\s*!!?(?!=)/.exec(rest)) && (language === 'kotlin' || language === 'swift' || language === 'typescript' || language === 'dart')) {
      i += m[0].length;
      continue;
    }
    if ((m = /^\s+as\s+[\w.?<>[\]]+/.exec(rest)) && ['csharp', 'kotlin', 'swift', 'typescript', 'scala'].includes(language)) {
      i += m[0].length;
      continue;
    }
    if (/^\s*$/.test(rest)) break;
    return null;
  }
  return steps;
}

// ---------------------------------------------------------------------------
// Taint values
// ---------------------------------------------------------------------------

function joinState(a, b) {
  if (!a) return b || null;
  if (!b) return a;
  const kind = a.kind === 'hot' || b.kind === 'hot' ? 'hot' : 'raw';
  const base = a.kind === kind ? a : b;
  // Safe for a sink only when both sides are.
  const safe = a.safe && b.safe ? a.safe.filter((k) => b.safe.includes(k)) : null;
  if ((safe && safe.length) === (base.safe && base.safe.length) && (!safe || !base.safe || safe.every((k) => base.safe.includes(k)))) return base;
  const out = { ...base };
  if (safe && safe.length) out.safe = safe;
  else delete out.safe;
  return out;
}

const HTML_SAFE = Object.freeze({ kind: 'raw', safe: ['xss'] });

function joinResults(results) {
  let state = null;
  for (const r of results) state = joinState(state, r.state);
  return { state, model: null, constValue: undefined };
}

function hotState(def, line, safe) {
  return safe && safe.length ? { kind: 'hot', def, defLine: line, safe } : { kind: 'hot', def, defLine: line };
}

function cloneModel(model) {
  if (!model) return null;
  if (model.list) return { list: model.list.slice() };
  if (model.map) return { map: new Map(model.map), other: model.other };
  return null;
}

function elementOf(value) {
  return { state: value.state || null, constValue: value.constValue };
}

function modelState(model) {
  let state = null;
  if (model.list) for (const el of model.list) state = joinState(state, el && el.state);
  if (model.map) {
    for (const el of model.map.values()) state = joinState(state, el && el.state);
    state = joinState(state, model.other);
  }
  return state && state.kind === 'hot' ? state : state ? RAW : null;
}

const EMPTY_LIST = /^(?:new\s+(?:java\.util\.)?(?:ArrayList|LinkedList|Vector|ArrayDeque|List)\s*(?:<[^()]*>)?\s*\(\s*\)|\[\s*\]|list\s*\(\s*\)|Array\.new|new\s+Array\s*\(\s*\)|mutableListOf\s*(?:<[^()]*>)?\s*\(\s*\)|arrayListOf\s*\(\s*\)|ArrayList\s*\(\s*\)|Vec::new\s*\(\s*\)|vec!\s*\[\s*\]|array\s*\(\s*\))$/;
const EMPTY_MAP = /^(?:new\s+(?:java\.util\.)?(?:HashMap|LinkedHashMap|TreeMap|Hashtable|Properties|Dictionary|Map)\s*(?:<[^()]*>)?\s*\(\s*\)|\{\s*\}|dict\s*\(\s*\)|Hash\.new|new\s+Map\s*\(\s*\)|mutableMapOf\s*(?:<[^()]*>)?\s*\(\s*\)|hashMapOf\s*\(\s*\)|HashMap::new\s*\(\s*\)|make\s*\(\s*map\[[^\]]*\][\w.*]*\s*\))$/;

// ---------------------------------------------------------------------------
// Events and lookups
// ---------------------------------------------------------------------------

function pushEvent(ctx, name, ev) {
  let list = ctx.events.get(name);
  if (!list) ctx.events.set(name, (list = []));
  list.push(ev);
  if (ev.state) ctx.taintedNames.add(name);
}

// What name holds right before statement seq (on line `line`): the latest event
// that surely ran (same block, not conditional) joined with every event in
// between (nested blocks, one-line ifs). With no such event, every event for
// that name in the file counts.
function lookup(ctx, name, seq, line) {
  const list = ctx.events.get(name);
  let hi = list ? list.length - 1 : -1;
  while (hi >= 0 && list[hi].seq >= seq) hi -= 1;
  const depthL = ctx.indents[line] < 0 ? 0 : ctx.indents[line];
  for (let k = hi; k >= 0; k--) {
    const e = list[k];
    if (e.conditional || e.depth > depthL) continue;
    if (e.line < line && ctx.rmq(e.line + 1, line) < e.depth) continue;
    if (k === hi && !e.param) return e;
    // a function param holds whatever callers pass, so it's tainted if a
    // variable with that name is tainted anywhere in the file
    let state = e.param ? paramState(ctx, name, list, hi, line) : e.state;
    // literal if every assignment that may have run stores one
    let constValue = e.param ? undefined : e.bare ? null : e.constValue;
    for (let j = k + 1; j <= hi; j++) {
      state = joinState(state, list[j].state);
      if (constValue === undefined || list[j].bare) continue;
      const v = list[j].constValue;
      constValue = v === undefined ? undefined : constValue === null || constValue === v ? v : SOME_CONSTANT;
    }
    return { state, model: null, constValue: state || constValue === null ? undefined : constValue, text: e.text };
  }
  return { state: paramState(ctx, name, list, hi, line), model: null, constValue: undefined, text: undefined };
}

// fileWideState(), plus (custom sources) the seeds whose function contains
// line. A tool param is only untrusted inside its own function.
function paramState(ctx, name, list, hi, line) {
  const state = fileWideState(ctx, name, list, hi);
  if (!ctx.strictParams) return state;
  let scoped = null;
  for (const e of list || []) if (e.scoped && line >= e.line && line <= e.end) scoped = joinState(scoped, e.state);
  return joinState(state, scoped);
}

// True when name surely holds a literal right before statement seq: its
// dominating assignment and every assignment that may run in between store
// constants. Dead branches and untaken switch cases don't count.
function holdsConstant(ctx, name, seq, line) {
  const list = ctx.events.get(name);
  if (!list) return false;
  let hi = list.length - 1;
  while (hi >= 0 && list[hi].seq >= seq) hi -= 1;
  const depthL = ctx.indents[line] < 0 ? 0 : ctx.indents[line];
  for (let k = hi; k >= 0; k--) {
    const e = list[k];
    if (e.conditional || e.depth > depthL) continue;
    if (e.line < line && ctx.rmq(e.line + 1, line) < e.depth) continue;
    if (e.param) return false;
    let sawValue = false;
    for (let j = k; j <= hi; j++) {
      const ev = list[j];
      if (ev.state) return false;
      if (ev.constValue !== undefined) sawValue = true;
      else if (!ev.bare) return false;
    }
    return sawValue;
  }
  return false;
}

// taint of name anywhere in the file (previous pass) or so far in this one
function fileWideState(ctx, name, list, hi) {
  const all = (ctx.prevEvents && ctx.prevEvents.get(name)) || list || [];
  // a seed scoped to its function only counts there, see paramState
  const counts = (e) => !(ctx.strictParams && e.scoped);
  let state = null;
  for (const e of all) if (counts(e)) state = joinState(state, e.state);
  if (list && all !== list) for (let k = 0; k <= hi; k++) if (counts(list[k])) state = joinState(state, list[k].state);
  return state;
}

function constResolver(ctx, rec) {
  return (name) => {
    const r = lookup(ctx, name, rec.seq, rec.line);
    return r.state || typeof r.constValue === 'symbol' ? undefined : r.constValue;
  };
}

function constValueOf(ctx, text, rec) {
  return evalConstExpr(text, constResolver(ctx, rec), INT_DIVISION_LANGS.has(ctx.language));
}

function condValue(ctx, cond, rec) {
  if (cond === null || cond === undefined) return undefined;
  const v = constValueOf(ctx, cond, rec);
  return typeof v === 'boolean' ? v : undefined;
}

const IDENT = /[A-Za-z_$][\w$]*/g;
// R: x$name is member access, so $ isn't part of a name
const IDENT_NO_DOLLAR = /[A-Za-z_]\w*/g;

// tainted variables used in text, with what they hold at this point
function findMentions(ctx, text, rec) {
  const out = [];
  if (!ctx.taintedNames.size) return out;
  const seen = new Set();
  const ident = ctx.language === 'r' ? IDENT_NO_DOLLAR : IDENT;
  ident.lastIndex = 0;
  let m;
  while ((m = ident.exec(text)) !== null) {
    const name = m[0].replace(/^\$/, '');
    if (seen.has(name) || !ctx.taintedNames.has(name)) continue;
    seen.add(name);
    if (!variableMentionPattern(name, ctx.language).test(text)) continue;
    const r = lookup(ctx, name, rec.seq, rec.line);
    if (r.state) out.push({ name, state: r.state, model: r.model, text: r.text });
  }
  return out;
}

// ---------------------------------------------------------------------------
// Evaluation of right-hand sides
// ---------------------------------------------------------------------------

function evalRhs(ctx, rhs, rec, guard = 0) {
  let text = String(rhs).replace(/;\s*$/, '').trim();
  if (!text || guard > 6) return CLEAN;
  while (text[0] === '(' && matchBracket(text, 0) === text.length - 1) text = text.slice(1, -1).trim();
  const lang = ctx.language;
  // look for names and sources in code only, text in a plain string isn't a
  // reference (interpolations still are)
  const code = codeOnly(text, lang);
  const mentions = findMentions(ctx, code, rec);
  const hasSource = !!ctx.sourcePattern && sourceOutsideStrings(text, ctx.sourcePattern, code);
  if (!mentions.length && !hasSource) {
    if (/^\$?[A-Za-z_]\w*$/.test(text)) {
      // a plain copy stays literal, even "one of several literals"
      const r = lookup(ctx, text.replace(/^\$/, ''), rec.seq, rec.line);
      if (!r.state && r.constValue !== undefined) return { state: null, model: null, constValue: r.constValue };
    }
    const c = constValueOf(ctx, text, rec);
    if (c !== undefined) return { state: null, model: null, constValue: c };
    // local helper that only returns literals
    const call = /^\s*(?:new\s+[\w.]+\s*\([^()]*\)\s*\.\s*|this\.|self\.|\$this->)?([A-Za-z_]\w*)\s*\(/.exec(text);
    if (call) {
      const sm = ctx.summaries.get(call[1]);
      const close = matchBracket(text, text.indexOf('(', call.index + call[0].length - 1));
      if (sm && !sm.state && sm.constValue !== undefined && close === text.length - 1) return { state: null, model: null, constValue: sm.constValue };
    }
    // element read from a clean container with known content (list.get(1),
    // (String) map.get("k")): keep its literal value
    const head = /^\s*(?:\(\s*[A-Za-z_][\w.]*(?:\s*<[^()]*?>)?(?:\s*\[\s*\])*\s*\)\s*)*\$?([A-Za-z_]\w*)\s*(?:\.|\[|->)/.exec(text);
    if (head && ctx.events.has(head[1])) {
      const r = lookup(ctx, head[1], rec.seq, rec.line);
      if (r.model) {
        const steps = parseAccessor(text, head[1], lang);
        if (steps) {
          const el = evalAccessor({ name: head[1], state: r.state, model: r.model }, steps);
          if (!el.state && el.constValue !== undefined) return { state: null, model: null, constValue: el.constValue };
        }
      }
    }
    if (EMPTY_LIST.test(text)) return { state: null, model: { list: [] }, constValue: undefined };
    if (EMPTY_MAP.test(text)) return { state: null, model: { map: new Map(), other: null }, constValue: undefined };
    return CLEAN;
  }
  if (ALLOWLIST_ASSIGNMENT.test(code)) return CLEAN;
  const calls = LANG_CALLS[lang];
  if (calls && calls.pipeTerminator && calls.pipeTerminator.test(code)) return CLEAN;
  const tern = splitTernary(text, lang);
  if (tern) {
    const v = condValue(ctx, tern.cond, rec);
    if (v === true) return evalRhs(ctx, tern.a, rec, guard + 1);
    if (v === false) return evalRhs(ctx, tern.b, rec, guard + 1);
    return joinResults([evalRhs(ctx, tern.a, rec, guard + 1), evalRhs(ctx, tern.b, rec, guard + 1)]);
  }
  let state = null;
  let model = null;
  let wrap = hasSource ? wrappingKind(text, ctx.sourcePattern, lang) : 'clean';
  // request value passed to a function in this file: use what that function
  // returns from it
  const throughLocal = hasSource && wrap !== 'clean' ? sourceLocalFlow(ctx, text, code) : undefined;
  if (throughLocal === null) wrap = 'clean';
  // with a LANG_CALLS table, a request value passed to an unknown function is
  // treated like a variable passed to one. The result is the function's, not
  // the request text (report = svc.render(name = url.x)).
  if (wrap === null && calls && throughLocal === undefined && sourceInUnknownCall(text, ctx.sourcePattern, lang)) wrap = 'clean';
  if (wrap !== 'clean') {
    const safe = wrap === 'html' ? HTML_SAFE.safe : (throughLocal && throughLocal.safe) || undefined;
    // the request value itself joined into text: "...%s" % request.args["q"],
    // "\(req.query["q"])"
    const merged = hasMergeEvidence(rec.body || text, lang) || (throughLocal && throughLocal.kind === 'hot') || (hasSource && sourceJoined(text, code, ctx.sourcePattern, lang));
    state = merged ? hotState(text, rec.line, safe) : safe ? (wrap === 'html' ? HTML_SAFE : { kind: 'raw', safe }) : RAW;
  }
  let constValue;
  for (const m of mentions) {
    const r = evalMention(ctx, text, code, m, rec);
    if (mentions.length === 1 && !hasSource) {
      if (r.model) model = r.model;
      constValue = r.constValue;
    }
    state = joinState(state, r.state);
  }
  return { state, model, constValue: state ? undefined : constValue };
}

function evalMention(ctx, text, code, m, rec) {
  const lang = ctx.language;
  const calls = LANG_CALLS[lang];
  const mention = variableMentionPattern(m.name, lang);
  const wrap = wrappingKind(code, mention, lang);
  if (wrap === 'clean') return CLEAN;
  if (wrap === 'html') m = { ...m, state: m.state.kind === 'hot' ? { ...m.state, safe: HTML_SAFE.safe } : HTML_SAFE };
  // Dream.html_escape x, escaped by a call without parentheses
  if (wrap === 'html' && calls && calls.juxtaHtml && calls.juxtaHtml.test(code.slice(0, Math.max(0, code.search(mention))))) return { state: m.state, model: null };
  if (isMergedIntoString(code, m.name, lang) || isConcatenated(code, m.name, lang, rec)) return { state: hotState(text, rec.line, m.state.safe), model: null };
  const steps = parseAccessor(text, m.name, lang);
  if (steps) return evalAccessor(m, steps);
  const value = m.state.kind === 'hot' ? m.state : m.state.safe ? { kind: 'raw', safe: m.state.safe } : RAW;
  const raw = m.state.safe ? { kind: 'raw', safe: m.state.safe } : RAW;
  const pos = code.search(mention);
  if (pos >= 0) {
    // Walk out through the brackets around the mention. Array/map literals and
    // grouping parens keep the value. A call keeps it if it's a pass-through, a
    // local helper whose returns carry it, or (typed languages) any call whose
    // result is stored as text.
    const levels = enclosingLevels(text, pos, quoteMask(text), lang);
    if (levels.some((l) => l.kind === 'index')) return CLEAN; // $h{$key}: the stored value, not the key
    let decided = true;
    for (const lv of levels) {
      if (lv.kind !== 'call') continue;
      // function in this file: what it returns from this arg
      const local = localCallFlow(ctx, code, lv, pos);
      if (local === null) return CLEAN;
      if (local) {
        if (local.kind === 'hot') return { state: hotState(text, rec.line, local.safe), model: null };
        // escaped by that function, so safe for those sinks
        if (local.safe) return { state: m.state.kind === 'hot' ? { ...m.state, safe: local.safe } : { kind: 'raw', safe: local.safe }, model: null };
        lv.passThrough = true;
        continue;
      }
      const summary = ctx.summaries.get(lv.name);
      if (summary && summary.params.has(m.name)) return { state: summary.state, model: null, constValue: summary.state ? undefined : summary.constValue };
      const callText = code.slice(Math.max(0, lv.open - 80), lv.open + 1);
      // maps:get(Key, Map): the value as the key gives a stored value.
      if (calls && calls.keyed && calls.keyed.test(callText)) {
        if (argumentIndexAt(code, lv.open, pos) === 0) return CLEAN;
        continue;
      }
      if (isTransparentCall(callText, calls)) continue;
      if (wrap === 'html' && (HTML_ESCAPER.test(callText) || (calls && calls.html && calls.html.test(callText)))) continue; // the escaping call itself
      if (rec.stringTarget) continue;
      decided = false;
      break;
    }
    // LANG_CALLS languages: an unknown call around the value decides, even with
    // a pass-through further out, lcase(reReplace(x, ...))
    if (!decided && calls) return CLEAN;
    if (decided && levels.length) {
      // "SELECT ..." & Trim(name): text built around a pass-through call.
      if (calls && concatenatedAround(code, levels[levels.length - 1], lang)) return { state: hotState(text, rec.line, m.state.safe), model: null };
      return { state: levels.every((l) => l.kind === 'group' || l.passThrough) ? value : raw, model: null };
    }
    // `x || "default"`, `x ?? fallback`, `x ?: y`, `x or y`: the value may be x.
    if (!levels.length && defaultIdiom(m.name, lang).test(code)) return { state: value, model: null };
  }
  if (isTransparentCall(code, calls)) return { state: value, model: null };
  return CLEAN;
}

// Operators that only ever join strings.
const STRING_CONCAT_OPS = { php: String.raw`(?<![.\d])\.(?![.=\d])`, perl: String.raw`(?<![.\d])\.(?![.=\d])`, lua: String.raw`\.\.`, vbnet: '&', elixir: '<>', vb6: '&', coldfusion: '&', abap: '&&?', fsharp: String.raw`\^`, ocaml: String.raw`\^`, erlang: String.raw`\+\+` };
const CONCAT_CACHE = new Map();

// a + x where the result is text: stored in a String variable, next to an
// UPPER_CASE constant (BASE_DIR + name), or with a string-only operator
// (PHP/Perl ., Lua .., VB &, Elixir <>)
function isConcatenated(text, name, language, rec) {
  const key = `${language}|${name}|${rec.stringTarget ? 1 : 0}`;
  let re = CONCAT_CACHE.get(key);
  if (!re) {
    const mention = mentionSource(name, language);
    const parts = [];
    const dedicated = STRING_CONCAT_OPS[language];
    if (dedicated) parts.push(`${mention}\\s*${dedicated}`, `${dedicated}\\s*${mention}`);
    const plus = String.raw`(?<![+])\+(?![+=])`;
    if (rec.stringTarget) parts.push(`${mention}\\s*${plus}`, `${plus}\\s*${mention}`);
    else parts.push(String.raw`\b[A-Z][A-Z0-9_]{2,}\s*` + plus + String.raw`\s*` + mention, mention + String.raw`\s*` + plus + String.raw`\s*(?:[\w.]+\.)?[A-Z][A-Z0-9_]{2,}\b`);
    re = new RegExp(parts.join('|'), CASE_INSENSITIVE_NAMES.has(language) ? 'i' : '');
    remember(CONCAT_CACHE, key, re);
  }
  return re.test(text);
}

const DEFAULT_IDIOM_CACHE = new Map();
function defaultIdiom(name, language) {
  const key = `${language}|${name}`;
  let re = DEFAULT_IDIOM_CACHE.get(key);
  if (!re) {
    const mention = mentionSource(name, language);
    const ops = String.raw`(?:\|\||\?\?|\?:|\bor\b|\|\|=)`;
    re = new RegExp(String.raw`^\s*${mention}\s*${ops}|${ops}\s*${mention}\s*$`, CASE_INSENSITIVE_NAMES.has(language) ? 'i' : '');
    remember(DEFAULT_IDIOM_CACHE, key, re);
  }
  return re;
}

// brackets around index, innermost first: a call name(...), a list/map literal
// [...] {...}, or a grouping/cast paren
function enclosingLevels(text, index, mask, language) {
  const levels = [];
  let depth = 0;
  for (let i = index - 1; i >= 0; i--) {
    if (mask[i]) continue;
    const ch = text[i];
    if (ch === ')' || ch === ']' || ch === '}') depth += 1;
    else if (ch === '(' || ch === '[' || ch === '{') {
      if (depth > 0) {
        depth -= 1;
        continue;
      }
      if (ch === '(') {
        const m = /([A-Za-z_$][\w$]*)\s*$/.exec(text.slice(Math.max(0, i - 120), i));
        if (m && !/^(?:if|while|for|switch|catch|return|and|or|not|in|await|yield|typeof|new)$/.test(m[1])) levels.push({ kind: 'call', name: m[1], open: i });
        else levels.push({ kind: 'group', open: i });
      } else if (ch === '{' && language === 'perl' && /(?:[\w}]|->)\s*$/.test(text.slice(Math.max(0, i - 3), i))) {
        levels.push({ kind: 'index', open: i }); // Perl hash subscript $h{...}, $h->{...}
      } else levels.push({ kind: 'list', open: i });
    }
  }
  return levels;
}

// What a function in this file returns from the value passed at call lv (no
// receiver, or this/self):
//   null       nothing it returns carries the value
//   { kind: 'raw' | 'hot', safe }
//              passed on, built into text, escaped for some sinks
//   undefined  not a function of this file, or unknown
// Worked out by running the pass on that function alone, with that param as the
// only untrusted value.
function localCallFlow(ctx, code, lv, pos) {
  const flow = ctx.localFlow;
  if (!flow || flow.depth > 2) return undefined;
  const head = code.slice(Math.max(0, lv.open - lv.name.length - 40), lv.open).replace(/\s+$/, '');
  if (!head.endsWith(lv.name)) return undefined;
  const qual = head.slice(0, head.length - lv.name.length);
  const viaSelf = /(?:\bthis|\bself|\$this)\s*(?:\.|->)\s*$/.test(qual);
  // method of another object, a constructor, or a longer name
  if (!viaSelf && /(?:\.|->|::|[\w$@]|\bnew\s*)$/.test(qual)) return undefined;
  if (!flow.fns) flow.fns = localFunctions(flow.statements, ctx.lines, ctx.indents, ctx.language);
  const defs = flow.fns.get(lv.name);
  if (!defs || defs.length !== 1 || defs[0].end < 0) return undefined;
  const def = defs[0];
  let index = argumentIndexAt(code, lv.open, pos);
  if (ctx.language === 'python' && /^(?:self|cls)$/.test(def.params[0] || '')) {
    if (!viaSelf) return undefined;
    index += 1;
  }
  const param = def.params[index];
  if (!param || /^\*/.test(param)) return undefined;
  const key = `${def.line}|${index}`;
  if (flow.cache.has(key)) return flow.cache.get(key);
  if (flow.active.has(key)) return undefined;
  flow.active.add(key);
  const slice = ctx.lines.slice(def.line, def.end + 1).join('\n');
  const probe = findTaintedVariables(slice, ctx.language, { probe: { seeds: [{ name: param, line: 0 }] }, depth: flow.depth + 1, alwaysRun: true });
  let result = null;
  for (const state of probe.returns || []) result = joinState(result, state);
  flow.active.delete(key);
  flow.cache.set(key, result);
  return result;
}

// localCallFlow() for the first request source in text, through the calls
// around it: null (cleaned), a state, or undefined (no function in this
// file decides)
function sourceLocalFlow(ctx, text, code) {
  const m = ctx.sourcePattern.exec(text);
  if (!m) return undefined;
  let acc;
  for (const lv of enclosingLevels(text, m.index, quoteMask(text), ctx.language)) {
    if (lv.kind !== 'call') continue;
    const local = localCallFlow(ctx, code, lv, m.index);
    if (local === undefined) return acc;
    if (local === null) return null;
    if (!acc) acc = local;
    else if (local.safe || local.kind === 'hot') acc = { kind: local.kind === 'hot' || acc.kind === 'hot' ? 'hot' : 'raw', ...(local.safe ? { safe: local.safe } : {}) };
  }
  return acc;
}

// is the first request source in text an argument of a call that isn't
// a pass-through?
function sourceInUnknownCall(text, sourcePattern, language) {
  const m = sourcePattern.exec(text);
  if (!m) return false;
  const calls = LANG_CALLS[language];
  // the language's string-building calls (paste0, sprintf, io_lib:format...)
  // pass the text on, the result is built from it
  const { merge } = syntaxFor(language);
  for (const lv of enclosingLevels(text, m.index, quoteMask(text), language)) {
    if (lv.kind !== 'call') continue;
    const head = text.slice(Math.max(0, lv.open - 80), lv.open + 1);
    if (merge && new RegExp(`(?:${merge.source})$`).test(head.replace(/\s*\($/, '(').replace(/\($/, '') + '(')) continue;
    if (!isTransparentCall(head, calls)) return true;
  }
  return false;
}

// is the call or group opening at level concatenated with a string literal?
function concatenatedAround(code, level, language) {
  const ops = syntaxFor(language).concat.join('|');
  if (!ops) return false;
  let start = level.open;
  if (level.kind === 'call') start -= level.name.length + (/\s*$/.exec(code.slice(0, level.open))[0].length);
  // Qualified names (binary_to_list, Server.HTMLEncode, string:trim).
  while (start > 0 && /[\w.:]/.test(code[start - 1])) start -= 1;
  const close = matchBracket(code, level.open);
  if (new RegExp(`["'\`]\\s*(?:${ops})\\s*$`).test(code.slice(0, start))) return true;
  return close > 0 && new RegExp(`^\\s*(?:${ops})\\s*["'\`]`).test(code.slice(close + 1));
}

// which argument pos falls in, for the call whose ( is at open
function argumentIndexAt(text, open, pos) {
  let depth = 0;
  let quote = null;
  let index = 0;
  for (let i = open + 1; i < pos && i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === '\\') i += 1;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'" || ch === '`') quote = ch;
    else if (ch === '(' || ch === '[' || ch === '{') depth += 1;
    else if (ch === ')' || ch === ']' || ch === '}') depth -= 1;
    else if (ch === ',' && depth === 0) index += 1;
  }
  return index;
}

function evalAccessor(m, steps) {
  if (steps.some((s) => s.name && TERMINATOR_STEP.test(s.name))) return CLEAN;
  if (!steps.length) return { state: m.state, model: m.model, constValue: undefined };
  const first = steps[0];
  if (m.model) {
    let key;
    if (first.kind === 'index') key = literalValue(first.args);
    else if (first.kind === 'call' && ELEMENT_GET.test(first.name)) key = literalValue(splitArgs(first.args)[0]);
    if (key !== undefined) {
      if (m.model.list && typeof key === 'number') {
        const el = key >= 0 && key < m.model.list.length ? m.model.list[key] : null;
        return { state: (el && el.state) || null, model: null, constValue: el ? el.constValue : undefined };
      }
      if (m.model.map) {
        const el = m.model.map.has(String(key)) ? m.model.map.get(String(key)) : { state: m.model.other };
        return { state: (el && el.state) || null, model: null, constValue: el ? el.constValue : undefined };
      }
      return { state: m.state, model: null };
    }
  }
  return { state: m.state, model: null };
}

// ---------------------------------------------------------------------------
// Records: one per statement body
// ---------------------------------------------------------------------------

function evaluateAssignment(ctx, asg, rec) {
  const declared = asg.declType || ctx.declTypes.get(asg.name);
  const cls = typeClass(declared);
  const r = { ...rec, body: rec.body, stringTarget: STRING_RESULT_LANGS.has(ctx.language) && cls === 'string' };
  if (cls === 'numeric') {
    const c = constValueOf(ctx, asg.rhs, r);
    return { state: null, model: null, constValue: c, text: asg.rhs.trim() };
  }
  const result = evalRhs(ctx, asg.rhs, r);
  if (asg.op || asg.orAssign) {
    const prev = lookup(ctx, asg.name, rec.seq, rec.line);
    let state = prev.state;
    if (result.state) {
      state = asg.op ? hotState(`${(prev.state && prev.state.def) || prev.text || ''} + ${asg.rhs.trim()}`, rec.line) : joinState(prev.state, result.state);
    }
    return { state, model: null, constValue: undefined, text: prev.text, uses: asg.rhs.trim() };
  }
  return { state: result.state, model: result.model, constValue: result.constValue, text: asg.rhs.trim() };
}

function evaluateMutation(ctx, mut, rec) {
  const lang = ctx.language;
  const prev = lookup(ctx, mut.name, rec.seq, rec.line);
  let state = prev.state;
  let model = cloneModel(prev.model);
  const builder = BUILDER_METHODS[lang];
  for (const call of mut.calls) {
    const method = call.method;
    const args = splitArgs(call.args);
    if (builder && builder.test(method)) {
      const v = joinResults(args.map((a) => evalRhs(ctx, a, rec)));
      if (v.state) state = hotState(`${(state && state.def) || prev.text || ''} + ${call.args.trim()}`, rec.line);
      model = null;
    } else if (/^(?:put|putIfAbsent|set|setProperty|setdefault|store|TryAdd)$/.test(method) || (/^(?:Add|add|insert)$/.test(method) && args.length === 2 && model && model.map)) {
      const v = evalRhs(ctx, args[1] || '', rec);
      const key = literalValue(args[0]);
      if (model && model.map) {
        if (key !== undefined) model.map.set(String(key), elementOf(v));
        else model.other = joinState(model.other, v.state);
      } else if (model && model.list && typeof key === 'number' && method === 'set') model.list[key] = elementOf(v);
      else model = null;
      state = joinState(state, v.state);
    } else if (/^(?:add|addElement|push|push_back|emplace_back|offer|offerLast|addLast|Enqueue|Push|append|unshift|offerFirst|addFirst|insert|Insert|Add|WriteString|push_str)$/.test(method)) {
      const positional = args.length === 2 && /^(?:add|insert|Insert)$/.test(method);
      const v = evalRhs(ctx, (positional ? args[1] : args[0]) || '', rec);
      if (model && model.list) {
        if (positional) {
          const at = literalValue(args[0]);
          if (typeof at === 'number' && at <= model.list.length) model.list.splice(at, 0, elementOf(v));
          else model = null;
        } else if (/^(?:unshift|offerFirst|addFirst)$/.test(method)) model.list.unshift(elementOf(v));
        else model.list.push(elementOf(v));
      } else model = null;
      state = joinState(state, v.state);
    } else if (/^(?:addAll|putAll|extend|update|AddRange|merge)$/.test(method)) {
      const v = joinResults(args.map((a) => evalRhs(ctx, a, rec)));
      state = joinState(state, v.state);
      model = null;
    } else if (/^(?:remove|removeAt|RemoveAt|Remove|pop|shift|poll)$/.test(method)) {
      const key = literalValue(args[0]);
      if (model && model.list && typeof key === 'number' && key >= 0 && key < model.list.length) model.list.splice(key, 1);
      else if (model && model.list && !args.length && /^(?:pop|shift|poll)$/.test(method)) {
        if (method === 'pop') model.list.pop();
        else model.list.shift();
      } else if (model && model.map && key !== undefined) model.map.delete(String(key));
      else model = null;
    } else if (/^(?:clear|Clear)$/.test(method)) {
      if (model && model.list) model = { list: [] };
      else if (model && model.map) model = { map: new Map(), other: null };
      else model = null;
      if (model) state = null;
    }
  }
  if (model) state = modelState(model);
  return { state, model, constValue: undefined, text: prev.text, uses: mut.calls.map((c) => c.args).join(', ') };
}

function evaluateIndexAssignment(ctx, name, keyText, valueText, rec) {
  const prev = lookup(ctx, name, rec.seq, rec.line);
  let model = cloneModel(prev.model);
  const v = evalRhs(ctx, valueText, rec);
  const key = literalValue(keyText);
  if (model && model.map) {
    if (key !== undefined) model.map.set(String(key), elementOf(v));
    else model.other = joinState(model.other, v.state);
  } else if (model && model.list) {
    if (!keyText.trim()) model.list.push(elementOf(v));
    else if (typeof key === 'number' && key >= 0 && key < model.list.length) model.list[key] = elementOf(v);
    else model = null;
  }
  const state = model ? modelState(model) : joinState(prev.state, v.state);
  return { state, model, constValue: undefined, text: prev.text, uses: valueText };
}

// a local declared with no value (String bar;, let x;) holds nothing from
// before. Fields (with an access modifier) are left out.
const BARE_DECLARATION = {
  c: /^\s*(?:final\s+)?((?:[A-Za-z_]\w*\.)*[A-Za-z_]\w*(?:\s*<[^;(){}=]*?>)?(?:\s*\[\s*\])*\??)\s+(\w+(?:\s*,\s*\w+)*)\s*$/,
  js: /^\s*(?:let|var)\s+(\w+(?:\s*,\s*\w+)*)\s*(?::\s*[^=]+)?$/,
  kotlin: /^\s*(?:lateinit\s+)?var\s+(\w+)\s*:\s*[^=]+$/,
  go: /^\s*var\s+(\w+(?:\s*,\s*\w+)*)\s+[\w.*[\]]+\s*$/
};

function matchBareDeclaration(body, language) {
  let m;
  switch (language) {
    case 'java':
    case 'csharp':
    case 'c_cpp':
    case 'apex':
    case 'dart':
    case 'groovy':
      m = BARE_DECLARATION.c.exec(body);
      if (!m) return null;
      if (TYPE_KEYWORDS.has(m[1].split(/[\s<.[]/)[0])) return null;
      return m[2].split(/\s*,\s*/).filter((n) => !TYPE_KEYWORDS.has(n));
    case 'javascript':
    case 'typescript':
      m = BARE_DECLARATION.js.exec(body);
      return m ? m[1].split(/\s*,\s*/) : null;
    case 'kotlin':
      m = BARE_DECLARATION.kotlin.exec(body);
      return m ? [m[1]] : null;
    case 'go':
      m = BARE_DECLARATION.go.exec(body);
      return m ? m[1].split(/\s*,\s*/) : null;
    default:
      return null;
  }
}

// Destructuring and tuple assignments.
const JS_DESTRUCTURING = /^\s*(?:(?:const|let|var)\s+)?(\{[^{}=]*(?:=[^{}]*)?\}|\[[^\[\]=]*\])\s*=(?![=>])\s*([\s\S]+)$/;
const TUPLE_ASSIGNMENT = /^\s*(?:(?:val|var|let)\s*\(\s*)?(\$?[A-Za-z_]\w*(?:\s*,\s*\$?[A-Za-z_]\w*)+)\s*\)?\s*(?::?=)(?![=>])\s*([\s\S]+)$/;

function destructuredNames(pattern) {
  const inner = pattern.trim().slice(1, -1);
  const names = [];
  for (const part of splitArgs(inner)) {
    const p = part.replace(/=.*$/, '').trim(); // default value
    if (!p) continue;
    const alias = /:\s*([A-Za-z_$][\w$]*)$/.exec(p); // { a: b } binds b
    const rest = /^\.\.\.\s*([A-Za-z_$][\w$]*)$/.exec(p);
    const plain = /^([A-Za-z_$][\w$]*)$/.exec(p);
    const m = alias || rest || plain;
    if (m) names.push(m[1]);
  }
  return names;
}

// const { a, b: c } = req.body, [x, y] = pair (JS/TS), a, b = x, y (Python,
// Ruby, Go, Lua...), val (a, b) = pair (Kotlin). Returns the bound names, and
// each one's value when the right side is a tuple of the same length.
function matchDestructuring(body, language) {
  let m;
  if (language === 'erlang') {
    // {ok, Body, Req1} = ..., #{name := Name} = ..., [H | T] = ...
    const t = body.replace(/^\s+/, '');
    const open = t[0] === '#' && t[1] === '{' ? 1 : t[0] === '{' || t[0] === '[' ? 0 : -1;
    if (open < 0) return null;
    const close = matchBracket(t, open);
    if (close < 0) return null;
    const eq = /^\s*=(?![=:\/<])/.exec(t.slice(close + 1));
    if (!eq) return null;
    // Req1 in {ok, Body, Req1} = cowboy_req:read_body(Req0) is the request
    // object, not data
    const names = [...new Set((t.slice(0, close + 1).match(/(?<![\w#?$])[A-Z_]\w*/g) || []).filter((n) => n !== '_' && !/^Req(?:uest)?\d*$/.test(n)))];
    if (!names.length) return null;
    const rhs = t.slice(close + 1 + eq[0].length);
    // #{lang := Lang} = cowboy_req:match_qs([{lang, [fun check/2], plain}], Req):
    // a field with an int or fun constraint is validated (or converted).
    const keyOf = new Map();
    for (const m of t.slice(0, close + 1).matchAll(/\b([a-z]\w*)\s*:=\s*([A-Z_]\w*)/g)) keyOf.set(m[2], m[1]);
    const constrained = (name) => keyOf.has(name) && new RegExp(`\\{\\s*${keyOf.get(name)}\\s*,\\s*\\[[^\\]]*\\b(?:int|fun)\\b`).test(rhs);
    if (/\bcowboy_req:match_(?:qs|cookies)\s*\(/.test(rhs) && names.some(constrained)) {
      return { names, rhs, values: names.map((n) => (constrained(n) ? '0' : rhs)) };
    }
    return { names, rhs, values: null };
  }
  if ((language === 'javascript' || language === 'typescript') && (m = JS_DESTRUCTURING.exec(body))) {
    const names = destructuredNames(m[1]);
    if (!names.length) return null;
    const rhs = m[2];
    if (m[1][0] === '[' && /^\s*\[/.test(rhs) && matchBracket(rhs.trim(), 0) === rhs.trim().length - 1) {
      const values = splitArgs(rhs.trim().slice(1, -1));
      if (values.length === names.length) return { names, rhs, values };
    }
    return { names, rhs, values: null };
  }
  if (['python', 'ruby', 'go', 'lua', 'perl', 'kotlin', 'scala', 'rust', 'swift', 'php'].includes(language) && (m = TUPLE_ASSIGNMENT.exec(body))) {
    if (language === 'go' && /\bfor\b/.test(body)) return null;
    const names = m[1].split(/\s*,\s*/).map((n) => n.replace(/^\$/, ''));
    const rhs = m[2];
    const values = splitArgs(rhs.replace(/^\s*\(([\s\S]*)\)\s*$/, '$1'));
    return { names, rhs, values: values.length === names.length ? values : null };
  }
  return null;
}

// param names of a function header statement, or null
function functionHeaderParams(text, language) {
  const header = headerRegexFor(language);
  if (!header) return null;
  const m = header.exec(text);
  if (!m) return null;
  const name = m[1] || m[3] || m[5];
  if (!name || NOT_A_FUNCTION.test(name)) return null;
  if (header === FUNCTION_HEADERS.c) {
    const firstType = /^\s*(?:@\w+(?:\([^)]*\))?\s+)*([\w.]+)/.exec(text);
    if (firstType && /^(?:return|new|else|throw|case|await|yield|goto|delete|typeof|in)$/.test(firstType[1])) return null;
  }
  const params = m[2] !== undefined ? m[2] : m[4] !== undefined ? m[4] : m[6] !== undefined ? m[6] : m[7];
  const names = [];
  for (const p of splitArgs(params || '')) {
    const cleaned = p.replace(/=.*$/, '').replace(/@\w+(?:\([^)]*\))?/g, '').trim();
    const colon = cleaned.indexOf(':');
    const words = (colon >= 0 ? cleaned.slice(0, colon) : cleaned).match(/\$?[A-Za-z_]\w*/g);
    if (!words) continue;
    const pick = language === 'go' || colon >= 0 ? words[0] : words[words.length - 1];
    if (!TYPE_KEYWORDS.has(pick)) names.push(pick.replace(/^\$/, ''));
  }
  return names;
}

function processBody(ctx, body, rec) {
  if (!body || !body.trim()) return;
  const lang = ctx.language;
  const fe = matchForeach(body, lang);
  if (fe) {
    const r = evalRhs(ctx, fe.expr, rec);
    const element = r.state || (r.model && modelState(r.model)) ? RAW : null;
    for (const name of fe.names) pushEvent(ctx, name.replace(/^\$/, ''), { ...rec, state: element, model: null, constValue: undefined, text: fe.expr });
    return;
  }
  const ret = /^\s*return\b\s*([\s\S]*)$/.exec(body);
  if (ret) {
    if (ret[1].trim()) {
      const r = evalRhs(ctx, ret[1], rec);
      ctx.returns.push({ line: rec.line, depth: rec.depth, seq: rec.seq, state: r.state, constValue: r.constValue, text: ret[1] });
    }
    return;
  }
  const destructured = matchDestructuring(body, lang);
  if (destructured) {
    // const { userName, password } = req.body;  [a, b] = pair;  a, b = x, y
    const values = destructured.values;
    const whole = values ? null : evalRhs(ctx, destructured.rhs, rec);
    destructured.names.forEach((name, i) => {
      const r = values ? evalRhs(ctx, values[i], rec) : whole;
      const state = r.state ? (r.state.kind === 'hot' && values ? r.state : RAW) : null;
      pushEvent(ctx, name, { ...rec, state, model: null, constValue: values ? r.constValue : undefined, text: values ? values[i] : destructured.rhs });
    });
    return;
  }
  const decl = matchBareDeclaration(body, lang);
  if (decl) {
    for (const name of decl) pushEvent(ctx, name, { ...rec, state: null, model: null, constValue: undefined, text: '', bare: true });
    return;
  }
  const asg = matchAssignment(body, ctx);
  if (asg) {
    // Ruby/Python one-line modifiers make the assignment conditional.
    let r = rec;
    if (lang === 'ruby' && /\s(?:if|unless)\s+[^?]+$/.test(asg.rhs)) {
      r = { ...rec, conditional: true };
      asg.rhs = asg.rhs.replace(/\s(?:if|unless)\s+[^?]+$/, '');
    }
    pushEvent(ctx, asg.name, { ...r, ...evaluateAssignment(ctx, asg, r) });
    return;
  }
  let m;
  if ((m = INDEX_ASSIGNMENT.exec(body))) {
    const name = m[1].replace(/^\$/, '');
    pushEvent(ctx, name, { ...rec, ...evaluateIndexAssignment(ctx, name, m[2], m[3], rec) });
    return;
  }
  if (lang === 'ruby' && (m = RUBY_APPEND.exec(body))) {
    const prev = lookup(ctx, m[1], rec.seq, rec.line);
    const v = evalRhs(ctx, m[2], rec);
    const state = v.state ? hotState(`${(prev.state && prev.state.def) || prev.text || ''} + ${m[2].trim()}`, rec.line) : prev.state;
    pushEvent(ctx, m[1], { ...rec, state, model: null, constValue: undefined, text: prev.text, uses: m[2] });
    return;
  }
  const mut = matchMutation(body);
  if (mut) pushEvent(ctx, mut.name, { ...rec, ...evaluateMutation(ctx, mut, rec) });
}

// ---------------------------------------------------------------------------
// Local method summaries
// ---------------------------------------------------------------------------

const FUNCTION_HEADERS = {
  c: /^\s*(?:@\w+(?:\([^)]*\))?\s+)*(?:(?:public|private|protected|static|final|abstract|synchronized|native|override|virtual|async|internal|sealed|extern|inline|const|default)\s+)*(?:[\w.<>[\]?,]+(?:\s*<[^()]*>)?\s+)+(\w+)\s*\(([^)]*)\)/,
  kotlin: /\bfun\s+(?:<[^>]*>\s*)?(?:\w+\.)?(\w+)\s*\(([^)]*)\)/,
  scala: /\bdef\s+(\w+)\s*(?:\[[^\]]*\])?\s*\(([^)]*)\)/,
  python: /^\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)/,
  ruby: /^\s*def\s+(?:self\.)?(\w+[?!]?)\s*(?:\(([^)]*)\))?/,
  php: /\bfunction\s+&?(\w+)\s*\(([^)]*)\)/,
  js: /\bfunction\s*\*?\s*(\w+)\s*\(([^)]*)\)|^\s*(?:async\s+)?(?:static\s+)?(\w+)\s*\(([^)]*)\)\s*\{|^\s*(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?(?:function\s*\(([^)]*)\)|\(([^)]*)\)\s*=>)/,
  go: /^\s*func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(([^)]*)\)/,
  rust: /\bfn\s+(\w+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)/,
  swift: /\bfunc\s+(\w+)\s*(?:<[^>]*>)?\s*\(([^)]*)\)/
};
const NOT_A_FUNCTION = /^(?:if|for|while|switch|catch|synchronized|return|new|else|throw|using|lock|foreach|elif|until|unless|with)$/;

function headerRegexFor(language) {
  switch (language) {
    case 'kotlin': return FUNCTION_HEADERS.kotlin;
    case 'scala': return FUNCTION_HEADERS.scala;
    case 'python': return FUNCTION_HEADERS.python;
    case 'ruby': return FUNCTION_HEADERS.ruby;
    case 'php':
    case 'coldfusion': return FUNCTION_HEADERS.php;
    case 'javascript':
    case 'typescript': return FUNCTION_HEADERS.js;
    case 'go': return FUNCTION_HEADERS.go;
    case 'rust': return FUNCTION_HEADERS.rust;
    case 'swift': return FUNCTION_HEADERS.swift;
    case 'java':
    case 'csharp':
    case 'c_cpp':
    case 'dart':
    case 'apex':
    case 'groovy': return FUNCTION_HEADERS.c;
    default: return null;
  }
}

// return-value taint of each local function, by name
function buildSummaries(ctx) {
  const summaries = new Map();
  const header = headerRegexFor(ctx.language);
  if (!header || !ctx.returns.length) return summaries;
  const cache = new Map();
  for (const ret of ctx.returns) {
    let threshold = ret.depth;
    let found = null;
    for (let l = ret.line - 1; l >= 0 && l >= ret.line - 2000; l--) {
      const ind = ctx.indents[l];
      if (ind < 0 || ind >= threshold) continue;
      threshold = ind;
      let h = cache.get(l);
      if (h === undefined) {
        // a header with its params on their own lines ends with `) {` or `):`
        // (prettier, black), so read it from its first line
        const m = header.exec(ctx.lines[l]) || wrappedHeader(ctx, header, l);
        h = null;
        if (m) {
          const name = m[1] || m[3] || m[5];
          const params = m[2] !== undefined ? m[2] : m[4] !== undefined ? m[4] : m[6] !== undefined ? m[6] : m[7];
          if (name && !NOT_A_FUNCTION.test(name)) {
            const names = new Set();
            for (const p of splitArgs(params || '')) {
              const cleaned = p.replace(/=.*$/, '').replace(/@\w+(?:\([^)]*\))?/g, '').trim();
              const colon = cleaned.indexOf(':');
              const words = (colon >= 0 ? cleaned.slice(0, colon) : cleaned).match(/\$?[A-Za-z_]\w*/g);
              if (!words) continue;
              const pick = ctx.language === 'go' || colon >= 0 ? words[0] : words[words.length - 1];
              names.add(pick.replace(/^\$/, ''));
            }
            h = { name, params: names, line: l, indent: ind };
          }
        }
        cache.set(l, h);
      }
      if (h) {
        found = h;
        break;
      }
      if (ind === 0) break;
    }
    if (!found) continue;
    if (found.fromSource === undefined) found.fromSource = bodyHasSource(ctx, found);
    const s = summaries.get(found.name);
    if (s) {
      s.state = joinState(s.state, ret.state);
      s.fromSource = s.fromSource || (found.fromSource && !!ret.state);
      if (ret.constValue === undefined) s.constValue = undefined;
      else if (s.constValue !== undefined && s.constValue !== ret.constValue) s.constValue = SOME_CONSTANT;
      for (const p of found.params) s.params.add(p);
    } else summaries.set(found.name, { state: ret.state, params: new Set(found.params), fromSource: found.fromSource && !!ret.state, constValue: ret.constValue });
  }
  return summaries;
}

// header of a function whose param list is wrapped and ends with ) on line l
function wrappedHeader(ctx, header, l) {
  if (!/^\s*\)/.test(ctx.lines[l])) return null;
  let depth = 0;
  for (let k = l; k >= 0 && k >= l - 12; k--) {
    const line = ctx.lines[k];
    for (let i = line.length - 1; i >= 0; i--) {
      if (line[i] === ')') depth++;
      else if (line[i] === '(') depth--;
    }
    if (depth <= 0) {
      const joined = ctx.lines.slice(k, l + 1).map((x, i) => (i ? x.trim() : x)).join(' ').replace(/\(\s+/g, '(').replace(/,?\s+\)/g, ')');
      return header.exec(joined);
    }
  }
  return null;
}

// does the function at fn.line read a request source itself?
function bodyHasSource(ctx, fn) {
  if (!ctx.baseSourcePattern) return false;
  for (let l = fn.line + 1; l < ctx.lines.length && l <= fn.line + 400; l++) {
    const ind = ctx.indents[l];
    if (ind >= 0 && ind <= fn.indent && !/^\s*[{(]\s*$/.test(ctx.lines[l])) return false;
    if (ctx.baseSourcePattern.test(ctx.lines[l])) return true;
  }
  return false;
}

// generic method names, never treated as request sources across files
const GENERIC_METHOD_NAMES = /^(?:get|set|getValue|getName|getText|getString|getData|getParam|getParams|value|values|read|readLine|toString|valueOf|call|apply|run|invoke|execute|handle|process|index|show|create|update|delete|main|init|build|parse|load|fetch|find|query|doGet|doPost|service|render|render_template|request|response|params|param|input|data)$/;

// Local functions that return a request value they read themselves, as source
// calls. Names shorter than minLength are too generic to match across files.
function sourceMethodNames(summaries, minLength = 5) {
  const names = [];
  for (const [name, sm] of summaries) if (sm.fromSource && name.length >= minLength && !GENERIC_METHOD_NAMES.test(name)) names.push(name);
  return names;
}

function withSourceMethods(pattern, names) {
  if (!names || !names.length) return pattern;
  const alt = `(?<![\\w$])(?:${names.map(escapeRegex).join('|')})\\s*\\(`;
  return new RegExp(pattern ? `${pattern.source}|${alt}` : alt, pattern ? pattern.flags.replace(/[gy]/g, '') : '');
}

// ---------------------------------------------------------------------------
// The forward pass
// ---------------------------------------------------------------------------

function innermostSwitch(blocks) {
  for (let k = blocks.length - 1; k >= 0; k--) if (blocks[k].kind === 'switch') return blocks[k];
  return null;
}

// literal case labels of the switch starting at statement k (for default:)
function switchLabels(ctx, statements, k, indent) {
  const labels = [];
  for (let j = k + 1; j < statements.length; j++) {
    const st = statements[j];
    const ind = ctx.indents[st.line];
    if (ind <= indent && !/^\s*(?:case\b|default\b)/.test(st.text)) break;
    const ctl = parseControl(st.text, ctx.language);
    if (ctl.kind === 'case' && !ctl.isDefault && ind <= indent + 8) labels.push(...ctl.labels);
  }
  return labels;
}

const JUMP = /^\s*(?:break|return|throw|continue|goto|yield)\b/;

// conditions that only let allowlisted or validated values through, per
// language (group 1 = the variable). Only for LANG_CALLS languages. A negated
// one (if (!...)) guards nothing.
const GUARDS = {
  coldfusion: [/\b(?:listFind|listFindNoCase|arrayFind|arrayFindNoCase|arrayContains|arrayContainsNoCase)\s*\((?:"[^"]*"|'[^']*'|[^,()"'])+,\s*([A-Za-z_]\w*)\s*\)/gi, /\bstructKeyExists\s*\((?:"[^"]*"|'[^']*'|[^,()"'])+,\s*([A-Za-z_]\w*)\s*\)/gi, /\bisValid\s*\(\s*["'][^"']+["']\s*,\s*([A-Za-z_]\w*)/gi, /\bisNumeric\s*\(\s*([A-Za-z_]\w*)\s*\)/gi],
  vb6: [/\bIsNumeric\s*\(\s*([A-Za-z_]\w*)\s*\)/gi, /\.Exists\s*\(\s*([A-Za-z_]\w*)\s*\)/gi],
  r: [/\b([A-Za-z_]\w*)\s*%in%/g, /\bis\.numeric\s*\(\s*([A-Za-z_]\w*)\s*\)/g],
  fsharp: [/\.(?:Contains|ContainsKey)\s*\(?\s*([A-Za-z_]\w*)\s*\)?/g],
  ocaml: [/\bList\.mem\s+([A-Za-z_]\w*)\b/g],
  erlang: [/\blists:member\s*\(\s*([A-Z_]\w*)\s*,/g, /\bmaps:is_key\s*\(\s*([A-Z_]\w*)\s*,/g],
  abap: [/\b([A-Za-z_]\w*)\s+(?:CO|CN|NA)\s+'/gi]
};

// variables an if condition validates (see GUARDS)
function guardedNames(cond, language) {
  const patterns = GUARDS[language];
  if (!patterns || !cond || /^\s*(?:!|not\b)/i.test(cond)) return [];
  const names = [];
  for (const re of patterns) {
    re.lastIndex = 0;
    for (const m of cond.matchAll(re)) {
      // not if the test itself is negated: !listFind(...), NOT isValid(...)
      if (/(?:!|\bnot\s)\s*$/i.test(cond.slice(0, m.index))) continue;
      names.push(m[1]);
    }
  }
  return names;
}

// ---------------------------------------------------------------------------
// Path checks
// ---------------------------------------------------------------------------
// A path checked to stay inside a base dir is safe for path traversal after the
// check (a negated test whose block leaves with raise, return, throw) or inside
// it (a test whose block does the file access):
//   if not target.is_relative_to(BASE): raise ...       (Python)
//   if not str(target).startswith(str(BASE)): return ...
//   if os.path.commonpath([BASE, target]) != BASE: raise ...
//   target.relative_to(BASE)       (raises ValueError when outside, in a try or not)
//   if (!target.startsWith(ROOT + path.sep)) throw ...  (JavaScript)
//   if (path.relative(ROOT, target).startsWith("..")) throw ...
//   if not is_safe_path(target): raise ...   (a function named for the check)
//   target = safe_join(BASE, name)           (same, its result)
// Prefix, relative_to and commonpath tests only count on a normalized path
// (resolve, realpath, abspath, normpath, path.resolve, path.normalize). On the
// raw text, "base/../../etc/passwd" passes them.
const PATH_GUARD_LANGS = new Set(['python', 'javascript', 'typescript']);
const PATH_NORMALIZED = /\.resolve\s*\(|\b(?:realpath|abspath|normpath|realpathSync|canonicalize)\s*\(|\bpath\.(?:resolve|normalize)\s*\(/;
// function named like a path check: is_safe_path,
// isPathWithinAllowedDirectories, validate_path, safe_join
const PATH_VALIDATOR = /safe|valid|allowed|permitted|within|inside|contain|under_?(?:root|base|dir)|check_?(?:path|file|dir)/i;
// statement that leaves the block: raise, return, throw, continue,
// break, abort(), exit()
const LEAVES = /^\s*(?:raise|return|throw|continue|break)\b|^\s*(?:abort|sys\.exit|exit|os\._exit)\s*\(/;

// true if the path in name is normalized in checkText or where it was
// last assigned
function pathNormalized(ctx, name, checkText, seq, line) {
  if (PATH_NORMALIZED.test(checkText)) return true;
  const r = lookup(ctx, name, seq, line);
  return !!(r.text && PATH_NORMALIZED.test(r.text));
}

// paths an expression checks to be inside a base dir: [name]
function insideChecks(ctx, expr, seq, line) {
  const out = [];
  const add = (name, text) => {
    if (name && pathNormalized(ctx, name, text, seq, line)) out.push(name);
  };
  if (ctx.language === 'python') {
    for (const m of expr.matchAll(/\b([A-Za-z_]\w*)(?:\.resolve\(\s*\))?\.is_relative_to\s*\(/g)) add(m[1], m[0]);
    for (const m of expr.matchAll(/\bstr\s*\(\s*([A-Za-z_]\w*)(?:\.resolve\(\s*\))?\s*\)\s*\.startswith\s*\(/g)) add(m[1], m[0]);
    for (const m of expr.matchAll(/\bos\.path\.(?:realpath|abspath|normpath)\s*\(\s*([A-Za-z_]\w*)\s*\)\s*\.startswith\s*\(/g)) add(m[1], m[0]);
    for (const m of expr.matchAll(/(?<![\w.)\]])([A-Za-z_]\w*)\.startswith\s*\(/g)) add(m[1], m[0]);
  } else {
    for (const m of expr.matchAll(/\bpath\.(?:resolve|normalize)\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\.startsWith\s*\(/g)) add(m[1], m[0]);
    for (const m of expr.matchAll(/(?<![\w$.)\]])([A-Za-z_$][\w$]*)\.startsWith\s*\(/g)) add(m[1], m[0]);
  }
  // a function named for the check doesn't need normalizing, that's its job
  for (const m of expr.matchAll(/(?:^|[^\w$.])((?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*))\s*\(([^()]*)\)/g)) {
    if (!PATH_VALIDATOR.test(m[2]) || /^(?:startswith|startsWith|is_relative_to)$/.test(m[2])) continue;
    for (const arg of m[3].split(',')) {
      const a = /^\s*(?:await\s+)?([A-Za-z_$][\w$]*)\s*$/.exec(arg);
      if (a) out.push(a[1]);
    }
  }
  return out;
}

// paths a condition finds outside a base dir (its block then leaves): [name]
function outsideChecks(ctx, cond, seq, line) {
  const out = [];
  if (ctx.language === 'python') {
    for (const m of cond.matchAll(/\bos\.path\.commonpath\s*\(\s*[[(]([^\])]*)[\])]\s*\)\s*!=/g)) {
      for (const arg of m[1].split(',')) {
        const a = /^\s*([A-Za-z_]\w*)\s*$/.exec(arg);
        if (a && pathNormalized(ctx, a[1], m[0], seq, line)) out.push(a[1]);
      }
    }
    // relpath resolves both paths
    for (const m of cond.matchAll(/\bos\.path\.relpath\s*\(\s*([A-Za-z_]\w*)\s*,[^()]*\)\s*\.startswith\s*\(\s*["']\.\./g)) out.push(m[1]);
  } else {
    // path.relative(base, target) resolves both paths.
    for (const m of cond.matchAll(/\bpath\.relative\s*\([^,()]*,\s*([A-Za-z_$][\w$]*)\s*\)\s*\.startsWith\s*\(\s*["'`]\.\./g)) out.push(m[1]);
    for (const m of cond.matchAll(/(?<![\w$.])([A-Za-z_$][\w$]*)\.startsWith\s*\(\s*["'`]\.\./g)) {
      const r = lookup(ctx, m[1], seq, line);
      const rel = r.text && /^(?:await\s+)?path\.relative\s*\([^,()]*,\s*([A-Za-z_$][\w$]*)\s*\)\s*$/.exec(r.text);
      if (rel) out.push(rel[1]);
    }
  }
  return out;
}

// indent a check in this statement holds at: the enclosing try: (the check
// still holds after its except) or the statement's own
function tryIndent(ctx, statements, k, indent) {
  for (let j = k - 1; j >= 0; j--) {
    const ind = ctx.indents[statements[j].line];
    if (ind < indent) return /^\s*try\s*:\s*$/.test(statements[j].text) ? ind : indent;
  }
  return indent;
}

// Path checks of statement k: [{ name, depth, after }]. depth is the indent
// from which the path is safe, after means the statement assigns the checked
// path itself (marked once the assignment is recorded).
// no path check in a statement without one of these words
const PATH_GUARD_HINT = /startswith|startsWith|relative|commonpath|safe|valid|allowed|permitted|within|inside|contain|under_?(?:root|base|dir)|check_?(?:path|file|dir)/i;

function pathGuards(ctx, statements, k, ctl, st, indent) {
  const lang = ctx.language;
  if (!PATH_GUARD_LANGS.has(lang) || !PATH_GUARD_HINT.test(st.text)) return [];
  const seq = k + 1;
  const out = [];
  if (ctl.kind === 'if' || ctl.kind === 'elseif') {
    const cond = (ctl.cond || '').trim();
    if (!cond) return out;
    const next = statements[k + 1];
    const leaves = ctl.body.trim() ? LEAVES.test(ctl.body) : !!next && ctx.indents[next.line] > indent && LEAVES.test(next.text);
    const neg = lang === 'python' ? /^not\s+([\s\S]+)$/.exec(cond) : /^!\s*([\s\S]+)$/.exec(cond);
    const AND = lang === 'python' ? /\band\b/ : /&&/;
    const OR = lang === 'python' ? /\bor\b/ : /\|\|/;
    if (neg) {
      // after `if not a or not b: raise` both checks hold, after `not a and not
      // b` or `not (a or b)` we only know one does
      const group = /^\(/.test(neg[1]) && matchBracket(neg[1], 0) === neg[1].length - 1;
      const inner = group ? neg[1].slice(1, -1) : neg[1];
      if (leaves && !(group ? OR : AND).test(inner)) {
        for (const name of insideChecks(ctx, inner, seq, st.line)) out.push({ name, depth: indent });
      }
      return out;
    }
    // Inside `if target.is_relative_to(BASE):` the check holds (not with `or`).
    if (ctl.opensBlock && !ctl.body.trim() && !OR.test(cond)) {
      for (const name of insideChecks(ctx, cond, seq, st.line)) out.push({ name, depth: indent + 1 });
    }
    if (leaves) for (const name of outsideChecks(ctx, cond, seq, st.line)) out.push({ name, depth: indent });
    return out;
  }
  if (ctl.kind) return out;
  const body = ctl.body;
  // p.relative_to(base) raises ValueError when p is outside base.
  if (lang === 'python') {
    for (const m of body.matchAll(/\b([A-Za-z_]\w*)(\.resolve\(\s*\))?\.relative_to\s*\(/g)) {
      if (pathNormalized(ctx, m[1], m[0], seq, st.line)) out.push({ name: m[1], depth: tryIndent(ctx, statements, k, indent) });
    }
  }
  // target = safe_join(base, name): the result of a function named for the check.
  const asg = /^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+?)?=(?!=)\s*(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*\(/.exec(body);
  if (asg && PATH_VALIDATOR.test(asg[2])) out.push({ name: asg[1], depth: indent, after: true });
  // validate_repo_path(path, root) on its own: a check that raises when the path is outside.
  const call = /^\s*(?:await\s+)?(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)\s*\(([^()]*)\)\s*;?\s*$/.exec(body);
  if (!asg && call && PATH_VALIDATOR.test(call[1])) {
    for (const arg of call[2].split(',')) {
      const a = /^\s*([A-Za-z_$][\w$]*)\s*$/.exec(arg);
      if (a) out.push({ name: a[1], depth: tryIndent(ctx, statements, k, indent) });
    }
  }
  return out;
}

// marks guard.name safe for path traversal from this statement on (at its depth)
function markPathSafe(ctx, guard, seq, line) {
  // after the statement's own assignment, its value is the one checked
  const cur = lookup(ctx, guard.name, guard.after ? seq + 1 : seq, line);
  const state = cur.state;
  if (!state || (state.safe && state.safe.includes('path-traversal'))) return;
  pushEvent(ctx, guard.name, { seq, line, depth: guard.depth, conditional: false, state: { ...state, safe: [...(state.safe || []), 'path-traversal'] }, model: null, constValue: undefined, text: cur.text });
}

function runPass(statements, base) {
  const ctx = {
    ...base,
    events: new Map(),
    returns: [],
    summaries: base.prev ? base.prev.summaries : new Map(),
    prevEvents: base.prev ? base.prev.events : null,
    taintedNames: new Set(base.prev ? base.prev.taintedNames : []),
    baseSourcePattern: base.sourcePattern
  };
  // custom sources, a model call wrapped in ask(q): the name only matters
  // in this file
  if (base.prev) ctx.sourcePattern = withSourceMethods(base.sourcePattern, sourceMethodNames(base.prev.summaries, base.strictParams ? 3 : 5));
  for (const s of base.seeds) {
    const state = s.hot ? hotState(s.name, s.line) : RAW;
    const event = { seq: 0, line: s.line, depth: base.indents[s.line], conditional: true, state, model: null, constValue: undefined, text: undefined };
    // only untrusted from its line to `end`, it's a param of one function
    if (s.end !== undefined) Object.assign(event, { scoped: true, end: s.end });
    pushEvent(ctx, s.name, event);
  }
  const blocks = [];
  let lastIf = null;
  statements.forEach((st, k) => {
    const seq = k + 1;
    const indent = base.indents[st.line];
    const ctl = parseControl(st.text, base.language);
    const isBranch = ctl.kind === 'else' || ctl.kind === 'elseif';
    while (blocks.length) {
      const top = blocks[blocks.length - 1];
      if (indent > top.indent) break;
      if (indent === top.indent && top.kind === 'if' && isBranch) break;
      if (indent === top.indent && top.kind === 'switch' && ctl.kind === 'case') break;
      blocks.pop();
    }
    if (lastIf && (indent < lastIf.indent || (indent === lastIf.indent && !isBranch && ctl.kind !== 'if'))) lastIf = null;
    const rec = { seq, line: st.line, depth: indent, conditional: false, body: ctl.body };
    let live;
    let ownBlockLive;

    if (ctl.kind === 'if') {
      live = condValue(ctx, ctl.cond, rec);
      const chain = { indent, anyTrue: live === true, allFalse: live === false };
      if (ctl.opensBlock) {
        blocks.push({ kind: 'if', indent, live, chain });
        ownBlockLive = live;
        // if (listFindNoCase(allowed, x)) { ... }: inside the block, x passed an allowlist.
        for (const name of guardedNames(ctl.cond, base.language)) {
          pushEvent(ctx, name, { seq, line: st.line, depth: indent + 1, conditional: false, state: null, model: null, constValue: undefined, text: '' });
        }
      } else lastIf = chain;
    } else if (isBranch) {
      const top = blocks.length && blocks[blocks.length - 1].kind === 'if' && blocks[blocks.length - 1].indent === indent ? blocks[blocks.length - 1] : null;
      const chain = top ? top.chain : lastIf && lastIf.indent === indent ? lastIf : null;
      if (chain) {
        if (ctl.kind === 'else') live = chain.anyTrue ? false : chain.allFalse ? true : undefined;
        else {
          const v = chain.anyTrue ? undefined : condValue(ctx, ctl.cond, rec);
          live = chain.anyTrue ? false : chain.allFalse ? v : v === false ? false : undefined;
          chain.anyTrue = chain.anyTrue || live === true;
          chain.allFalse = chain.allFalse && v === false;
        }
      }
      if (ctl.opensBlock) {
        if (top) top.live = live;
        else blocks.push({ kind: 'if', indent, live, chain: chain || { indent, anyTrue: false, allFalse: false } });
        ownBlockLive = live;
      }
    } else if (ctl.kind === 'switch') {
      blocks.push({ kind: 'switch', indent, value: constValueOf(ctx, ctl.cond, rec), labels: null, live: undefined, groupOpen: false, fallsThrough: false, k });
    } else if (ctl.kind === 'case') {
      const sw = innermostSwitch(blocks);
      if (sw) {
        let groupLive;
        if (sw.value === undefined) groupLive = undefined;
        else if (ctl.isDefault) {
          if (!sw.labels) sw.labels = switchLabels(base, statements, sw.k, sw.indent).map((l) => constValueOf(ctx, l, rec));
          groupLive = sw.labels.some((v) => v === undefined) ? undefined : !sw.labels.includes(sw.value);
        } else {
          const values = ctl.labels.map((l) => constValueOf(ctx, l, rec));
          groupLive = values.includes(sw.value) ? true : values.some((v) => v === undefined) ? undefined : false;
        }
        if (sw.groupOpen || sw.fallsThrough) groupLive = sw.live === true || groupLive === true ? true : sw.live === false && groupLive === false ? false : undefined;
        sw.live = groupLive;
        sw.groupOpen = !ctl.body.trim();
        sw.fallsThrough = false;
      }
    } else {
      const sw = innermostSwitch(blocks);
      if (sw) {
        sw.groupOpen = false;
        sw.fallsThrough = !JUMP.test(ctl.body);
      }
    }

    // Blocks this statement sits in (its own block excluded for a one-line `if (c) { x = y; }`).
    const dead = blocks.some((b) => b.live === false && !(ownBlockLive !== undefined && b === blocks[blocks.length - 1] && ctl.opensBlock));
    if (dead) return;
    // A check that keeps a path inside a base directory (see pathGuards).
    const guards = pathGuards(ctx, statements, k, ctl, st, indent);
    for (const g of guards) if (!g.after) markPathSafe(ctx, g, seq, st.line);
    if (ctl.kind === 'if' || isBranch) {
      if (!ctl.body.trim()) return;
      if (live === false) return;
      if (live === undefined) rec.conditional = true;
    }
    if (ctl.kind === 'case' && ctl.body.trim()) {
      const sw = innermostSwitch(blocks);
      if (sw && sw.live === false) return;
      if (sw && sw.live === undefined) rec.conditional = true;
    }
    if (!ctl.kind) {
      const params = functionHeaderParams(st.text, base.language);
      if (params) {
        for (const name of params) pushEvent(ctx, name, { seq, line: st.line, depth: indent + 1, conditional: false, param: true, state: null, model: null, constValue: undefined, text: undefined });
        return;
      }
    }
    processBody(ctx, ctl.body, rec);
    for (const g of guards) if (g.after) markPathSafe(ctx, g, seq, st.line);
  });
  ctx.summaries = buildSummaries(ctx);
  ctx.sig = signatureOf(ctx.events, ctx.summaries);
  return ctx;
}

function signatureOf(events, summaries) {
  const parts = [];
  for (const [name, list] of events) {
    for (const e of list) if (e.state) parts.push(`${name}:${e.line}:${e.state.kind}`);
  }
  for (const [name, s] of summaries) parts.push(`f:${name}:${s.state ? s.state.kind : '-'}`);
  return parts.join('|');
}

// Request-bound params of the file (PARAM_SOURCES), or the ones `own` finds:
// functions returning { name, index, end? } with offsets in code, end being the
// last offset where the param is untrusted.
function collectSeeds(code, language, own) {
  const seeds = [];
  const patterns = own || PARAM_SOURCES[language] || [];
  if (!patterns.length) return seeds;
  const lineStarts = [0];
  for (let i = 0; i < code.length; i++) if (code.charCodeAt(i) === 10) lineStarts.push(i + 1);
  const lineOf = (pos) => {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (lineStarts[mid] <= pos) lo = mid;
      else hi = mid - 1;
    }
    return lo;
  };
  for (const paramPattern of patterns) {
    if (typeof paramPattern === 'function') {
      for (const s of paramPattern(code)) seeds.push(s.end === undefined ? { name: s.name, line: lineOf(s.index) } : { name: s.name, line: lineOf(s.index), end: lineOf(s.end) });
      continue;
    }
    paramPattern.lastIndex = 0;
    let m;
    while ((m = paramPattern.exec(code)) !== null) {
      if (m[1]) seeds.push({ name: m[1], line: lineOf(m.index + m[0].indexOf(m[1])) });
      if (m[0].length === 0) paramPattern.lastIndex += 1;
    }
  }
  return seeds;
}

// ===========================================================================
// LANGUAGE VIEWS
// ===========================================================================
//
// Some languages write strings, statements or calls in ways the generic passes
// above can't read. Before the taint pass, their comment-masked source is
// rewritten line by line (same number of lines so findings keep their line
// numbers, columns may move) into something the generic passes understand. The
// analyzer runs the taint pass and the sink checks on this view, static rules
// still read the masked source.
//
//   vb6         a backslash is a normal char, ":" separates statements, the
//               HTML of an ASP page isn't code (only <% %> blocks are), <%=
//               stays as the output marker
//   coldfusion  #expr# in a CFML string becomes " & expr & ", <cfset x = y>
//               and <cfreturn x> become plain statements, page HTML isn't
//               code. A second view keeps only the <cfoutput> text written
//               to the page.
//   abap        string templates |a{ x }b| become `a` && x && `b`, "." ends a
//               statement (";"), CONCATENATE / APPEND / INSERT / MOVE become
//               assignments and container writes
//   fsharp      ' (generic types, primes) and ` aren't quotes, backslashes in
//               @"verbatim" strings aren't escapes
//   ocaml       ' and ` aren't quotes, {|quoted strings|}, "in" ends the
//               statement of a "let ... in"
//   erlang      $c char literals, "->" and the final "." end a clause,
//               binaries <<a, b>> are written <{a, b}> (one bracketed value)
//   r           plumber annotations ("#* @get /path") stay as a __plumber__()
//               marker (their args are request data)

// the view the taint pass reads: { lines, views } (views = extra sink views,
// or null)
function taintView(lines, language, originalLines) {
  const view = LANGUAGE_VIEWS[language];
  return view ? view(lines, originalLines || lines) : { lines, views: null };
}

const LANGUAGE_VIEWS = {
  vb6: vb6View,
  coldfusion: coldfusionView,
  abap: (lines) => ({ lines: lines.map(abapLine), views: null }),
  fsharp: (lines) => mlView(lines, 'fsharp'),
  ocaml: (lines) => mlView(lines, 'ocaml'),
  erlang: (lines) => ({ lines: lines.map(erlangLine), views: null }),
  r: (lines, original) => ({
    lines: lines.map((l, i) => (!l.trim() && /^\s*#\*\s*@(?:get|post|put|delete|patch|head|options)\b/i.test(original[i] || '') ? '__plumber__()' : l)),
    views: null
  })
};

function vb6View(lines) {
  // an ASP page is HTML with <% %> code blocks, other files are all code (so is
  // the start of a fragment whose first delimiter is a closing %>)
  const all = lines.join('\n');
  const asp = all.includes('<%');
  const firstClose = all.indexOf('%>');
  let code = !asp || (firstClose >= 0 && firstClose < all.indexOf('<%'));
  const out = [];
  for (const line of lines) {
    let o = '';
    let inString = false;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (!code) {
        if (ch === '<' && line[i + 1] === '%') {
          if (line[i + 2] === '@') {
            // <%@ Language="VBScript" %>: a directive, not code.
            const end = line.indexOf('%>', i + 3);
            const stop = end < 0 ? line.length : end + 2;
            o += ' '.repeat(stop - i);
            i = stop - 1;
            continue;
          }
          code = true;
          if (line[i + 2] === '=') {
            o += '<%=';
            i += 2;
          } else {
            o += '  ';
            i += 1;
          }
          continue;
        }
        o += ' ';
        continue;
      }
      if (inString) {
        if (ch === '"') {
          if (line[i + 1] === '"') {
            o += '""';
            i += 1;
            continue;
          }
          inString = false;
        }
        o += ch === '\\' ? '/' : ch;
        continue;
      }
      if (ch === '"') inString = true;
      if (asp && ch === '%' && line[i + 1] === '>') {
        code = false;
        o += '  ';
        i += 1;
        continue;
      }
      if (ch === '\\') o += '/';
      else if (ch === ':' && line[i + 1] !== '=') o += ';';
      else o += ch;
    }
    out.push(o);
  }
  return { lines: out, views: null };
}

// tags whose body isn't page output (SQL, mail, XML)
const CF_NON_PAGE_TAGS = new Set(['cfquery', 'cfmail', 'cfxml', 'cfstoredproc']);

function coldfusionView(lines) {
  const all = lines.join('\n');
  // A component written in script (no tags at all) is code from the start.
  const scriptFile = !/<\/?cf\w/i.test(all) && /\b(?:component|function)\b/i.test(all);
  let mode = scriptFile ? 'script' : 'html'; // html | tag | script
  let quote = null;
  let tag = null; // { name, closing, strip }
  let outputDepth = 0;
  let nonPageDepth = 0;
  const code = [];
  const output = [];
  for (const line of lines) {
    let c = '';
    let o = '';
    if (mode === 'script') quote = null; // script strings don't span lines
    // a line continuing a tag holds attributes (url="..."), not assignments, so
    // mark it to never read as name = value
    if (mode === 'tag' && !quote) {
      c = ':';
      o = ' ';
    }
    for (let i = c === ':' && /^\s/.test(line) ? 1 : 0; i < line.length; i++) {
      const ch = line[i];
      if (quote) {
        // A CFML string (tag attribute or script): #expr# is evaluated.
        if (ch === quote) {
          if (line[i + 1] === quote) {
            c += ch + ch;
            o += '  ';
            i += 1;
            continue;
          }
          quote = null;
          c += ch;
          o += ' ';
          continue;
        }
        if (ch === '#') {
          if (line[i + 1] === '#') {
            c += '##';
            o += '  ';
            i += 1;
            continue;
          }
          const end = line.indexOf('#', i + 1);
          if (end > i + 1) {
            c += `${quote} & ${line.slice(i + 1, end)} & ${quote}`;
            o += ' '.repeat(end - i + 1);
            i = end;
            continue;
          }
        }
        c += ch === '\\' ? '/' : ch;
        o += ' ';
        continue;
      }
      if (mode === 'script') {
        const close = /^<\/cfscript\s*>/i.exec(line.slice(i, i + 20));
        if (close) {
          c += ' '.repeat(close[0].length);
          o += ' '.repeat(close[0].length);
          i += close[0].length - 1;
          mode = 'html';
          continue;
        }
        if (ch === '"' || ch === "'") quote = ch;
        c += ch === '\\' ? '/' : ch;
        o += ' ';
        continue;
      }
      if (mode === 'tag') {
        if (ch === '"' || ch === "'") {
          quote = ch;
          c += ch;
          o += ' ';
          continue;
        }
        if (ch === '>') {
          const selfClosing = line[i - 1] === '/';
          if (tag.name === 'cfscript' && !tag.closing) mode = 'script';
          else mode = 'html';
          if (!tag.closing && !selfClosing) {
            if (tag.name === 'cfoutput') outputDepth += 1;
            if (CF_NON_PAGE_TAGS.has(tag.name)) nonPageDepth += 1;
          }
          if (tag.strip && selfClosing) c = c.replace(/\/$/, '');
          if (tag.branch) c += tag.name === 'cfelse' ? '{' : ') {';
          else c += tag.strip || tag.name === 'cfscript' ? '' : '>';
          o += ' ';
          continue;
        }
        if (tag.skipBlank) {
          if (ch === ' ' || ch === '\t') {
            o += ' ';
            continue;
          }
          tag.skipBlank = false;
        }
        // #x# outside quotes in a tag (<cfif #x# GT 1>) is just the expression.
        c += ch === '#' ? ' ' : ch === '\\' ? '/' : ch;
        o += ' ';
        continue;
      }
      // HTML text of the page.
      const open = ch === '<' ? /^<(\/?)(cf\w+)/i.exec(line.slice(i, i + 40)) : null;
      if (open) {
        const name = open[2].toLowerCase();
        tag = { name, closing: open[1] === '/', strip: false };
        if (tag.closing) {
          if (name === 'cfoutput') outputDepth = Math.max(0, outputDepth - 1);
          if (CF_NON_PAGE_TAGS.has(name)) nonPageDepth = Math.max(0, nonPageDepth - 1);
        }
        mode = 'tag';
        if (!tag.closing && (name === 'cfset' || name === 'cfreturn') && /\s/.test(line[i + open[0].length] || ' ')) {
          // <cfset x = y> and <cfreturn x> are plain statements (keep the
          // line's indent, it's the block structure)
          tag.strip = true;
          tag.skipBlank = name === 'cfset';
          if (name === 'cfreturn') c += 'return';
        } else if (name === 'cfscript') {
          // nothing to do, the script after it is the code
        } else if (!tag.closing && (name === 'cfif' || name === 'cfelseif' || name === 'cfelse')) {
          // <cfif c> ... <cfelseif d> ... <cfelse> ... </cfif> read as if (c) { ... }.
          tag.branch = true;
          c += name === 'cfif' ? 'if (' : name === 'cfelseif' ? ';} else if (' : ';} else ';
        } else if (tag.closing && name === 'cfif') {
          tag.strip = true;
          c += ';}';
        } else {
          c += open[0];
        }
        o += ' '.repeat(open[0].length);
        i += open[0].length - 1;
        continue;
      }
      // HTML text isn't code (its blanks stay for the indentation)
      if (ch === ' ' || ch === '\t') c += ch;
      // Page output: quotes of HTML attributes are text, not code strings.
      o += outputDepth > 0 && nonPageDepth === 0 ? (ch === '"' || ch === "'" || ch === '`' ? ' ' : ch) : ' ';
    }
    code.push(cfScopeVariables(c));
    output.push(cfScopeVariables(o));
  }
  return { lines: code, views: { output } };
}

// url.name, form.email, cookie.lang, rc.id (ColdBox / FW/1), cgi.http_referer
// become variables in the view (url__name...) holding the request value from
// the top of the file (CF_SCOPE_SEEDS). That way the data flow sees `url.name =
// reReplace(url.name, "[^\w-]", "", "all")` clean it. url.keyList() is a member
// function of the scope, not a field.
const CF_SCOPE_MEMBER = /(?<![\w.])(url|form|cookie|rc)\s*\.\s*([A-Za-z_]\w*)\b(?!\s*\()|(?<![\w.])(cgi)\s*\.\s*(http_\w+|query_string|path_info|request_uri)\b/gi;

function cfScopeVariables(line) {
  if (!/\b(?:url|form|cookie|rc|cgi)\s*\./i.test(line)) return line;
  let out = '';
  let quote = null;
  let start = 0;
  const flush = (end) => {
    out += line.slice(start, end).replace(CF_SCOPE_MEMBER, (m, s1, n1, s2, n2) => `${(s1 || s2).toLowerCase()}__${(n1 || n2).toLowerCase()}`);
  };
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === quote) {
        if (line[i + 1] === quote) i += 1;
        else {
          quote = null;
          out += line.slice(start, i + 1);
          start = i + 1;
        }
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      flush(i);
      start = i;
      quote = ch;
    }
  }
  if (quote) out += line.slice(start);
  else flush(line.length);
  return out;
}

/** ABAP: one line of the view (see LANGUAGE VIEWS). */
function abapLine(line) {
  if (!line.trim()) return line;
  const rewritten = abapStatement(line);
  let out = '';
  for (let i = 0; i < rewritten.length; i++) {
    const ch = rewritten[i];
    if (ch === "'" || ch === '`') {
      // 'text' and `string` literals, quotes doubled inside.
      let j = i + 1;
      while (j < rewritten.length) {
        if (rewritten[j] === ch) {
          if (rewritten[j + 1] === ch) {
            j += 2;
            continue;
          }
          break;
        }
        j += 1;
      }
      out += rewritten.slice(i, j + 1).replace(/\\/g, '/');
      i = j;
      continue;
    }
    if (ch === '|') {
      // String template: |text{ expr }text| -> `text` && expr && `text`
      let j = i + 1;
      let text = '';
      out += '`';
      while (j < rewritten.length && rewritten[j] !== '|') {
        const t = rewritten[j];
        if (t === '\\') {
          text += '__';
          j += 2;
          continue;
        }
        if (t === '{') {
          const close = rewritten.indexOf('}', j + 1);
          if (close < 0) break;
          // formatting options (WIDTH = 10, ALPHA = OUT...) aren't values
          const expr = rewritten.slice(j + 1, close).replace(/\s+(?:WIDTH|ALIGN|PAD|CASE|SIGN|EXPONENT|DECIMALS|ZERO|XSD|STYLE|CURRENCY|NUMBER|ALPHA|DATE|TIME|TIMESTAMP|TIMEZONE|COUNTRY)\s*=[\s\S]*$/i, '').trim();
          out += `${text.replace(/`/g, "'")}\` && ${expr} && \``;
          text = '';
          j = close + 1;
          continue;
        }
        text += t;
        j += 1;
      }
      out += `${text.replace(/`/g, "'")}\``;
      i = j;
      continue;
    }
    if (ch === '.') out += ';';
    else if (ch === '\\') out += '/';
    else if (ch === '&' && rewritten.startsWith('&&=', i)) {
      out += '+=';
      i += 2;
    } else out += ch;
  }
  return out;
}

// the line with ABAP literal and template contents replaced by _ (same length)
function abapMaskLiterals(line) {
  let out = '';
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch !== "'" && ch !== '`' && ch !== '|') {
      out += ch;
      continue;
    }
    let j = i + 1;
    while (j < line.length && line[j] !== ch) j += ch === '|' && line[j] === '\\' ? 2 : 1;
    out += ch + '_'.repeat(Math.max(0, Math.min(j, line.length) - i - 1)) + (j < line.length ? ch : '');
    i = j;
  }
  return out;
}

/**
 * ABAP statements that assign without "=": CONCATENATE a b INTO x,
 * MOVE a TO x, APPEND a TO itab, INSERT a INTO TABLE itab.
 */
function abapStatement(line) {
  const masked = abapMaskLiterals(line);
  // matched on the masked line, values taken from the real one
  const group = (m, g) => line.slice(m.indices[g][0], m.indices[g][1]);
  let m;
  if ((m = /^(\s*)CONCATENATE\s+(.+?)\s+INTO\s+(?:DATA\s*\(\s*(\w+)\s*\)|(\w+)\b)(?:\s+SEPARATED\s+BY\s+\S+)?(?:\s+RESPECTING\s+BLANKS)?\s*\.\s*$/id.exec(masked))) {
    const operands = group(m, 2);
    const parts = splitAbapOperands(operands, abapMaskLiterals(operands));
    if (parts.length) return `${m[1]}${m[3] || m[4]} = ${parts.join(' && ')}.`;
  }
  if ((m = /^(\s*)MOVE\s+(.+?)\s+TO\s+(\w+)\s*\.\s*$/id.exec(masked))) return `${m[1]}${m[3]} = ${group(m, 2)}.`;
  if ((m = /^(\s*)(?:APPEND\s+(?:LINES\s+OF\s+)?(?!INITIAL\s+LINE\b)(.+?)\s+TO|INSERT\s+(?!INITIAL\s+LINE\b)(.+?)\s+INTO\s+TABLE)\s+(\w+)\s*\.\s*$/id.exec(masked))) {
    return `${m[1]}${m[4]}->add( ${group(m, m[2] !== undefined ? 2 : 3)} ).`;
  }
  return line;
}

// CONCATENATE operands, split on blanks outside literals and parens
function splitAbapOperands(text, masked) {
  const parts = [];
  let depth = 0;
  let start = -1;
  for (let i = 0; i <= masked.length; i++) {
    const ch = i < masked.length ? masked[i] : ' ';
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    if (/\s/.test(ch) && depth <= 0) {
      if (start >= 0) parts.push(text.slice(start, i));
      start = -1;
    } else if (start < 0) start = i;
  }
  return parts;
}

/** Erlang: one line of the view (see LANGUAGE VIEWS). */
function erlangLine(line) {
  let out = '';
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (ch === '\\') {
        out += line.slice(i, i + 2);
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      out += ch;
      continue;
    }
    if (ch === '$' && i + 1 < line.length) {
      // $c, $\n: a character literal ($" would open a string otherwise).
      const len = line[i + 1] === '\\' ? 3 : 2;
      out += '$' + '_'.repeat(Math.min(len, line.length - i) - 1);
      i += len - 1;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    if (ch === '-' && line[i + 1] === '>') {
      out += '; ';
      i += 1;
      continue;
    }
    // A binary <<...>> is written <{...}> so its commas stay inside brackets.
    if ((ch === '<' && line[i + 1] === '<') || (ch === '>' && line[i + 1] === '>')) {
      out += ch === '<' ? '<{' : '}>';
      i += 1;
      continue;
    }
    if (ch === '.' && /^\s*$/.test(line.slice(i + 1)) && !/\d/.test(line[i - 1] || '')) {
      out += ';';
      continue;
    }
    out += ch;
  }
  return out;
}

// F# and OCaml: ' and ` aren't string quotes, plus OCaml "let ... in" and {|...|}
function mlView(lines, language) {
  const ocaml = language === 'ocaml';
  const out = [];
  let quoted = null; // OCaml {id| ... |id} spanning lines: its closing delimiter
  for (const line of lines) {
    let o = '';
    let quote = null;
    for (let i = 0; i < line.length; i++) {
      const ch = line[i];
      if (quoted) {
        if (line.startsWith(quoted, i)) {
          o += '"' + ' '.repeat(quoted.length - 1);
          i += quoted.length - 1;
          quoted = null;
          continue;
        }
        o += ch === '"' || ch === '\\' ? ' ' : ch;
        continue;
      }
      if (quote) {
        if (quote === '@"') {
          // Verbatim string: "" is a quote, a backslash is a character.
          if (ch === '"') {
            if (line[i + 1] === '"') {
              o += '""';
              i += 1;
              continue;
            }
            quote = null;
          }
          o += ch === '\\' ? '/' : ch;
          continue;
        }
        if (ch === '\\') {
          o += line.slice(i, i + 2);
          i += 1;
          continue;
        }
        if (ch === '"') quote = null;
        o += ch;
        continue;
      }
      if (ch === '"') {
        if (!ocaml && line.startsWith('"""', i)) {
          // Triple-quoted: the engine reads those itself.
          const end = line.indexOf('"""', i + 3);
          const stop = end < 0 ? line.length : end + 3;
          o += line.slice(i, stop);
          i = stop - 1;
          continue;
        }
        quote = !ocaml && line[i - 1] === '@' ? '@"' : '"';
        o += ch;
        continue;
      }
      if (ocaml && ch === '{') {
        const m = /^\{([a-z_]*)\|/.exec(line.slice(i, i + 20));
        if (m) {
          quoted = `|${m[1]}}`;
          o += '"' + ' '.repeat(m[0].length - 1);
          i += m[0].length - 1;
          continue;
        }
      }
      if (ch === "'") {
        // 'x', '\n', '\123', '"' are char literals, otherwise it's a type
        // variable ('a) or a prime (x')
        const lit = /^'(?:\\(?:\d{3}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'/.exec(line.slice(i, i + 8));
        if (lit) {
          o += ' '.repeat(lit[0].length);
          i += lit[0].length - 1;
          continue;
        }
        o += ' ';
        continue;
      }
      if (ch === '`') {
        o += ' ';
        continue;
      }
      if (ocaml && ch === 'i' && line[i + 1] === 'n' && !/[\w']/.test(line[i - 1] || '') && !/[\w']/.test(line[i + 2] || '')) {
        // let x = e in ...: the statement ends here.
        o += '; ';
        i += 1;
        continue;
      }
      o += ch;
    }
    out.push(o);
  }
  return { lines: out, views: null };
}

// Everything that doesn't depend on the sources, computed once per text since
// the model pass in analyzer.js reads the same text as the request pass. Read
// only. keep is false for single-function probes, they'd push the whole file
// out of the cache.
let PREPARED = null;
function prepared(code, language, keep) {
  if (PREPARED && PREPARED.code === code && PREPARED.language === language) return PREPARED;
  const lines = code.split(/\r?\n/);
  const indents = lines.map(indentOf);
  const rmq = buildRangeMin(lines.map((l, i) => (/^\s*\{\s*$/.test(l) ? -1 : indents[i])));
  const statements = buildStatements(lines, language);
  const out = { code, language, lines, indents, rmq, statements, declTypes: collectDeclTypes(statements, language) };
  if (keep) PREPARED = out;
  return out;
}

const EMPTY_RESULT = Object.freeze({ names: new Set(), sourceMethods: [], stateAt: () => null, isConstantAt: () => false, isLocallyComputed: () => false, localFunctions: () => new Map() });

/**
 * @param {string} code  the masked source (comments blanked)
 * @param {string} language
 * @returns {{names: Set<string>, stateAt: (name: string, lineIdx: number) => ({kind: 'raw'|'hot', def?: string, defLine?: number}|null)}}
 *
 * - "raw": the variable holds the untrusted value itself (or an element of
 *   it). Whether that's dangerous depends on the sink: a bound query param is
 *   fine, the same value concatenated into the query isn't, and some sinks
 *   (URL fetch, redirect, file path) are dangerous with the raw value
 *   (directSinks in taint-sinks.js).
 * - "hot": text was already built from an untrusted value (sql = "SELECT ... "
 *   + id), so any sink use gets reported. def is the text it was built from,
 *   defLine its line.
 */
function findTaintedVariables(code, language, options = {}) {
  // a probe (analyzer.js, sinks inside local functions): the given variables
  // are the only untrusted values
  const probe = options.probe;
  // Sources other than the request (the model pass in analyzer.js: what a
  // language model answers, the args it picks for a tool). sources replaces the
  // request sources and paramSources the request-bound params. Such a param is
  // only untrusted inside the function declaring it (a seed with an end line).
  const custom = !probe && options.sources !== undefined;
  const sourcePattern = probe ? null : custom ? options.sources : withSourceMethods(TAINT_SOURCES[language] || null, options.extraSourceMethods);
  const declPattern = ASSIGNMENT_PATTERNS[language];
  if (!code || !declPattern) return EMPTY_RESULT;
  const seeds = probe ? probe.seeds : collectSeeds(code, language, custom ? options.paramSources || [] : undefined);
  if (!options.alwaysRun && !seeds.length && !(sourcePattern && sourcePattern.test(code))) return EMPTY_RESULT;

  const { lines, indents, rmq, statements, declTypes } = prepared(code, language, !probe);
  const base = {
    language,
    lines,
    indents,
    rmq,
    sourcePattern,
    declPattern,
    declTypes,
    seeds,
    // custom sources: a param is only tainted by its own seed, not by a
    // same-named variable elsewhere in the file (see paramState)
    strictParams: custom,
    prev: null,
    // what the file's functions return from their params (see localCallFlow)
    localFlow: { statements, fns: null, cache: new Map(), active: new Set(), depth: options.depth || 0 }
  };
  let result = null;
  for (let pass = 0; pass < MAX_PASSES; pass++) {
    const ctx = runPass(statements, base);
    const converged = result && result.sig === ctx.sig;
    result = ctx;
    if (converged) break;
    base.prev = ctx;
  }

  // For a sink on line L: every statement starting on a line <= L counts.
  const seqLimit = new Int32Array(lines.length);
  let s = 0;
  for (let l = 0; l < lines.length; l++) {
    while (s < statements.length && statements[s].line <= l) s += 1;
    seqLimit[l] = s + 1;
  }
  const finalCtx = { ...result, prevEvents: result.events };
  let localEnv = null;
  const names = new Set();
  for (const [name, list] of result.events) if (list.some((e) => e.state)) names.add(name);
  return {
    names,
    // this file's request sources (plus helper methods returning one), for
    // values read right inside a sink, see inlineSourceUse()
    sourcePattern: sourcePattern && sourcePattern.test(code) ? sourcePattern : null,
    sourceMethods: sourceMethodNames(result.summaries),
    // seeds scoped to their function: the analyzer then reads a variable's
    // state on the sink's own line, not at the statement start
    scopedSeeds: custom && seeds.some((sd) => sd.end !== undefined),
    stateAt(name, lineIdx) {
      const idx = Math.max(0, Math.min(lineIdx, lines.length - 1));
      return lookup(finalCtx, name, seqLimit[idx], idx).state || null;
    },
    /** text last assigned to name before this line (the right side), or undefined */
    definitionAt(name, lineIdx) {
      const idx = Math.max(0, Math.min(lineIdx, lines.length - 1));
      return lookup(finalCtx, name, seqLimit[idx], idx).text;
    },
    /**
     * What the file's own functions wrapped around each mention of name in
     * code return from it: 'clean' (nothing returned carries it), the sink
     * keys it was made safe for, or null (undecided: a mention outside any
     * such call, or a function that passes it on).
     */
    localWrap(code, name, lineIdx) {
      const mention = new RegExp(mentionSource(name, language), 'g');
      const mask = quoteMask(code);
      let result;
      for (const m of code.matchAll(mention)) {
        let decided = null;
        for (const lv of enclosingLevels(code, m.index, mask, language)) {
          if (lv.kind !== 'call') continue;
          const local = localCallFlow(finalCtx, code, lv, m.index);
          if (local === undefined) continue;
          decided = local === null ? 'clean' : local.safe ? local.safe : null;
          break;
        }
        if (decided === null) return null;
        if (result === undefined || result === 'clean') result = decided;
        else if (decided !== 'clean') result = result.filter((key) => decided.includes(key));
      }
      return result === undefined ? null : result;
    },
    /** true when name is an untrusted param (a seed) on this line */
    seededAt(name, lineIdx) {
      return seeds.some((sd) => sd.name === name && (sd.end === undefined || (lineIdx >= sd.line && lineIdx <= sd.end)));
    },
    /** for debugging: the events recorded for a variable */
    eventsOf(name) {
      return (result.events.get(name) || []).map((e) => ({ line: e.line + 1, depth: e.depth, kind: e.state ? e.state.kind : null, constValue: e.constValue, conditional: e.conditional || undefined, param: e.param || undefined, bare: e.bare || undefined }));
    },
    summaries: result.summaries,
    /** taint of each value a return statement gives (null = clean) */
    returns: result.returns.map((r) => r.state),
    /** true when name surely holds a literal at this line */
    isConstantAt(name, lineIdx) {
      const idx = Math.max(0, Math.min(lineIdx, lines.length - 1));
      return holdsConstant(finalCtx, name, seqLimit[idx], idx);
    },
    /**
     * true when every value name may hold here is computed in this file from
     * literals and local objects: no request value, param, field or outside
     * input on the way
     */
    isLocallyComputed(name, lineIdx) {
      const idx = Math.max(0, Math.min(lineIdx, lines.length - 1));
      return computedLocally(finalCtx, name.replace(/^\$/, ''), seqLimit[idx], idx, 0, env());
    },
    /**
     * functions defined in the file: name -> [{ line, end, params }] (end
     * -1 if unknown)
     */
    localFunctions() {
      return env().functions;
    }
  };
  function env() {
    if (!localEnv) localEnv = { functions: localFunctions(statements, lines, indents, language), closed: new Map(), budget: { steps: 0 } };
    return localEnv;
  }
}

// ---------------------------------------------------------------------------
// Values computed locally (see isLocallyComputed)
// ---------------------------------------------------------------------------

// calls and names that read outside input even with literal args: request,
// session, env, files, sockets, databases, console
const OUTSIDE_INPUT = /^\$?(?:get(?:Parameter\w*|Header\w*|Cookies?|QueryString|InputStream|Reader|Attribute\w*|Session|RemoteUser|UserPrincipal|PathInfo|Request\w*|Parts?|String|Object|Int|Long|Bytes|Text|Value|Content\w*|Body|Env\w*|Property|Properties|Resource\w*)|getenv|environ|readLine|readline|read\w*|next\w*|input|raw_input|gets|recv\w*|receive\w*|fetch\w*|query\w*|execute\w*|load\w*|stdin|argv|args|params|request|req|session|cookies|headers|form|files|socket|ENV|STDIN|_[A-Z]+|_)$/;
const CLOSED_KEYWORDS = new Set(['new', 'true', 'false', 'null', 'nil', 'None', 'True', 'False', 'undefined', 'NaN', 'Infinity', 'typeof', 'instanceof', 'in', 'of', 'and', 'or', 'not', 'is', 'as', 'await', 'yield', 'if', 'else', 'then', 'function', 'lambda', 'var', 'let', 'const', 'final', 'val', 'int', 'long', 'double', 'float', 'boolean', 'bool', 'char', 'byte', 'short', 'string', 'void', 'def', 'do', 'end', 'case', 'when', 'unless', 'nullptr', 'it']);
// receiver-less calls that only convert or format their args
const PURE_FUNCTIONS = /^(?:String|Number|Boolean|BigInt|parseInt|parseFloat|str|int|float|bool|len|format|sprintf|Sprintf|repr|abs|min|max|round|hash|join|encodeURIComponent|encodeURI|escape|quote|strval|intval|trim|strtolower|strtoupper|ucfirst|implode|sprintf|number_format|htmlspecialchars|to_string|toString|valueOf)$/;
const MAX_CLOSED_STEPS = 400;

// the file's local functions: name -> [{ line, end, params }]
function localFunctions(statements, lines, indents, language) {
  const out = new Map();
  const header = headerRegexFor(language);
  if (!header) return out;
  for (const st of statements) {
    const params = functionHeaderParams(st.text, language);
    if (!params) continue;
    const m = header.exec(st.text);
    const name = m && (m[1] || m[3] || m[5]);
    if (!name) continue;
    if (!out.has(name)) out.set(name, []);
    // end -1 means we don't know where the body ends, then the function isn't used
    out.get(name).push({ line: st.line, end: functionBodyEnd(st, lines, indents, language), params });
  }
  return out;
}

// languages with { } function bodies
const BRACE_BODY_LANGS = new Set(['javascript', 'typescript', 'java', 'csharp', 'c_cpp', 'go', 'rust', 'swift', 'kotlin', 'scala', 'dart', 'groovy', 'apex', 'php', 'coldfusion', 'objc']);

// last line of the body of the function whose header is st, or -1
function functionBodyEnd(st, lines, indents, language) {
  if (BRACE_BODY_LANGS.has(language)) {
    // the { opening the body, on the header statement after its params
    let parens = 0;
    let depth = 0;
    let opened = false;
    for (let l = st.line; l < lines.length && l <= st.line + 3000; l++) {
      const code = codeOnly(lines[l], language);
      for (let i = 0; i < code.length; i++) {
        const ch = code[i];
        if (!opened) {
          if (ch === '(') parens++;
          else if (ch === ')') parens--;
          else if (ch === '{' && parens <= 0) {
            opened = true;
            depth = 1;
          } else if ((ch === ';' || ch === '=') && parens <= 0 && code[i + 1] !== '>') {
            // def f(x): Unit = { ... } (Scala): a block after "=" is the body
            if (ch === '=' && /^\s*(?:\{|$)/.test(code.slice(i + 1))) continue;
            return -1; // no body, or an expression body
          }
          continue;
        }
        if (ch === '{') depth++;
        else if (ch === '}' && --depth === 0) return l;
      }
      if (!opened && l > st.line + 12) return -1;
    }
    return -1;
  }
  // Indented bodies (Python, Ruby...): the lines indented deeper than the header.
  const indent = indents[st.line];
  let end = st.line;
  let body = false;
  for (let l = st.line + 1; l < lines.length && l <= st.line + 3000; l++) {
    const ind = indents[l];
    if (ind < 0) continue;
    if (ind <= indent) {
      if (/^\s*(?:end\b|[})\]])/.test(lines[l])) end = l;
      break;
    }
    body = true;
    end = l;
  }
  // body on the header line itself: def f(x): return x
  return body || /:\s*\S/.test(lines[st.line].replace(/^[^)]*\)/, '')) ? end : -1;
}

/** computedLocally() for every value `name` may hold right before statement `seq` (line `line`). */
function computedLocally(ctx, name, seq, line, depth, env) {
  if (depth > 6 || ++env.budget.steps > MAX_CLOSED_STEPS) return false;
  const list = ctx.events.get(name);
  if (!list) return false;
  let hi = list.length - 1;
  while (hi >= 0 && list[hi].seq >= seq) hi -= 1;
  const depthL = ctx.indents[line] < 0 ? 0 : ctx.indents[line];
  for (let k = hi; k >= 0; k--) {
    const e = list[k];
    if (e.conditional || e.depth > depthL) continue;
    if (e.line < line && ctx.rmq(e.line + 1, line) < e.depth) continue;
    // The dominating definition, and every later one that may have run.
    for (let j = k; j <= hi; j++) {
      const ev = list[j];
      if (ev.param || ev.state) return false;
      if (ev.constValue !== undefined || ev.bare) continue;
      if (ev.uses !== undefined) {
        // An update (x += y, list.add(y), map[k] = y): y, and the value before it.
        if (!closedExpression(ctx, ev.uses, ev.seq, ev.line, depth + 1, env)) return false;
        if (j === k && !computedLocally(ctx, name, ev.seq, ev.line, depth + 1, env)) return false;
        continue;
      }
      if (ev.text === undefined || !closedExpression(ctx, ev.text, ev.seq, ev.line, depth + 1, env)) return false;
    }
    return true;
  }
  return false;
}

// is text (from statement seq) computed from literals and local values only?
function closedExpression(ctx, text, seq, line, depth, env) {
  const lang = ctx.language;
  let code = codeOnly(String(text), lang);
  if (ctx.sourcePattern && ctx.sourcePattern.test(code)) return false;
  const blank = (m) => ' '.repeat(m.length);
  code = code
    // types: new java.util.HashMap<String, Object>(...), (String) x, java.net.URLDecoder
    .replace(/\bnew\s+[A-Za-z_][\w.]*(?:\s*<[^()]*?>)?/g, (m) => 'new' + ' '.repeat(m.length - 3))
    .replace(/\(\s*[A-Za-z_][\w.]*(?:\s*<[^()]*?>)?(?:\s*\[\s*\])*\s*\)(?=\s*[\w$("'])/g, blank)
    .replace(/\b[a-z_]\w*(?:\.[a-z_]\w*)*\.(?=[A-Z])/g, blank);
  const ident = /\$?[A-Za-z_][\w$]*/g;
  let m;
  while ((m = ident.exec(code)) !== null) {
    const id = m[0];
    const head = code.slice(Math.max(0, m.index - 200), m.index);
    const after = code.slice(m.index + id.length, m.index + id.length + 40);
    const call = /^\s*\(/.test(after);
    const member = /(?:\.|->|::)\s*$/.test(head);
    // method of this object or a new one, defined in this file: same as a
    // local function
    const ownMethod = member && call && env.functions.has(id) && /(?:\bnew\s*\(\s*[^()]*\)|\$?\b(?:this|self))\s*(?:\.|->|::)\s*$/.test(head);
    if (OUTSIDE_INPUT.test(id)) return false; // getParameter(...), readLine(), $_GET...
    if (member && !ownMethod) continue; // a member of something read before it
    if (CLOSED_KEYWORDS.has(id)) continue;
    if (/^\$?(?:this|self|super)$/.test(id)) {
      const next = /^\s*(?:\.|->|::)\s*(\w+)\s*\(/.exec(after);
      if (next && env.functions.has(next[1])) continue; // this.helper(...): read as a local function
      return false; // a field: object state
    }
    if (/@\s*$/.test(head)) return false; // @field (Ruby)
    if (call) {
      const fns = env.functions.get(id);
      if (fns) {
        if (!localFunctionClosed(ctx, id, fns, depth + 1, env)) return false;
        // what it returns doesn't come from its params, skip its args
        const open = m.index + id.length + after.indexOf('(');
        const close = matchBracket(code, open);
        if (close > open) ident.lastIndex = close + 1;
        continue;
      }
      // String(x), new Foo(x), a conversion: the arguments are read as usual.
      if (PURE_FUNCTIONS.test(id) || /^[A-Z]/.test(id)) continue;
      return false; // an unknown function, or a method of this object
    }
    if (/^[A-Z]/.test(id) && /^\s*(?:\.|::)/.test(after)) continue; // Class.member
    if (/^[A-Z][A-Z0-9_]+$/.test(id)) continue; // CONSTANT
    const name = id.replace(/^\$/, '');
    if (holdsConstant(ctx, name, seq, line)) continue;
    if (!computedLocally(ctx, name, seq, line, depth, env)) return false;
  }
  return true;
}

// are the values every definition of local function name returns computed
// locally (params excluded)?
function localFunctionClosed(ctx, name, defs, depth, env) {
  if (env.closed.has(name)) return env.closed.get(name);
  env.closed.set(name, false); // (recursion)
  let ok = true;
  for (const def of defs) {
    if (def.end < 0) {
      ok = false;
      break;
    }
    for (const ret of ctx.returns) {
      if (ret.line < def.line || ret.line > def.end) continue;
      if (ret.state) ok = false;
      else if (ret.constValue === undefined && !closedExpression(ctx, ret.text, ret.seq, ret.line, depth, env)) ok = false;
      if (!ok) break;
    }
    if (!ok) break;
  }
  env.closed.set(name, ok);
  return ok;
}

// Request value read right inside a sink's args, no variable in between:
// res.send(req.query.q), exec("ping " + request.args["h"]).
//   argsCode  the args with string contents blanked (codeOnly)
//   argsText  the same args as written
// Returns { kind: 'hot', text } when the value gets joined into a string there
// (concat, interpolation, format call), { kind: 'raw', text } when it's passed
// as is, { kind: 'html' } when it's only HTML-escaped, or null when every
// occurrence is converted, escaped or used as a lookup key.
function inlineSourceUse(argsCode, argsText, language, sourcePattern, head = '') {
  if (!sourcePattern) return null;
  const re = new RegExp(sourcePattern.source, sourcePattern.flags.replace(/[gy]/g, '') + 'g');
  let result = null;
  let html = false;
  let m;
  // look for the source in the text as written since a source can contain a
  // string (getenv("QUERY_STRING")), but only where the code view kept the text
  // (code or an interpolation hole), not inside a string literal
  while ((m = re.exec(argsText)) !== null) {
    let idx = m.index;
    re.lastIndex = idx + 1;
    if (argsCode[idx] !== argsText[idx]) continue;
    const end = expressionEnd(argsCode, idx + m[0].length, m[0]);
    re.lastIndex = Math.max(end, idx + 1);
    // params[:id].to_i is a number
    if (SUFFIX_TERMINATOR.test(outsideBrackets(argsCode.slice(idx + m[0].length, end)))) continue;
    // source written as a member of something (.getParameter( in
    // request.getParameter(...), Request.Query in ctx.Request.Query): the
    // expression starts at its receiver
    if (MEMBER_START.test(m[0]) || MEMBER_END.test(argsCode.slice(Math.max(0, idx - 4), idx))) idx = receiverStart(argsCode, idx);
    const before = argsCode.slice(0, idx);
    const wrap = wrappingBefore(before, language, false);
    if (wrap === 'clean') continue;
    if (wrap === 'html') {
      html = true;
      continue;
    }
    const text = argsText.slice(idx, end).trim();
    if (joinedIntoString(argsCode, idx, end, language, head)) return { kind: 'hot', text };
    if (!result) result = { kind: 'raw', text };
  }
  if (result) return result;
  return html ? { kind: 'html' } : null;
}

// is a request value read in text joined into a string right there?
function sourceJoined(text, code, sourcePattern, language) {
  const use = inlineSourceUse(code, text, language, sourcePattern);
  return !!use && use.kind === 'hot';
}

const BRACE_HOLE_LANGS = new Set(['python', 'csharp', 'vbnet', 'fsharp']);
// The opening of an interpolated string whose holes are plain { }: f"..." (Python), $"..." (C#, VB, F#).
const BRACE_HOLE_STRING = /(?:^|[^\w])(?:[fF][rRbB]?|[rRbB][fF]|\$@?|@\$)["'][^"']*$/;
// does before end inside an unclosed interpolation hole?
function insideHole(before, language) {
  let depth = 0;
  for (let k = before.length - 1; k >= 0; k--) {
    const ch = before[k];
    if (ch === ')' || ch === ']' || ch === '}') depth++;
    else if (ch === '(' || ch === '[' || ch === '{') {
      if (depth > 0) {
        depth--;
        continue;
      }
      if (ch === '{' && (before[k - 1] === '#' || before[k - 1] === '$')) return true;
      if (ch === '(' && before[k - 1] === '\\') return true;
      if (ch === '{' && before[k - 1] === '<' && language === 'erlang' && /"/.test(before.slice(k))) return true;
      if (ch === '{' && BRACE_HOLE_LANGS.has(language) && BRACE_HOLE_STRING.test(before.slice(0, k))) return true;
    }
  }
  return false;
}

const MEMBER_START = /^\s*(?:\??\.|->|::)/;
const MEMBER_END = /(?:\??\.|->|::)\s*$/;
// start of the receiver chain ending at idx (ctx.Request before .Query,
// getRequest() before .getParameter)
function receiverStart(code, idx) {
  let k = idx;
  for (let guard = 0; guard < 20; guard++) {
    // the member access operator before k, if any
    const op = MEMBER_END.exec(code.slice(Math.max(0, k - 6), k));
    let j = op ? k - op[0].length : k;
    if (!op && k !== idx) return k;
    while (j > 0 && (code[j - 1] === ' ' || code[j - 1] === '\t')) j--;
    const ch = code[j - 1];
    if (ch === ')' || ch === ']') {
      // a call or an index: back to its opening bracket, then the name before it
      let depth = 0;
      let p = j - 1;
      for (; p >= 0; p--) {
        const c = code[p];
        if (c === ')' || c === ']') depth++;
        else if ((c === '(' || c === '[') && --depth === 0) break;
      }
      if (p < 0) return k;
      const name = /[A-Za-z_$][\w$]*\s*$/.exec(code.slice(Math.max(0, p - 100), p));
      k = name ? p - name[0].length : p;
      continue;
    }
    const name = /[A-Za-z_$][\w$]*$/.exec(code.slice(Math.max(0, j - 100), j));
    if (!name) return k;
    k = j - name[0].length;
  }
  return k;
}

// end of the expression a source match starts, after closing open brackets and
// following the member/call chain
function expressionEnd(code, pos, matchText) {
  let depth = 0;
  for (const ch of matchText) {
    if (ch === '(' || ch === '[') depth++;
    else if ((ch === ')' || ch === ']') && depth > 0) depth--;
  }
  let i = pos;
  for (;;) {
    while (i < code.length && depth > 0) {
      const ch = code[i];
      if (ch === '(' || ch === '[') depth++;
      else if (ch === ')' || ch === ']') depth--;
      i++;
    }
    // member access, index or call: .name  ->name  ?.name  [..]  .[..] (F#)  (..)  $name (R) :name (Erlang)
    const rest = /^(?:\??\.|->|\$|::?)?\s*[A-Za-z_]\w*|^\s*\.?[[(]/.exec(code.slice(i, i + 200));
    if (!rest || (rest[0].trim() === '' && !/[[(]/.test(rest[0]))) break;
    if (/^\s*\.?[[(]$/.test(rest[0])) {
      depth = 1;
      i += rest[0].length;
      continue;
    }
    if (!/^(?:\??\.|->|\$|::?)/.test(rest[0])) break;
    i += rest[0].length;
  }
  return i;
}

// Is code[idx, end) joined into a string (concatenated, interpolated or
// formatted)? head is the code before it, like the sink call itself when it
// formats: printf("%s", x).
function joinedIntoString(code, idx, end, language, head = '') {
  const { concat } = syntaxFor(language);
  let before = code.slice(0, idx).replace(/\s+$/, '');
  let after = code.slice(end).replace(/^\s+/, '');
  // grouping parens around the value: "ping " + (request.x), not a call's
  // parens like f(request.x)
  while (before.endsWith('(') && after.startsWith(')') && !/[\w$)\]]\s*\($/.test(before)) {
    before = before.slice(0, -1).replace(/\s+$/, '');
    after = after.slice(1).replace(/^\s+/, '');
  }
  if (concat.length) {
    const ops = concat.join('|');
    if (new RegExp(`(?:${ops})$`).test(before) && !/(?:\+\+|--)$/.test(before)) return true;
    if (new RegExp(`^(?:${ops})(?![=+])`).test(after)) return true;
  }
  // Python / Ruby: "..." % value
  if ((language === 'python' || language === 'ruby') && /%\s*\(?$/.test(before)) return true;
  // Inside an interpolation hole: `${...}`, "#{...}", f"{...}", $"{...}",
  // Swift "\(...)", an Erlang binary <<"...", X/binary>> (<{ in the view).
  if (insideHole(before, language)) return true;
  // Inside a string: an interpolation hole (`${...}`, `#{...}`, f"{...}", "$x").
  for (const q of ['"', "'", '`']) {
    let count = 0;
    for (let k = 0; k < idx; k++) if (code[k] === q) count++;
    if (count % 2 === 1) return true;
  }
  // An argument of a formatting call.
  if (/\b(?:String\.format|[Ff]ormat|s?n?printf|v?f?printf|Sprintf|sprintf|syslog|formatted|format!|Printf\.sprintf|io_lib:format|paste0?|glue|str_c)\s*!?\s*\([^()]*$/.test(head + before)) return true;
  // OCaml / F#: Printf.sprintf "..%s.." value (arguments by juxtaposition).
  return ML_FORMAT_LANGS.has(language) && ML_FORMAT_CALL.test(head + code.slice(0, idx));
}
const ML_FORMAT_LANGS = new Set(['ocaml', 'fsharp']);
const ML_FORMAT_CALL = /\b(?:(?:Printf|Format)\.)?(?:sprintf|asprintf|ksprintf|printf|eprintf|failwithf|kprintf)\s+"[^"]*"(?:\s+(?:[\w.]+|"[^"]*"|\((?:[^()]|\([^()]*\))*\)))*\s*\(?\s*$/;

// at a sink, for LANG_CALLS languages: does the value go through a conversion
// or escaping call? 'clean', 'html' (HTML escaping only) or null
function sinkWrapping(regionCode, name, language) {
  if (!LANG_CALLS[language]) return null;
  // CFML request values are strings, so user.getEmail() reads an object (an
  // entity a controller put in rc), not request text
  if (language === 'coldfusion') {
    const mention = mentionSource(name, language);
    const all = new RegExp(mention, 'gi');
    const getter = new RegExp(`${mention}\\s*\\.\\s*(?:get|is|has)\\w+\\s*\\(`, 'iy');
    let m;
    let any = false;
    let objects = true;
    while ((m = all.exec(regionCode)) !== null) {
      any = true;
      getter.lastIndex = m.index;
      if (!getter.test(regionCode)) objects = false;
    }
    if (any && objects) return 'clean';
    // #url.frequency * 1000#: arithmetic (CFML has & for text) gives a number.
    if (new RegExp(`${mention}\\s*[*/%^+-]\\s*[\\w(]|[\\w)]\\s*[*/%^+-]\\s*${mention}`, 'i').test(regionCode)) return 'clean';
  }
  return wrappingKind(regionCode, variableMentionPattern(name, language), language, true);
}

// drops every compiled pattern built from scanned code (see remember())
function clearCaches() {
  for (const cache of [MENTION_CACHE, MERGE_CACHE, GLOBAL_SOURCE_CACHE, CONCAT_CACHE, DEFAULT_IDIOM_CACHE]) cache.clear();
  PREPARED = null;
}

module.exports = {
  clearCaches,
  findTaintedVariables,
  inlineSourceUse,
  taintView,
  sinkWrapping,
  TAINT_SOURCES,
  PARAM_SOURCES,
  ASSIGNMENT_PATTERNS,
  hasMergeEvidence,
  isMergedIntoString,
  variableMentionPattern,
  codeOnly,
  // exposed for tests
  _internals: { buildStatements, parseControl, splitTernary, evalConstExpr, parseAccessor, matchMutation, matchForeach }
};
