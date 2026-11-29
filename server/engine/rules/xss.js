'use strict';

module.exports = [
  {
    id: 'xss-js-innerhtml',
    title: 'Dynamic HTML assigned to innerHTML or outerHTML',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    confidence: 'medium',
    languages: ['javascript', 'typescript'],
    // Assignment or append (+=) of anything but a static literal or sanitizer output.
    pattern: /\.(?:inner|outer)HTML\s*\+?=(?!=)(?!\s*(?:(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*(?:[;,)]|$)|(?:[\w$.]{0,60}\.)?(?:sanitize|sanitizeHtml|escapeHtml|escapeHTML|htmlEscape)\s*\())/,
    description: 'Assigning a dynamic value to `innerHTML` or `outerHTML` (or appending to it with `+=`) makes the browser parse it as HTML: if any part of it comes from the user, the URL or an API, injected markup and event handlers run as a DOM-based XSS. Static strings and sanitizer output are not reported; check where the assigned value comes from.',
    remediation: 'Use `textContent` (or `createElement` plus `append`) for text, or sanitize the HTML with DOMPurify (`DOMPurify.sanitize(html)`) before assigning it.'
  },
  {
    id: 'xss-express-response-concat',
    title: 'HTTP response body built via string concatenation',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    // literals joined with + count as one literal, at least one operand has to
    // be a value
    pattern: /\bres(?:ponse)?(?:\.status\s*\(\s*\d{3}\s*\))?\.(?:send|write|end)\s*\(\s*(?!['"]data:\s)(?:(?:(?:"(?:[^"\\\n]|\\.){0,300}"|'(?:[^'\\\n]|\\.){0,300}'|`[^`$\n]*`)\s*\+\s*){1,10}(?!["'`]|(?:escape|encode|sanitize)\w*\s*\()[\w$(]|`[^`\n]*\$\{(?!\s*(?:escape|encode|sanitize)\w*\s*\()|[\w$.]+\s*\+\s*["'`])/,
    description: 'Building the response body via concatenation or a template literal (instead of returning JSON or rendering an auto-escaped template) sends any embedded request data straight to the browser unescaped: Express serves a string body as `text/html`. This is the server-side equivalent of an innerHTML XSS, since no framework escapes anything here.',
    remediation: 'Escape every user-supplied value before inserting it into HTML (e.g. a small escaping helper, or a templating engine with auto-escaping such as `res.render`), or return structured JSON with `res.json` instead of hand-built HTML.'
  },
  {
    id: 'xss-js-document-write',
    title: 'document.write with dynamic content',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'medium',
    languages: ['javascript', 'typescript'],
    pattern: /\bdocument\.write(?:ln)?\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\))/,
    description: '`document.write` inserts raw markup into the page. Called with anything but a static string (URL fragments, query parameters, API data), it executes injected script as a DOM-based XSS.',
    remediation: 'Build the DOM through safe APIs (`createElement`, `textContent`, `append`) instead of `document.write`, or sanitize the markup with DOMPurify first.'
  },
  {
    id: 'xss-react-dangerously-set',
    title: 'dangerouslySetInnerHTML without visible sanitization',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    spansLines: true,
    windowSize: 4,
    // Anchored on the window's first line so the sanitizer check always sees the next lines.
    pattern: /dangerouslySetInnerHTML\s*=\s*\{(?!\s*\{\s*__html\s*:\s*(?:'[^'\n]*'|"[^"\n]*")\s*\}\s*\})(?![^}]{0,300}?\b(?:DOMPurify|purify|sanitize\w*|xss|filterXSS)\s*[.(])/,
    description: 'React deliberately disables its automatic escaping for `dangerouslySetInnerHTML`. When the injected HTML is not a static string and no sanitizer (DOMPurify, sanitize-html) is applied in the prop, user-controlled HTML is rendered as-is: a direct XSS.',
    remediation: 'Sanitize the HTML with DOMPurify in the prop itself (`{{ __html: DOMPurify.sanitize(html) }}`), or render the content as text (`{text}`) instead.'
  },
  {
    id: 'xss-js-eval',
    title: 'eval() called with a dynamic string',
    category: 'Code Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-95',
    severity: 'high',
    confidence: 'medium',
    languages: ['javascript', 'typescript'],
    // global eval only, page.$eval or redis.eval aren't the JS eval
    pattern: /(?:(?<![\w$.])|\b(?:window|globalThis|self)\.)eval\s*\((?!\s*(?:'[^'\\\n]*'|"[^"\\\n]*")\s*\))/,
    description: '`eval()` executes a string as JavaScript with the full privileges of the page or the Node process. If any part of that string comes from the user (request data, URL, messages), this is arbitrary code execution; check where the evaluated string comes from.',
    remediation: 'Avoid `eval`: use `JSON.parse` for data, a lookup table or explicit logic for dynamic behavior, and a real sandbox (separate process) if evaluating user code is a product requirement.'
  },
  {
    id: 'xss-php-echo-superglobal',
    title: 'Direct echo/print of a superglobal',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['php'],
    // the superglobal can't be the direct arg of an escaping or casting function
    pattern: /(?:\b(?:echo|print|printf|vprintf)\b|<\?=)[^;\n]{0,300}?(?<!\b(?:htmlspecialchars|htmlentities|strip_tags|intval|floatval|boolval|abs|urlencode|rawurlencode|json_encode|esc_html|esc_attr|esc_url|e|isset|empty|is_numeric|count|number_format|filter_var)\s*\(\s*|\(\s*(?:int|float|bool)\s*\)\s*)\$_(?:(?:GET|POST|REQUEST|COOKIE)\b|SERVER\s*\[\s*['"](?:PHP_SELF|REQUEST_URI|QUERY_STRING|HTTP_USER_AGENT|HTTP_REFERER)['"])/,
    description: 'Outputting a `$_GET`/`$_POST`/`$_REQUEST`/`$_COOKIE` value (or a request-controlled `$_SERVER` entry such as `PHP_SELF`) with `echo`, `print` or `<?=` without escaping means any HTML/JS the user injects is executed by the browser.',
    remediation: 'Escape output with `htmlspecialchars($value, ENT_QUOTES, \'UTF-8\')` (or cast numbers with `(int)`) before displaying it in HTML.'
  },
  {
    id: 'xss-python-flask-render-string',
    title: 'render_template_string with a template built from user input',
    category: 'Server-Side Template Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-1336',
    severity: 'critical',
    languages: ['python'],
    pattern: /\brender_template_string\s*\(\s*(?:[^,)"'\n]{0,200}?\brequest\.|\b[rR]?[fF][rR]?['"]|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\())/,
    description: 'The template text passed to `render_template_string` is built from request data or string formatting. Jinja2 evaluates any `{{ ... }}` the user injects: Server-Side Template Injection that leads to remote code execution on the server, and at minimum to XSS.',
    remediation: 'Render a static template (`render_template()` or a constant string) and pass user values as context variables: `render_template_string("<p>{{ name }}</p>", name=name)`. Never build the template text itself from user input.'
  },
  {
    id: 'xss-flask-return-concat',
    title: 'View function returns HTML built from a request value',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['python'],
    pattern: /\breturn\s+(?:(?:"[^"\n]*"|'[^'\n]*')\s*(?:\+|%)\s*\(?\s*request\.(?:args|form|values|cookies|headers)\b|\b[rR]?[fF][rR]?(?:"[^"\n]*\{\s*request\.(?:args|form|values|cookies|headers)\b|'[^'\n]*\{\s*request\.(?:args|form|values|cookies|headers)\b)|(?:"[^"\n]*"|'[^'\n]*')\s*\.format\s*\(\s*request\.(?:args|form|values|cookies|headers)\b)/,
    description: 'Returning a string built by concatenating, %-formatting, `.format()`-ing or f-string-interpolating a request value sends that value to the browser unescaped. Unlike `render_template()`, a plain returned string is never run through Jinja2\'s auto-escaping: Flask serves it as HTML exactly as built.',
    remediation: 'Use `render_template()` with Jinja2 auto-escaping instead of hand-building the HTML string, or explicitly escape the value with `markupsafe.escape()` first.'
  },
  {
    id: 'xss-python-markup-safe',
    title: 'Markup() / mark_safe() on a dynamic value',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    confidence: 'medium',
    languages: ['python'],
    // Static literals (Markup("<b>%s</b>") % x escapes its arguments) and sanitizer output are skipped.
    pattern: /(?<!\bdef\s{1,4})\b(?:Markup|mark_safe|SafeString)\s*\((?!\s*(?:(?:"[^"\n]*"|'[^'\n]*')\s*\)|(?:escape|conditional_escape|bleach\.clean|clean_html|format_html|sanitize\w*|nh3\.clean)\s*\())/,
    description: '`Markup()`/`mark_safe()` tell the template engine that a string is already safe HTML, disabling automatic escaping for it. Applied to a formatted string or a variable that can contain user input, the input is rendered as raw HTML (XSS).',
    remediation: 'Use `format_html()` (Django) or `Markup("<b>{}</b>").format(value)` / `Markup("<b>%s</b>") % value` (which escape their arguments), and only mark static or sanitized content (e.g. `bleach.clean`) as safe.'
  },
  {
    id: 'xss-java-response-writer',
    title: 'Servlet writer prints a request parameter unencoded',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['java'],
    pattern: /(?:\bgetWriter\s*\(\s*\)|(?<![\w.])(?:out|writer|pw|printWriter))\.(?:print|println|write|printf|format|append)\s*\([^;\n]{0,300}?(?<!(?:forHtml\w*|escapeHtml\d?|htmlEscape|encodeForHTML\w*|escapeXml\d{0,2}|sanitize\w*)\s*\(\s*)\b(?:req|request|httpRequest|servletRequest)\.getParameter\s*\(/,
    description: 'Writing `request.getParameter(...)` directly into the HTTP response (through `response.getWriter()` or its `PrintWriter`) with no encoding allows HTML/JS injection in the returned page.',
    remediation: 'Encode output with the OWASP Java Encoder (`Encode.forHtml(...)`) before writing it to the response, or render through a template engine that escapes by default.'
  },
  {
    id: 'xss-csharp-raw-html',
    title: 'Html.Raw with dynamic content',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    confidence: 'medium',
    languages: ['csharp'],
    pattern: /\bHtml\.Raw\s*\((?!\s*@?"[^"\n]*"\s*\)|\s*(?:[\w.]{0,60}\.)?(?:Sanitize|HtmlEncode|Encode|SanitizeHtml)\w*\s*\()/,
    description: '`Html.Raw()` disables Razor\'s automatic encoding and outputs the string as-is. When the value is not a static string or sanitizer output, user-supplied data reaches the page as raw HTML (XSS); check where the value comes from.',
    remediation: 'Let Razor auto-encode by default (`@Model.X`) and reserve `Html.Raw` for trusted content that has been sanitized (e.g. with HtmlSanitizer).'
  },
  {
    id: 'xss-csharp-response-write-concat',
    title: 'Response.Write with concatenated or interpolated HTML',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['csharp'],
    pattern: /\bResponse\.Write(?:Async)?\s*\(\s*(?:(?:\$@?|@\$|@)?"(?:[^"\\\n]|\\.){0,300}"\s*\+(?!\s*(?:HttpUtility|WebUtility|Server|AntiXssEncoder|HtmlEncoder\.Default)\.\w*Encode)|(?:\$@?|@\$)"(?:[^"\\\n]|\\.){0,300}?(?<!\{)\{(?!\{)(?!\s*(?:HttpUtility|WebUtility|Server|AntiXssEncoder|HtmlEncoder\.Default)\.\w*Encode))/,
    description: 'Writing concatenated or interpolated HTML directly with `Response.Write`/`WriteAsync` (outside Razor\'s auto-encoding) sends any embedded request value to the browser unescaped.',
    remediation: 'Use Razor views with default auto-encoding, or explicitly HTML-encode the value (`HttpUtility.HtmlEncode` / `HtmlEncoder.Default.Encode`) before writing it.'
  },
  {
    id: 'xss-go-template-html',
    title: 'text/template used in an HTTP server',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'medium',
    confidence: 'medium',
    languages: ['go'],
    spansLines: true,
    windowSize: 20,
    // Only when the same import block also pulls in net/http (a web handler, not a CLI generator).
    pattern: /"text\/template"(?:(?<="net\/http"[\s\S]{0,600}?"text\/template")|(?=[\s\S]{0,600}?"net\/http"))/,
    description: '`text/template` performs no HTML-contextual escaping, unlike `html/template`. This file imports it next to `net/http`: if it renders HTML responses, any user value in the template data is written unescaped (XSS). Plain-text output (emails, config) is fine.',
    remediation: 'Use the `html/template` package (automatic contextual escaping) for any HTML generation; keep `text/template` for non-HTML output only.'
  },
  {
    id: 'xss-go-responsewriter-concat',
    title: 'ResponseWriter output built from concatenated or formatted HTML',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['go'],
    pattern: /\b(?:w|rw|writer|resp)\.Write\s*\(\s*\[\]byte\s*\(\s*(?:(?:"(?:[^"\\\n]|\\.){0,300}"|`[^`\n]*`)\s*\+(?!\s*(?:html\.EscapeString|template\.HTMLEscapeString|url\.QueryEscape)\s*\()|fmt\.Sprintf\s*\(\s*"(?=[^"\n]{0,300}<[a-zA-Z])[^"\n]{0,300}?%[-+# 0-9.]{0,6}[sqv])|\bio\.WriteString\s*\(\s*(?:w|rw|writer|resp)\s*,\s*(?:"(?:[^"\\\n]|\\.){0,300}"|`[^`\n]*`)\s*\+(?!\s*(?:html\.EscapeString|template\.HTMLEscapeString)\s*\()|\bfmt\.Fprint(?:ln)?\s*\(\s*(?:w|rw|writer|resp)\s*,\s*"[^"\n]*<[a-zA-Z/][^"\n]*"\s*\+(?!\s*(?:html\.EscapeString|template\.HTMLEscapeString)\s*\()|\bfmt\.Fprintf\s*\(\s*(?:w|rw|writer|resp)\s*,\s*"(?=[^"\n]{0,300}<[a-zA-Z])[^"\n]{0,300}?%[-+# 0-9.]{0,6}[sqv][^"\n]{0,300}",(?!\s*(?:html\.EscapeString|template\.HTMLEscapeString)\s*\()/,
    description: 'Writing concatenated or `%s`-formatted HTML straight to a raw `http.ResponseWriter` (no `html/template`) sends any embedded request value to the browser completely unescaped.',
    remediation: 'Render the response with the `html/template` package, or escape each value with `html.EscapeString` before writing it.'
  },
  {
    id: 'xss-ruby-raw-html-erb',
    title: 'raw() / html_safe on a dynamic value (ERB/Rails)',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    confidence: 'medium',
    languages: ['ruby'],
    pattern: /\.html_safe\b(?<!(?:"[^"#\n]{0,200}"|'[^'\n]{0,200}'|\bsanitize\s*\([^()\n]{0,200}\)|\bh\s*\([^()\n]{0,200}\))\.html_safe)|\braw(?<!(?:[\w.:]|\bdef\s{1,4})raw)(?:\s*\(\s*|\s+)(?!sanitize\b|h\b|strip_tags\b|(?:"[^"#\n]*"|'[^'\n]*')\s*\)?\s*(?:%>|$|;))(?=[@\w:"'(])/,
    description: '`html_safe` and `raw` tell Rails not to escape a string. Applied to model attributes, params or interpolated strings, user-supplied HTML is rendered as-is (XSS). Static literals and `sanitize(...)` output are not reported.',
    remediation: 'Let ERB escape by default (`<%= value %>`) and only use `html_safe`/`raw` on static or sanitized content (`sanitize(value, tags: [...])`).'
  },
  {
    id: 'xss-ruby-concat-params',
    title: 'HTML built via string concatenation or interpolation with params[]',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['ruby'],
    pattern: /(?:"[^"\n]{0,300}<[a-zA-Z][^"\n]{0,300}"|'[^'\n]{0,300}<[a-zA-Z][^'\n]{0,300}')\s*\+\s*params\[|params\[[^\]\n]{0,60}\]\s*\+\s*(?:"[^"\n]{0,300}<[a-zA-Z/]|'[^'\n]{0,300}<[a-zA-Z/])|"(?=[^"\n]{0,300}<[a-zA-Z/])[^"\n]{0,300}?#\{\s*params\[/,
    description: 'Concatenating or interpolating a request parameter into an HTML-shaped string sends that value to the browser unescaped. Unlike an ERB template (which auto-escapes by default), a bare Ruby string like this (common in Sinatra route blocks, where the last expression is the response body) has no automatic escaping at all.',
    remediation: 'Escape the value explicitly (`Rack::Utils.escape_html` or `ERB::Util.h`) before building HTML with it, or use a templating engine with auto-escaping.'
  },
  {
    id: 'xss-kotlin-webview-js',
    title: 'JavaScript enabled on an Android WebView',
    category: 'XSS',
    owasp: 'A05:2021 – Security Misconfiguration',
    cwe: 'CWE-79',
    severity: 'medium',
    confidence: 'low',
    languages: ['kotlin'],
    pattern: /\bjavaScriptEnabled\s*=\s*true\b|\bsetJavaScriptEnabled\s*\(\s*true\s*\)/,
    description: 'JavaScript is enabled on a WebView. If the WebView loads remote, user-influenced or non-HTTPS content, injected script runs inside the app (XSS, and native access through any JavaScript interface). Review which URLs this WebView can load.',
    remediation: 'Keep JavaScript disabled unless required; when it is needed, only load trusted HTTPS content, restrict navigation in `shouldOverrideUrlLoading`, and disable file access (`allowFileAccess = false`).'
  },
  {
    id: 'xss-client-vue-v-html',
    title: 'v-html directive with dynamic data (Vue.js)',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    confidence: 'medium',
    languages: ['javascript', 'typescript'],
    pattern: /\bv-html\s*=\s*(?:"(?![^"\n]*(?:[sS]anitiz|[pP]urif))[^"\n]+"|'(?![^'\n]*(?:[sS]anitiz|[pP]urif))[^'\n]+')/,
    description: '`v-html` inserts HTML without escaping, bypassing Vue\'s built-in XSS protection. If the bound data comes from the user or an API and is not sanitized, it is a direct XSS.',
    remediation: 'Sanitize the value with DOMPurify before binding it to `v-html` (e.g. a `sanitizedBody` computed property), or use text interpolation `{{ }}`.'
  },
  {
    id: 'xss-client-angular-bypass-security',
    title: 'Explicit bypass of Angular sanitization',
    category: 'XSS',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-79',
    severity: 'high',
    languages: ['javascript', 'typescript'],
    pattern: /\bbypassSecurityTrust(?:Html|Script|Style|Url|ResourceUrl)\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\)|\s*(?:DOMPurify|purify)\.sanitize\s*\()/,
    description: 'These methods deliberately disable Angular\'s automatic sanitization for the given value. Applied to user or API data (rather than a static constant), they reintroduce the XSS risk Angular normally prevents by default.',
    remediation: 'Only bypass sanitization for static, trusted constants; for dynamic values, let Angular sanitize them or call `DomSanitizer.sanitize(SecurityContext.HTML, value)`.'
  }
];
