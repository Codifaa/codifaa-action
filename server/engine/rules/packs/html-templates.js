'use strict';

/**
 * HTML and server-side templates (Jinja2, Django, Nunjucks, Twig, Handlebars,
 * Mustache, EJS, Go/Hugo templates, Angular and Vue templates, Alpine,
 * Visualforce): raw output, third-party scripts, mixed content and forms.
 */
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const DESIGN = 'A04:2021 – Insecure Design';

const HTML = { languages: ['html'] };

module.exports = [
  // ---------------------------------------------------------------- unescaped template output
  ...makeRuleSet({ ...HTML, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('tpl-jinja-safe-filter', 'Template output marked safe (|safe, |raw)', 'CWE-79', 'medium', 'medium',
      /\{\{[^}\n]{0,300}\|\s*(?:safe|raw|html_safe|noescape)\b[^}\n]{0,300}\}\}|\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}/,
      'The value is inserted without HTML escaping. If it contains user content, it is a stored or reflected XSS.',
      'Remove |safe / |raw, or sanitize the HTML with an allowlist sanitizer (bleach, HTMLPurifier, DOMPurify) before marking it safe.',
      ['<div>{{ comment.body|safe }}</div>', '<p>{{ bio | raw }}</p>', '{% autoescape false %}{{ page.html }}{% endautoescape %}'],
      ['<div>{{ comment.body }}</div>', '<div>{{ comment.body|linebreaks }}</div>']),
    r('tpl-request-data-unescaped', 'Request data printed without escaping', 'CWE-79', 'high', 'high',
      /\{\{[^}\n]{0,120}?\b(?:request\.(?:args|GET|POST|query|params|form|values)|params|query)\b[^}\n|]{0,120}\|\s*(?:safe|raw)\b|\{\{\{\s*(?:query|params|req\.)[^}\n]{0,200}\}\}\}|<%-\s*(?:req\.|query\.|params\.|request\.)/,
      'Request parameters are written into the page as raw HTML, which is a reflected XSS.',
      'Use the escaping form of the output tag ({{ }} / <%= %>) for request data.',
      ['<p>{{ request.args.q|safe }}</p>', '<p>{{{ query.search }}}</p>', '<p><%- req.query.name %></p>'],
      ['<p>{{ request.args.q }}</p>', '<p><%= req.query.name %></p>']),
    r('tpl-handlebars-triple-stash', 'Handlebars/Mustache unescaped output', 'CWE-79', 'medium', 'low',
      /\{\{\{\s*[\w.@]+[^}\n]*\}\}\}|\{\{&\s*[\w.]+\s*\}\}/,
      'Triple braces (and {{& }}) output raw HTML. Check that the value can never contain user-controlled markup.',
      'Use {{ }} for escaping, or sanitize the HTML before passing it to the template.',
      ['<div class="post">{{{ post.body }}}</div>', '<p>{{& description }}</p>'],
      ['<div class="post">{{ post.body }}</div>']),
    r('tpl-ejs-unescaped-output', 'EJS unescaped output tag', 'CWE-79', 'medium', 'low',
      /<%-\s*(?!include\b|include\s*\()[\w.]+/,
      '<%- %> writes the value without HTML escaping. Check that it is trusted markup and never user content.',
      'Use <%= %> which escapes, or sanitize the HTML first.',
      ['<div><%- user.bio %></div>'],
      ['<div><%= user.bio %></div>', '<%- include("partials/header") %>']),
    r('tpl-go-hugo-unsafe', 'Go/Hugo template marks content as safe', 'CWE-79', 'medium', 'medium',
      /\{\{-?\s*[^}\n]{0,300}\|\s*(?:safeHTML|safeJS|safeURL|safeHTMLAttr|safeCSS)\b/,
      'The safe* functions turn off html/template escaping for the value.',
      'Only apply safe* to content you generate yourself; sanitize anything coming from users.',
      ['{{ .Params.description | safeHTML }}'],
      ['{{ .Params.description | markdownify }}']),
    r('tpl-framework-raw-html-binding', 'Framework directive renders raw HTML', 'CWE-79', 'medium', 'low',
      /\bv-html\s*=|\[innerHTML\]\s*=|\bx-html\s*=|\bng-bind-html(?:-unsafe)?\s*=|\bdangerouslySetInnerHTML\s*=/,
      'The bound expression is inserted as HTML. Angular sanitizes [innerHTML], but Vue v-html, Alpine x-html and AngularJS ng-bind-html-unsafe do not; check that the content is trusted or sanitized.',
      'Bind text instead ({{ }} / v-text / textContent), or sanitize with DOMPurify before binding.',
      ['<div v-html="comment.body"></div>', '<div [innerHTML]="article.html"></div>', '<div x-html="message"></div>'],
      ['<div v-text="comment.body"></div>', '<div>{{ article.title }}</div>']),
    r('tpl-visualforce-escape-false', 'Visualforce output with escape="false"', 'CWE-79', 'high', 'medium',
      /<apex:(?:outputText|outputLabel|pageMessage|pageMessages)\b[^>]*\bescape\s*=\s*["']false["']/i,
      'The value is rendered as raw HTML in the Salesforce page; user-controlled fields become stored XSS.',
      'Keep escape="true" (the default) or use HTMLENCODE() in the expression.',
      ['<apex:outputText value="{!account.Description}" escape="false"/>'],
      ['<apex:outputText value="{!account.Description}"/>']),
    r('tpl-script-block-interpolation', 'Template value interpolated inside a script block', 'CWE-79', 'medium', 'low',
      /<script\b[^>]*>[^<]*?(?:=\s*|\(\s*)["']\{\{(?![^}\n]*\|\s*(?:tojson|json|escapejs|json_script|json_encode)\b)[^}\n]*\}\}/,
      'HTML escaping does not protect JavaScript string context; a value containing quotes or </script> can run code.',
      'Pass data with |tojson / json_script / data-* attributes and read it with JSON.parse.',
      ['<script>var name = "{{ user.name }}";</script>'],
      ['<script>var name = {{ user.name|tojson }};</script>'])
  ]),

  // ---------------------------------------------------------------- resources and integrity
  ...makeRuleSet({ ...HTML, category: 'Software Supply Chain', owasp: INTEG }, [
    r('html-third-party-script-no-sri', 'Third-party script loaded without integrity check', 'CWE-353', 'medium', 'medium',
      /<script\b(?![^>]*\bintegrity\s*=)[^>]*\bsrc\s*=\s*["']https?:\/\/(?!localhost\b|127\.0\.0\.1\b)[^"'\s>]+["'](?![^>]*\bintegrity\s*=)[^>]*>/i,
      'If the CDN or third-party host is compromised, the modified script runs with full access to your pages.',
      'Add integrity="sha384-..." and crossorigin="anonymous", or self-host the file.',
      ['<script src="https://cdn.example.com/lib/1.2.3/lib.min.js"></script>'],
      ['<script src="https://cdn.example.com/lib/1.2.3/lib.min.js" integrity="sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC" crossorigin="anonymous"></script>', '<script src="/static/app.js"></script>'],
      { cwe: 'CWE-353' }),
    r('html-script-from-mutable-source', 'Script loaded from a mutable source (raw GitHub, gist)', 'CWE-829', 'medium', 'high',
      /<script\b[^>]*\bsrc\s*=\s*["']https?:\/\/(?:raw\.githubusercontent\.com|gist\.githubusercontent\.com|cdn\.jsdelivr\.net\/gh\/[^"'@]+\/|rawgit\.com|cdn\.rawgit\.com)[^"']*["']/i,
      'The file is served from a branch or gist that its owner (or anyone who takes over the account) can change at any time.',
      'Pin a versioned package (npm/CDN with a version and SRI hash) or self-host the script.',
      ['<script src="https://raw.githubusercontent.com/acme/widget/main/widget.js"></script>'],
      ['<script src="/vendor/widget-2.4.1.js"></script>'],
      { cwe: 'CWE-829' })
  ]),
  r('html-mixed-content', 'Page loads a resource or submits a form over HTTP', 'CWE-319', 'medium', 'high',
    /<(?:script|iframe|img|link|form|embed|object|source|video|audio)\b[^>]*\b(?:src|href|action|data)\s*=\s*["']http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i,
    'Resources fetched over HTTP can be modified on the network (scripts and forms in particular), and browsers block or warn about mixed content.',
    'Use https:// (or protocol-relative paths) for every resource and form action.',
    ['<script src="http://cdn.example.com/app.js"></script>', '<form action="http://example.com/login" method="post">'],
    ['<script src="https://cdn.example.com/app.js"></script>', '<a href="http://example.com/about">About</a>'],
    { ...HTML, category: 'Insecure Transport', owasp: CRYPTO }),
  r('html-target-blank-no-noopener', 'Link opens a new tab without rel="noopener"', 'CWE-1022', 'low', 'low',
    /<a\b(?![^>]{0,500}\brel\s*=\s*["'][^"'>]{0,100}\bno(?:opener|referrer)\b)[^>]{0,500}\btarget\s*=\s*["']?_blank\b(?![^>]{0,500}\brel\s*=\s*["'][^"'>]{0,100}\bno(?:opener|referrer)\b)[^>]{0,500}>/i,
    'Older browsers give the opened page access to window.opener, letting it redirect your tab to a phishing page (reverse tabnabbing). Current browsers apply noopener to target="_blank" by default, so this mainly matters for users on old browsers and embedded web views.',
    'Add rel="noopener noreferrer" to links with target="_blank".',
    ['<a href="https://partner.example.com" target="_blank">Partner</a>'],
    ['<a href="https://partner.example.com" target="_blank" rel="noopener noreferrer">Partner</a>'],
    { ...HTML, category: 'Reverse Tabnabbing', owasp: DESIGN }),
  r('html-csp-meta-unsafe', 'Content-Security-Policy meta tag allows unsafe-inline or unsafe-eval scripts', 'CWE-693', 'medium', 'high',
    /<meta\b[^>]*http-equiv\s*=\s*["']Content-Security-Policy["'][^>]*content\s*=\s*"[^"]*?(?:script-src|default-src)[^";]*'unsafe-(?:inline|eval)'/i,
    'With unsafe-inline or unsafe-eval, the policy no longer stops injected scripts.',
    'Use nonces or hashes for inline scripts and remove unsafe-eval.',
    ['<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'unsafe-inline\'">'],
    ['<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; script-src \'self\' \'nonce-r4nd0m\'">'],
    { ...HTML, category: 'Security Misconfiguration', owasp: MISCONF }),
  r('html-iframe-unsandboxed-third-party', 'Third-party iframe without sandbox', 'CWE-1021', 'low', 'low',
    /<iframe\b(?![^>]{0,500}\bsandbox\b)[^>]{0,500}?\bsrc\s*=\s*["']https?:\/\/(?!(?:www\.)?(?:youtube(?:-nocookie)?\.com|player\.vimeo\.com|www\.google\.com\/maps))[^"'>]{1,500}["'](?![^>]{0,500}\bsandbox\b)[^>]{0,500}>/i,
    'The embedded page can run scripts, open pop-ups and navigate the top window; check that the provider is trusted.',
    'Add sandbox="allow-scripts allow-same-origin" (only what is needed) and a restrictive allow attribute.',
    ['<iframe src="https://widgets.example.net/chat"></iframe>'],
    ['<iframe src="https://widgets.example.net/chat" sandbox="allow-scripts"></iframe>'],
    { ...HTML, category: 'Clickjacking', owasp: MISCONF }),

  // ---------------------------------------------------------------- forms
  r('html-password-form-get', 'Password form submitted with GET', 'CWE-598', 'medium', 'medium',
    /<form\b(?![^>]*\bmethod\s*=\s*["']?post\b)[^>]*>(?:(?!<\/form>)[\s\S]){0,1500}?\btype\s*=\s*["']?password\b/i,
    'Forms default to GET, so the password ends up in the URL, browser history, proxy and server logs.',
    'Use method="post" for forms with credentials.',
    ['<form action="/login">\n  <input name="user">\n  <input type="password" name="pass">\n</form>'],
    ['<form action="/login" method="post">\n  <input name="user">\n  <input type="password" name="pass">\n</form>'],
    { ...HTML, category: 'Sensitive Data Exposure', owasp: DESIGN, spansLines: true, windowSize: 30 }),
  r('html-post-form-without-csrf-token', 'POST form without a CSRF token', 'CWE-352', 'low', 'low',
    /<form\b[^<>]{0,2000}\bmethod\s*=\s*["']?post\b[^<>]{0,2000}>(?!(?:(?!<\/form>)[\s\S]){0,2000}?(?:csrf|_token|authenticity_token|__RequestVerificationToken|antiforgery|xsrf|@csrf|nonce|wp_nonce_field))/i,
    'No anti-CSRF token is visible in this form. If the action uses cookie authentication and the framework does not add a token automatically, other sites can submit it.',
    'Include the framework token ({% csrf_token %}, @csrf, <%= csrf_meta_tags %>, @Html.AntiForgeryToken()) or use SameSite cookies plus Origin checks.',
    ['<form action="/transfer" method="post">\n  <input name="amount">\n</form>'],
    ['<form action="/transfer" method="post">\n  {% csrf_token %}\n  <input name="amount">\n</form>', '<form action="/search" method="get"><input name="q"></form>'],
    { ...HTML, category: 'CSRF', owasp: BAC, spansLines: true, windowSize: 30 }),
  r('html-autocomplete-sensitive-field', 'Card or one-time code field allows autocomplete', 'CWE-522', 'low', 'low',
    /<input\b(?![^>]*\bautocomplete\s*=)[^>]*\bname\s*=\s*["'](?:cc-?number|card-?number|cardnumber|cvv|cvc|card_cvv|security-?code)["'](?![^>]*\bautocomplete\s*=)[^>]*>/i,
    'Browsers may store card numbers and security codes typed in this field on shared computers.',
    'Set autocomplete="cc-number" / "off" as appropriate and never store CVV values.',
    ['<input type="text" name="cvv">'],
    ['<input type="text" name="cvv" autocomplete="off">'],
    { ...HTML, category: 'Sensitive Data Exposure', owasp: DESIGN })
];
