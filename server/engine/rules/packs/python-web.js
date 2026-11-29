'use strict';

// Python web frameworks: Django, Django REST Framework, Flask, FastAPI /
// Starlette, Tornado. Settings files and view code.
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const BAC = 'A01:2021 – Broken Access Control';
const AUTH = 'A07:2021 – Identification and Authentication Failures';

const PY = { languages: ['python'] };
const REQ = `request\\.(?:args|form|values|json|data|cookies|GET|POST|COOKIES|query_params|path_params)\\b`;
// Escaping calls that make an inserted value safe in HTML.
const PY_ESCAPE = String.raw`(?:(?:django\.utils\.html\.|html\.|markupsafe\.|cgi\.)?(?:escape|conditional_escape)|escape_html|bleach\.clean|format_html)\s*\(`;

module.exports = [
  // ---------------------------------------------------------------- cookies and sessions
  ...makeRuleSet({ ...PY, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('py-django-csrf-cookie-insecure', 'Django CSRF cookie sent over plain HTTP', 'CWE-614', 'medium', 'high',
      /^\s*CSRF_COOKIE_SECURE\s*=\s*False\b/,
      'With CSRF_COOKIE_SECURE = False the CSRF cookie is also sent over unencrypted HTTP, where it can be read and reused by a network attacker.',
      'Set CSRF_COOKIE_SECURE = True in production settings (the site must be served over HTTPS).',
      ['CSRF_COOKIE_SECURE = False'],
      ['CSRF_COOKIE_SECURE = True', 'CSRF_COOKIE_SECURE = env.bool("CSRF_COOKIE_SECURE", default=True)']),
    r('py-django-session-httponly-false', 'Django session cookie readable by JavaScript', 'CWE-1004', 'medium', 'high',
      /^\s*SESSION_COOKIE_HTTPONLY\s*=\s*False\b/,
      'Without HttpOnly, any XSS on the site can read the session cookie with document.cookie and hijack the session.',
      'Keep SESSION_COOKIE_HTTPONLY = True (the Django default).',
      ['SESSION_COOKIE_HTTPONLY = False'],
      ['SESSION_COOKIE_HTTPONLY = True']),
    r('py-django-cookie-samesite-none', 'Django session or CSRF cookie without SameSite protection', 'CWE-1275', 'medium', 'medium',
      /^\s*(?:SESSION|CSRF)_COOKIE_SAMESITE\s*=\s*(?:None\b|["']None["'])/,
      'Removing the SameSite protection lets other sites send the cookie with cross-site requests, which weakens CSRF defenses.',
      'Use "Lax" (the default) or "Strict"; if cross-site use is required, keep SameSite=None only with Secure and strong CSRF checks.',
      ['SESSION_COOKIE_SAMESITE = None', 'CSRF_COOKIE_SAMESITE = "None"'],
      ['SESSION_COOKIE_SAMESITE = "Lax"', 'CSRF_COOKIE_SAMESITE = "Strict"']),
    r('py-flask-session-cookie-flags-false', 'Flask session cookie without Secure or HttpOnly', 'CWE-614', 'medium', 'high',
      /\[\s*["']SESSION_COOKIE_(?:SECURE|HTTPONLY)["']\s*\]\s*=\s*False\b|\.update\s*\([^)\n]{0,300}\bSESSION_COOKIE_(?:SECURE|HTTPONLY)\s*=\s*False\b/,
      'The session cookie is sent over plain HTTP (Secure off) or exposed to JavaScript (HttpOnly off), so it can be captured on the network or stolen through XSS.',
      'Set SESSION_COOKIE_SECURE = True and SESSION_COOKIE_HTTPONLY = True in production configuration.',
      ['app.config["SESSION_COOKIE_SECURE"] = False', 'app.config.update(SESSION_COOKIE_HTTPONLY=False)'],
      ['app.config["SESSION_COOKIE_SECURE"] = True', 'app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")']),
    r('py-set-cookie-flags-disabled', 'Cookie set with secure=False or httponly=False', 'CWE-614', 'medium', 'high',
      /\.set_cookie\s*\([^)\n]{0,300}\b(?:secure\s*=\s*False|httponly\s*=\s*False)\b/,
      'The cookie is explicitly sent over plain HTTP or made readable by scripts, exposing its value to network attackers or XSS.',
      'Set secure=True and httponly=True (and samesite="Lax") on cookies that carry identifiers or tokens.',
      ['resp.set_cookie("session", sid, secure=False)', 'response.set_cookie("auth", token, httponly=False, samesite="Lax")'],
      ['resp.set_cookie("session", sid, secure=True, httponly=True, samesite="Lax")']),
    r('py-set-cookie-session-no-httponly', 'Session or token cookie set without httponly=True', 'CWE-1004', 'medium', 'low',
      /\.set_cookie\s*\(\s*["'](?:session|sessionid|session_id|auth|auth_token|token|jwt|access_token|refresh_token|remember_token)["'](?![^)\n]{0,300}\bhttponly\s*=\s*True)(?=[^)\n]{0,300}\))/,
      'Frameworks do not set HttpOnly by default on set_cookie(). A session or token cookie without it can be read by any injected script.',
      'Pass httponly=True, secure=True and samesite="Lax" when setting authentication cookies.',
      ['resp.set_cookie("access_token", token)', 'response.set_cookie("session", sid, max_age=3600, secure=True)'],
      ['resp.set_cookie("access_token", token, httponly=True, secure=True, samesite="Lax")', 'resp.set_cookie("theme", "dark")']),
    r('py-django-pickle-session-serializer', 'Django sessions serialized with pickle', 'CWE-502', 'high', 'high',
      /\bSESSION_SERIALIZER\s*=\s*["']django\.contrib\.sessions\.serializers\.PickleSerializer["']/,
      'With the pickle serializer, anyone who obtains or guesses SECRET_KEY (or controls the session store) can craft a session that executes code when loaded.',
      'Use the default JSONSerializer and store only JSON-compatible data in sessions.',
      ['SESSION_SERIALIZER = "django.contrib.sessions.serializers.PickleSerializer"'],
      ['SESSION_SERIALIZER = "django.contrib.sessions.serializers.JSONSerializer"'], { category: 'Insecure Deserialization', owasp: INTEG })
  ]),

  // ---------------------------------------------------------------- transport and headers
  ...makeRuleSet({ ...PY, category: 'Security Misconfiguration', owasp: MISCONF }, [
    r('py-django-ssl-redirect-disabled', 'Django HTTPS redirect explicitly disabled', 'CWE-319', 'low', 'low',
      /^\s*SECURE_SSL_REDIRECT\s*=\s*False\b/,
      'HTTP requests are not redirected to HTTPS, so users who type the address or follow old links talk to the site in clear text. This is fine only if the proxy enforces HTTPS.',
      'Set SECURE_SSL_REDIRECT = True, or enforce the redirect at the load balancer or reverse proxy.',
      ['SECURE_SSL_REDIRECT = False'],
      ['SECURE_SSL_REDIRECT = True']),
    r('py-django-hsts-disabled', 'Django HSTS header disabled', 'CWE-319', 'low', 'medium',
      /^\s*SECURE_HSTS_SECONDS\s*=\s*0\b/,
      'Without Strict-Transport-Security, browsers may still connect over HTTP first, which allows SSL-stripping attacks.',
      'Set SECURE_HSTS_SECONDS to at least 31536000 once the whole site works over HTTPS.',
      ['SECURE_HSTS_SECONDS = 0'],
      ['SECURE_HSTS_SECONDS = 31536000']),
    r('py-django-nosniff-disabled', 'Django X-Content-Type-Options header disabled', 'CWE-693', 'low', 'medium',
      /^\s*SECURE_CONTENT_TYPE_NOSNIFF\s*=\s*False\b/,
      'Without nosniff, browsers may guess the content type of responses and execute user-uploaded files as scripts or HTML.',
      'Keep SECURE_CONTENT_TYPE_NOSNIFF = True.',
      ['SECURE_CONTENT_TYPE_NOSNIFF = False'],
      ['SECURE_CONTENT_TYPE_NOSNIFF = True']),
    r('py-django-xframe-allowall', 'Django pages can be framed by any site', 'CWE-1021', 'medium', 'high',
      /^\s*X_FRAME_OPTIONS\s*=\s*["'](?:ALLOWALL|ALLOW-FROM\b[^"'\n]*)["']/,
      'ALLOWALL (and the obsolete ALLOW-FROM) let other sites embed your pages in frames, enabling clickjacking attacks on logged-in users.',
      'Use X_FRAME_OPTIONS = "DENY" (or "SAMEORIGIN") and a CSP frame-ancestors directive.',
      ['X_FRAME_OPTIONS = "ALLOWALL"', 'X_FRAME_OPTIONS = "ALLOW-FROM https://partner.example.com"'],
      ['X_FRAME_OPTIONS = "DENY"', 'X_FRAME_OPTIONS = "SAMEORIGIN"'], { category: 'Clickjacking' }),
    r('py-django-upload-permissions-world-writable', 'Uploaded files stored world-writable', 'CWE-732', 'medium', 'high',
      /^\s*FILE_UPLOAD_(?:DIRECTORY_)?PERMISSIONS\s*=\s*0o?[0-7]?[0-7][0-7][2367]\b/,
      'Uploaded files or their directories are created writable by every local user, who can then replace them with malicious content.',
      'Use 0o644 for files and 0o755 (or stricter) for directories.',
      ['FILE_UPLOAD_PERMISSIONS = 0o666', 'FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o777'],
      ['FILE_UPLOAD_PERMISSIONS = 0o644', 'FILE_UPLOAD_DIRECTORY_PERMISSIONS = 0o755'], { category: 'Insecure File Permissions', owasp: BAC })
  ]),

  // ---------------------------------------------------------------- authentication / passwords
  ...makeRuleSet({ ...PY, category: 'Broken Authentication', owasp: AUTH }, [
    r('py-django-weak-password-hasher', 'Django configured with a weak password hasher', 'CWE-916', 'high', 'medium',
      /["']django\.contrib\.auth\.hashers\.(?:MD5PasswordHasher|SHA1PasswordHasher|UnsaltedMD5PasswordHasher|UnsaltedSHA1PasswordHasher|CryptPasswordHasher)["']/,
      'MD5, SHA-1 and crypt hashers make stored passwords fast to crack. They are acceptable only in test settings to speed up the test suite.',
      'Use PBKDF2PasswordHasher (default), Argon2PasswordHasher or BCryptSHA256PasswordHasher; keep weak hashers out of production settings.',
      ['PASSWORD_HASHERS = ["django.contrib.auth.hashers.MD5PasswordHasher"]', '    "django.contrib.auth.hashers.UnsaltedSHA1PasswordHasher",'],
      ['PASSWORD_HASHERS = ["django.contrib.auth.hashers.Argon2PasswordHasher"]', '    "django.contrib.auth.hashers.PBKDF2PasswordHasher",'], { category: 'Weak Cryptography', owasp: CRYPTO }),
    r('py-django-no-password-validators', 'Django password validation disabled', 'CWE-521', 'medium', 'high',
      /^\s*AUTH_PASSWORD_VALIDATORS\s*=\s*\[\s*\]/,
      'With an empty validator list, users can choose passwords such as "a" or "password", which are guessed immediately in credential-stuffing attacks.',
      'Enable the default validators (minimum length, common passwords, numeric, user attribute similarity).',
      ['AUTH_PASSWORD_VALIDATORS = []'],
      ['AUTH_PASSWORD_VALIDATORS = [{"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator"}]']),
    r('py-drf-no-authentication-classes', 'DRF view with authentication disabled', 'CWE-306', 'low', 'low',
      /\bauthentication_classes\s*=\s*[[(]\s*[\])]/,
      'The view accepts requests without identifying the caller. That is correct for truly public endpoints but a serious gap if the view returns or changes user data.',
      'Remove the override so the default authentication classes apply, or document why the endpoint is public.',
      ['    authentication_classes = []', '    authentication_classes = ()'],
      ['    authentication_classes = [SessionAuthentication, TokenAuthentication]'])
  ]),
  ...makeRuleSet({ ...PY, category: 'Broken Access Control', owasp: BAC }, [
    r('py-drf-allow-any', 'DRF view open to anonymous users (AllowAny)', 'CWE-862', 'medium', 'low',
      /\bpermission_classes\s*=\s*[[(]\s*(?:permissions\.)?AllowAny\s*(?:,\s*)?[\])]/,
      'AllowAny disables authorization checks for this view. Check that it exposes nothing private and changes no data.',
      'Use IsAuthenticated (or a stricter permission) unless the endpoint is meant to be public.',
      ['    permission_classes = [AllowAny]', '    permission_classes = (permissions.AllowAny,)'],
      ['    permission_classes = [IsAuthenticated]', '    permission_classes = [IsAdminUser]']),
    r('py-drf-default-allow-any', 'DRF default permission is AllowAny', 'CWE-862', 'medium', 'high',
      /["']DEFAULT_PERMISSION_CLASSES["']\s*:\s*[[(]\s*["']rest_framework\.permissions\.AllowAny["']/,
      'Every API view without its own permission_classes becomes public. A forgotten permission on a new endpoint immediately exposes data.',
      'Set the default to rest_framework.permissions.IsAuthenticated and open individual public views explicitly.',
      ['    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.AllowAny"],'],
      ['    "DEFAULT_PERMISSION_CLASSES": ["rest_framework.permissions.IsAuthenticated"],']),
    r('py-flask-wtf-csrf-disabled', 'Flask-WTF CSRF protection disabled', 'CWE-352', 'medium', 'medium',
      /\bWTF_CSRF_ENABLED["']?\s*\]?\s*=\s*False\b/,
      'With CSRF protection off, another site can make a logged-in user submit forms (change email, transfer money) without their knowledge. Disabling it is common in test configuration only.',
      'Keep WTF_CSRF_ENABLED = True in production and disable it only in the test configuration class.',
      ['app.config["WTF_CSRF_ENABLED"] = False', 'WTF_CSRF_ENABLED = False'],
      ['app.config["WTF_CSRF_ENABLED"] = True', 'csrf = CSRFProtect(app)'], { category: 'CSRF' }),
    r('py-tornado-xsrf-disabled', 'Tornado XSRF protection disabled', 'CWE-352', 'medium', 'high',
      /\bxsrf_cookies\s*=\s*False\b|["']xsrf_cookies["']\s*:\s*False\b/,
      'Without xsrf_cookies, Tornado does not check form and AJAX requests for an anti-CSRF token, so other sites can perform actions as the logged-in user.',
      'Set xsrf_cookies=True in the Application settings and include {% module xsrf_form_html() %} in forms.',
      ['app = tornado.web.Application(handlers, xsrf_cookies=False)', 'settings = {"cookie_secret": secret, "xsrf_cookies": False}'],
      ['app = tornado.web.Application(handlers, xsrf_cookies=True)'], { category: 'CSRF' })
  ]),

  // ---------------------------------------------------------------- CORS
  ...makeRuleSet({ ...PY, category: 'CORS Misconfiguration', owasp: MISCONF, cwe: 'CWE-942' }, [
    r('py-django-cors-allow-all', 'django-cors-headers allows every origin', 'CWE-942', 'medium', 'high',
      /^\s*CORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*True\b/,
      'Any website can call the API from a visitor\'s browser and read the responses. Combined with cookie authentication this exposes user data to malicious sites.',
      'List the trusted front-end origins in CORS_ALLOWED_ORIGINS instead.',
      ['CORS_ALLOW_ALL_ORIGINS = True', 'CORS_ORIGIN_ALLOW_ALL = True'],
      ['CORS_ALLOWED_ORIGINS = ["https://app.example.com"]', 'CORS_ALLOW_ALL_ORIGINS = False']),
    r('py-flask-cors-credentials-any-origin', 'flask-cors with credentials and no origin restriction', 'CWE-942', 'medium', 'medium',
      /\bCORS\s*\((?![^)\n]{0,300}\b(?:origins|resources)\s*=)[^)\n]{0,300}\bsupports_credentials\s*=\s*True/,
      'With supports_credentials=True and the default origins ("*"), flask-cors reflects any requesting origin, so every website can make authenticated requests and read the responses.',
      'Pass an explicit list of trusted origins: CORS(app, origins=["https://app.example.com"], supports_credentials=True).',
      ['CORS(app, supports_credentials=True)'],
      ['CORS(app, origins=["https://app.example.com"], supports_credentials=True)', 'CORS(app)']),
    r('py-starlette-cors-wildcard-credentials', 'CORSMiddleware with allow_origins ["*"] and credentials', 'CWE-942', 'medium', 'high',
      /\bCORSMiddleware\b(?:[^()]|\([^()]*\)){0,400}?(?:allow_origins\s*=\s*\[\s*["']\*["']\s*\](?:[^()]|\([^()]*\)){0,400}?allow_credentials\s*=\s*True|allow_credentials\s*=\s*True(?:[^()]|\([^()]*\)){0,400}?allow_origins\s*=\s*\[\s*["']\*["']\s*\])/,
      'Starlette echoes the caller\'s Origin when allow_origins is ["*"] and credentials are allowed, so any website can make cookie-authenticated requests and read the answers.',
      'List the trusted origins explicitly in allow_origins when allow_credentials=True.',
      ['app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)', 'app.add_middleware(\n    CORSMiddleware,\n    allow_credentials=True,\n    allow_origins=["*"],\n)'],
      ['app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)', 'app.add_middleware(CORSMiddleware, allow_origins=["*"])'], { spansLines: true, windowSize: 10, prefilter: /CORSMiddleware/ }),
    r('py-cors-origin-regex-any', 'CORS origin regex matches every origin', 'CWE-942', 'medium', 'high',
      /\ballow_origin_regex\s*=\s*r?["']\^?\.\*\$?["']|^\s*CORS_ALLOWED_ORIGIN_REGEXES\s*=\s*\[\s*r?["']\^?\.\*\$?["']/,
      'A ".*" origin pattern accepts every website, which is equivalent to allowing all origins.',
      'Anchor the pattern on your own domains, for example r"^https://([a-z0-9-]+\\.)?example\\.com$".',
      ['app.add_middleware(CORSMiddleware, allow_origin_regex=".*")', 'CORS_ALLOWED_ORIGIN_REGEXES = [r"^.*$"]'],
      ['app.add_middleware(CORSMiddleware, allow_origin_regex=r"^https://([a-z0-9-]+\\.)?example\\.com$")'])
  ]),

  // ---------------------------------------------------------------- mass assignment
  ...makeRuleSet({ ...PY, category: 'Mass Assignment', owasp: INTEG, cwe: 'CWE-915' }, [
    r('py-model-form-fields-all', 'ModelForm or serializer exposes every model field', 'CWE-915', 'medium', 'medium',
      /^\s*fields\s*=\s*["']__all__["']/,
      'fields = "__all__" makes every model field writable from the request, including ones added later such as is_staff, role or owner.',
      'List the fields the form or serializer may change explicitly.',
      ['        fields = "__all__"'],
      ['        fields = ["title", "body", "published"]', '        read_only_fields = ["owner"]']),
    r('py-orm-unpack-request-data', 'Model created or updated from the whole request payload', 'CWE-915', 'high', 'high',
      /(?:\.objects\.(?:create|update|update_or_create|get_or_create|filter|exclude|get)|(?<![\w.])[A-Z]\w*|\.update)\s*\(\s*\*\*\s*(?:request\.(?:POST|GET|data|json|form|args|query_params)\b|request\.get_json\s*\(\s*\))/,
      'Unpacking the whole request into the model lets the client set any field (is_admin, balance, owner) or, in filter(), inject lookups such as password__startswith.',
      'Validate input with a form or serializer that lists the allowed fields, then pass only those values.',
      ['user = User.objects.create(**request.POST.dict())', 'item = Item(**request.get_json())', 'Order.objects.filter(**request.GET.dict())'],
      ['form = ProfileForm(request.POST, instance=request.user)', 'item = Item(name=data["name"], price=data["price"])'])
  ]),

  // ---------------------------------------------------------------- XSS / redirects / templates
  ...makeRuleSet({ ...PY, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('py-format-html-prebuilt', 'format_html() given an already formatted string', 'CWE-79', 'high', 'high',
      /\bformat_html\s*\(\s*(?:\b[fF][rR]?["']|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\())/,
      'format_html() escapes only its arguments. When the format string is already built with an f-string or %, the values are inserted unescaped and marked safe.',
      'Pass the values as arguments: format_html("<b>{}</b>", name).',
      ['return format_html(f"<b>{user.name}</b>")', 'html = format_html("<a href=\'%s\'>link</a>" % url)'],
      ['return format_html("<b>{}</b>", user.name)', 'html = format_html("<a href=\'{}\'>link</a>", url)']),
    r('py-html-response-built', 'HTML response built with string formatting', 'CWE-79', 'high', 'medium',
      new RegExp(String.raw`\b(?:HttpResponse|HTMLResponse|make_response|Response)\s*\(\s*(?:content\s*=\s*)?(?:\b[fF][rR]?(?:"[^"\n]*<[a-zA-Z][^"\n]*\{|'[^'\n]*<[a-zA-Z][^'\n]*\{)(?!\s*${PY_ESCAPE})|(?:"[^"\n]*<[a-zA-Z][^"\n]*"|'[^'\n]*<[a-zA-Z][^'\n]*')\s*(?:%\s*\(?|\+|\.format\s*\()(?!\s*${PY_ESCAPE}))`),
      'HTML is assembled by hand and sent without a template engine, so nothing escapes the inserted values. Any user-controlled value becomes an XSS payload.',
      'Render a template (render(), render_template()) so values are escaped, or escape them with django.utils.html.escape / markupsafe.escape.',
      ['return HttpResponse(f"<h1>Hello {name}</h1>")', 'return HTMLResponse("<p>" + message + "</p>")'],
      ['return render(request, "hello.html", {"name": name})', 'return HTMLResponse(content=templates.get_template("page.html").render(message=message))', "return HttpResponse('<p>Hello ' + escape(name) + '</p>')", 'return HttpResponse(f"<p>{html.escape(name)}</p>")', 'return HttpResponse("<p>%s</p>" % conditional_escape(name))']),
    r('py-response-reflects-request', 'Request value written straight into the response body', 'CWE-79', 'high', 'high',
      new RegExp(`\\b(?:HttpResponse|HTMLResponse|make_response|Response)\\s*\\(\\s*(?:content\\s*=\\s*)?${REQ}`),
      'The response body is the raw request value. With the default text/html content type, a link containing script reflects it into the victim\'s browser.',
      'Return JSON, escape the value, or render it in an auto-escaping template.',
      ['return HttpResponse(request.GET["msg"])', 'return make_response(request.args.get("q"))'],
      ['return JsonResponse({"msg": request.GET.get("msg")})', 'return HttpResponse(escape(request.GET["msg"]))']),
    r('py-tornado-autoescape-disabled', 'Tornado template autoescaping disabled', 'CWE-79', 'medium', 'high',
      /\bautoescape\s*=\s*None\b/,
      'With autoescape=None, every {{ value }} in Tornado templates is written as raw HTML, so any user data rendered becomes an XSS vector.',
      'Keep the default xhtml_escape autoescaping and use {% raw %} only for trusted, pre-sanitized HTML.',
      ['app = tornado.web.Application(handlers, autoescape=None)', 'loader = template.Loader("templates", autoescape=None)'],
      ['app = tornado.web.Application(handlers, autoescape="xhtml_escape")'])
  ]),
  r('py-starlette-redirect-request', 'RedirectResponse to a URL taken from the request', 'CWE-601', 'medium', 'high',
    /\bRedirectResponse\s*\(\s*(?:url\s*=\s*)?request\.(?:query_params|path_params)\b/,
    'The redirect target comes from the query string, so an attacker can craft links on your domain that send users to a phishing site.',
    'Redirect only to relative paths you build, or check the target against an allowlist of hosts.',
    ['return RedirectResponse(request.query_params["next"])', 'return RedirectResponse(url=request.query_params.get("return_to"))'],
    ['return RedirectResponse(url=request.url_for("home"))', 'return RedirectResponse("/dashboard", status_code=303)'],
    { ...PY, category: 'Open Redirect', owasp: BAC }),
  r('py-mako-template-no-escaping', 'Mako template created without HTML escaping', 'CWE-79', 'medium', 'medium',
    /\bmako\.(?:template\.Template|lookup\.TemplateLookup)\s*\((?![^)\n]{0,300}\bdefault_filters\s*=\s*\[[^\]\n]*["']h["'])/,
    'Mako does not escape expressions by default, so ${value} in HTML templates renders user data as markup.',
    'Pass default_filters=["h"] (HTML escaping) when creating templates or lookups.',
    ['tpl = mako.template.Template(source)', 'lookup = mako.lookup.TemplateLookup(directories=["templates"])'],
    ['lookup = mako.lookup.TemplateLookup(directories=["templates"], default_filters=["h"])'],
    { ...PY, category: 'XSS', owasp: INJ })
];
