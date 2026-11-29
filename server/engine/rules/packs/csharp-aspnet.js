'use strict';

/**
 * ASP.NET (Core, MVC, Web Forms, Blazor): output encoding, request
 * validation, antiforgery, cookies, authentication and Identity options.
 */
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const CRYPTO = 'A02:2021 – Cryptographic Failures';

const CS = { languages: ['csharp'] };
const REQ = `(?:HttpContext\\.(?:Current\\.)?)?Request\\.(?:Query|QueryString|Form|Params|RouteValues|Cookies)\\b`;

module.exports = [
  ...makeRuleSet({ ...CS, category: 'XSS', owasp: INJ, cwe: 'CWE-79' }, [
    r('aspnet-response-write-request', 'Request value written to the response without encoding', 'CWE-79', 'high', 'high',
      new RegExp(`\\bResponse\\.Write(?:Async)?\\s*\\(\\s*${REQ}`),
      'The request value is written as HTML, so a crafted link reflects script into the victim\'s page.',
      'Encode with HttpUtility.HtmlEncode / HtmlEncoder.Default.Encode, or render through Razor which encodes by default.',
      ['Response.Write(Request.QueryString["msg"]);', 'await Response.WriteAsync(Request.Query["q"]);'],
      ['Response.Write(HttpUtility.HtmlEncode(Request.QueryString["msg"]));']),
    r('aspnet-webforms-text-from-request', 'Web Forms control text set from the request', 'CWE-79', 'high', 'high',
      new RegExp(`\\.(?:Text|InnerHtml)\\s*=\\s*(?:"(?:[^"\\\\\\n]|\\\\.)*"\\s*\\+\\s*)?${REQ}`),
      'Label, Literal and InnerHtml render their content as HTML, so request data assigned to them is a reflected XSS.',
      'Encode the value (HttpUtility.HtmlEncode) or use controls that encode, such as TextBox or Literal with Mode="Encode".',
      ['lblName.Text = Request.QueryString["name"];', 'divInfo.InnerHtml = "Hello " + Request.Form["user"];'],
      ['lblName.Text = HttpUtility.HtmlEncode(Request.QueryString["name"]);', 'divInfo.InnerText = Request.Form["user"];']),
    r('aspnet-html-string-dynamic', 'HtmlString or MarkupString built from a variable', 'CWE-79', 'medium', 'medium',
      /(?:\bnew\s+(?:HtmlString|MvcHtmlString)\s*\(|\bMvcHtmlString\.Create\s*\(|\(\s*MarkupString\s*\))(?!\s*@?")(?!\s*(?:[\w.]+\.)?\w*[sS]anitiz)\s*[\w(]/,
      'HtmlString, MvcHtmlString and MarkupString mark their content as already safe HTML. If the content includes user data, it is rendered without encoding.',
      'Render user data as plain values (Razor encodes it) or sanitize HTML with a vetted sanitizer (HtmlSanitizer) first.',
      ['return new HtmlString(comment.Body);', '@((MarkupString)post.Content)'],
      ['return new HtmlString("<br/>");', '@((MarkupString)sanitizer.Sanitize(post.Content))']),
    r('aspnet-request-validation-disabled', 'ASP.NET request validation disabled', 'CWE-79', 'medium', 'medium',
      /\[\s*ValidateInput\s*\(\s*false\s*\)\s*\]|\[\s*AllowHtml\s*\]/,
      'Request validation is the framework\'s first line of defense against HTML in input; turning it off means every place that renders this input must encode it correctly.',
      'Keep validation on; if HTML input is required, sanitize it with a vetted HTML sanitizer before storing or rendering.',
      ['[ValidateInput(false)]', '[AllowHtml]\npublic string Body { get; set; }'],
      ['[ValidateAntiForgeryToken]'])
  ]),
  r('aspnet-blazor-js-eval', 'Blazor calls JavaScript eval through JS interop', 'CWE-95', 'high', 'high',
    /\.Invoke(?:Void)?Async\s*(?:<[^>\n]*>)?\s*\(\s*"eval"/,
    'Calling eval through IJSRuntime executes whatever string is passed, so any data in it becomes script running in the user\'s browser.',
    'Call named JavaScript functions with arguments: InvokeVoidAsync("app.showMessage", message).',
    ['await JS.InvokeVoidAsync("eval", $"alert(\'{message}\')");', 'var v = await js.InvokeAsync<string>("eval", script);'],
    ['await JS.InvokeVoidAsync("app.showMessage", message);'],
    { ...CS, category: 'Code Injection', owasp: INJ }),

  ...makeRuleSet({ ...CS, category: 'CSRF', owasp: BAC, cwe: 'CWE-352' }, [
    r('aspnet-antiforgery-ignored', 'Antiforgery token validation turned off', 'CWE-352', 'medium', 'medium',
      /\[\s*IgnoreAntiforgeryToken\b|\bnew\s+IgnoreAntiforgeryTokenAttribute\s*\(|\.DisableAntiforgery\s*\(\s*\)/,
      'State-changing requests to these endpoints can be forged by other websites while the user is logged in.',
      'Keep [ValidateAntiForgeryToken] / AutoValidateAntiforgeryToken on cookie-authenticated endpoints; disable it only for token-authenticated APIs.',
      ['[IgnoreAntiforgeryToken]', 'options.Filters.Add(new IgnoreAntiforgeryTokenAttribute());', 'app.MapPost("/transfer", Transfer).DisableAntiforgery();'],
      ['[ValidateAntiForgeryToken]', 'options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());'])
  ]),

  ...makeRuleSet({ ...CS, category: 'Insecure Cookie / Session', owasp: MISCONF }, [
    r('aspnet-cookie-flags-disabled', 'Cookie without Secure or HttpOnly', 'CWE-614', 'medium', 'medium',
      /\bSecure\s*=\s*false\b|\bHttpOnly\s*=\s*false\b|\bSecurePolicy\s*=\s*CookieSecurePolicy\.None\b|\bHttpOnly\s*=\s*HttpOnlyPolicy\.None\b/,
      'The cookie is sent over plain HTTP or readable by JavaScript, exposing it to network attackers or XSS.',
      'Use Secure = true (CookieSecurePolicy.Always) and HttpOnly = true for authentication and session cookies.',
      ['Response.Cookies.Append("session", id, new CookieOptions { Secure = false });', 'options.Cookie.SecurePolicy = CookieSecurePolicy.None;'],
      ['Response.Cookies.Append("session", id, new CookieOptions { Secure = true, HttpOnly = true, SameSite = SameSiteMode.Lax });', 'options.Cookie.SecurePolicy = CookieSecurePolicy.Always;']),
    r('aspnet-cookie-samesite-none', 'Cookie with SameSite=None', 'CWE-1275', 'medium', 'medium',
      /\bSameSite\s*=\s*SameSiteMode\.None\b|\bMinimumSameSitePolicy\s*=\s*SameSiteMode\.None\b/,
      'SameSite=None sends the cookie with cross-site requests, which removes a key defense against CSRF.',
      'Use SameSiteMode.Lax or Strict unless cross-site use is required, and then require antiforgery tokens.',
      ['options.Cookie.SameSite = SameSiteMode.None;'],
      ['options.Cookie.SameSite = SameSiteMode.Lax;'])
  ]),

  ...makeRuleSet({ ...CS, category: 'JWT Misconfiguration', owasp: CRYPTO }, [
    r('aspnet-jwt-signature-not-validated', 'JWT signature validation disabled', 'CWE-347', 'critical', 'high',
      /\bValidateIssuerSigningKey\s*=\s*false\b|\bRequireSignedTokens\s*=\s*false\b|\bSignatureValidator\s*=\s*\(?[^;\n]{0,60}=>\s*new\s+JwtSecurityToken\s*\(/,
      'Tokens are accepted without a valid signature, so anyone can forge a token with any identity or role.',
      'Keep ValidateIssuerSigningKey = true and RequireSignedTokens = true, and configure IssuerSigningKey(s).',
      ['ValidateIssuerSigningKey = false,', 'RequireSignedTokens = false,'],
      ['ValidateIssuerSigningKey = true,']),
    r('aspnet-jwt-lifetime-not-validated', 'JWT expiration not checked', 'CWE-613', 'high', 'high',
      /\bValidateLifetime\s*=\s*false\b|\bRequireExpirationTime\s*=\s*false\b/,
      'Expired tokens remain valid forever, so a leaked token can be used indefinitely.',
      'Keep ValidateLifetime = true and RequireExpirationTime = true; use short token lifetimes.',
      ['ValidateLifetime = false,'],
      ['ValidateLifetime = true,'], { owasp: AUTH }),
    r('aspnet-jwt-issuer-audience-not-validated', 'JWT issuer or audience not checked', 'CWE-287', 'medium', 'medium',
      /\bValidate(?:Issuer|Audience)\s*=\s*false\b/,
      'Tokens issued for another application or by another tenant are accepted, which can let users of one service access another.',
      'Set ValidIssuer(s)/ValidAudience(s) and keep ValidateIssuer and ValidateAudience true (or use a custom IssuerValidator for multi-tenant apps).',
      ['ValidateIssuer = false,', 'ValidateAudience = false,'],
      ['ValidateIssuer = true,', 'ValidAudience = "api://orders",'], { owasp: AUTH }),
    r('aspnet-jwt-symmetric-key-literal', 'JWT signing key written in the source code', 'CWE-798', 'high', 'high',
      /\bnew\s+SymmetricSecurityKey\s*\(\s*Encoding\.\w+\.GetBytes\s*\(\s*"[^"\n]{8,}"/,
      'Anyone who reads the code can sign valid tokens for any user.',
      'Load the signing key from configuration backed by a secret store and rotate the exposed key.',
      ['IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes("super-secret-signing-key-123456")),'],
      ['IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]!)),'], { category: 'Hardcoded Secrets', owasp: AUTH })
  ]),
  r('aspnet-https-metadata-not-required', 'Authentication metadata fetched over HTTP', 'CWE-319', 'medium', 'high',
    /\bRequireHttpsMetadata\s*=\s*false\b/,
    'The OpenID Connect / JWT metadata (including signing keys) can be fetched over plain HTTP and replaced by a network attacker.',
    'Keep RequireHttpsMetadata = true outside local development.',
    ['options.RequireHttpsMetadata = false;'],
    ['options.RequireHttpsMetadata = true;'],
    { ...CS, category: 'Insecure Transport', owasp: CRYPTO }),

  ...makeRuleSet({ ...CS, category: 'Broken Authentication', owasp: AUTH }, [
    r('aspnet-identity-short-passwords', 'ASP.NET Identity accepts passwords shorter than 8 characters', 'CWE-521', 'medium', 'high',
      /\.Password\.RequiredLength\s*=\s*[1-7]\s*;/,
      'Short passwords are guessed quickly in online attacks and cracked instantly offline.',
      'Require at least 8 characters (12+ recommended) and check passwords against known-breached lists.',
      ['options.Password.RequiredLength = 4;'],
      ['options.Password.RequiredLength = 12;']),
    r('aspnet-identity-lockout-disabled', 'Account lockout disabled for sign-in', 'CWE-307', 'medium', 'medium',
      /\blockoutOnFailure\s*:\s*false\b|\.Lockout\.AllowedForNewUsers\s*=\s*false\b|\.Lockout\.MaxFailedAccessAttempts\s*=\s*(?:\d{3,}|[2-9]\d)\s*;/,
      'Without lockout (or with a very high threshold), attackers can try unlimited passwords against an account.',
      'Pass lockoutOnFailure: true and keep MaxFailedAccessAttempts around 5, combined with rate limiting.',
      ['var result = await _signInManager.PasswordSignInAsync(email, password, remember, lockoutOnFailure: false);', 'options.Lockout.MaxFailedAccessAttempts = 1000;'],
      ['var result = await _signInManager.PasswordSignInAsync(email, password, remember, lockoutOnFailure: true);'])
  ])
];
