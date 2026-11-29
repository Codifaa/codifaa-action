'use strict';
// JS / TS: web framework and browser rules. Express, Koa, Fastify and Nest
// config (sessions, cookies, CORS, Helmet, static files, error handling),
// template engines, DOM and jQuery sinks, React, Angular, Vue, Svelte, Next.js,
// Electron, GraphQL, WebSocket and Socket.IO, prototype pollution, postMessage
// and storage. Node runtime rules are in javascript-node.js.
const { makeRuleSet } = require('../_builder');

const JS = ['javascript', 'typescript'];
const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A03 = 'A03:2021 – Injection';
const A04 = 'A04:2021 – Insecure Design';
const A05 = 'A05:2021 – Security Misconfiguration';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';
const re = (src, flags) => new RegExp(src, flags);

// Attacker-controlled browser values (URL parts, referrer, window.name, message data).
const DOM_SRC = String.raw`\b(?:(?:window|document|self|top|parent)\.)?location\.(?:hash|search|href|pathname)\b|\bdocument\.(?:URL|documentURI|baseURI|referrer)\b|\bwindow\.name\b|\b(?:e|ev|evt|event|msg|message)\.data\b|\bURLSearchParams\b[^;\n]{0,80}\.get\s*\(|\b(?:searchParams|urlParams|queryParams)\.get\s*\(`;
// same, but only values that decide a whole redirect target
const DOM_SRC_Q = String.raw`\b(?:(?:window|document|self|top|parent)\.)?location\.(?:hash|search)\b|\bdocument\.referrer\b|\bwindow\.name\b|\b(?:e|ev|evt|event|msg|message)\.data\b|\bURLSearchParams\b[^;\n]{0,80}\.get\s*\(|\b(?:searchParams|urlParams|queryParams)\.get\s*\(`;
// A value passed through an escaping or sanitizing call.
const ESC = String.raw`\s*[\w$.]{0,40}(?:[eE]scape|[eE]ncode|[sS]anitize|purify|xss)\w{0,20}\s*\(`;

module.exports = [
  // ------------------------------------------------------------------
  // Cookies and sessions
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Insecure Cookie / Session' }, [
    {
      id: 'js-cookie-httponly-false',
      title: 'Cookie explicitly set with httpOnly: false',
      cwe: 'CWE-1004', severity: 'medium', confidence: 'medium',
      pattern: /^(?![^\n]*(?:[cCxX]srf|[CX]SRF))[^\n]*?\bhttpOnly\s*:\s*false\b/,
      description: 'httpOnly: false exposes the cookie to document.cookie, so any cross-site scripting flaw or malicious third-party script can read a session or auth cookie and replay it from another machine. Only non-sensitive cookies meant for scripts (such as a CSRF double-submit token) should do this.',
      remediation: 'Set httpOnly: true on session and authentication cookies; if the front end needs data, expose it through a separate non-secret cookie or an API response.',
      tests: {
        bad: [
          "res.cookie('session', token, { httpOnly: false, secure: true });",
          'app.use(session({ secret: process.env.SESSION_SECRET, cookie: { httpOnly: false } }));',
          "ctx.cookies.set('sid', sid, { httpOnly: false });"
        ],
        good: [
          "ctx.cookies.set('sid', sid, { httpOnly: true, secure: true, sameSite: 'lax' });",
          "res.cookie('XSRF-TOKEN', req.csrfToken(), { httpOnly: false, secure: true, sameSite: 'strict' });"
        ]
      }
    },
    {
      id: 'js-cookie-secure-false',
      title: 'Session or auth cookie set with secure: false',
      cwe: 'CWE-614', severity: 'medium', confidence: 'high',
      spansLines: true, windowSize: 8,
      pattern: /(?:\bcookie\s*:\s*\{|\b(?:res|reply|response)\.(?:cookie|setCookie)\s*\(|\bcookies\.set\s*\(|\bCookies\.set\s*\(|\bcookieSession\s*\(\s*\{|\bsession\s*\(\s*\{)[^}]{0,300}?\bsecure\s*:\s*false\b/,
      description: 'A cookie without the Secure flag is also sent over plain HTTP. One request to an http:// URL (a link, an image, a captive portal) exposes the session identifier to anyone on the network, who can then hijack the session.',
      remediation: 'Set secure: true (or secure: \'auto\' behind a trusted proxy with trust proxy configured) and serve the site only over HTTPS with HSTS.',
      tests: {
        bad: [
          "res.cookie('sid', sessionId, { httpOnly: true, secure: false });",
          { lang: 'javascript', code: 'app.use(session({\n  secret: process.env.SESSION_SECRET,\n  cookie: {\n    httpOnly: true,\n    secure: false,\n  },\n}));', line: 1 },
          "app.use(cookieSession({ name: 'session', keys: [process.env.COOKIE_KEY], secure: false }));"
        ],
        good: [
          "res.cookie('sid', sessionId, { httpOnly: true, secure: true });",
          "const transporter = nodemailer.createTransport({ host: 'smtp.example.com', port: 587, secure: false });",
          "app.use(session({ secret: process.env.SESSION_SECRET, cookie: { secure: process.env.NODE_ENV === 'production' } }));"
        ]
      }
    },
    {
      id: 'js-cookie-samesite-none',
      title: 'Cookie sent on cross-site requests (SameSite=None)',
      cwe: 'CWE-1275', severity: 'low', confidence: 'medium',
      pattern: /\bsameSite\s*:\s*['"]none['"]|;\s*SameSite=None\b/i,
      description: 'SameSite=None makes the browser attach the cookie to requests started by any other site, removing the default Lax protection against cross-site request forgery. Check that the cookie really must work in cross-site iframes or requests and that state-changing routes verify a CSRF token.',
      remediation: 'Use sameSite: \'lax\' or \'strict\' for session cookies; keep \'none\' only for cookies that must be sent cross-site, always with secure: true and CSRF tokens.',
      tests: {
        bad: [
          "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'none' });",
          "res.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; Secure; SameSite=None`);"
        ],
        good: [
          "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });",
          "res.setHeader('Set-Cookie', `sid=${sid}; HttpOnly; Secure; SameSite=Strict`);"
        ]
      }
    },
    {
      id: 'js-cookie-session-unsigned',
      title: 'Client-side session cookie stored without a signature (signed: false)',
      cwe: 'CWE-565', severity: 'high', confidence: 'high', owasp: A08,
      spansLines: true, windowSize: 8,
      pattern: /\b(?:cookieSession|session)\s*\(\s*\{[^}]{0,300}?\bsigned\s*:\s*false\b/,
      description: 'cookie-session and koa-session keep the whole session in the cookie. With signed: false nothing detects edits, so a user can change the cookie to become another user or an administrator.',
      remediation: 'Keep signing enabled with strong keys from the environment (keys: [process.env.COOKIE_KEY]) or store sessions server side.',
      tests: {
        bad: [
          "app.use(cookieSession({ name: 'session', signed: false }));",
          "app.use(session({ key: 'koa.sess', signed: false, maxAge: 86400000 }, app));"
        ],
        good: [
          "app.use(cookieSession({ name: 'session', keys: [process.env.COOKIE_KEY] }));",
          "res.cookie('theme', 'dark', { signed: false });"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A07, category: 'Hardcoded Secrets' }, [
    {
      id: 'js-session-hardcoded-secret',
      title: 'Hardcoded session or cookie signing secret',
      cwe: 'CWE-798', severity: 'high', confidence: 'high',
      spansLines: true, windowSize: 8,
      pattern: /\bcookieParser\s*\(\s*['"][^'"\n]{2,}['"]|\bapp\.keys\s*=\s*\[\s*['"][^'"\n]{2,}['"]|\b(?:cookieSession|expressSession|session)\s*\(\s*\{[^}]{0,300}?\b(?:keys\s*:\s*\[\s*['"][^'"\n]{2,}['"]|secret\s*:\s*(?:\[\s*['"][^'"\n]{2,}['"]|['"](?:[^'"\n]{0,100}[ \t][^'"\n]{0,100}|[^'"\s]{1,3})['"]))/,
      description: 'The secret that signs session cookies is written in the code (often a copied example such as keyboard cat). Anyone who knows it can forge a signed session cookie for any user and bypass authentication.',
      remediation: 'Load signing secrets from the environment or a secret manager (secret: process.env.SESSION_SECRET), use at least 32 random bytes and rotate the committed value.',
      tests: {
        bad: [
          "app.use(session({ secret: 'keyboard cat', resave: false, saveUninitialized: false }));",
          "app.use(cookieParser('my cookie secret'));",
          "app.keys = ['im a newer secret', 'i like turtle'];",
          { lang: 'javascript', code: "app.use(cookieSession({\n  name: 'session',\n  keys: ['session-key-one', 'session-key-two'],\n}));", line: 1 }
        ],
        good: [
          'app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));',
          'app.use(cookieParser(process.env.COOKIE_SECRET));',
          'app.keys = [process.env.KOA_KEY_CURRENT, process.env.KOA_KEY_PREVIOUS];'
        ]
      }
    },
    {
      id: 'js-basic-auth-hardcoded-users',
      title: 'Hardcoded credentials in express-basic-auth users',
      cwe: 'CWE-798', severity: 'high', confidence: 'high',
      spansLines: true, windowSize: 4,
      pattern: /\bbasicAuth\s*\(\s*\{[^;]{0,120}?\busers\s*:\s*\{\s*['"]?[\w$.@-]+['"]?\s*:\s*['"][^'"\n]{3,}['"]/,
      description: 'The user name and password protecting this route are literals in the source. Everyone with access to the repository or the deployed bundle can log in, and the password cannot be changed without a release.',
      remediation: 'Read credentials from the environment (users: { admin: process.env.ADMIN_PASSWORD }) or use an authorizer that checks hashed passwords in a store.',
      tests: {
        bad: [
          "app.use(basicAuth({ users: { admin: 'Adm1n" + "Pass!' }, challenge: true }));",
          { lang: 'javascript', code: "app.use('/metrics', basicAuth({\n  users: { 'ops': 'metr1cs" + "-2024' },\n}));", line: 1 }
        ],
        good: [
          'app.use(basicAuth({ users: { admin: process.env.ADMIN_PASSWORD }, challenge: true }));',
          'app.use(basicAuth({ authorizer: checkCredentials, authorizeAsync: true }));'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // CORS and WebSockets
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'CORS Misconfiguration' }, [
    {
      id: 'js-cors-any-origin-with-credentials',
      title: 'CORS reflects any origin (origin: true) with credentials',
      cwe: 'CWE-942', severity: 'high', confidence: 'high',
      spansLines: true, windowSize: 6,
      pattern: /\borigin\s*:\s*true\b[^}]{0,200}?\bcredentials\s*:\s*true\b|\bcredentials\s*:\s*true\b[^}]{0,200}?\borigin\s*:\s*true\b/,
      description: 'origin: true echoes whatever Origin the browser sends, and credentials: true lets that site read responses made with the victim\'s cookies. Any website the user visits can call the API as the user and read private data.',
      remediation: 'List the allowed origins explicitly (origin: [\'https://app.example.com\']) or validate them against a Set before enabling credentials.',
      tests: {
        bad: [
          'app.use(cors({ origin: true, credentials: true }));',
          'app.enableCors({ credentials: true, origin: true });',
          { lang: 'javascript', code: 'const corsOptions = {\n  origin: true,\n  credentials: true,\n};', line: 2 }
        ],
        good: [
          "app.use(cors({ origin: ['https://app.example.com'], credentials: true }));",
          'app.use(cors({ origin: true }));'
        ]
      }
    },
    {
      id: 'js-cors-origin-reflected',
      title: 'CORS origin callback or header reflects the request Origin',
      cwe: 'CWE-942', severity: 'high', confidence: 'medium',
      pattern: /\borigin\s*:\s*(?:function(?:\s+[\w$]+)?\s*)?\(\s*[\w$]+\s*,\s*([\w$]+)\s*\)\s*(?:=>\s*)?\{?\s*(?:return\s+)?\1\s*\(\s*null\s*,\s*true\s*\)|Access-Control-Allow-Origin['"]\s*,\s*(?:req|request|ctx(?:\.request)?)\.(?:headers?\s*(?:\.origin\b|\[\s*['"]origin['"]\s*\])|get\s*\(\s*['"]origin['"]\s*\)|header\s*\(\s*['"]origin['"]\s*\))/i,
      description: 'Copying the request Origin into Access-Control-Allow-Origin, or an origin callback that always answers true, trusts every website. Combined with cookies or Authorization headers, any page can make authenticated calls and read the responses.',
      remediation: 'Compare the Origin with an allowlist and only then echo it (and add Vary: Origin); never reflect it unconditionally.',
      tests: {
        bad: [
          'app.use(cors({ origin: (origin, callback) => callback(null, true), credentials: true }));',
          "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);",
          "ctx.set('Access-Control-Allow-Origin', ctx.get('Origin'));"
        ],
        good: [
          'app.use(cors({ origin: (origin, callback) => callback(null, ALLOWED_ORIGINS.includes(origin)), credentials: true }));',
          "res.setHeader('Access-Control-Allow-Origin', 'https://app.example.com');"
        ]
      }
    },
    {
      id: 'js-cors-origin-substring-check',
      title: 'CORS Origin validated with a substring or suffix match',
      cwe: 'CWE-942', severity: 'medium', confidence: 'high',
      pattern: /(?<!\b(?:e|ev|evt|event|msg|message|messageEvent)\.)\borigin\s*\.\s*(?:includes|indexOf|endsWith|startsWith|match|search)\s*\(\s*['"`](?:https?:\/\/)?(?!\.)[\w-]+\.[\w.-]+['"`]\s*\)/,
      description: 'origin.endsWith(\'example.com\') accepts https://attackerexample.com and includes() or startsWith() accept https://example.com.attacker.net, so an attacker registers such a domain and passes the CORS check with the victim\'s cookies.',
      remediation: 'Parse the origin and compare it exactly against a Set of allowed origins, or require hostname === \'example.com\' || hostname.endsWith(\'.example.com\').',
      tests: {
        bad: [
          "origin: (origin, cb) => cb(null, !origin || origin.endsWith('example.com')),",
          "if (req.headers.origin.includes('mycompany.com')) res.setHeader('Access-Control-Allow-Credentials', 'true');"
        ],
        good: [
          'origin: (origin, cb) => cb(null, !origin || ALLOWED_ORIGINS.has(origin)),',
          "if (origin === 'https://app.example.com' || origin.endsWith('.example.com')) return true;"
        ]
      }
    },
    {
      id: 'js-socketio-cors-any-origin',
      title: 'Socket.IO server accepts connections from any origin',
      cwe: 'CWE-1385', severity: 'medium', confidence: 'medium',
      spansLines: true, windowSize: 8,
      pattern: /(?:\bnew\s+(?:Server|SocketIOServer|IOServer)|\b(?:io|socketIo|socketIO|socketio)|require\s*\(\s*['"]socket\.io['"]\s*\))\s*\([^;]{0,200}?\bcors\s*:\s*\{\s*origin\s*:\s*(?:['"]\*['"]|true\b)/,
      description: 'cors origin \'*\' or true lets pages on any site open a Socket.IO connection. If the socket authenticates with cookies, a malicious page can hijack the user\'s real-time session (cross-site WebSocket hijacking) and read or send messages.',
      remediation: 'Set cors.origin to the exact front-end origins and authenticate sockets with a token checked in io.use() middleware.',
      tests: {
        bad: [
          "const io = new Server(httpServer, { cors: { origin: '*' } });",
          "const io = require('socket.io')(server, { cors: { origin: true, credentials: true } });"
        ],
        good: [
          "const io = new Server(httpServer, { cors: { origin: ['https://app.example.com'], credentials: true } });",
          'const io = new Server(httpServer);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'CSRF' }, [
    {
      id: 'js-websocket-server-no-origin-check',
      title: 'WebSocket server created without an Origin check (verifyClient)',
      cwe: 'CWE-1385', severity: 'medium', confidence: 'low',
      spansLines: true, windowSize: 12,
      pattern: /\bnew\s+(?:WebSocket\.Server|WebSocketServer|WS\.Server|ws\.Server)\s*\(\s*\{(?![\s\S]{0,400}?\b(?:verifyClient|noServer)\b)/,
      description: 'Browsers do not apply the same-origin policy to WebSockets. Without a verifyClient Origin check, any website can open a socket to this server with the user\'s cookies and act as the user. Check whether the upgrade is validated elsewhere or the socket uses token authentication.',
      remediation: 'Pass verifyClient: ({ origin }) => ALLOWED_ORIGINS.has(origin), or use noServer: true and check Origin and authentication in the HTTP upgrade handler.',
      tests: {
        bad: [
          'const wss = new WebSocketServer({ port: 8080 });',
          "const wss = new WebSocket.Server({ server: httpServer, path: '/live' });"
        ],
        good: [
          'const wss = new WebSocketServer({ server: httpServer, verifyClient: ({ origin }) => ALLOWED_ORIGINS.has(origin) });',
          'const wss = new WebSocketServer({ noServer: true });'
        ]
      }
    },
    {
      id: 'js-csrf-protection-disabled',
      title: 'CSRF protection disabled in framework configuration',
      cwe: 'CWE-352', severity: 'medium', confidence: 'medium',
      pattern: /\b(?:csrf|csrfPrevention)\s*:\s*(?:false\b|\{\s*enabled\s*:\s*false\b)/,
      description: 'Turning off the framework\'s CSRF defence (Sails csrf, AdonisJS shield csrf, Apollo csrfPrevention) lets any website submit forms or simple requests with the user\'s cookies, changing email addresses, passwords or making purchases on their behalf.',
      remediation: 'Keep CSRF protection on (csrf: true, csrfPrevention: true) and exempt only endpoints that authenticate with headers rather than cookies.',
      tests: {
        bad: [
          'module.exports.security = { csrf: false };',
          'const server = new ApolloServer({ typeDefs, resolvers, csrfPrevention: false });',
          '  csrf: { enabled: false },'
        ],
        good: [
          'module.exports.security = { csrf: true };',
          'const server = new ApolloServer({ typeDefs, resolvers, csrfPrevention: true });'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Security headers (Helmet, CSP)
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-helmet-csp-disabled',
      title: 'Content Security Policy disabled in Helmet',
      cwe: 'CWE-693', severity: 'medium', confidence: 'high',
      pattern: /\bcontentSecurityPolicy\s*:\s*false\b/,
      description: 'Without a Content-Security-Policy header the browser runs any injected inline script or script from any host, so every HTML injection bug becomes full cross-site scripting.',
      remediation: 'Keep Helmet\'s CSP and adjust its directives (defaultSrc, scriptSrc with nonces) instead of switching it off.',
      tests: {
        bad: [
          'app.use(helmet({ contentSecurityPolicy: false }));',
          'await fastify.register(helmet, { contentSecurityPolicy: false });'
        ],
        good: [
          "app.use(helmet({ contentSecurityPolicy: { directives: { defaultSrc: [\"'self'\"] } } }));",
          'app.use(helmet());'
        ]
      }
    },
    {
      id: 'js-helmet-frameguard-disabled',
      title: 'X-Frame-Options disabled in Helmet',
      cwe: 'CWE-1021', severity: 'medium', confidence: 'medium', category: 'Clickjacking',
      pattern: /\b(?:frameguard|xFrameOptions)\s*:\s*false\b/,
      description: 'Without X-Frame-Options (and without a CSP frame-ancestors directive) any site can load these pages in an invisible iframe and trick users into clicking buttons such as delete, transfer or grant access.',
      remediation: 'Keep frameguard (action: \'deny\' or \'sameorigin\') or set CSP frame-ancestors to the origins allowed to embed the app.',
      tests: {
        bad: [
          'app.use(helmet({ frameguard: false }));',
          'app.use(helmet({ xFrameOptions: false }));'
        ],
        good: [
          "app.use(helmet({ frameguard: { action: 'deny' } }));",
          "app.use(helmet({ xFrameOptions: { action: 'sameorigin' } }));"
        ]
      }
    },
    {
      id: 'js-helmet-hsts-disabled',
      title: 'HTTP Strict Transport Security disabled or set to max-age 0',
      cwe: 'CWE-319', severity: 'medium', confidence: 'medium', category: 'Insecure Transport',
      pattern: /\b(?:hsts|strictTransportSecurity)\s*:\s*(?:false\b|\{[^}\n]{0,100}\bmaxAge\s*:\s*0\b)|\bhelmet\.hsts\s*\(\s*\{[^}\n]{0,100}\bmaxAge\s*:\s*0\b/,
      description: 'Without HSTS the browser still tries http:// first, so an attacker on the network can strip TLS (sslstrip) on the first request and capture credentials and cookies. Check whether a proxy in front of the app already sends the header.',
      remediation: 'Send Strict-Transport-Security with maxAge of at least 15552000 (180 days) and includeSubDomains, from Helmet or from the TLS terminating proxy.',
      tests: {
        bad: [
          'app.use(helmet({ hsts: false }));',
          'app.use(helmet({ strictTransportSecurity: { maxAge: 0 } }));',
          'app.use(helmet.hsts({ maxAge: 0 }));'
        ],
        good: [
          'app.use(helmet({ hsts: { maxAge: 31536000, includeSubDomains: true } }));',
          'app.use(helmet.hsts({ maxAge: 15552000 }));'
        ]
      }
    },
    {
      id: 'js-helmet-nosniff-disabled',
      title: 'X-Content-Type-Options: nosniff disabled in Helmet',
      cwe: 'CWE-693', severity: 'low', confidence: 'high',
      pattern: /\b(?:noSniff|xContentTypeOptions)\s*:\s*false\b/,
      description: 'Without nosniff, browsers may guess the type of a response and execute an uploaded text or image file as script or HTML, turning file uploads into cross-site scripting.',
      remediation: 'Keep Helmet\'s noSniff (the default) and serve every response with an accurate Content-Type.',
      tests: {
        bad: [
          'app.use(helmet({ noSniff: false }));',
          'app.use(helmet({ xContentTypeOptions: false }));'
        ],
        good: [
          'app.use(helmet({ noSniff: true }));',
          'app.use(helmet());'
        ]
      }
    },
    {
      id: 'js-csp-unsafe-inline-script',
      title: "Content Security Policy allows 'unsafe-inline' or 'unsafe-eval' scripts",
      cwe: 'CWE-693', severity: 'medium', confidence: 'high',
      spansLines: true, windowSize: 6,
      pattern: /\b(?:scriptSrc|script-src|defaultSrc|default-src)\b(?![^;\]]{0,300}?(?:nonce-|'sha(?:256|384|512)-|strict-dynamic))[^;\]]{0,300}?'unsafe-(?:inline|eval)'/,
      description: "'unsafe-inline' in script-src (or default-src) lets injected <script> blocks and event handlers run, and 'unsafe-eval' re-enables eval and new Function. The policy then no longer stops cross-site scripting.",
      remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from script-src; allow inline scripts with per-request nonces or hashes ('nonce-...', 'strict-dynamic') and move code out of event handler attributes.",
      tests: {
        bad: [
          "      scriptSrc: [\"'self'\", \"'unsafe-inline'\"],",
          "res.setHeader('Content-Security-Policy', \"default-src 'self' 'unsafe-inline' 'unsafe-eval'\");",
          { lang: 'javascript', code: "scriptSrc: [\n  \"'self'\",\n  \"'unsafe-eval'\",\n],", line: 1 }
        ],
        good: [
          "      scriptSrc: [\"'self'\", (req, res) => `'nonce-${res.locals.cspNonce}'`],",
          "res.setHeader('Content-Security-Policy', \"default-src 'self'; style-src 'self' 'unsafe-inline'\");"
        ]
      }
    },
    {
      id: 'js-express-static-dotfiles-allow',
      title: 'Static file server allows dotfiles (.env, .git)',
      cwe: 'CWE-538', severity: 'high', confidence: 'high',
      pattern: /\bdotfiles\s*:\s*['"]allow['"]/,
      description: 'dotfiles: \'allow\' serves hidden files such as .env, .git/config, .npmrc or .htpasswd from the static folder, which typically contain credentials or let attackers download the source history.',
      remediation: 'Keep the default dotfiles: \'ignore\' (or \'deny\'), serve a dedicated public folder, and expose /.well-known through a separate route if needed.',
      tests: {
        bad: [
          "app.use(express.static('public', { dotfiles: 'allow' }));",
          "app.use(serveStatic(root, { dotfiles: 'allow', index: false }));"
        ],
        good: [
          "app.use(express.static('public', { dotfiles: 'ignore' }));",
          "app.use(express.static('public'));"
        ]
      }
    },
    {
      id: 'js-static-serves-project-root',
      title: 'Static middleware serves the project or source directory',
      cwe: 'CWE-552', severity: 'medium', confidence: 'high',
      pattern: /\b(?:express\.static|serveStatic|koaStatic|serve)\s*\(\s*(?:__dirname|process\.cwd\s*\(\s*\)|['"]\.\/?['"]|path\.(?:join|resolve)\s*\(\s*__dirname\s*(?:,\s*['"]\.\.?\/?['"]\s*)?\))\s*[,)]/,
      description: 'Serving __dirname, the working directory or its parent publishes the server source code, package files, configuration and anything else in the project folder to every visitor.',
      remediation: 'Serve only a dedicated build or public folder: express.static(path.join(__dirname, \'public\')).',
      tests: {
        bad: [
          'app.use(express.static(__dirname));',
          'app.use(serve(process.cwd()));',
          "app.use(express.static(path.join(__dirname, '..')));"
        ],
        good: [
          "app.use(express.static(path.join(__dirname, 'public')));",
          "app.use(serve(path.resolve(__dirname, 'dist')));"
        ]
      }
    },
    {
      id: 'js-serve-index-directory-listing',
      title: 'Directory listing enabled with serve-index',
      cwe: 'CWE-548', severity: 'low', confidence: 'medium',
      pattern: /\bserveIndex\s*\(/,
      description: 'serve-index lists every file of the folder, revealing backups, logs, exports and internal file names that would otherwise stay hidden. Check that the folder contains nothing sensitive and that the route requires authentication.',
      remediation: 'Remove serveIndex and link to the files that should be public, or protect the route with authentication.',
      tests: {
        bad: [
          "app.use('/files', express.static(dir), serveIndex(dir, { icons: true }));",
          "app.use('/logs', serveIndex('/var/log/app'));"
        ],
        good: [
          "app.use('/files', express.static(dir));",
          'const serveIndexOptions = { icons: true };'
        ]
      }
    },
    {
      id: 'js-trust-proxy-all',
      title: 'Proxy headers trusted from any source (trust proxy true)',
      cwe: 'CWE-348', severity: 'low', confidence: 'medium',
      pattern: /\.set\s*\(\s*['"]trust proxy['"]\s*,\s*true\s*\)|\btrustProxy\s*:\s*true\b|\bapp\.proxy\s*=\s*true\b/,
      description: 'Trusting every proxy makes req.ip and req.protocol come from X-Forwarded-For and X-Forwarded-Proto, which any client can send. Attackers spoof their IP to bypass rate limits and IP allowlists and to falsify audit logs.',
      remediation: 'Trust only your own proxies: app.set(\'trust proxy\', 1) for one hop, or the proxy subnets (\'10.0.0.0/8\'); set Fastify trustProxy and Koa maxIpsCount the same way.',
      tests: {
        bad: [
          "app.set('trust proxy', true);",
          'const app = Fastify({ trustProxy: true });',
          'app.proxy = true;'
        ],
        good: [
          "app.set('trust proxy', 1);",
          "const app = Fastify({ trustProxy: '10.0.0.0/8' });"
        ]
      }
    },
    {
      id: 'js-graphql-introspection-ide-enabled',
      title: 'GraphQL introspection or IDE explicitly enabled',
      cwe: 'CWE-200', severity: 'low', confidence: 'medium',
      pattern: /\b(?:introspection|playground|graphiql)\s*:\s*true\b/,
      description: 'Introspection and GraphiQL or Playground publish the full schema, including admin mutations and fields that are not linked from the UI, which maps the attack surface for attackers. Check that this configuration is limited to development.',
      remediation: 'Tie these options to the environment (introspection: process.env.NODE_ENV !== \'production\') and rely on persisted queries or an allowlist in production.',
      tests: {
        bad: [
          'const server = new ApolloServer({ typeDefs, resolvers, introspection: true });',
          "app.use('/graphql', graphqlHTTP({ schema, graphiql: true }));"
        ],
        good: [
          "const server = new ApolloServer({ typeDefs, resolvers, introspection: process.env.NODE_ENV !== 'production' });",
          "app.use('/graphql', graphqlHTTP({ schema, graphiql: false }));"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Error handling
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Improper Error Handling' }, [
    {
      id: 'js-errorhandler-without-env-check',
      title: 'Development error handler enabled without an environment check',
      cwe: 'CWE-209', severity: 'low', confidence: 'medium',
      pattern: /^(?![^\n]*(?:NODE_ENV|development|isDev|isDevelopment|__DEV__))[^\n]*?\b(?:app|router|server)\.use\s*\(\s*errorhandler\s*\(|\b(?:showStack|dumpExceptions)\s*:\s*true\b/,
      description: 'The errorhandler middleware (and the old showStack or dumpExceptions options) sends full stack traces, file paths and error messages to the client. The package is meant for development only; in production it helps attackers map the code.',
      remediation: 'Register it only when process.env.NODE_ENV === \'development\' and return a generic message with a request id in production.',
      tests: {
        bad: [
          'app.use(errorhandler());',
          'app.use(express.errorHandler({ showStack: true, dumpExceptions: true }));'
        ],
        good: [
          "if (process.env.NODE_ENV === 'development') app.use(errorhandler());",
          "app.use((err, req, res, next) => res.status(500).json({ error: 'Internal error' }));"
        ]
      }
    },
    {
      id: 'js-error-stack-in-response',
      title: 'Error stack trace sent in an HTTP response',
      cwe: 'CWE-209', severity: 'low', confidence: 'high',
      pattern: /^(?![^\n]*(?:NODE_ENV|production|development|isDev|isProd|__DEV__))[^\n]*?(?:\b(?:res|reply)\.(?:status|code)\s*\(\s*\d{3}\s*\)\s*\.(?:send|json|end|write)\s*\([^;\n]{0,120}\b(?:err|error|e|ex|exception)\.stack\b|\b(?:res|reply)\.(?:send|json|end|write)\s*\((?!\s*err(?:or)?\.stack\b)[^;\n]{0,120}\b(?:err|error|e|ex|exception)\.stack\b|\bctx\.body\s*=\s*[^;\n]{0,120}\b(?:err|error|e|ex)\.stack\b)/,
      description: 'Stack traces reveal file paths, framework and library versions, and sometimes query fragments or secrets in error messages, which helps attackers find known vulnerabilities and tune injection payloads.',
      remediation: 'Log the stack on the server and return a generic message with a correlation id; include details only when NODE_ENV is development.',
      tests: {
        bad: [
          'res.status(500).json({ message: err.message, stack: err.stack });',
          'ctx.body = { error: err.message, trace: err.stack };',
          'reply.code(500).send({ error: error.stack });'
        ],
        good: [
          "res.status(500).json({ message: 'Internal server error', requestId });",
          "res.status(500).json({ message: err.message, stack: process.env.NODE_ENV === 'production' ? undefined : err.stack });"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Redirects
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Open Redirect' }, [
    {
      id: 'js-redirect-request-value',
      title: 'Redirect target taken from the request (status, template, Koa, Fastify, Referer)',
      cwe: 'CWE-601', severity: 'medium', confidence: 'high',
      pattern: /(?!res\.redirect\s*\(\s*req\.(?:query|body|params)\b)\b(?:res|reply|ctx|response)\.redirect\s*\(\s*(?:\d{3}\s*,\s*)?(?:`\$\{\s*)?(?:(?:req|request|ctx\.request)\.(?:query|body|params)\b|ctx\.(?:query|params)\b|(?:req|request|ctx(?:\.request)?)\.(?:get\s*\(\s*['"]referr?er['"]|headers?\s*(?:\.referr?er\b|\[\s*['"]referr?er['"]\s*\])))/i,
      description: 'The redirect destination comes straight from the request, so a link to this site can bounce users to an attacker page that looks trusted (phishing, OAuth token theft) or to a javascript: URL in some clients.',
      remediation: 'Redirect only to relative paths that start with a single / (reject // and \\), or map a short key to a fixed list of destinations.',
      tests: {
        bad: [
          'res.redirect(301, req.query.next);',
          'res.redirect(`${req.query.returnTo}`);',
          'ctx.redirect(ctx.query.next);',
          "res.redirect(req.get('Referer'));",
          'reply.redirect(request.query.url);'
        ],
        good: [
          "res.redirect(safeRedirect(req.query.next, '/dashboard'));",
          "res.redirect(req.baseUrl + '/login');",
          "ctx.redirect('/login');"
        ]
      }
    },
    {
      id: 'js-dom-open-redirect-location-source',
      title: 'Browser navigation to a URL taken from the query, hash, referrer or a message',
      cwe: 'CWE-601', severity: 'medium', confidence: 'high',
      pattern: re(String.raw`\blocation(?:\.href)?\s*=(?!=)\s*(?:decodeURIComponent\s*\(\s*|new\s+URL\s*\(\s*|new\s+)?(?:${DOM_SRC_Q})|\blocation\.(?:assign|replace)\s*\(\s*(?:decodeURIComponent\s*\(\s*|new\s+URL\s*\(\s*|new\s+)?(?:${DOM_SRC_Q})`),
      description: 'The page navigates to a URL read from ?next=, the fragment, document.referrer or a postMessage payload. A crafted link sends users to a phishing site under the trusted domain, and a javascript: value runs script in the page (DOM XSS).',
      remediation: 'Accept only relative paths that start with a single / (reject //, \\ and schemes), or look the destination up in a fixed map; parse with new URL() and compare the origin before navigating.',
      tests: {
        bad: [
          "window.location.href = new URLSearchParams(location.search).get('next');",
          'location.assign(decodeURIComponent(location.hash.slice(1)));',
          'window.location = event.data.redirectUrl;'
        ],
        good: [
          "window.location.href = '/search' + location.search;",
          'if (isSafePath(next)) location.assign(next);'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Server-side rendering and template engines
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Path Traversal' }, [
    {
      id: 'js-render-request-view-name',
      title: 'Template name passed to render() taken from the request',
      cwe: 'CWE-22', severity: 'high', confidence: 'high',
      pattern: /\b(?:res|ctx)\.render\s*\(\s*(?:`[^`\n]*\$\{\s*|(?:"[^"\n]*"|'[^'\n]*')\s*\+\s*)?(?:(?:req|request|ctx\.request)\.(?:params|query|body)|ctx\.(?:params|query))\b/,
      description: 'The view name decides which file the template engine loads and executes. A value from the request can use ../ to render arbitrary templates or files from disk, expose internal admin views, or execute an uploaded file as a template.',
      remediation: 'Map request values to a fixed set of view names (const VIEWS = { home: \'home\', faq: \'faq\' }) and fall back to a 404 view for anything else.',
      tests: {
        bad: [
          'res.render(req.params.page);',
          'res.render(`pages/${req.query.p}`);',
          "await ctx.render('themes/' + ctx.query.theme);"
        ],
        good: [
          "res.render(PAGES[req.params.page] || 'not-found');",
          "res.render('profile', { user });"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Server-Side Template Injection' }, [
    {
      id: 'js-render-request-object-as-locals',
      title: 'Whole request query or body passed to render() as template data',
      cwe: 'CWE-1336', severity: 'high', confidence: 'high',
      pattern: /\b(?:res|ctx)\.render\s*\(\s*[^,\n]{1,120},\s*(?:(?:(?:req|request|ctx\.request)\.(?:query|body|params)|ctx\.(?:query|params))\s*[,)]|\{\s*\.\.\.(?:(?:req|request|ctx\.request)\.(?:query|body|params)|ctx\.(?:query|params))\b)/,
      description: 'EJS, hbs and other Express engines read render options (settings, view options, outputFunctionName, layout) from the data object. Passing the whole query or body lets an attacker set them: remote code execution in EJS before 3.1.7 (CVE-2022-29078) and file inclusion through layout in Handlebars views.',
      remediation: 'Pass only the fields the template needs, copied into a new object ({ q: String(req.query.q) }), and keep EJS and view engines up to date.',
      tests: {
        bad: [
          "res.render('search', req.query);",
          "res.render('profile', { ...req.body, user });",
          "await ctx.render('results', ctx.query);"
        ],
        good: [
          "res.render('search', { q: String(req.query.q || '') });",
          "res.render('profile', { user, theme: settings.theme });"
        ]
      }
    },
    {
      id: 'js-handlebars-proto-access',
      title: 'Handlebars prototype property or method access allowed',
      cwe: 'CWE-1336', severity: 'high', confidence: 'high',
      pattern: /\ballowProto(?:Properties|Methods)ByDefault\s*:\s*true\b/,
      description: 'Handlebars blocks access to prototype properties since 4.6 because templates could reach constructor and __proto__ to execute code (CVE-2019-19919, CVE-2021-23369). allowProtoPropertiesByDefault or allowProtoMethodsByDefault re-opens that path for any template an attacker can influence.',
      remediation: 'Remove the flags and pass plain data objects (toJSON() or lean() for ORM models), or allow individual properties with allowedProtoProperties.',
      tests: {
        bad: [
          'const html = template(data, { allowProtoPropertiesByDefault: true });',
          '  runtimeOptions: { allowProtoMethodsByDefault: true },'
        ],
        good: [
          'const html = template(data, { allowedProtoProperties: { fullName: true } });',
          'const html = template(user.toJSON());'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'XSS' }, [
    {
      id: 'js-handlebars-noescape',
      title: 'Handlebars HTML escaping disabled (noEscape: true)',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: /\bnoEscape\s*:\s*true\b/,
      description: 'noEscape makes every {{value}} output raw HTML, so any user controlled string rendered by these templates can inject script and take over the session of whoever views the page.',
      remediation: 'Remove noEscape and use triple braces {{{ }}} only for HTML that has been sanitized with DOMPurify or a similar library.',
      tests: {
        bad: [
          'const template = Handlebars.compile(source, { noEscape: true });',
          "app.engine('hbs', engine({ extname: '.hbs', compilerOptions: { noEscape: true } }));"
        ],
        good: [
          'const template = Handlebars.compile(source);',
          'const template = Handlebars.compile(source, { strict: true });'
        ]
      }
    },
    {
      id: 'js-handlebars-safestring-built',
      title: 'Handlebars SafeString built from unescaped values',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /\bnew\s+(?:Handlebars\.|handlebars\.|hbs\.handlebars\.)?SafeString\s*\((?![^\n]{0,300}\bescapeExpression\b)\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)/,
      description: 'SafeString tells Handlebars the markup is already escaped. Building it by concatenating values inserts them as raw HTML, so a helper that wraps user data this way reintroduces cross-site scripting.',
      remediation: 'Escape each value with Handlebars.escapeExpression() before concatenating, or return a plain string and let the template escape it.',
      tests: {
        bad: [
          "return new Handlebars.SafeString('<a href=\"' + url + '\">' + text + '</a>');",
          'return new SafeString(`<span class="badge">${label}</span>`);'
        ],
        good: [
          "return new Handlebars.SafeString('<a href=\"' + Handlebars.escapeExpression(url) + '\">' + Handlebars.escapeExpression(text) + '</a>');",
          "return new Handlebars.SafeString('<hr class=\"divider\">');"
        ]
      }
    },
    {
      id: 'js-template-autoescape-disabled',
      title: 'Template engine auto-escaping disabled',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: /\bauto[eE]scape\s*:\s*false\b/,
      description: 'autoescape: false (Nunjucks, Swig, Twig.js) or autoEscape: false (Eta) prints every variable as raw HTML, so user data rendered anywhere in the templates becomes cross-site scripting unless each output is escaped by hand.',
      remediation: 'Keep auto-escaping on and mark only trusted, sanitized HTML as safe with the engine\'s safe filter.',
      tests: {
        bad: [
          "nunjucks.configure('views', { autoescape: false, express: app });",
          'const eta = new Eta({ views: viewsDir, autoEscape: false });'
        ],
        good: [
          "nunjucks.configure('views', { autoescape: true, express: app });",
          'const eta = new Eta({ views: viewsDir });'
        ]
      }
    },
    {
      id: 'js-mustache-escape-disabled',
      title: 'Mustache escape function replaced with a pass-through',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: /\b[mM]ustache\.escape\s*=\s*(?:function(?:\s+[\w$]+)?\s*\(\s*([\w$]+)\s*\)\s*\{\s*return\s+\1\s*;?\s*\}|\(\s*([\w$]+)\s*\)\s*=>\s*\2\s*(?:[;,)]|$)|([\w$]+)\s*=>\s*\3\s*(?:[;,)]|$))/,
      description: 'Overriding Mustache.escape with a function that returns its input disables escaping for every {{variable}} in every template, so any user data rendered with Mustache becomes script injection.',
      remediation: 'Keep the default escape function and use triple mustaches {{{ }}} only for sanitized HTML.',
      tests: {
        bad: [
          'Mustache.escape = (text) => text;',
          'Mustache.escape = function (value) { return value; };'
        ],
        good: [
          'Mustache.escape = (text) => escapeHtml(text);',
          'const html = Mustache.render(template, view);'
        ]
      }
    },
    {
      id: 'js-serialize-javascript-unsafe',
      title: 'serialize-javascript called with unsafe: true',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: /\bserialize\s*\([^;\n]{0,150}\bunsafe\s*:\s*true\b/,
      description: 'unsafe: true skips the escaping of <, > and / that keeps serialized state from closing a <script> tag. A string such as </script><script>alert(1)</script> in the data then runs as script in the rendered page.',
      remediation: 'Drop the unsafe option (serialize(data, { isJSON: true })) whenever the output is embedded in HTML.',
      tests: {
        bad: [
          'const state = serialize(initialState, { unsafe: true });',
          'const html = `<script>window.__DATA__ = ${serialize(data, { isJSON: true, unsafe: true })}</script>`;'
        ],
        good: [
          'const state = serialize(initialState, { isJSON: true });',
          'const state = serialize(initialState);'
        ]
      }
    },
    {
      id: 'js-ssr-json-in-script',
      title: 'JSON.stringify output embedded in an inline <script> without escaping',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /<script\b[^>\n]{0,100}>[^\n]{0,200}(?:\$\{\s*|['"]\s*\+\s*)JSON\.stringify\s*\((?![^\n]{0,300}\.replace\s*\(\s*\/[^\/\n]{0,10}<)/,
      description: 'JSON.stringify does not escape < or /, so a value containing </script> ends the script block and the rest of the string is parsed as HTML: stored user data in server-rendered state becomes cross-site scripting.',
      remediation: 'Serialize with serialize-javascript or devalue, or replace < with \\u003c in the JSON before embedding it in the page.',
      tests: {
        bad: [
          'const html = `<script>window.__STATE__ = ${JSON.stringify(store.getState())};</script>`;',
          "html += '<script>var config = ' + JSON.stringify(config) + ';</script>';"
        ],
        good: [
          'const html = `<script>window.__STATE__ = ${serialize(store.getState(), { isJSON: true })};</script>`;',
          'const html = `<script>window.__STATE__ = ${JSON.stringify(state).replace(/</g, "\\\\u003c")};</script>`;'
        ]
      }
    },
    {
      id: 'js-html-response-built',
      title: 'HTML response built with unescaped values (res.status().send, ctx.body, reply.send)',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: re(String.raw`(?:\bres\.status\s*\(\s*\d{3}\s*\)\s*\.(?:send|end)|\breply(?:\.(?:code|status|type|header)\s*\([^)\n]{0,60}\)){0,3}\.send|\bctx\.body\s*=)\s*(?:\(\s*)?(?:\`[^\`\n]{0,200}<[a-zA-Z][^\`\n]{0,300}\$\{(?!${ESC})|"[^"\n]{0,200}<[a-zA-Z][^"\n]{0,300}"\s*\+(?!${ESC})|'[^'\n]{0,200}<[a-zA-Z][^'\n]{0,300}'\s*\+(?!${ESC}))`),
      description: 'HTML markup is assembled with values inserted without escaping and sent as the response. If any value comes from the request or the database, it can carry <script> or event handler attributes that run in the victim\'s browser.',
      remediation: 'Render through a template engine with auto-escaping, or escape every value with a library such as escape-html or he before inserting it into markup.',
      tests: {
        bad: [
          'res.status(404).send(`<h1>Not found: ${req.path}</h1>`);',
          'ctx.body = `<p>Hello ${ctx.query.name}</p>`;',
          "reply.type('text/html').send('<div>' + comment.body + '</div>');"
        ],
        good: [
          'res.status(404).send(`<h1>Not found: ${escapeHtml(req.path)}</h1>`);',
          'ctx.body = `<p>Hello ${he.encode(ctx.query.name)}</p>`;',
          "res.status(200).send('<h1>OK</h1>');"
        ]
      }
    },

    // --------------------------------------------------------------
    // DOM and jQuery
    // --------------------------------------------------------------
    {
      id: 'js-dom-xss-jquery-sink-dom-source',
      title: 'jQuery HTML sink or selector fed from the URL, referrer or a message',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: re(String.raw`(?:(?:\$|\bjQuery)\s*\([^)\n]{0,100}\)\s*\.|\$\w{1,40}\.)(?:html|append|prepend|after|before|replaceWith|wrap|wrapAll|wrapInner)\s*\([^;\n]{0,150}?(?:${DOM_SRC})|(?:\$|\bjQuery)\s*\(\s*(?:decodeURIComponent\s*\(\s*)?(?:(?:window|document)\.)?location\.hash\b`),
      description: 'Values from location, document.referrer, window.name or postMessage are controlled by whoever crafts the link or the sending page. jQuery .html(), .append() and $(string) parse them as HTML, so a crafted URL runs script in the victim\'s session (DOM-based XSS).',
      remediation: 'Insert untrusted values with .text() or .val(), look elements up with document.getElementById() instead of $(location.hash), and sanitize any HTML with DOMPurify.',
      tests: {
        bad: [
          "$('#results').html('Results for ' + decodeURIComponent(location.search.slice(3)));",
          '$el.append(window.name);',
          "$(location.hash).addClass('active');",
          "$('#msg').html(event.data.message);"
        ],
        good: [
          "$('#results').text('Results for ' + params.get('q'));",
          "$(document.getElementById(location.hash.slice(1))).addClass('active');",
          "$('#msg').text(event.data.message);"
        ]
      }
    },
    {
      id: 'js-dom-xss-sink-dom-source',
      title: 'DOM sink (insertAdjacentHTML, script src, setTimeout) fed from the URL or a message',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: re(String.raw`(?:\.insertAdjacentHTML\s*\([^,\n]{1,40},(?!\s*\`)|\b[\w$]{0,30}[sS]cript[\w$]{0,30}\.src\s*=(?!=))[^;\n]{0,150}?(?:${DOM_SRC})|\bset(?:Timeout|Interval)\s*\(\s*(?:decodeURIComponent\s*\(\s*)?(?:\b(?:(?:window|document)\.)?location\.(?:hash|search|href)\b|\bwindow\.name\b|\b(?:e|ev|evt|event|msg|message)\.data\b)`),
      description: 'A value from the URL, the referrer, window.name or a postMessage payload is parsed as HTML, loaded as a script URL or evaluated as code by setTimeout. Anyone who sends the victim a link or runs a page that messages this one can execute script in the application\'s origin.',
      remediation: 'Use insertAdjacentText or textContent for data, load scripts only from a fixed allowlist of URLs, pass functions (not strings) to setTimeout, and validate message origins and payloads.',
      tests: {
        bad: [
          "el.insertAdjacentHTML('beforeend', decodeURIComponent(location.hash.slice(1)));",
          "script.src = new URLSearchParams(location.search).get('plugin');",
          'setTimeout(location.hash.substring(1), 0);',
          "panel.insertAdjacentHTML('afterbegin', event.data.html);"
        ],
        good: [
          "el.insertAdjacentText('beforeend', decodeURIComponent(location.hash.slice(1)));",
          "script.src = '/static/plugins/' + encodeURIComponent(pluginName) + '.js';",
          'setTimeout(() => render(location.hash), 0);'
        ]
      }
    },
    {
      id: 'js-dom-innerhtml-append-or-outerhtml',
      title: 'innerHTML += or outerHTML assigned from unescaped data',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /\.(?:innerHTML\s*\+=|outerHTML\s*\+?=(?!=))(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*;?\s*$)(?![^;\n]{0,200}\b(?:DOMPurify|sanitize\w*|escape\w*|purify)\b)/,
      description: 'Appending to innerHTML or replacing outerHTML parses the string as HTML. When it contains user data (names, comments, API fields), injected markup such as <img src=x onerror=...> runs script in the page.',
      remediation: 'Build elements with document.createElement() and textContent, or pass the markup through DOMPurify.sanitize() before assigning it.',
      tests: {
        bad: [
          "list.innerHTML += '<li>' + item.name + '</li>';",
          'card.outerHTML = `<div class="card">${user.bio}</div>`;'
        ],
        good: [
          "list.innerHTML += '<li class=\"empty\">No results</li>';",
          'card.outerHTML = DOMPurify.sanitize(markup);',
          "list.innerHTML += '<li>' + escapeHtml(item.name) + '</li>';"
        ]
      }
    },
    {
      id: 'js-javascript-url-built',
      title: 'javascript: URL built from data in href, src or action',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: /(?:\b(?:href|src|action|formAction|formaction|xlinkHref)\s*=\s*(?:\{\s*)?|\.(?:href|src|action)\s*=\s*|\bsetAttribute\s*\(\s*['"](?:href|src|action|formaction|xlink:href)['"]\s*,\s*)(?:`javascript:[^`\n]*\$\{|(?:"javascript:[^"\n]*"|'javascript:[^'\n]*')\s*\+)/i,
      description: 'Values inserted into a javascript: URL are executed as code when the link is followed. A quote or parenthesis in the value breaks out of the intended call and runs arbitrary script in the page.',
      remediation: 'Attach behaviour with event listeners (onClick={() => open(item.id)}) and keep href for real URLs built with encodeURIComponent.',
      tests: {
        bad: [
          '<a href={`javascript:openItem(${item.id})`}>Open</a>',
          'link.href = \'javascript:load("\' + name + \'")\';',
          "a.setAttribute('href', 'javascript:go(' + id + ')');"
        ],
        good: [
          '<a href="#" onClick={() => openItem(item.id)}>Open</a>',
          "link.href = '/items/' + encodeURIComponent(name);"
        ]
      }
    },
    {
      id: 'js-dom-event-handler-attribute-from-data',
      title: 'Event handler or srcdoc attribute set from data with setAttribute',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /\bsetAttribute\s*\(\s*['"](?:on[a-z]+|srcdoc)['"]\s*,(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\))/i,
      description: 'on* attributes are compiled as JavaScript and srcdoc as a whole HTML document. Setting them from a variable means any quote or markup in the value becomes executable code in the page.',
      remediation: 'Use addEventListener with a function for behaviour, and set iframe content from sanitized HTML (DOMPurify) or a separate sandboxed origin.',
      tests: {
        bad: [
          "button.setAttribute('onclick', 'select(' + id + ')');",
          "el.setAttribute('onmouseover', handlerCode);",
          "frame.setAttribute('srcdoc', html);"
        ],
        good: [
          "button.setAttribute('onclick', 'select()');",
          "button.addEventListener('click', () => select(id));"
        ]
      }
    },
    {
      id: 'js-iframe-srcdoc-from-data',
      title: 'iframe srcdoc assigned unsanitized HTML',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /\.srcdoc\s*=(?!=)(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*;?\s*$)(?![^;\n]{0,200}\b(?:DOMPurify|sanitize\w*|escape\w*)\b)|\bsrcDoc\s*=\s*\{(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\})(?![^}\n]{0,200}\b(?:DOMPurify|sanitize\w*)\b)/,
      description: 'An iframe with srcdoc runs its HTML in the parent\'s origin unless the frame is sandboxed without allow-same-origin, so user supplied markup rendered this way executes script with full access to the application.',
      remediation: 'Sanitize the HTML with DOMPurify and add sandbox without allow-same-origin, or render previews on a separate origin.',
      tests: {
        bad: [
          'preview.srcdoc = userHtml;',
          '<iframe srcDoc={post.body} />'
        ],
        good: [
          'preview.srcdoc = DOMPurify.sanitize(userHtml);',
          "preview.srcdoc = '<p>Loading...</p>';",
          '<iframe srcDoc={DOMPurify.sanitize(post.body)} sandbox="" />'
        ]
      }
    },
    {
      id: 'js-dom-html-parsing-sinks',
      title: 'HTML parsed from data (createContextualFragment, setHTMLUnsafe, insertHTML)',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /(?:\.createContextualFragment|\.setHTMLUnsafe|\bparseHTMLUnsafe)\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\))(?![^;\n]{0,200}\b(?:DOMPurify|sanitize\w*)\b)|\bexecCommand\s*\(\s*['"]insertHTML['"]\s*,\s*[^,\n]{1,20},(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\))(?![^;\n]{0,200}\b(?:DOMPurify|sanitize\w*)\b)/,
      description: 'createContextualFragment() even executes <script> elements once the fragment is inserted, and setHTMLUnsafe(), parseHTMLUnsafe() and execCommand(\'insertHTML\') parse markup without sanitizing it. Untrusted HTML passed to them runs script in the page.',
      remediation: 'Sanitize with DOMPurify first, prefer setHTML() (Sanitizer API) or textContent, and use execCommand(\'insertText\') for pasted text.',
      tests: {
        bad: [
          'const fragment = document.createRange().createContextualFragment(markup);',
          'container.setHTMLUnsafe(response.html);',
          "document.execCommand('insertHTML', false, clipboardHtml);"
        ],
        good: [
          'const fragment = document.createRange().createContextualFragment(DOMPurify.sanitize(markup));',
          'container.setHTML(response.html);',
          "document.execCommand('insertText', false, clipboardText);"
        ]
      }
    },
    {
      id: 'js-jquery-html-built-from-data',
      title: 'jQuery HTML built by concatenating unescaped values',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      // literals joined with + count as one literal, a value has to follow
      pattern: /(?:(?:\$|\bjQuery)\s*\(\s*(?:`\s*<[a-zA-Z][^`\n]{0,300}\$\{|"\s*<[a-zA-Z][^"\n]{0,300}"\s*\+(?:\s*(?:"[^"\n]*"|'[^'\n]*')\s*\+){0,10}(?!\s*["'`])|'\s*<[a-zA-Z][^'\n]{0,300}'\s*\+(?:\s*(?:"[^"\n]*"|'[^'\n]*')\s*\+){0,10}(?!\s*["'`]))|\.(?:html|append|prepend|after|before|replaceWith|wrap)\s*\(\s*(?:`[^`\n]{0,200}<[a-zA-Z][^`\n]{0,300}\$\{|"[^"\n]{0,200}<[a-zA-Z][^"\n]{0,300}"\s*\+(?:\s*(?:"[^"\n]*"|'[^'\n]*')\s*\+){0,10}(?!\s*["'`])|'[^'\n]{0,200}<[a-zA-Z][^'\n]{0,300}'\s*\+(?:\s*(?:"[^"\n]*"|'[^'\n]*')\s*\+){0,10}(?!\s*["'`])))(?![^;\n]{0,200}\b(?:escape\w*|encode\w*|DOMPurify|sanitize\w*)\b)(?![^;\n]{0,200}(?:\blocation\.(?:hash|search|href)|\bdocument\.(?:referrer|URL)|\bwindow\.name|\b(?:e|ev|evt|event|msg|message)\.data\b))/,
      description: 'jQuery parses strings that look like HTML into elements, so values concatenated into markup passed to $(), .html() or .append() are interpreted as HTML. A name or comment containing <img onerror=...> executes script for every viewer.',
      remediation: 'Create the element and set data with .text() or .attr() ($(\'<li>\').text(item.name)), or escape each value before building the markup.',
      tests: {
        bad: [
          "$('#list').append('<li>' + item.name + '</li>');",
          "$(`<div class=\"toast\">${message}</div>`).appendTo('body');",
          "$container.html('<img src=\"' + user.avatar + '\">');",
          "$('#out').html('<p class=\"msg\">' + '<b>' + data.message + '</b></p>');"
        ],
        good: [
          "$('#list').append($('<li>').text(item.name));",
          "$('#list').append('<li>' + escapeHtml(item.name) + '</li>');",
          "$('#list').html('<li class=\"empty\">Nothing yet</li>');",
          "_this.$el.html(\n  '<div class=\"alert\">Unable to load admin data. ' +\n  'Make sure you are logged in.</div>'\n);"
        ]
      }
    },
    {
      id: 'js-trusted-types-passthrough-policy',
      title: 'Trusted Types policy that returns its input unchanged',
      cwe: 'CWE-79', severity: 'medium', confidence: 'high',
      pattern: /\bcreate(?:HTML|Script|ScriptURL)\s*:\s*(?:\(\s*([\w$]+)(?:\s*:\s*[\w$]+)?\s*\)\s*=>\s*\1|([\w$]+)\s*=>\s*\2|function(?:\s+[\w$]+)?\s*\(\s*([\w$]+)[^)\n]{0,40}\)\s*\{\s*return\s+\3\s*;?\s*\})\s*(?:[,})]|$)|\bcreate(?:HTML|Script|ScriptURL)\s*\(\s*([\w$]+)[^)\n]{0,40}\)\s*\{\s*return\s+\4\s*;?\s*\}/,
      description: 'A Trusted Types policy whose createHTML, createScript or createScriptURL returns the input as is blesses any string, so the protection against DOM XSS is switched off for every sink that uses the policy (all of them if it is the default policy).',
      remediation: 'Sanitize inside the policy (createHTML: (s) => DOMPurify.sanitize(s)) and validate script URLs against an allowlist.',
      tests: {
        bad: [
          "trustedTypes.createPolicy('default', { createHTML: (s) => s });",
          "const policy = trustedTypes.createPolicy('app', { createScriptURL: url => url, createHTML: html => DOMPurify.sanitize(html) });"
        ],
        good: [
          "trustedTypes.createPolicy('default', { createHTML: (s) => DOMPurify.sanitize(s) });",
          "const policy = trustedTypes.createPolicy('app', { createScriptURL: (url) => allowScriptUrl(url) });"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Code Injection' }, [
    {
      id: 'js-jquery-globaleval-or-keep-scripts',
      title: 'jQuery globalEval or parseHTML with keepScripts on dynamic data',
      cwe: 'CWE-95', severity: 'high', confidence: 'medium',
      pattern: /(?<![\w$.])(?:\$|jQuery)\.globalEval\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\))|(?<![\w$.])(?:\$|jQuery)\.parseHTML\s*\([^,\n]{1,150},[^,\n]{1,80},\s*true\s*\)/,
      description: '$.globalEval() executes its argument as JavaScript in the global scope, and $.parseHTML() with keepScripts true keeps <script> elements that later run. Data from a server response or the user becomes code execution in the page.',
      remediation: 'Return data instead of code from the server and handle it with ordinary functions; call $.parseHTML(html) without keepScripts.',
      tests: {
        bad: [
          '$.globalEval(response.script);',
          'const nodes = $.parseHTML(html, document, true);'
        ],
        good: [
          "$.globalEval('window.appReady = true');",
          'const nodes = $.parseHTML(html);'
        ]
      }
    },
    {
      id: 'js-function-constructor-call',
      title: 'Function() called without new to compile dynamic code',
      cwe: 'CWE-95', severity: 'high', confidence: 'medium',
      pattern: /(?<![\w$.])(?<!\bnew\s{1,5})Function\s*\((?!\s*(?:(?:'[^'\n]*'|"[^"\n]*")\s*,\s*){0,5}(?:'[^'\n]*'|"[^"\n]*")\s*\))/,
      description: 'Calling Function(...) without new compiles its string arguments into code exactly like eval. When the body or parameter list is built from data, an attacker who controls it runs arbitrary JavaScript.',
      remediation: 'Replace generated code with data driven logic (a lookup table, a property path helper such as lodash get) and never compile strings from input.',
      tests: {
        bad: [
          "const fn = Function('a', 'b', body);",
          "const getter = Function('obj', 'return obj.' + path);"
        ],
        good: [
          "const globalObject = Function('return this')();",
          'const getter = (obj) => getPath(obj, path);'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-document-domain-assign',
      title: 'document.domain assigned to relax the same-origin policy',
      cwe: 'CWE-346', severity: 'medium', confidence: 'high',
      pattern: /\bdocument\.domain\s*=(?!=)/,
      description: 'Setting document.domain lets any page on a sibling subdomain that sets the same value script this page directly. A single XSS or takeover on any subdomain (blog, marketing, user content) then reaches the application.',
      remediation: 'Remove document.domain and communicate between origins with postMessage and strict origin checks.',
      tests: {
        bad: [
          "document.domain = 'example.com';",
          "document.domain = location.hostname.split('.').slice(-2).join('.');"
        ],
        good: [
          "if (document.domain === 'example.com') init();",
          "window.parent.postMessage({ type: 'ready' }, 'https://app.example.com');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure Transport' }, [
    {
      id: 'js-websocket-cleartext',
      title: 'WebSocket or Socket.IO connection over unencrypted ws:// or http://',
      cwe: 'CWE-319', severity: 'low', confidence: 'medium',
      pattern: /\bnew\s+WebSocket\s*\(\s*['"`]ws:\/\/(?!localhost\b|127\.\d|0\.0\.0\.0|\[::1\]|[\w-]+(?:[:\/'"`]|$))|\bio\s*\(\s*['"`](?:ws|http):\/\/(?!localhost\b|127\.\d|0\.0\.0\.0|\[::1\]|[\w-]+(?:[:\/'"`]|$))/,
      description: 'ws:// and http:// connections are not encrypted, so session tokens and messages can be read and modified by anyone on the network path, including injecting messages the client trusts.',
      remediation: 'Connect with wss:// or https:// URLs (or a relative path so the page protocol is used) and terminate TLS in front of the socket server.',
      tests: {
        bad: [
          "const socket = new WebSocket('ws://chat.acme-corp.com/live');",
          "const socket = io('http://realtime.acme-corp.com');"
        ],
        good: [
          "const socket = new WebSocket('wss://chat.acme-corp.com/live');",
          "const socket = new WebSocket('ws://localhost:8080');"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Front-end frameworks
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'XSS' }, [
    {
      id: 'js-angular-renderer-innerhtml',
      title: 'Angular Renderer2 sets innerHTML, outerHTML or srcdoc',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /\.setProperty\s*\(\s*[^,\n]{1,120},\s*['"](?:innerHTML|outerHTML|srcdoc)['"]/,
      description: 'Renderer2.setProperty writes straight to the DOM property and skips the sanitization Angular applies to [innerHTML] bindings, so HTML from users or APIs set this way can execute script.',
      remediation: 'Bind with [innerHTML] in the template (sanitized by Angular), set textContent instead, or sanitize with DomSanitizer.sanitize(SecurityContext.HTML, value) first.',
      tests: {
        bad: [
          "this.renderer.setProperty(this.el.nativeElement, 'innerHTML', this.content);",
          "renderer.setProperty(frame, 'srcdoc', html);"
        ],
        good: [
          "this.renderer.setProperty(this.el.nativeElement, 'textContent', this.content);",
          "this.el.nativeElement.style.setProperty('--accent', color);"
        ]
      }
    },
    {
      id: 'js-angular-sanitize-none',
      title: 'Angular sanitize() called with SecurityContext.NONE',
      cwe: 'CWE-79', severity: 'high', confidence: 'high',
      pattern: /\bsanitize\s*\(\s*SecurityContext\.NONE\b/,
      description: 'DomSanitizer.sanitize(SecurityContext.NONE, value) returns the value untouched. Code that believes it sanitized HTML or a URL this way passes attacker markup through to the page.',
      remediation: 'Use the context that matches the sink: SecurityContext.HTML, URL, STYLE or RESOURCE_URL.',
      tests: {
        bad: [
          'const html = this.sanitizer.sanitize(SecurityContext.NONE, value);',
          "return sanitizer.sanitize(SecurityContext.NONE, markup) ?? '';"
        ],
        good: [
          'const html = this.sanitizer.sanitize(SecurityContext.HTML, value);',
          'const url = this.sanitizer.sanitize(SecurityContext.URL, link);'
        ]
      }
    },
    {
      id: 'js-vue-template-from-data',
      title: 'Vue template compiled from a string built with data',
      cwe: 'CWE-1336', severity: 'high', confidence: 'medium',
      spansLines: true, windowSize: 8,
      pattern: /\bVue\.compile\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\))|\b(?:new\s+Vue|createApp|defineComponent|Vue\.extend|Vue\.component\s*\([^,\n]{1,60},)\s*(?:\(\s*)?\{[^;]{0,300}?\btemplate\s*:\s*(?:`[^`]{0,300}\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)/,
      description: 'Vue compiles template strings at runtime, and template expressions can reach JavaScript ({{ constructor.constructor(\'...\')() }}). Building the template from data lets a user who controls that data run script in the page (client-side template injection).',
      remediation: 'Keep templates static (single-file components or constant strings) and pass user data through props, data() and {{ }} interpolation, which is escaped.',
      tests: {
        bad: [
          'const render = Vue.compile(userTemplate);',
          "new Vue({ el: '#app', template: '<div>' + widget.markup + '</div>' });",
          { lang: 'javascript', code: 'const app = createApp({\n  data: () => ({ count: 0 }),\n  template: `<h1>${title}</h1><p>{{ count }}</p>`,\n});', line: 1 }
        ],
        good: [
          "const render = Vue.compile('<div>{{ message }}</div>');",
          "createApp({ template: '<div>{{ message }}</div>', data: () => ({ message }) }).mount('#app');"
        ]
      }
    },
    {
      id: 'js-render-function-innerhtml',
      title: 'innerHTML set through a render function or property object',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /(?:\bdomProps\s*:\s*\{[^}\n]{0,100}\binnerHTML\s*:|\b(?:h|createElement)\s*\(\s*['"][\w-]+['"]\s*,\s*\{[^}\n]{0,150}\binnerHTML\s*:|\bObject\.assign\s*\(\s*[\w$.]+\s*,\s*\{[^}\n]{0,150}\binnerHTML\s*:)(?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*[,}])/,
      description: 'Passing innerHTML in Vue render function props (h(), domProps) or assigning it through Object.assign writes raw HTML into the element, bypassing template escaping, so user data in it can execute script.',
      remediation: 'Pass text as children (h(\'div\', props, text)) or set textContent, and sanitize real HTML with DOMPurify before using innerHTML.',
      tests: {
        bad: [
          "return h('div', { class: 'post', innerHTML: this.post.body });",
          "return createElement('div', { domProps: { innerHTML: this.html } });",
          "Object.assign(tooltip, { className: 'tip', innerHTML: message });"
        ],
        good: [
          "return h('div', { class: 'post' }, this.post.body);",
          "return createElement('div', { domProps: { textContent: this.text } });",
          "Object.assign(container, { innerHTML: '' });"
        ]
      }
    },
    {
      id: 'js-svelte-html-tag',
      title: 'Svelte {@html} renders unsanitized markup',
      cwe: 'CWE-79', severity: 'high', confidence: 'medium',
      pattern: /\{@html(?!\s+(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*\})(?![^}\n]{0,120}\b(?:DOMPurify|sanitize\w*|purify)\b)\s/,
      description: '{@html expression} inserts the value as raw HTML without escaping. If it contains user content (posts, comments, Markdown converted to HTML), injected script runs for every visitor.',
      remediation: 'Render text with {expression}, or sanitize the HTML first: {@html DOMPurify.sanitize(html)}.',
      tests: {
        bad: [
          '<div class="post">{@html post.body}</div>',
          '{@html marked(comment.text)}'
        ],
        good: [
          '<div class="post">{post.body}</div>',
          '{@html DOMPurify.sanitize(marked(comment.text))}'
        ]
      }
    },
    {
      id: 'js-next-dangerously-allow-svg',
      title: 'Next.js image optimizer allows SVG (dangerouslyAllowSVG)',
      cwe: 'CWE-79', severity: 'medium', confidence: 'medium',
      pattern: /\bdangerouslyAllowSVG\s*:\s*true\b/,
      description: 'SVG files can contain script. Serving remote or user supplied SVGs through the Next.js image endpoint on the application origin lets them run script there unless a strict CSP and attachment disposition are also configured.',
      remediation: 'Leave dangerouslyAllowSVG off, or also set contentDispositionType: \'attachment\' and contentSecurityPolicy: "default-src \'self\'; script-src \'none\'; sandbox;".',
      tests: {
        bad: [
          '  images: { dangerouslyAllowSVG: true },',
          "  images: { remotePatterns, dangerouslyAllowSVG: true, contentDispositionType: 'inline' },"
        ],
        good: [
          '  images: { dangerouslyAllowSVG: false },',
          '  images: { remotePatterns },'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Reverse Tabnabbing' }, [
    {
      id: 'js-window-open-no-noopener',
      title: 'window.open() of a dynamic URL without noopener',
      cwe: 'CWE-1022', severity: 'low', confidence: 'medium',
      pattern: /\bwindow\.open\s*\((?!\s*(?:'[^'\n]*'|"[^"\n]*"|`[^`$\n]*`)\s*[,)])(?!\s*`\/)(?![^;\n]{0,200}no(?:opener|referrer))(?![^;\n]{0,200}['"]_(?:self|parent|top)['"])[^;\n]{1,200}\)/,
      description: 'A window opened without noopener gets a window.opener reference to this page. If the URL is external or user supplied, that page can silently navigate the original tab to a phishing copy (reverse tabnabbing).',
      remediation: 'Pass \'noopener,noreferrer\' as the third argument (window.open(url, \'_blank\', \'noopener,noreferrer\')) and validate the URL scheme.',
      tests: {
        bad: [
          "window.open(link.url, '_blank');",
          'window.open(externalUrl);'
        ],
        good: [
          "window.open(link.url, '_blank', 'noopener,noreferrer');",
          "window.open('/help', '_blank');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A04, category: 'Insecure Client Storage' }, [
    {
      id: 'js-web-storage-credential',
      title: 'Token, password or secret stored in localStorage or sessionStorage',
      cwe: 'CWE-922', severity: 'medium', confidence: 'medium',
      pattern: /(?:\bsessionStorage\.setItem\s*\(\s*|\blocalStorage\.setItem\s*\(\s*(?!['"](?:token|jwt|access_token|auth)['"])|\b(?:local|session)Storage\s*\[\s*)['"`](?![\w.:-]{0,40}(?:csrf|xsrf))[\w.:-]{0,40}(?:token|jwt|password|passwd|secret|api[_-]?key|apikey|credential|session[_-]?id)[\w.:-]{0,40}['"`]|\b(?:local|session)Storage\.(?![\w$]{0,40}(?:csrf|xsrf))[\w$]{0,40}(?:token|jwt|password|secret|apikey)[\w$]{0,40}\s*=(?!=)/i,
      description: 'Web Storage is readable by every script on the origin, so one XSS flaw or compromised third-party script exfiltrates the stored credential; localStorage also keeps it after the browser closes. A stolen refresh token or API key gives long-lived account access.',
      remediation: 'Keep session and refresh tokens in httpOnly, Secure, SameSite cookies, or in memory for short-lived access tokens, and never store passwords client side.',
      tests: {
        bad: [
          "sessionStorage.setItem('token', data.accessToken);",
          "localStorage.setItem('refresh_token', tokens.refresh);",
          'localStorage.authToken = response.token;',
          "localStorage['apiKey'] = key;"
        ],
        good: [
          "sessionStorage.setItem('theme', 'dark');",
          "localStorage.setItem('lastVisited', path);",
          "sessionStorage.setItem('csrfToken', csrf);"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A08, category: 'JSONP Injection' }, [
    {
      id: 'js-jsonp-or-remote-script-load',
      title: 'JSONP or remote script loaded and executed with jQuery',
      cwe: 'CWE-829', severity: 'medium', confidence: 'medium',
      pattern: /\bdataType\s*:\s*['"](?:jsonp|script)['"]|\$\.getJSON\s*\([^;\n]{0,200}[?&][\w.]+=\?|\bjsonp\s*:\s*['"][\w$.]+['"]|(?<![\w$.])(?:\$|jQuery)\.getScript\s*\((?!\s*(?:'(?:https:\/\/|\/)[^'\n]*'|"(?:https:\/\/|\/)[^"\n]*"|`(?:https:\/\/|\/)[^`$\n]*`)\s*[,)])/,
      description: 'JSONP and dataType \'script\' execute whatever JavaScript the remote server returns in the page\'s origin, and $.getScript() with a variable URL loads code chosen at runtime. A compromised or spoofed endpoint gains full control of the page.',
      remediation: 'Fetch JSON with CORS (dataType: \'json\' or fetch()) and load scripts only from fixed, integrity-checked URLs.',
      tests: {
        bad: [
          "$.ajax({ url: partnerUrl, dataType: 'jsonp', success: render });",
          "$.getJSON('https://api.partner.com/items?callback=?', render);",
          '$.getScript(pluginUrl);'
        ],
        good: [
          "$.ajax({ url: partnerUrl, dataType: 'json', success: render });",
          "$.getScript('/static/js/chart.js');"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Prototype pollution
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Prototype Pollution' }, [
    {
      id: 'js-deep-merge-request-data',
      title: 'Deep merge or path setter called with request data',
      cwe: 'CWE-1321', severity: 'high', confidence: 'high',
      pattern: /(?!(?:merge|extend|_\.merge|deepMerge)\s*\(\s*\{\s*\}\s*,\s*req\.)(?:\b(?:_|lodash|objectPath|dotProp|dottie)\.(?:set|setWith|update|updateWith|merge|mergeWith|defaultsDeep|zipObjectDeep|extend)|(?<![\w$.])(?:dset|deepmerge|deepMerge|mergeDeep|deepExtend|defaultsDeep|mergeWith|setWith|zipObjectDeep)|(?<![\w$.])(?:\$|jQuery)\.extend\s*\(\s*true)\s*[,(](?![^;\n]{0,150}\b(?:pick|pickBy|sanitize\w*|validate\w*)\s*\()[^;\n]{0,150}\b(?:req|request|ctx\.request)\.(?:body|query|params)\b/,
      description: 'Deep merge and path setters follow keys such as __proto__, constructor.prototype or a.__proto__.b. Request data reaching them lets an attacker add properties to Object.prototype for the whole process, which flips authorization checks, crashes the server or leads to code execution through template engines and child_process options.',
      remediation: 'Validate the body with a schema that rejects unknown keys, copy only allowed fields (pick), and use Object.create(null) or Map for dynamic keys; keep lodash and merge libraries patched.',
      tests: {
        bad: [
          '_.set(settings, req.body.path, req.body.value);',
          '_.merge(user.preferences, req.body);',
          'const config = defaultsDeep(req.body.config, DEFAULTS);',
          'objectPath.set(doc, req.query.field, req.query.value);'
        ],
        good: [
          '_.set(settings, ALLOWED_PATHS.get(key), value);',
          "_.merge(user.preferences, pick(req.body, ['theme', 'language']));",
          'const merged = _.merge({}, DEFAULTS, validated);'
        ]
      }
    },
    {
      id: 'js-qs-allow-prototypes',
      title: 'Query string parser allows prototype keys (allowPrototypes: true)',
      cwe: 'CWE-1321', severity: 'medium', confidence: 'high',
      pattern: /\ballowPrototypes\s*:\s*true\b/,
      description: 'allowPrototypes lets qs write keys such as __proto__, constructor or hasOwnProperty from ?a[__proto__][admin]=1, shadowing built-in methods and polluting objects that later code trusts.',
      remediation: 'Remove allowPrototypes (it defaults to false) and read query values into objects created with Object.create(null) when keys are dynamic.',
      tests: {
        bad: [
          "const params = qs.parse(req.url.split('?')[1], { allowPrototypes: true });",
          "app.set('query parser', (str) => qs.parse(str, { allowPrototypes: true, depth: 10 }));"
        ],
        good: [
          'const params = qs.parse(query, { depth: 5 });',
          'const params = qs.parse(query, { allowPrototypes: false });'
        ]
      }
    },
    {
      id: 'js-recursive-merge-no-proto-guard',
      title: 'Recursive merge copies keys without blocking __proto__ and constructor',
      cwe: 'CWE-1321', severity: 'high', confidence: 'medium',
      spansLines: true, windowSize: 12,
      pattern: re(String.raw`\bfor\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+in\s+([\w$]+)\s*\)(?![\s\S]{0,300}?(?:__proto__|['"]constructor['"]|['"]prototype['"]|isSafeKey|isUnsafeKey|isPrototypeKey|isPrototypePolluted|FORBIDDEN_KEYS|forbiddenKeys|BLOCKED_KEYS|blockedKeys|UNSAFE_KEYS|unsafeKeys|DANGEROUS_KEYS|dangerousKeys))[\s\S]{0,300}?\b[\w$]+\s*\(\s*[\w$]+\s*\[\s*\1\s*\]\s*,\s*\2\s*\[\s*\1\s*\]\s*\)|\bfor\s*\(\s*(?:const|let|var)\s+([\w$]+)\s+of\s+Object\.(?:keys|getOwnPropertyNames)\s*\(\s*([\w$]+)\s*\)\s*\)(?![\s\S]{0,300}?(?:__proto__|['"]constructor['"]|['"]prototype['"]|isSafeKey|isUnsafeKey|isPrototypeKey|isPrototypePolluted|FORBIDDEN_KEYS|forbiddenKeys|BLOCKED_KEYS|blockedKeys|UNSAFE_KEYS|unsafeKeys|DANGEROUS_KEYS|dangerousKeys))[\s\S]{0,300}?\b[\w$]+\s*\(\s*[\w$]+\s*\[\s*\3\s*\]\s*,\s*\4\s*\[\s*\3\s*\]\s*\)`),
      description: 'A hand-written deep merge that recurses into target[key] for every key of the source will, for a parsed JSON source containing "__proto__", recurse into Object.prototype and write attacker values there, polluting every object in the process.',
      remediation: 'Skip __proto__, constructor and prototype keys (if (key === \'__proto__\' || key === \'constructor\' || key === \'prototype\') continue;), or merge into Object.create(null) targets, or use a maintained merge library.',
      tests: {
        bad: [
          { lang: 'javascript', code: 'function merge(target, source) {\n  for (const key in source) {\n    if (isObject(source[key])) {\n      if (!target[key]) target[key] = {};\n      merge(target[key], source[key]);\n    } else {\n      target[key] = source[key];\n    }\n  }\n}', line: 2 },
          { lang: 'javascript', code: 'function deepAssign(dst, src) {\n  for (const k of Object.keys(src)) {\n    if (typeof src[k] === \'object\') deepAssign(dst[k], src[k]);\n    else dst[k] = src[k];\n  }\n}', line: 2 }
        ],
        good: [
          'function merge(target, source) {\n  for (const key in source) {\n    if (key === \'__proto__\' || key === \'constructor\' || key === \'prototype\') continue;\n    if (isObject(source[key])) merge(target[key], source[key]);\n    else target[key] = source[key];\n  }\n}',
          'function copy(target, source) {\n  for (const key in source) {\n    target[key] = source[key];\n  }\n}'
        ]
      }
    },
    {
      id: 'js-proto-nested-bracket-assign-request',
      title: 'Nested property assignment with a key taken from the request',
      cwe: 'CWE-1321', severity: 'high', confidence: 'high',
      pattern: /\[\s*(?:req|request|ctx\.request)\.(?:body|query|params)\.[\w$]+\s*\]\s*\[\s*[^\]\n]{1,80}\]\s*=(?!=)/,
      description: 'obj[userKey][otherKey] = value with userKey set to __proto__ writes otherKey onto Object.prototype, so every object in the application inherits the attacker\'s property (for example isAdmin or shell).',
      remediation: 'Reject __proto__, constructor and prototype keys, check hasOwnProperty on the intermediate object, or store dynamic keys in a Map.',
      tests: {
        bad: [
          'config[req.body.section][req.body.key] = req.body.value;',
          'store[req.query.ns][name] = value;'
        ],
        good: [
          'config[section][key] = value;',
          'if (ALLOWED.has(req.body.section)) settings.set(req.body.section, req.body.value);'
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // postMessage, iframes and client secrets
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Insecure postMessage' }, [
    {
      id: 'js-postmessage-origin-substring-check',
      title: 'postMessage origin checked with a substring or prefix match',
      cwe: 'CWE-346', severity: 'medium', confidence: 'high',
      pattern: /\b(?:e|ev|evt|event|msg|message|messageEvent)\.origin\s*\.\s*(?:indexOf|includes|startsWith|search|match|endsWith(?!\s*\(\s*['"`]\.))\s*\(/,
      description: 'event.origin.indexOf(\'example.com\') or startsWith(\'https://example.com\') also accept https://example.com.attacker.net, so a page on a domain the attacker registers passes the check and its messages are trusted.',
      remediation: 'Compare event.origin for exact equality with a known origin or check membership in a Set of allowed origins.',
      tests: {
        bad: [
          "if (event.origin.indexOf('example.com') === -1) return;",
          "if (!e.origin.endsWith('trusted.com')) return;",
          "if (event.origin.startsWith('https://app.example.com')) handle(event.data);"
        ],
        good: [
          "if (event.origin !== 'https://app.example.com') return;",
          'if (!ALLOWED_ORIGINS.has(event.origin)) return;'
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-iframe-sandbox-scripts-same-origin',
      title: 'iframe sandbox combines allow-scripts with allow-same-origin',
      cwe: 'CWE-693', severity: 'medium', confidence: 'medium',
      pattern: /\bsandbox(?:\s*[=:]\s*(?:\{\s*)?|['"]\s*,\s*)['"`](?=[^'"`\n]*\ballow-scripts\b)(?=[^'"`\n]*\ballow-same-origin\b)|\bsandbox\.add\s*\((?=[^)\n]*allow-scripts)(?=[^)\n]*allow-same-origin)/,
      description: 'A same-origin document framed with both allow-scripts and allow-same-origin can reach into its parent and remove the sandbox attribute, so the sandbox gives no protection for untrusted or user generated content.',
      remediation: 'Drop allow-same-origin when the frame runs scripts, or serve untrusted content from a separate origin.',
      tests: {
        bad: [
          '<iframe src={previewUrl} sandbox="allow-scripts allow-same-origin" />',
          "frame.setAttribute('sandbox', 'allow-same-origin allow-scripts allow-forms');"
        ],
        good: [
          '<iframe src={previewUrl} sandbox="allow-scripts" />',
          "frame.setAttribute('sandbox', 'allow-forms');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A07, category: 'Hardcoded Secrets' }, [
    {
      id: 'js-hardcoded-bearer-token',
      title: 'Hardcoded bearer token in an Authorization header',
      cwe: 'CWE-798', severity: 'high', confidence: 'high',
      pattern: /\bAuthorization['"]?(?:\s*\])?\s*[:=,]\s*['"`]Bearer\s+(?!\$\{)[A-Za-z0-9._~+\/=-]{16,}['"`]/,
      description: 'A literal bearer token in source code ships with every copy of the repository and, in front-end code, with every page load. Anyone can extract it and call the API with its permissions until it is revoked.',
      remediation: 'Obtain tokens at runtime (login flow, environment or secret manager on the server), proxy third-party calls through the backend, and revoke the exposed token.',
      tests: {
        bad: [
          "const res = await fetch(url, { headers: { Authorization: 'Bearer " + "abcDEF123456" + "ghiJKL7890mn' } });",
          "axios.defaults.headers.common['Authorization'] = 'Bearer " + "a1B2c3D4e5F6" + "g7H8i9J0k1L2';"
        ],
        good: [
          'const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });',
          "const headers = { Authorization: 'Bearer ' + session.accessToken };"
        ]
      }
    }
  ]),

  // ------------------------------------------------------------------
  // Electron
  // ------------------------------------------------------------------
  ...makeRuleSet({ languages: JS, owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'js-electron-node-integration',
      title: 'Electron renderer runs with Node.js integration enabled',
      cwe: 'CWE-749', severity: 'high', confidence: 'high',
      pattern: /\bnodeIntegration(?:InWorker|InSubFrames)?\s*:\s*true\b/,
      description: 'With nodeIntegration the web page gets require() and full Node APIs. Any XSS, malicious ad or compromised remote page in the window becomes code execution on the user\'s machine (reading files, spawning processes).',
      remediation: 'Keep nodeIntegration, nodeIntegrationInWorker and nodeIntegrationInSubFrames false and expose narrow functions through a preload script with contextBridge.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { nodeIntegration: true } });',
          '  webPreferences: { nodeIntegrationInWorker: true },'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { nodeIntegration: false, contextIsolation: true, preload } });',
          "  webPreferences: { preload: path.join(__dirname, 'preload.js') },"
        ]
      }
    },
    {
      id: 'js-electron-context-isolation-disabled',
      title: 'Electron contextIsolation disabled',
      cwe: 'CWE-693', severity: 'high', confidence: 'high',
      pattern: /\bcontextIsolation\s*:\s*false\b/,
      description: 'Without context isolation the page and the privileged preload script share JavaScript globals, so page script can override built-ins that the preload uses and reach Electron or Node APIs, turning XSS into code execution.',
      remediation: 'Keep contextIsolation: true (the default since Electron 12) and pass values to the page only through contextBridge.exposeInMainWorld.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { preload, contextIsolation: false } });',
          '    contextIsolation: false,'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { preload, contextIsolation: true } });',
          '    contextIsolation: true,'
        ]
      }
    },
    {
      id: 'js-electron-sandbox-disabled',
      title: 'Electron renderer sandbox disabled',
      cwe: 'CWE-693', severity: 'medium', confidence: 'high',
      pattern: /\bsandbox\s*:\s*false\b/,
      description: 'sandbox: false runs the renderer and its preload without the Chromium OS sandbox, so a renderer exploit or preload bug gives direct access to the file system and processes of the user.',
      remediation: 'Keep sandbox: true (default since Electron 20) and move privileged work to the main process behind validated IPC handlers.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { preload, sandbox: false } });',
          '    sandbox: false,'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { preload, sandbox: true } });',
          "<iframe src={url} sandbox=\"allow-scripts\" />"
        ]
      }
    },
    {
      id: 'js-electron-web-security-disabled',
      title: 'Electron webSecurity disabled (same-origin policy off)',
      cwe: 'CWE-346', severity: 'high', confidence: 'high',
      pattern: /\bwebSecurity\s*:\s*false\b/,
      description: 'webSecurity: false turns off the same-origin policy and lets http pages load in https windows, so any content in the window can read data from other origins and local files.',
      remediation: 'Remove webSecurity: false; serve local content through a custom protocol or a local server and configure CORS on your APIs.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { webSecurity: false } });',
          '    webSecurity: false,'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { webSecurity: true } });',
          "win.loadFile(path.join(__dirname, 'index.html'));"
        ]
      }
    },
    {
      id: 'js-electron-insecure-content',
      title: 'Electron allows HTTP content in HTTPS pages (allowRunningInsecureContent)',
      cwe: 'CWE-319', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure Transport',
      pattern: /\ballowRunningInsecureContent\s*:\s*true\b/,
      description: 'allowRunningInsecureContent lets an HTTPS page run scripts and styles fetched over plain HTTP, which a network attacker can replace with code that runs with the window\'s privileges.',
      remediation: 'Remove the option and load every resource over HTTPS.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { allowRunningInsecureContent: true } });',
          '    allowRunningInsecureContent: true,'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { allowRunningInsecureContent: false } });',
          'const win = new BrowserWindow({ webPreferences: { preload } });'
        ]
      }
    },
    {
      id: 'js-electron-remote-module',
      title: 'Electron remote module enabled (enableRemoteModule)',
      cwe: 'CWE-749', severity: 'high', confidence: 'high',
      pattern: /\benableRemoteModule\s*:\s*true\b/,
      description: 'The remote module gives renderer code synchronous access to main process objects such as BrowserWindow, shell and fs, so an XSS in the renderer controls the whole application.',
      remediation: 'Remove enableRemoteModule and @electron/remote, and expose the few operations the renderer needs through ipcMain.handle with validated arguments.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { enableRemoteModule: true } });',
          '    enableRemoteModule: true,'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { enableRemoteModule: false } });',
          "ipcMain.handle('dialog:open', () => dialog.showOpenDialog({ properties: ['openFile'] }));"
        ]
      }
    },
    {
      id: 'js-electron-webview-tag',
      title: 'Electron <webview> tag enabled',
      cwe: 'CWE-693', severity: 'medium', confidence: 'high',
      pattern: /\bwebviewTag\s*:\s*true\b/,
      description: 'The <webview> tag lets page content create guest pages with their own webPreferences; an XSS can create a webview with nodeIntegration and escape to the operating system.',
      remediation: 'Keep webviewTag false and use BrowserView or iframes; if webviews are required, strip dangerous options in a will-attach-webview handler.',
      tests: {
        bad: [
          'const win = new BrowserWindow({ webPreferences: { webviewTag: true } });',
          '    webviewTag: true,'
        ],
        good: [
          'const win = new BrowserWindow({ webPreferences: { webviewTag: false } });',
          'const win = new BrowserWindow({ webPreferences: { preload } });'
        ]
      }
    },
    {
      id: 'js-electron-dangerous-switch',
      title: 'Electron command-line switch disables a security feature',
      cwe: 'CWE-693', severity: 'high', confidence: 'high',
      pattern: /\bappendSwitch\s*\(\s*['"](?:disable-web-security|no-sandbox|allow-running-insecure-content|disable-site-isolation-trials|remote-debugging-port)['"]/,
      description: 'Switches such as disable-web-security, no-sandbox or disable-site-isolation-trials remove Chromium protections for every window, and remote-debugging-port exposes a debugger that can drive the app.',
      remediation: 'Remove the switch from production builds and solve the underlying need (CORS, local protocol, debugging) without weakening the browser.',
      tests: {
        bad: [
          "app.commandLine.appendSwitch('disable-web-security');",
          "app.commandLine.appendSwitch('remote-debugging-port', '9222');"
        ],
        good: [
          "app.commandLine.appendSwitch('enable-features', 'VaapiVideoDecoder');",
          "app.commandLine.appendSwitch('lang', 'fr-CA');"
        ]
      }
    },
    {
      id: 'js-electron-preload-exposes-ipc',
      title: 'Preload script exposes unrestricted IPC or require to the page',
      cwe: 'CWE-749', severity: 'high', confidence: 'medium',
      pattern: /\bexposeInMainWorld\s*\(\s*['"][^'"\n]+['"]\s*,\s*(?:ipcRenderer\b|require\b|\{[^}\n]{0,200}(?:\bipcRenderer\s*[,}]|\bipcRenderer\s*:\s*ipcRenderer\b|\brequire\s*[,:}]))|\(\s*([\w$]+)\s*,\s*\.\.\.[\w$]+\s*\)\s*=>\s*ipcRenderer\.(?:send|sendSync|invoke|on|once)\s*\(\s*\1\s*,/,
      description: 'Exposing ipcRenderer itself, require, or a wrapper that forwards any channel name lets page script call every IPC handler of the main process, including internal ones, which defeats context isolation.',
      remediation: 'Expose one function per operation with a fixed channel name (saveFile: (data) => ipcRenderer.invoke(\'file:save\', data)) and validate the sender and arguments in ipcMain.handle.',
      tests: {
        bad: [
          "contextBridge.exposeInMainWorld('electron', { ipcRenderer });",
          "contextBridge.exposeInMainWorld('ipc', ipcRenderer);",
          '  invoke: (channel, ...args) => ipcRenderer.invoke(channel, ...args),'
        ],
        good: [
          "contextBridge.exposeInMainWorld('api', { saveFile: (data) => ipcRenderer.invoke('file:save', data) });",
          "  getSettings: (...args) => ipcRenderer.invoke('settings:get', ...args),"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Command Injection' }, [
    {
      id: 'js-electron-open-external-unvalidated',
      title: 'shell.openExternal() called with an unvalidated URL',
      cwe: 'CWE-78', severity: 'high', confidence: 'medium',
      pattern: /^(?![^\n]*(?:\.protocol\b|startsWith\s*\(\s*['"]https?:|isSafe\w*\s*\(|isAllowed\w*\s*\(|ALLOWED_))[^\n]*?\bshell\.openExternal\s*\((?!\s*(?:'(?:https?:|mailto:)[^'\n]*'|"(?:https?:|mailto:)[^"\n]*"|`https?:\/\/[^`\n]*`)\s*[,)])/,
      description: 'openExternal hands the URL to the operating system, which runs the handler for its scheme. A link from page content with file:, smb:, ms-msdt: or another custom protocol can launch executables or exploit protocol handlers on the user\'s machine. Check that the scheme is validated before this call.',
      remediation: 'Parse the URL with new URL() and open it only when the protocol is https: (or mailto:) and the host is expected.',
      tests: {
        bad: [
          'shell.openExternal(url);',
          "win.webContents.setWindowOpenHandler(({ url }) => { shell.openExternal(url); return { action: 'deny' }; });"
        ],
        good: [
          "if (new URL(url).protocol === 'https:') shell.openExternal(url);",
          "shell.openExternal('https://example.com/docs');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A03, category: 'Code Injection' }, [
    {
      id: 'js-electron-execute-javascript-built',
      title: 'webContents.executeJavaScript() with code built from data',
      cwe: 'CWE-94', severity: 'high', confidence: 'high',
      pattern: /\bexecuteJavaScript\s*\(\s*(?:`[^`\n]*\$\{|(?:"[^"\n]*"|'[^'\n]*')\s*\+|[\w$.]+\s*\+)/,
      description: 'executeJavaScript evaluates its string in the page. Inserting a value into that code lets quotes in the value break out of the literal and run attacker script with the page\'s privileges.',
      remediation: 'Send data to the page with webContents.send() and handle it in a preload listener instead of generating code.',
      tests: {
        bad: [
          "win.webContents.executeJavaScript(`showMessage('${message}')`);",
          "webContents.executeJavaScript('document.title = \"' + title + '\"');"
        ],
        good: [
          "win.webContents.send('show-message', message);",
          "webContents.executeJavaScript('window.scrollTo(0, 0)');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure Transport' }, [
    {
      id: 'js-electron-load-http-url',
      title: 'Electron window loads remote content over plain HTTP',
      cwe: 'CWE-319', severity: 'high', confidence: 'high',
      pattern: /\bloadURL\s*\(\s*['"`]http:\/\/(?!localhost\b|127\.\d|\[::1\])/,
      description: 'Content loaded over http:// can be replaced by anyone on the network. Whatever they inject runs inside the application window with its preload APIs, which is far more dangerous than in a browser tab.',
      remediation: 'Load remote content only over https:// (or bundle it and use loadFile), and restrict navigation with will-navigate handlers.',
      tests: {
        bad: [
          "win.loadURL('http://app.acme-corp.com/dashboard');",
          'mainWindow.loadURL(`http://portal.acme-corp.com/${route}`);'
        ],
        good: [
          "win.loadURL('https://app.acme-corp.com/dashboard');",
          "win.loadURL('http://localhost:5173');"
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A02, category: 'Insecure TLS / Crypto Configuration' }, [
    {
      id: 'js-electron-certificate-errors-ignored',
      title: 'Electron accepts invalid TLS certificates',
      cwe: 'CWE-295', severity: 'high', confidence: 'high',
      spansLines: true, windowSize: 8,
      pattern: /\bappendSwitch\s*\(\s*['"]ignore-certificate-errors['"]|\bsetCertificateVerifyProc\s*\(\s*(?:\([^)\n]{0,80}\)|[\w$]+)\s*=>\s*\{?\s*[\w$]+\s*\(\s*0\s*\)|['"]certificate-error['"]\s*,\s*(?:async\s*)?(?:\([^)]{0,200}\)\s*=>|function(?:\s+[\w$]+)?\s*\([^)]{0,200}\))\s*\{?[^}]{0,300}?\bpreventDefault\s*\(\s*\)[^}]{0,200}?\(\s*true\s*\)/,
      description: 'ignore-certificate-errors, a verify proc that always returns 0, or a certificate-error handler that calls preventDefault() and callback(true) make every window accept forged certificates, so network attackers can serve their own code and read all traffic.',
      remediation: 'Remove these overrides; to trust a private CA, install it in the OS store or verify the specific certificate fingerprint in setCertificateVerifyProc and return -3 otherwise.',
      tests: {
        bad: [
          "app.commandLine.appendSwitch('ignore-certificate-errors');",
          'session.defaultSession.setCertificateVerifyProc((request, callback) => callback(0));',
          { lang: 'javascript', code: "app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {\n  event.preventDefault();\n  callback(true);\n});", line: 1 }
        ],
        good: [
          'session.defaultSession.setCertificateVerifyProc((request, callback) => callback(isPinned(request) ? 0 : -3));',
          { lang: 'javascript', code: "app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {\n  callback(false);\n});" }
        ]
      }
    }
  ]),
  ...makeRuleSet({ languages: JS, owasp: A01, category: 'Excessive Privileges' }, [
    {
      id: 'js-electron-permission-allow-all',
      title: 'Electron permission handler grants every request',
      cwe: 'CWE-269', severity: 'high', confidence: 'high',
      pattern: /\bsetPermissionRequestHandler\s*\(\s*(?:\(\s*[\w$]+\s*,\s*[\w$]+\s*,\s*([\w$]+)[^)\n]{0,60}\)\s*=>\s*\{?\s*\1\s*\(\s*true\s*\)|function(?:\s+[\w$]+)?\s*\(\s*[\w$]+\s*,\s*[\w$]+\s*,\s*([\w$]+)[^)\n]{0,60}\)\s*\{\s*\2\s*\(\s*true\s*\))|\bsetPermissionCheckHandler\s*\(\s*(?:\([^)\n]{0,80}\)|[\w$]+)\s*=>\s*(?:true\b|\{\s*return\s+true\s*;?\s*\})/,
      description: 'A handler that answers true for every permission lets any page loaded in the app use the camera, microphone, geolocation, notifications, clipboard and openExternal without asking the user.',
      remediation: 'Grant only the permissions the app needs, for its own origin: callback(ALLOWED.has(permission) && new URL(webContents.getURL()).origin === APP_ORIGIN).',
      tests: {
        bad: [
          'session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => callback(true));',
          'ses.setPermissionCheckHandler(() => true);'
        ],
        good: [
          "session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => callback(permission === 'clipboard-sanitized-write'));",
          'ses.setPermissionCheckHandler((wc, permission) => ALLOWED_PERMISSIONS.has(permission));'
        ]
      }
    }
  ])
];
