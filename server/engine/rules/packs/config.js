'use strict';
const { makeRuleSet } = require('../_builder');

// Configuration files: .properties, .env, .ini, .cfg, .conf, .cnf, .toml, .npmrc,
// .gitconfig, sshd_config, php.ini, nginx/Apache configs... Every rule here runs on
// every config file, so each pattern anchors on a key or directive specific to one
// product and on the insecure VALUE. Comment lines (#, ; or ! first) are blanked.

const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A05 = 'A05:2021 – Security Misconfiguration';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';
const A10 = 'A10:2021 – Server-Side Request Forgery (SSRF)';

module.exports = [
  ...makeRuleSet({ languages: ['config'], owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'cfg-spring-actuator-exposed',
      title: 'Sensitive Spring Boot actuator endpoints exposed over HTTP',
      cwe: 'CWE-200', severity: 'high', confidence: 'high',
      pattern: /^\s*management\.endpoints\.web\.exposure\.include\s*[=:]\s*["']?(?:[^\n#"']{0,200}[,\s])?(?:\*|env|heapdump|shutdown|jolokia|threaddump|logfile|configprops|httptrace|httpexchanges|gateway|sessions)(?=[,\s"']|$)/i,
      description: 'Exposing * or endpoints such as env, heapdump, configprops, jolokia or gateway over HTTP lets anyone who reaches the management port download memory dumps with passwords and tokens, read configuration, or (gateway, jolokia) reconfigure the application up to remote code execution.',
      remediation: 'Expose only what monitoring needs (management.endpoints.web.exposure.include=health,info,prometheus), put actuator on a separate internal port and protect it with Spring Security.',
      tests: {
        bad: ['management.endpoints.web.exposure.include=*', 'management.endpoints.web.exposure.include=health,info,env,heapdump'],
        good: ['management.endpoints.web.exposure.include=health,info,prometheus', 'management.endpoints.web.exposure.exclude=env,heapdump']
      }
    },
    {
      id: 'cfg-spring-actuator-unsecured',
      title: 'Spring Boot actuator security disabled',
      cwe: 'CWE-306', severity: 'high', confidence: 'high', owasp: A01, category: 'Broken Access Control',
      pattern: /^\s*(?:management\.security\.enabled|endpoints\.(?:[\w-]{1,40}\.)?sensitive)\s*[=:]\s*["']?false\b/i,
      description: 'management.security.enabled=false or endpoints.*.sensitive=false (Spring Boot 1.x) removes authentication from actuator endpoints, so env, dump, trace and shutdown become readable or callable by anyone.',
      remediation: 'Remove these properties, keep actuator endpoints behind Spring Security with an ACTUATOR role, and upgrade to a supported Spring Boot version.',
      tests: {
        bad: ['management.security.enabled=false', 'endpoints.env.sensitive=false', 'endpoints.sensitive: false'],
        good: ['management.security.enabled=true', 'endpoints.env.sensitive=true']
      }
    },
    {
      id: 'cfg-spring-actuator-shutdown-enabled',
      title: 'Spring Boot shutdown endpoint enabled',
      cwe: 'CWE-749', severity: 'medium', confidence: 'medium',
      pattern: /^\s*(?:management\.endpoint\.shutdown\.(?:enabled\s*[=:]\s*["']?true|access\s*[=:]\s*["']?unrestricted)|endpoints\.shutdown\.enabled\s*[=:]\s*["']?true)\b/i,
      description: 'The shutdown endpoint stops the application on a single POST request. If it is exposed and not protected, anyone who reaches the management port can take the service down.',
      remediation: 'Leave the shutdown endpoint disabled (the default) and stop the application through the process manager or orchestrator instead.',
      tests: {
        bad: ['management.endpoint.shutdown.enabled=true', 'endpoints.shutdown.enabled=true', 'management.endpoint.shutdown.access=unrestricted'],
        good: ['management.endpoint.shutdown.enabled=false', 'management.endpoint.health.enabled=true']
      }
    },
    {
      id: 'cfg-spring-actuator-show-values',
      title: 'Actuator configured to show unsanitized property values',
      cwe: 'CWE-200', severity: 'medium', confidence: 'high', category: 'Sensitive Data Exposure',
      pattern: /^\s*management\.endpoint\.(?:env|configprops|quartz)\.show-values\s*[=:]\s*["']?always\b/i,
      description: 'show-values=ALWAYS makes the env and configprops endpoints return raw values, including database passwords, API keys and signing secrets, to every caller allowed to reach the endpoint.',
      remediation: 'Use show-values=NEVER (the default) or WHEN_AUTHORIZED together with a restricted role.',
      tests: {
        bad: ['management.endpoint.env.show-values=ALWAYS', 'management.endpoint.configprops.show-values=always'],
        good: ['management.endpoint.env.show-values=NEVER', 'management.endpoint.env.show-values=WHEN_AUTHORIZED']
      }
    },
    {
      id: 'cfg-spring-error-stacktrace',
      title: 'Spring Boot error responses include stack traces',
      cwe: 'CWE-209', severity: 'medium', confidence: 'high', category: 'Improper Error Handling',
      pattern: /^\s*server\.error\.include-stacktrace\s*[=:]\s*["']?(?:always|on[-_]param|on[-_]trace[-_]param)\b/i,
      description: 'Stack traces in HTTP error responses reveal class names, library versions, file paths and sometimes SQL or data values, which helps attackers fingerprint the stack and craft exploits.',
      remediation: 'Set server.error.include-stacktrace=never and log the exception server side instead.',
      tests: {
        bad: ['server.error.include-stacktrace=always', 'server.error.include-stacktrace=on-param'],
        good: ['server.error.include-stacktrace=never', 'server.error.include-message=never']
      }
    },
    {
      id: 'cfg-spring-h2-console-enabled',
      title: 'H2 database web console enabled',
      cwe: 'CWE-749', severity: 'medium', confidence: 'medium',
      pattern: /^\s*spring\.h2\.console\.enabled\s*[=:]\s*["']?true\b/i,
      description: 'The H2 console is a web SQL client served by the application. Reachable in a deployed environment it gives database access and, through crafted JDBC URLs, remote code execution. Check that this file is only used for local development.',
      remediation: 'Enable the console only in a local development profile (application-dev.properties) and never in shared or production configuration.',
      tests: {
        bad: ['spring.h2.console.enabled=true', 'spring.h2.console.enabled: true'],
        good: ['spring.h2.console.enabled=false', 'spring.h2.console.path=/h2-console']
      }
    },
    {
      id: 'cfg-spring-h2-console-remote',
      title: 'H2 web console accepts remote connections',
      cwe: 'CWE-749', severity: 'high', confidence: 'high',
      pattern: /^\s*spring\.h2\.console\.settings\.web-allow-others\s*[=:]\s*["']?true\b/i,
      description: 'web-allow-others=true lets any host, not only localhost, use the H2 console, which allows arbitrary SQL and known JDBC URL tricks that lead to remote code execution on the server.',
      remediation: 'Set spring.h2.console.settings.web-allow-others=false and disable the console outside local development.',
      tests: {
        bad: ['spring.h2.console.settings.web-allow-others=true', 'spring.h2.console.settings.web-allow-others: true'],
        good: ['spring.h2.console.settings.web-allow-others=false', 'spring.h2.console.settings.trace=false']
      }
    },
    {
      id: 'cfg-session-id-in-url',
      title: 'Session identifier accepted or propagated in URLs',
      cwe: 'CWE-384', severity: 'medium', confidence: 'high', owasp: A07, category: 'Insecure Cookie / Session',
      pattern: /^\s*(?:session\.use_only_cookies\s*=\s*["']?(?:0|off|false)\b|session\.use_trans_sid\s*=\s*["']?(?:1|on|true)\b|server\.servlet\.session\.tracking-modes\s*[=:]\s*[^\n#]{0,60}\burl\b)/i,
      description: 'Session IDs in URLs leak through Referer headers, logs, browser history and shared links, and accepting them from the query string enables session fixation: an attacker sends a link with a known session ID and takes over the session after the victim logs in.',
      remediation: 'Use cookie-only sessions: session.use_only_cookies = 1 and session.use_trans_sid = 0 in php.ini, server.servlet.session.tracking-modes=cookie in Spring Boot.',
      tests: {
        bad: ['session.use_only_cookies = 0', 'session.use_trans_sid = 1', 'server.servlet.session.tracking-modes=cookie,url'],
        good: ['session.use_only_cookies = 1', 'session.use_trans_sid = 0', 'server.servlet.session.tracking-modes=cookie']
      }
    },
    {
      id: 'cfg-cookie-not-secure',
      title: 'Session cookie sent without the Secure flag',
      cwe: 'CWE-614', severity: 'medium', confidence: 'high', category: 'Insecure Cookie / Session',
      pattern: /^\s*(?:export\s+)?(?:(?:server\.(?:servlet\.|reactive\.)?session\.cookie\.secure|session\.cookie_secure|cookie_secure)\s*[=:]\s*["']?(?:false|off|0|no)["']?(?=\s|$|[#;])|[A-Z0-9_]{0,40}(?:COOKIE_SECURE|SECURE_COOKIES?)\s*=\s*["']?(?:false|0|off|no)["']?(?=\s|$|#))/i,
      description: 'Without the Secure flag the browser also sends the session or CSRF cookie over plain HTTP, so a network attacker (public Wi-Fi, a downgrade or a mixed-content request) can steal it and hijack the session.',
      remediation: 'Enable the flag: server.servlet.session.cookie.secure=true, session.cookie_secure = 1, SESSION_SECURE_COOKIE=true, SESSION_COOKIE_SECURE=True, and serve the site over HTTPS only.',
      tests: {
        bad: ['server.servlet.session.cookie.secure=false', 'session.cookie_secure = 0', 'SESSION_SECURE_COOKIE=false', 'SESSION_COOKIE_SECURE=False'],
        good: ['server.servlet.session.cookie.secure=true', 'session.cookie_secure = 1', 'SESSION_SECURE_COOKIE=true']
      }
    },
    {
      id: 'cfg-cookie-not-httponly',
      title: 'Session cookie readable by JavaScript (HttpOnly disabled)',
      cwe: 'CWE-1004', severity: 'medium', confidence: 'high', category: 'Insecure Cookie / Session',
      pattern: /^\s*(?:export\s+)?(?:(?:server\.(?:servlet\.|reactive\.)?session\.cookie\.http-only|session\.cookie_httponly|cookie_httponly)\s*[=:]\s*["']?(?:false|off|0|no)["']?(?=\s|$|[#;])|(?!CSRF_|XSRF_)[A-Z0-9_]{0,40}(?:COOKIE_HTTP_?ONLY|SESSION_HTTP_?ONLY)\s*=\s*["']?(?:false|0|off|no)["']?(?=\s|$|#))/i,
      description: 'With HttpOnly disabled any script running in the page, including an injected XSS payload, can read the session cookie and send it to the attacker, turning a single XSS into account takeover.',
      remediation: 'Keep HttpOnly on for session cookies: server.servlet.session.cookie.http-only=true, session.cookie_httponly = 1, SESSION_HTTP_ONLY=true.',
      tests: {
        bad: ['server.servlet.session.cookie.http-only=false', 'session.cookie_httponly = Off', 'SESSION_HTTP_ONLY=false'],
        good: ['server.servlet.session.cookie.http-only=true', 'session.cookie_httponly = 1', 'CSRF_COOKIE_HTTPONLY=False']
      }
    },
    {
      id: 'cfg-env-debug-enabled',
      title: 'Framework debug mode enabled in environment file',
      cwe: 'CWE-489', severity: 'medium', confidence: 'medium',
      pattern: /^\s*(?:export\s+)?(?:APP_DEBUG|DEBUG|DJANGO_DEBUG|FLASK_DEBUG|WP_DEBUG|SYMFONY_DEBUG)\s*=\s*["']?(?:true|True|TRUE|1|on|yes)["']?(?=\s|$|#)|^\s*(?:export\s+)?FLASK_ENV\s*=\s*["']?development\b/,
      description: 'Debug mode (Laravel APP_DEBUG, Django DEBUG, Flask/Werkzeug debugger) shows stack traces, environment variables and secrets on error pages; the Werkzeug console even allows code execution. Make sure this file is not used outside local development.',
      remediation: 'Set APP_DEBUG=false, DEBUG=False or FLASK_DEBUG=0 for every deployed environment and keep debug values only in an untracked local .env file.',
      tests: {
        bad: ['APP_DEBUG=true', 'DEBUG=True', 'FLASK_DEBUG=1'],
        good: ['APP_DEBUG=false', 'DEBUG=express:router', 'FLASK_DEBUG=0']
      }
    },
    {
      id: 'cfg-tls-verify-env-disabled',
      title: 'Environment variable disables TLS certificate verification',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:export\s+)?(?:NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY)\s*=\s*["']?0\b|^\s*(?:export\s+)?GIT_SSL_NO_VERIFY\s*=\s*["']?\w|^\s*(?:export\s+)?(?:NPM_CONFIG_STRICT_SSL|npm_config_strict_ssl)\s*=\s*["']?false\b/,
      description: 'NODE_TLS_REJECT_UNAUTHORIZED=0, PYTHONHTTPSVERIFY=0, GIT_SSL_NO_VERIFY or NPM_CONFIG_STRICT_SSL=false disable certificate checks for the whole process, so every outgoing HTTPS call can be intercepted and modified.',
      remediation: 'Remove the variable and trust the internal CA instead (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, GIT_SSL_CAINFO, NPM_CONFIG_CAFILE).',
      tests: {
        bad: ['NODE_TLS_REJECT_UNAUTHORIZED=0', 'export PYTHONHTTPSVERIFY=0', 'GIT_SSL_NO_VERIFY=true'],
        good: ['NODE_EXTRA_CA_CERTS=/etc/ssl/certs/corp-ca.pem', 'NODE_TLS_REJECT_UNAUTHORIZED=1']
      }
    },
    {
      id: 'cfg-allowed-hosts-wildcard',
      title: 'ALLOWED_HOSTS accepts any Host header',
      cwe: 'CWE-20', severity: 'medium', confidence: 'high',
      pattern: /^\s*(?:export\s+)?(?:DJANGO_)?ALLOWED_HOSTS\s*=\s*["']?(?:[^\n"'#]{0,200},\s*)?\*(?=["',\s]|$)/,
      description: 'A wildcard ALLOWED_HOSTS disables Host header validation, enabling Host header poisoning: password reset and activation links can be generated with an attacker domain, and shared caches can be poisoned.',
      remediation: 'List the real domains only, for example ALLOWED_HOSTS=api.example.com,www.example.com (or .example.com for subdomains).',
      tests: {
        bad: ['ALLOWED_HOSTS=*', 'DJANGO_ALLOWED_HOSTS=api.example.com,*'],
        good: ['ALLOWED_HOSTS=api.example.com,www.example.com', 'DJANGO_ALLOWED_HOSTS=.example.com']
      }
    },
    {
      id: 'cfg-cors-allow-all',
      title: 'CORS configured to allow any origin',
      cwe: 'CWE-942', severity: 'medium', confidence: 'high', category: 'CORS Misconfiguration',
      pattern: /^\s*(?:export\s+)?[A-Z0-9_]{0,30}CORS_(?:ORIGIN_ALLOW_ALL|ALLOW_ALL_ORIGINS)\s*=\s*["']?(?:true|1)\b|^\s*(?:export\s+)?(?:[A-Z0-9_]{0,30}_)?(?:CORS_(?:ALLOWED_)?ORIGINS?|ALLOWED_ORIGINS|ACCESS_CONTROL_ALLOW_ORIGIN)\s*=\s*["']?\*["']?(?=\s|$|#)|^\s*[\w.\[\]\/*-]{0,150}cors[\w.\[\]\/*-]{0,150}\.allowed-origin(?:s|-patterns)\s*[=:]\s*["']?\*|^\s*(?:add_header|more_set_headers)\s+["']?Access-Control-Allow-Origin["']?:?\s*["']?\*|^\s*Header\s+(?:always\s+)?(?:set|add|append|merge)\s+Access-Control-Allow-Origin\s+["']?\*/i,
      description: 'A wildcard Access-Control-Allow-Origin (or CORS_ORIGIN_ALLOW_ALL) lets any website read responses from this API in the visitor browser. For endpoints that rely on network position or other ambient authority this exposes private data to malicious sites.',
      remediation: 'Allow an explicit list of trusted origins (CORS_ALLOWED_ORIGINS=https://app.example.com, allowed-origins=https://app.example.com, add_header Access-Control-Allow-Origin https://app.example.com).',
      tests: {
        bad: ['CORS_ORIGIN_ALLOW_ALL=True', 'CORS_ORIGIN=*', 'add_header Access-Control-Allow-Origin * always;', 'Header always set Access-Control-Allow-Origin "*"', 'management.endpoints.web.cors.allowed-origins=*'],
        good: ['CORS_ALLOWED_ORIGINS=https://app.example.com,https://admin.example.com', 'add_header Access-Control-Allow-Origin https://app.example.com always;', 'Header always set Access-Control-Allow-Origin "https://app.example.com"', 'management.endpoints.web.cors.allowed-origins=https://ops.example.com']
      }
    },
    {
      id: 'cfg-nginx-cors-reflect-origin',
      title: 'nginx reflects the request Origin in Access-Control-Allow-Origin',
      cwe: 'CWE-942', severity: 'medium', confidence: 'low', category: 'CORS Misconfiguration',
      pattern: /^\s*(?:add_header|more_set_headers)\s+["']?Access-Control-Allow-Origin["']?:?\s*["']?\$http_origin\b/i,
      description: 'Echoing $http_origin trusts every origin, and combined with Access-Control-Allow-Credentials it lets any website make authenticated requests and read the responses. Check that an if or map block restricts $http_origin to a whitelist before this line.',
      remediation: 'Validate the origin with a map ($http_origin to $cors_origin, empty by default) listing exact trusted origins, and send add_header Access-Control-Allow-Origin $cors_origin.',
      tests: {
        bad: ['add_header Access-Control-Allow-Origin $http_origin always;', "more_set_headers 'Access-Control-Allow-Origin: $http_origin';"],
        good: ['add_header Access-Control-Allow-Origin $cors_origin always;', 'add_header Vary Origin always;']
      }
    },
    {
      id: 'cfg-php-display-errors',
      title: 'PHP displays errors to visitors',
      cwe: 'CWE-209', severity: 'medium', confidence: 'high', category: 'Improper Error Handling',
      pattern: /^\s*(?:php_(?:admin_)?(?:flag|value)(?:\s+|\[))?display(?:_startup)?_errors\]?(?:\s*=\s*|\s+)["']?(?:on|1|true|yes|stdout)\b/i,
      description: 'display_errors prints warnings and fatal errors into the HTTP response, revealing file paths, SQL queries, configuration values and library versions that help attackers.',
      remediation: 'Set display_errors = Off and display_startup_errors = Off, and keep log_errors = On with an error_log path.',
      tests: {
        bad: ['display_errors = On', 'php_flag display_errors on', 'php_admin_flag[display_errors] = on'],
        good: ['display_errors = Off', 'display_errors = stderr', 'log_errors = On']
      }
    },
    {
      id: 'cfg-php-allow-url-include',
      title: 'PHP allow_url_include enabled',
      cwe: 'CWE-98', severity: 'high', confidence: 'high',
      pattern: /^\s*(?:php_(?:admin_)?(?:flag|value)(?:\s+|\[))?allow_url_include\]?(?:\s*=\s*|\s+)["']?(?:on|1|true|yes)\b/i,
      description: 'allow_url_include lets include and require load code from http://, ftp:// or data:// URLs, so any file inclusion bug becomes remote code execution with attacker-hosted PHP.',
      remediation: 'Set allow_url_include = Off (the default) and include only local files from a whitelist.',
      tests: {
        bad: ['allow_url_include = On', 'php_admin_flag[allow_url_include] = on'],
        good: ['allow_url_include = Off', 'allow_url_fopen = On']
      }
    },
    {
      id: 'cfg-php-register-globals',
      title: 'PHP register_globals enabled',
      cwe: 'CWE-473', severity: 'high', confidence: 'high',
      pattern: /^\s*(?:php_(?:admin_)?(?:flag|value)(?:\s+|\[))?register_globals\]?(?:\s*=\s*|\s+)["']?(?:on|1|true|yes)\b/i,
      description: 'register_globals turns every request parameter into a global variable, so attackers can overwrite uninitialized variables such as $authorized or $path and bypass checks.',
      remediation: 'Set register_globals = Off (removed since PHP 5.4), upgrade PHP and read input explicitly from $_GET / $_POST.',
      tests: {
        bad: ['register_globals = On', 'php_flag register_globals on'],
        good: ['register_globals = Off', 'register_argc_argv = Off']
      }
    },
    {
      // both are On by default, so a php.ini that leaves them out is exposed
      // too, but we can only point at a line that turns one on
      id: 'cfg-php-php2shell-settings',
      title: 'session.upload_progress or fatal_error_backtraces turned on (PHP2Shell)',
      cwe: 'CWE-1188', severity: 'medium', confidence: 'medium', added: '2026-11-04',
      pattern: /^\s*(?:php_(?:admin_)?(?:flag|value)(?:\s+|\[))?(?:session\.upload_progress\.enabled|fatal_error_backtraces)\]?(?:\s*=\s*|\s+)["']?(?:on|1|true|yes)\b/i,
      description: 'session.upload_progress.enabled and, on PHP 8.5, fatal_error_backtraces are the settings the PHP2Shell exploit chain (CVE-2026-109619) uses to reuse memory left over from an earlier request and run code. Both are On by default, so a configuration that does not turn them off is exposed the same way until PHP is updated. Upload progress also writes request data into session files, a known way to turn a file inclusion bug into code execution.',
      remediation: 'Update PHP to 8.2.35, 8.3.36, 8.4.27, 8.5.12 or later. Unless you show upload progress bars, set session.upload_progress.enabled = 0, and fatal_error_backtraces = 0 on 8.5, in php.ini or with php_admin_flag in the FPM pool or Apache config (ini_set() and .user.ini apply too late), then restart the PHP workers.',
      tests: {
        bad: ['session.upload_progress.enabled = On', 'php_admin_flag[session.upload_progress.enabled] = on', 'fatal_error_backtraces = 1', 'php_flag session.upload_progress.enabled on'],
        good: ['session.upload_progress.enabled = 0', 'php_admin_flag[session.upload_progress.enabled] = off', 'fatal_error_backtraces = Off', 'session.upload_progress.cleanup = On']
      }
    },
    {
      id: 'cfg-php-enable-dl',
      title: 'PHP enable_dl allows loading extensions at runtime',
      cwe: 'CWE-749', severity: 'low', confidence: 'high',
      pattern: /^\s*enable_dl\s*=\s*["']?(?:on|1|true|yes)\b/i,
      description: 'enable_dl lets scripts load arbitrary shared libraries with dl(), which can be used to bypass disable_functions and open_basedir after a code execution or upload bug.',
      remediation: 'Set enable_dl = Off and load the extensions you need with extension= in php.ini.',
      tests: {
        bad: ['enable_dl = On', 'enable_dl=1'],
        good: ['enable_dl = Off', 'extension = sodium']
      }
    },
    {
      id: 'cfg-php-session-strict-mode-off',
      title: 'PHP session strict mode disabled',
      cwe: 'CWE-384', severity: 'low', confidence: 'high', owasp: A07, category: 'Insecure Cookie / Session',
      pattern: /^\s*session\.use_strict_mode\s*=\s*["']?(?:0|off|false)\b/i,
      description: 'Without strict mode PHP accepts session IDs it never issued, so an attacker can plant a chosen ID in the victim browser (session fixation) and reuse it after the victim logs in.',
      remediation: 'Set session.use_strict_mode = 1 and call session_regenerate_id(true) after login.',
      tests: {
        bad: ['session.use_strict_mode = 0', 'session.use_strict_mode = Off'],
        good: ['session.use_strict_mode = 1', 'session.use_cookies = 1']
      }
    },
    {
      id: 'cfg-php-xdebug-connect-back',
      title: 'Xdebug connects back to any requesting client',
      cwe: 'CWE-489', severity: 'high', confidence: 'high',
      pattern: /^\s*xdebug\.(?:remote_connect_back|discover_client_host)\s*=\s*["']?(?:1|on|true|yes)\b/i,
      description: 'With connect-back enabled Xdebug opens a debugging session to whatever IP sent the request (or its X-Forwarded-For header). An attacker running a DBGp listener can then evaluate arbitrary PHP code on the server.',
      remediation: 'Disable Xdebug outside local development, and set xdebug.discover_client_host = 0 with a fixed xdebug.client_host when it is needed.',
      tests: {
        bad: ['xdebug.remote_connect_back = 1', 'xdebug.discover_client_host = true'],
        good: ['xdebug.client_host = 127.0.0.1', 'xdebug.discover_client_host = 0']
      }
    },
    {
      id: 'cfg-server-version-disclosure',
      title: 'Server software version disclosed in headers or error pages',
      cwe: 'CWE-200', severity: 'low', confidence: 'high',
      pattern: /^\s*(?:server_tokens\s+(?:on|build)\s*;|ServerSignature\s+(?:On|EMail)\b|ServerTokens\s+(?:Full|OS|Minor|Minimal|Min|Major)\b|expose_php\s*=\s*["']?(?:on|1|true|yes)\b)/i,
      description: 'server_tokens on, ServerSignature On, verbose ServerTokens or expose_php add exact product versions to headers and error pages, letting attackers match the server against known CVEs without probing.',
      remediation: 'Use server_tokens off; in nginx, ServerTokens Prod and ServerSignature Off in Apache, and expose_php = Off in php.ini.',
      tests: {
        bad: ['server_tokens on;', 'ServerSignature On', 'ServerTokens Full', 'expose_php = On'],
        good: ['server_tokens off;', 'ServerSignature Off', 'ServerTokens Prod', 'expose_php = Off']
      }
    },
    {
      id: 'cfg-directory-listing-enabled',
      title: 'Web server directory listing enabled',
      cwe: 'CWE-548', severity: 'medium', confidence: 'high', owasp: A01,
      pattern: /^\s*(?:autoindex\s+on\s*;|Options\s+(?:[^\n#]{0,200}?\s)?\+?(?:Indexes|All)\b|(?:server\.)?dir-listing(?:\.activate)?\s*=\s*["']?enable)/,
      description: 'Directory listing (nginx autoindex on, Apache Options Indexes or All, lighttpd dir-listing) shows every file in folders without an index page, exposing backups, configuration, uploads and source files.',
      remediation: 'Use autoindex off; in nginx, Options -Indexes in Apache and dir-listing.activate = "disable" in lighttpd.',
      tests: {
        bad: ['autoindex on;', 'Options Indexes FollowSymLinks', 'Options +Indexes'],
        good: ['autoindex off;', 'Options -Indexes +FollowSymLinks', 'Options FollowSymLinks']
      }
    },
    {
      id: 'cfg-weak-tls-protocol',
      title: 'Deprecated SSL or TLS protocol version enabled',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:proxy_|grpc_|uwsgi_|mail_)?ssl_protocols\s[^;\n]{0,200}?\b(?:SSLv[23]|TLSv1(?:\.[01])?)(?![.\d])|^\s*server\.ssl\.(?:enabled-protocols|protocol)\s*[=:]\s*[^\n#]{0,200}?\b(?:SSLv[23]|TLSv1(?:\.[01])?)(?![.\d])|^\s*(?:tls[-_]version|tls-protocols)(?:\s*=\s*|\s+)["']?[^\n#]{0,200}?\b(?:SSLv[23]|TLSv1(?:\.[01])?)(?![.\d])|\bssl-min-ver\s+(?:SSLv3|TLSv1\.[01])\b|^\s*ssl_min_protocol\s*=\s*(?:SSLv3|TLSv1(?:\.1)?)(?![.\d])|^\s*SSL(?:Proxy)?Protocol(?=\s)(?:(?=[^\n]{0,200}\s\+?(?:SSLv[23]|TLSv1(?:\.[01])?)(?![.\d]))|(?=[^\n]{0,200}\s\+?all\b)(?:(?![^\n]{0,200}\s-TLSv1(?![.\d]))|(?![^\n]{0,200}\s-TLSv1\.1\b)))/i,
      description: 'SSLv3, TLS 1.0 and TLS 1.1 have known weaknesses (POODLE, BEAST, weak hashes) and are deprecated by RFC 8996. Leaving them enabled lets attackers force a downgrade and attack the session.',
      remediation: 'Allow only TLS 1.2 and 1.3: ssl_protocols TLSv1.2 TLSv1.3; (nginx), SSLProtocol -all +TLSv1.2 +TLSv1.3 (Apache), server.ssl.enabled-protocols=TLSv1.2,TLSv1.3 (Spring), tls_version=TLSv1.2,TLSv1.3 (MySQL).',
      tests: {
        bad: ['ssl_protocols TLSv1 TLSv1.1 TLSv1.2;', 'SSLProtocol all -SSLv3', 'server.ssl.enabled-protocols=TLSv1.1,TLSv1.2', 'tls_version = TLSv1,TLSv1.2'],
        good: ['ssl_protocols TLSv1.2 TLSv1.3;', 'SSLProtocol -all +TLSv1.2 +TLSv1.3', 'SSLProtocol all -SSLv3 -TLSv1 -TLSv1.1', 'server.ssl.enabled-protocols=TLSv1.2,TLSv1.3']
      }
    },
    {
      id: 'cfg-weak-tls-ciphers',
      title: 'Weak TLS cipher suites enabled',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:(?:proxy_|grpc_|uwsgi_|mail_)?ssl_ciphers|SSL(?:Proxy)?CipherSuite|ssl-default-(?:bind|server)-ciphers|ssl_cipher_list|ssl[-_]cipher|server\.ssl\.ciphers|tls-ciphers)\b[^\n]{0,600}?(?<=[\s:"'+=,]|[A-Za-z0-9][-_])(?:RC4|RC2|DES|3DES|MD5|NULL|eNULL|aNULL|EXPORT|EXP|LOW|ADH|AECDH|anon|IDEA)(?=[-_:\s"';,+]|$)/,
      description: 'The cipher list enables broken or anonymous suites (RC4, DES/3DES, NULL, EXPORT, anonymous Diffie-Hellman, MD5). Clients that negotiate them can have traffic decrypted or be impersonated.',
      remediation: 'Use a modern list such as the Mozilla intermediate profile (ECDHE with AES-GCM or CHACHA20-POLY1305) and explicitly exclude !aNULL:!eNULL:!RC4:!3DES:!MD5.',
      tests: {
        bad: ['ssl_ciphers HIGH:!aNULL:RC4-SHA:DES-CBC3-SHA;', 'SSLCipherSuite ALL:!ADH:RC4+RSA:+HIGH:+MEDIUM:+LOW', 'server.ssl.ciphers=TLS_RSA_WITH_3DES_EDE_CBC_SHA,TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256'],
        good: ['ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-CHACHA20-POLY1305;', 'SSLCipherSuite HIGH:!aNULL:!MD5:!3DES:!RC4', 'server.ssl.ciphers=TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384']
      }
    },
    {
      id: 'cfg-nginx-proxy-pass-ssrf',
      title: 'nginx proxy_pass target host taken from the request',
      cwe: 'CWE-918', severity: 'high', confidence: 'high', owasp: A10, category: 'Server-Side Request Forgery',
      pattern: /^\s*proxy_pass\s+["']?(?:(?:https?|grpcs?):\/\/)?\$(?:arg_|http_|cookie_|\d)|^\s*proxy_pass\s+["']?(?:https?|grpcs?):\/\/[^\s;\/"']{0,100}\$(?:arg_|http_|cookie_|\d)/,
      description: 'The upstream host comes from a query argument, header, cookie or URI capture, so attackers can make nginx send requests to internal services or cloud metadata endpoints (SSRF) and read the responses.',
      remediation: 'Proxy to fixed upstreams. If routing must be dynamic, map the request value to an allow-listed upstream with a map block and reject unknown values.',
      tests: {
        bad: ['proxy_pass $arg_url;', 'proxy_pass http://$http_x_backend_host$request_uri;', 'proxy_pass http://$1;'],
        good: ['proxy_pass http://backend$request_uri;', 'proxy_pass http://app_upstream/$1;', 'proxy_pass http://$upstream_pool;']
      }
    },
    {
      id: 'cfg-nginx-alias-traversal',
      title: 'nginx alias off-by-slash path traversal',
      cwe: 'CWE-22', severity: 'high', confidence: 'high', owasp: A01, category: 'Path Traversal',
      spansLines: true, windowSize: 10,
      pattern: /^[ \t]*location[ \t]+(?:\^~[ \t]+)?\/[\w.\/-]{0,200}[\w.-][ \t]*\{[^}]{0,600}?[\s;{]alias[ \t]+["']?[^;\s"']{0,300}\/["']?[ \t]*;/,
      description: 'A prefix location without a trailing slash combined with an alias that ends with a slash maps /static../ to the parent of the aliased folder, so requests like /static../app/config.py read files outside the intended directory.',
      remediation: 'Make both paths consistent: location /static/ { alias /var/www/app/static/; } (or use root instead of alias).',
      tests: {
        bad: ['location /static {\n    alias /var/www/app/static/;\n}', 'location /files { alias /srv/files/; }'],
        good: ['location /static/ {\n    alias /var/www/app/static/;\n}', 'location /files {\n    root /srv;\n}']
      }
    },
    {
      id: 'cfg-nginx-open-redirect',
      title: 'nginx redirect target taken from the request',
      cwe: 'CWE-601', severity: 'medium', confidence: 'high', owasp: A01, category: 'Open Redirect',
      pattern: /^\s*(?:return\s+30[1278]\s+|rewrite\s+\S{1,300}\s+)["']?(?:https?:\/\/)?\$(?:arg_|cookie_|http_(?!host\b))\w/,
      description: 'The redirect location comes from a query argument, cookie or header, so attackers can craft links on your domain that send users to phishing or malware sites.',
      remediation: 'Redirect only to fixed paths or validate the target with a map of allowed destinations; never redirect directly to $arg_* values.',
      tests: {
        bad: ['return 302 $arg_next;', 'rewrite ^/out$ $arg_url? redirect;', 'return 301 https://$http_x_forwarded_host/login;'],
        good: ['return 301 https://$host$request_uri;', 'return 302 /login?next=$uri;', 'rewrite ^/old/(.*)$ /new/$1 permanent;']
      }
    },
    {
      id: 'cfg-upstream-tls-verify-disabled',
      title: 'Reverse proxy does not verify upstream TLS certificates',
      cwe: 'CWE-295', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:(?:proxy_|grpc_|uwsgi_)ssl_verify\s+off\s*;|SSLProxyVerify\s+(?:none|optional_no_ca)\b|SSLProxyCheckPeer(?:Name|CN|Expire)\s+off\b|(?:default-)?server\s[^\n#]{0,300}\bssl\b[^\n#]{0,200}\bverify\s+none\b)/i,
      description: 'The proxy encrypts traffic to the backend but accepts any certificate, so an attacker inside the network can impersonate the upstream and read or modify every proxied request, including credentials.',
      remediation: 'Verify upstream certificates: proxy_ssl_verify on; with proxy_ssl_trusted_certificate (nginx), SSLProxyVerify require with SSLProxyCheckPeerName on (Apache), verify required ca-file (HAProxy).',
      tests: {
        bad: ['proxy_ssl_verify off;', 'SSLProxyCheckPeerName off', 'server api1 10.0.0.12:8443 ssl verify none'],
        good: ['proxy_ssl_verify on;', 'SSLProxyCheckPeerName on', 'server api1 10.0.0.12:8443 ssl verify required ca-file /etc/haproxy/ca.pem']
      }
    },
    {
      id: 'cfg-apache-trace-enabled',
      title: 'Apache TRACE method enabled',
      cwe: 'CWE-200', severity: 'low', confidence: 'high',
      pattern: /^\s*TraceEnable\s+(?:on|extended)\b/i,
      description: 'TRACE echoes the full request back, including cookies and authorization headers, which enables cross-site tracing and helps bypass HttpOnly protections in some client setups.',
      remediation: 'Set TraceEnable Off in the server configuration.',
      tests: {
        bad: ['TraceEnable On', 'TraceEnable extended'],
        good: ['TraceEnable Off', 'TraceEnable off']
      }
    },
    {
      id: 'cfg-apache-root-directory-granted',
      title: 'Apache grants access to the filesystem root',
      cwe: 'CWE-284', severity: 'high', confidence: 'high', owasp: A01, category: 'Broken Access Control',
      spansLines: true, windowSize: 12,
      pattern: /^[ \t]*<Directory[ \t]+["']?\/["']?[ \t]*>[^<]{0,800}?\b(?:Require[ \t]+all[ \t]+granted|Allow[ \t]+from[ \t]+all)\b/i,
      description: 'Granting access on <Directory /> makes every file the Apache user can read servable as soon as an Alias, symlink or misconfigured DocumentRoot points at it, exposing system files and secrets.',
      remediation: 'Deny the root (<Directory /> Require all denied </Directory>) and grant access only on the document root directories.',
      tests: {
        bad: ['<Directory />\n    AllowOverride None\n    Require all granted\n</Directory>', '<Directory "/">\n    Options FollowSymLinks\n    Allow from all\n</Directory>'],
        good: ['<Directory />\n    AllowOverride None\n    Require all denied\n</Directory>', '<Directory "/var/www/html">\n    Require all granted\n</Directory>']
      }
    },
    {
      id: 'cfg-apache-server-status-public',
      title: 'Apache server-status or server-info open to everyone',
      cwe: 'CWE-200', severity: 'medium', confidence: 'high', category: 'Sensitive Data Exposure',
      spansLines: true, windowSize: 10,
      pattern: /^[ \t]*<Location[ \t]+["']?\/server-(?:status|info)["']?[ \t]*>[^<]{0,600}?\b(?:Require[ \t]+all[ \t]+granted|Allow[ \t]+from[ \t]+all)\b/i,
      description: 'server-status and server-info reveal client IPs, requested URLs (often with tokens), virtual hosts, modules and full configuration to anyone on the internet.',
      remediation: 'Restrict these handlers to administrators: Require local or Require ip <admin network>, or remove them in production.',
      tests: {
        bad: ['<Location /server-status>\n    SetHandler server-status\n    Require all granted\n</Location>', '<Location "/server-info">\n    SetHandler server-info\n    Allow from all\n</Location>'],
        good: ['<Location /server-status>\n    SetHandler server-status\n    Require ip 10.0.0.0/8\n</Location>', '<Location /server-status>\n    SetHandler server-status\n    Require local\n</Location>']
      }
    },
    {
      id: 'cfg-csp-unsafe-script',
      title: "Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval' scripts",
      cwe: 'CWE-693', severity: 'medium', confidence: 'high',
      pattern: /Content-Security-Policy(?!-Report)\b[^\n]{0,800}?\b(?:script-src|default-src)\b[^;\n]{0,400}?'unsafe-(?:inline|eval)'/i,
      description: "'unsafe-inline' or 'unsafe-eval' in script-src (or default-src) lets injected inline scripts and eval run, which removes most of the protection CSP gives against XSS.",
      remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from script-src; use nonces or hashes for the inline scripts you need ('nonce-<random>' or 'strict-dynamic').",
      tests: {
        bad: ["add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'unsafe-inline'\" always;", "Header always set Content-Security-Policy \"default-src 'self' 'unsafe-eval'\""],
        good: ["add_header Content-Security-Policy \"default-src 'self'; script-src 'self' 'nonce-$request_id'; style-src 'self' 'unsafe-inline'\" always;", "Header always set Content-Security-Policy \"default-src 'self'; script-src 'self'\""]
      }
    },
    {
      id: 'cfg-ssh-permit-root-login',
      title: 'SSH server allows direct root login',
      cwe: 'CWE-250', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*PermitRootLogin\s+yes\b/,
      description: 'PermitRootLogin yes lets attackers brute force or reuse credentials directly against the most privileged account, and removes the audit trail of which person used root.',
      remediation: 'Set PermitRootLogin no (or prohibit-password for key-only automation) and use personal accounts with sudo.',
      tests: {
        bad: ['PermitRootLogin yes', '  PermitRootLogin yes'],
        good: ['PermitRootLogin no', 'PermitRootLogin prohibit-password']
      }
    },
    {
      id: 'cfg-ssh-password-auth',
      title: 'SSH password authentication enabled',
      cwe: 'CWE-307', severity: 'medium', confidence: 'medium', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*PasswordAuthentication\s+yes\b/,
      description: 'Password logins expose the server to online brute force and credential stuffing, and stolen passwords work from anywhere. Check whether this host really needs passwords (for example behind MFA).',
      remediation: 'Set PasswordAuthentication no and KbdInteractiveAuthentication no, and use SSH keys or certificates (optionally with MFA).',
      tests: {
        bad: ['PasswordAuthentication yes', '    PasswordAuthentication yes'],
        good: ['PasswordAuthentication no', 'PubkeyAuthentication yes']
      }
    },
    {
      id: 'cfg-ssh-permit-empty-passwords',
      title: 'SSH server accepts empty passwords',
      cwe: 'CWE-258', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*PermitEmptyPasswords\s+yes\b/,
      description: 'PermitEmptyPasswords yes lets anyone log in to accounts that have no password set, without any credential at all.',
      remediation: 'Set PermitEmptyPasswords no (the default) and lock accounts without passwords (passwd -l).',
      tests: {
        bad: ['PermitEmptyPasswords yes', '   PermitEmptyPasswords yes'],
        good: ['PermitEmptyPasswords no', 'PermitRootLogin no']
      }
    },
    {
      id: 'cfg-ssh-protocol-1',
      title: 'Obsolete SSH protocol version 1 enabled',
      cwe: 'CWE-327', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*Protocol\s+(?:1|2\s*,\s*1|1\s*,\s*2)(?=\s|$|#)/,
      description: 'SSH protocol 1 has fundamental cryptographic flaws (CRC-32 integrity, session hijacking and key recovery attacks) and allows traffic to be decrypted or modified.',
      remediation: 'Use Protocol 2 only (or remove the line on OpenSSH 7.4+, which no longer supports protocol 1).',
      tests: {
        bad: ['Protocol 1', 'Protocol 2,1'],
        good: ['Protocol 2', 'Port 22']
      }
    },
    {
      id: 'cfg-ssh-strict-modes-disabled',
      title: 'SSH StrictModes disabled',
      cwe: 'CWE-732', severity: 'medium', confidence: 'high', owasp: A01, category: 'Insecure File Permissions',
      pattern: /^\s*StrictModes\s+no\b/,
      description: 'With StrictModes no sshd accepts authorized_keys files and home directories that other users can write, so a local user can add their key to another account and log in as that user.',
      remediation: 'Set StrictModes yes (the default) and fix the permissions of home directories and ~/.ssh instead.',
      tests: {
        bad: ['StrictModes no', '  StrictModes no'],
        good: ['StrictModes yes', 'AuthorizedKeysFile .ssh/authorized_keys']
      }
    },
    {
      id: 'cfg-ssh-weak-algorithms',
      title: 'Weak SSH ciphers, MACs or key exchange algorithms enabled',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedKeyTypes|PubkeyAcceptedAlgorithms|HostbasedAcceptedKeyTypes|HostbasedAcceptedAlgorithms|CASignatureAlgorithms)\s+(?!["']?-)[^\n#]{0,800}?(?<=[\s,+^"'])(?:3des-cbc|aes(?:128|192|256)-cbc|blowfish-cbc|cast128-cbc|arcfour(?:128|256)?|rijndael-cbc@lysator\.liu\.se|hmac-md5(?:-96)?(?:-etm@openssh\.com)?|hmac-sha1(?:-96)?(?:-etm@openssh\.com)?|hmac-ripemd160(?:-etm)?(?:@openssh\.com)?|umac-64(?:-etm)?@openssh\.com|diffie-hellman-group1-sha1|diffie-hellman-group14-sha1|diffie-hellman-group-exchange-sha1|ssh-dss|ssh-rsa)(?=[\s,"']|$)/,
      description: 'The list enables algorithms that are broken or deprecated (CBC ciphers, RC4/arcfour, 3DES, MD5 or SHA-1 MACs, SHA-1 key exchange, DSA or SHA-1 RSA signatures), which weakens confidentiality and lets attackers downgrade connections.',
      remediation: 'Use modern algorithms only, for example Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com and MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com; check the result with ssh-audit.',
      tests: {
        bad: ['Ciphers aes128-ctr,aes256-ctr,aes128-cbc,3des-cbc', 'MACs hmac-sha2-256,hmac-md5', 'KexAlgorithms +diffie-hellman-group1-sha1', 'HostKeyAlgorithms +ssh-rsa'],
        good: ['Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-ctr', 'MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com', 'Ciphers -3des-cbc,aes128-cbc']
      }
    },
    {
      id: 'cfg-ssh-hostbased-auth',
      title: 'SSH host-based or rhosts authentication enabled',
      cwe: 'CWE-290', severity: 'medium', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*(?:HostbasedAuthentication\s+yes|IgnoreRhosts\s+no|RhostsRSAAuthentication\s+yes)\b/,
      description: 'Host-based and rhosts authentication trust the identity of the client machine instead of the user, so one compromised or spoofed host can log in as users on this server without their credentials.',
      remediation: 'Set HostbasedAuthentication no and IgnoreRhosts yes, and authenticate users with keys or certificates.',
      tests: {
        bad: ['HostbasedAuthentication yes', 'IgnoreRhosts no'],
        good: ['HostbasedAuthentication no', 'IgnoreRhosts yes']
      }
    },
    {
      id: 'cfg-ssh-permit-user-environment',
      title: 'SSH lets users set environment variables for their session',
      cwe: 'CWE-15', severity: 'medium', confidence: 'high',
      pattern: /^\s*PermitUserEnvironment\s+yes\b/,
      description: 'PermitUserEnvironment yes processes ~/.ssh/environment and environment= options, so users can set LD_PRELOAD or similar variables and bypass ForceCommand or other access restrictions.',
      remediation: 'Set PermitUserEnvironment no, or list only harmless variables (PermitUserEnvironment LANG,LC_*).',
      tests: {
        bad: ['PermitUserEnvironment yes', '  PermitUserEnvironment yes'],
        good: ['PermitUserEnvironment no', 'PermitUserEnvironment LANG,LC_*']
      }
    },
    {
      id: 'cfg-ssh-x11-forwarding',
      title: 'SSH X11 forwarding enabled',
      cwe: 'CWE-668', severity: 'low', confidence: 'high',
      pattern: /^\s*X11Forwarding\s+yes\b/,
      description: 'X11 forwarding exposes the client X display to the server, so a compromised server or another root user can capture keystrokes and screenshots from connecting administrators.',
      remediation: 'Set X11Forwarding no on servers that do not need graphical applications.',
      tests: {
        bad: ['X11Forwarding yes', '  X11Forwarding yes'],
        good: ['X11Forwarding no', 'AllowTcpForwarding no']
      }
    },
    {
      id: 'cfg-ssh-host-key-checking-disabled',
      title: 'SSH host key verification disabled',
      cwe: 'CWE-295', severity: 'medium', confidence: 'high', owasp: A07, category: 'Insecure TLS / Crypto Configuration',
      pattern: /\bStrictHostKeyChecking(?:\s*=\s*|\s+)["']?(?:no|off|false)\b|\bUserKnownHostsFile(?:\s*=\s*|\s+)["']?\/dev\/null\b|^\s*(?:export\s+)?(?:ANSIBLE_)?host_key_checking\s*=\s*["']?(?:false|no|0)\b/i,
      description: 'StrictHostKeyChecking no, a /dev/null known_hosts file or Ansible host_key_checking = False accept any server key, so a network attacker can impersonate the server and capture credentials or push malicious changes.',
      remediation: 'Distribute known host keys (or SSH certificates) and keep StrictHostKeyChecking yes; use accept-new only for first-contact automation.',
      tests: {
        bad: ['StrictHostKeyChecking no', 'host_key_checking = False', 'ssh_args = -o ControlMaster=auto -o StrictHostKeyChecking=no', 'sshCommand = ssh -o UserKnownHostsFile=/dev/null'],
        good: ['StrictHostKeyChecking yes', 'host_key_checking = True', 'StrictHostKeyChecking accept-new']
      }
    },
    {
      id: 'cfg-pg-hba-trust-remote',
      title: 'PostgreSQL trusts network clients without a password',
      cwe: 'CWE-306', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*host(?:ssl|nossl|gssenc|nogssenc)?\s+\S+\s+\S+\s+(?!(?:127\.0\.0\.1(?:\/32)?|::1(?:\/128)?|localhost|samehost)\s)\S+(?:\s+\d{1,3}(?:\.\d{1,3}){3})?\s+trust\b/,
      description: 'The trust method accepts any connection from the listed network as any database user, including the superuser, without a password.',
      remediation: 'Use scram-sha-256 (or cert) for host entries, for example host all all 10.0.0.0/8 scram-sha-256, and restrict the address range.',
      tests: {
        bad: ['host    all    all    0.0.0.0/0    trust', 'hostssl appdb  app    10.0.0.0/8   trust', 'host all all all trust'],
        good: ['host    all    all    0.0.0.0/0    scram-sha-256', 'host    all    all    127.0.0.1/32    trust', 'local   all    postgres               peer']
      }
    },
    {
      id: 'cfg-pg-hba-cleartext-password',
      title: 'PostgreSQL accepts cleartext passwords over unencrypted connections',
      cwe: 'CWE-319', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure Transport',
      pattern: /^\s*host(?:nossl)?\s+\S+\s+\S+\s+(?!(?:127\.0\.0\.1(?:\/32)?|::1(?:\/128)?|localhost|samehost)\s)\S+(?:\s+\d{1,3}(?:\.\d{1,3}){3})?\s+password\b/,
      description: 'The password method sends the database password in clear text, and host or hostnossl entries do not require TLS, so anyone on the network path can capture it.',
      remediation: 'Use scram-sha-256, and hostssl entries so that connections are encrypted.',
      tests: {
        bad: ['host    all    all    0.0.0.0/0    password', 'hostnossl appdb app 10.0.0.0/8 password'],
        good: ['hostssl all    all    0.0.0.0/0    password', 'host    all    all    10.0.0.0/8    scram-sha-256']
      }
    },
    {
      id: 'cfg-mysql-local-infile',
      title: 'MySQL LOAD DATA LOCAL INFILE enabled',
      cwe: 'CWE-552', severity: 'medium', confidence: 'high',
      pattern: /^\s*(?:loose[-_])?local[-_]infile\s*=\s*["']?(?:1|on|true)\b/i,
      description: 'local_infile lets SQL statements read files from the client host. A rogue or compromised server, or an SQL injection, can use it to exfiltrate local files such as configuration and keys.',
      remediation: 'Set local_infile = 0 on the server and client, and import data with server-side files in secure_file_priv when needed.',
      tests: {
        bad: ['local-infile=1', 'local_infile = ON'],
        good: ['local-infile=0', 'local_infile = OFF']
      }
    },
    {
      id: 'cfg-mysql-skip-grant-tables',
      title: 'MySQL authentication disabled with skip-grant-tables',
      cwe: 'CWE-306', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*(?:loose[-_])?skip[-_]grant[-_]tables\b(?!\s*=\s*["']?(?:0|off|false)\b)/i,
      description: 'skip-grant-tables starts MySQL without loading privileges: every client can connect as any user without a password and has full control of all databases.',
      remediation: 'Remove skip-grant-tables. For password recovery use it only temporarily together with skip-networking, then restart normally.',
      tests: {
        bad: ['skip-grant-tables', 'skip_grant_tables = 1'],
        good: ['skip-name-resolve', 'skip-grant-tables = OFF']
      }
    },
    {
      id: 'cfg-mysql-secure-file-priv-disabled',
      title: 'MySQL secure_file_priv set to an empty value',
      cwe: 'CWE-552', severity: 'medium', confidence: 'high',
      pattern: /^\s*secure[-_]file[-_]priv\s*=\s*(?:""|'')?\s*(?=$|#)/i,
      description: 'An empty secure_file_priv lets LOAD DATA INFILE and SELECT ... INTO OUTFILE use any path the server can access, so an SQL injection can read system files or write web shells.',
      remediation: 'Point secure_file_priv to a dedicated directory (/var/lib/mysql-files) or set it to NULL to disable file import and export.',
      tests: {
        bad: ['secure-file-priv = ""', 'secure_file_priv='],
        good: ['secure-file-priv = /var/lib/mysql-files', 'secure_file_priv = NULL']
      }
    },
    {
      id: 'cfg-redis-protected-mode-off',
      title: 'Redis protected mode disabled',
      cwe: 'CWE-306', severity: 'medium', confidence: 'medium', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*protected-mode\s+["']?no\b/,
      description: 'With protected mode off Redis answers clients on every interface even when no password is set. Exposed instances are routinely taken over to read data or write SSH keys and cron jobs. Check that requirepass or ACLs and a restricted bind are configured.',
      remediation: 'Keep protected-mode yes, bind to internal interfaces only and require authentication (requirepass or ACL users).',
      tests: {
        bad: ['protected-mode no', 'protected-mode "no"'],
        good: ['protected-mode yes', 'bind 127.0.0.1 -::1']
      }
    },
    {
      id: 'cfg-redis-dangerous-commands-enabled',
      title: 'Redis MODULE, DEBUG or protected config commands enabled',
      cwe: 'CWE-749', severity: 'medium', confidence: 'high',
      pattern: /^\s*enable-(?:debug-command|module-command|protected-configs)\s+["']?yes\b/,
      description: 'Allowing MODULE LOAD, DEBUG or protected CONFIG SET from any connection lets a client with access load native code or change dir and dbfilename, which leads to remote code execution on the Redis host.',
      remediation: 'Keep these options at no (or local for administration from the host) and restrict dangerous commands with ACLs.',
      tests: {
        bad: ['enable-module-command yes', 'enable-debug-command yes'],
        good: ['enable-module-command no', 'enable-debug-command local']
      }
    },
    {
      id: 'cfg-npm-strict-ssl-disabled',
      title: 'npm or yarn TLS certificate verification disabled',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*["']?strict-ssl["']?(?:\s*=\s*|\s+)["']?false\b/i,
      description: 'strict-ssl=false in .npmrc or .yarnrc makes the package manager accept any certificate, so a network attacker can serve malicious packages that run install scripts on developer and CI machines.',
      remediation: 'Remove strict-ssl=false and trust the internal CA with cafile=/path/to/corp-ca.pem (npm) or cafile in .yarnrc.',
      tests: {
        bad: ['strict-ssl=false', 'strict-ssl false'],
        good: ['strict-ssl=true', 'cafile=/etc/ssl/certs/corp-ca.pem']
      }
    },
    {
      id: 'cfg-pip-trusted-host',
      title: 'pip trusts a host without TLS verification',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:export\s+)?(?:trusted[-_]host|PIP_TRUSTED_HOST)\s*[=:]/i,
      description: 'trusted-host makes pip skip certificate verification (and allow plain HTTP) for that index, so anyone on the network path can serve a malicious package that runs code at install time.',
      remediation: 'Remove trusted-host, serve the index over HTTPS and point pip at the internal CA with cert = /etc/ssl/certs/corp-ca.pem.',
      tests: {
        bad: ['trusted-host = pypi.internal.example', 'PIP_TRUSTED_HOST=pypi.internal.example'],
        good: ['index-url = https://pypi.internal.example/simple', 'cert = /etc/ssl/certs/corp-ca.pem']
      }
    },
    {
      id: 'cfg-sslverify-disabled',
      title: 'Git or yum TLS verification disabled with sslVerify',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*sslverify\s*=\s*["']?(?:false|no|off|0)\b/i,
      description: 'sslVerify = false in .gitconfig or sslverify=0 in yum/dnf configuration accepts any certificate, so cloned code or downloaded packages can be replaced by a network attacker.',
      remediation: 'Keep verification on and configure the internal CA: http.sslCAInfo for git, sslcacert for yum/dnf.',
      tests: {
        bad: ['sslVerify = false', 'sslverify=0'],
        good: ['sslVerify = true', 'sslCAInfo = /etc/ssl/certs/corp-ca.pem']
      }
    },
    {
      id: 'cfg-tls-verification-disabled',
      title: 'TLS certificate or hostname verification disabled in configuration',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /(?:^|[\s;?&"',{.])(?:insecure[-_]?skip[-_]?(?:tls[-_]?)?verify|tls[-_]?skip[-_]?verify(?:[-_]?insecure)?|skip[-_]?(?:tls|ssl)[-_]?(?:verif(?:y|ication)|validat(?:e|ion))|trust[-_]?server[-_]?certificate|trust[-_]?all[-_]?certs?)\s*[=:]\s*["']?(?:true|yes|1|on)\b|(?:^|[\s;?&"',{.])(?:verify[-_]?(?:ssl|tls|certs?|certificates?|hostname|peer)|ssl[-_](?:verify|verification)|validate[-_]?(?:certs?|certificates?|server[-_]?certificate)|reject[-_]?unauthorized|verification[-_]mode)\s*[=:]\s*["']?(?:false|no|off|0|none)\b|^\s*[\w.-]{0,100}ssl\.endpoint\.identification\.algorithm\s*[=:]\s*["']?["']?\s*$/i,
      description: 'Settings such as insecure_skip_verify, skip-ssl-validation, verify_ssl=false, TrustServerCertificate=True or an empty ssl.endpoint.identification.algorithm accept any certificate or hostname, so a network attacker can impersonate the remote service and read or alter the traffic, including credentials.',
      remediation: 'Turn verification back on and trust the private CA explicitly (ca_file, truststore or sslrootcert settings) instead of disabling the check; for Kafka set ssl.endpoint.identification.algorithm=https.',
      tests: {
        bad: ['insecure_skip_verify = true', 'spring.cloud.config.server.git.skip-ssl-validation=true', 'ssl.endpoint.identification.algorithm=', 'VERIFY_SSL=False', 'DB_CONNECTION=Server=sql.internal;Database=app;TrustServerCertificate=True'],
        good: ['insecure_skip_verify = false', 'spring.cloud.config.server.git.skip-ssl-validation=false', 'ssl.endpoint.identification.algorithm=https', 'VERIFY_SSL=True', 'tls_verify = false']
      }
    },
    {
      id: 'cfg-package-registry-http',
      title: 'Package registry or index configured over plain HTTP',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /^\s*(?:@[\w.-]{1,100}:)?registry(?:\s*=\s*|\s+)["']?http:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.-]))|^\s*(?:export\s+)?(?:(?:extra[-_])?index[-_]url|PIP_(?:EXTRA_)?INDEX_URL|NPM_CONFIG_REGISTRY|repository)\s*[=:]\s*["']?http:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.-]))/i,
      description: 'npm, yarn or pip will download packages (and send registry credentials) over unencrypted HTTP, so anyone on the network path can steal tokens or replace packages with malicious ones.',
      remediation: 'Use the https:// URL of the registry (registry=https://npm.example.com/, index-url = https://pypi.example.com/simple).',
      tests: {
        bad: ['registry=http://npm.internal.example/', '@acme:registry=http://npm.internal.example/', 'index-url = http://pypi.internal.example/simple'],
        good: ['registry=https://npm.internal.example/', 'index-url = https://pypi.internal.example/simple', 'registry=http://localhost:4873/']
      }
    },
    {
      id: 'cfg-yum-gpgcheck-disabled',
      title: 'yum or dnf package signature checking disabled',
      cwe: 'CWE-347', severity: 'high', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /^\s*gpgcheck\s*=\s*["']?(?:0|false|no)\b/i,
      description: 'gpgcheck=0 installs RPM packages without verifying their signature, so a compromised mirror or network attacker can deliver trojaned packages whose scripts run as root.',
      remediation: 'Set gpgcheck=1 and import the repository key with gpgkey=https://... or rpm --import.',
      tests: {
        bad: ['gpgcheck=0', 'gpgcheck = False'],
        good: ['gpgcheck=1', 'repo_gpgcheck=0']
      }
    },
    {
      id: 'cfg-docker-host-plaintext',
      title: 'Docker API used over unauthenticated TCP port 2375',
      cwe: 'CWE-306', severity: 'high', confidence: 'high', category: 'Container Security',
      pattern: /^\s*(?:export\s+)?DOCKER_HOST\s*=\s*["']?tcp:\/\/[^\s"':\/]{1,200}:2375\b/,
      description: 'Port 2375 is the Docker API without TLS or authentication. The daemon behind it gives root on its host to anyone who can reach it, and the traffic can be read and modified.',
      remediation: 'Use TLS on port 2376 with client certificates (DOCKER_TLS_VERIFY=1, DOCKER_CERT_PATH) or a local unix socket.',
      tests: {
        bad: ['DOCKER_HOST=tcp://docker:2375', 'export DOCKER_HOST=tcp://10.0.0.5:2375'],
        good: ['DOCKER_HOST=tcp://docker:2376', 'DOCKER_HOST=unix:///var/run/docker.sock']
      }
    },
    {
      id: 'cfg-container-privileged',
      title: 'CI runner or container engine runs privileged containers',
      cwe: 'CWE-250', severity: 'high', confidence: 'medium', category: 'CI/CD Security',
      pattern: /^\s*privileged\s*=\s*["']?true\b/i,
      description: 'privileged = true (for example in a GitLab Runner config.toml) gives every job container full access to the host kernel and devices, so any pipeline or merge request author can escape to the runner host and reach other jobs secrets.',
      remediation: 'Set privileged = false and build images with rootless tools (BuildKit rootless, kaniko, buildah); keep privileged runners isolated and limited to trusted projects.',
      tests: {
        bad: ['privileged = true', '  privileged = true'],
        good: ['privileged = false', 'disable_cache = false']
      }
    },
    {
      id: 'cfg-docker-socket-mounted',
      title: 'Docker socket mounted into job containers',
      cwe: 'CWE-250', severity: 'high', confidence: 'medium', category: 'CI/CD Security',
      pattern: /\bvolumes\s*=\s*\[[^\]\n]{0,500}["'](?:\/var)?\/run\/docker\.sock(?::|["'])/,
      description: 'Mounting /var/run/docker.sock gives every job control over the host Docker daemon, which is equivalent to root on the runner and access to all other containers and their secrets.',
      remediation: 'Remove the socket mount; build images with rootless tools (kaniko, BuildKit rootless) or a dedicated, isolated Docker-in-Docker service with TLS.',
      tests: {
        bad: ['volumes = ["/var/run/docker.sock:/var/run/docker.sock", "/cache"]', '  volumes = ["/cache", "/run/docker.sock:/var/run/docker.sock:rw"]'],
        good: ['volumes = ["/cache"]', 'volumes = ["/certs/client", "/cache"]']
      }
    },
    {
      id: 'cfg-kafka-allow-everyone',
      title: 'Kafka grants access when no ACL is found',
      cwe: 'CWE-284', severity: 'high', confidence: 'high', owasp: A01, category: 'Broken Access Control',
      pattern: /^\s*allow\.everyone\.if\.no\.acl\.found\s*=\s*["']?true\b/i,
      description: 'allow.everyone.if.no.acl.found=true lets any client read and write every topic that has no explicit ACL, which silently disables authorization for new or forgotten resources.',
      remediation: 'Set allow.everyone.if.no.acl.found=false and grant access with explicit ACLs per principal.',
      tests: {
        bad: ['allow.everyone.if.no.acl.found=true', 'allow.everyone.if.no.acl.found = true'],
        good: ['allow.everyone.if.no.acl.found=false', 'authorizer.class.name=kafka.security.authorizer.AclAuthorizer']
      }
    },
    {
      id: 'cfg-kafka-sasl-plaintext',
      title: 'Kafka SASL credentials sent without TLS',
      cwe: 'CWE-319', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure Transport',
      pattern: /^\s*[\w.-]{0,100}(?:security\.(?:inter\.broker\.)?protocol\s*[=:]\s*["']?SASL_PLAINTEXT\b|listeners\s*[=:][^\n#]{0,300}\bSASL_PLAINTEXT:\/\/|security\.protocol\.map\s*[=:][^\n#]{0,300}:SASL_PLAINTEXT\b)/,
      description: 'SASL_PLAINTEXT authenticates over an unencrypted connection: with the PLAIN mechanism usernames and passwords travel in clear text, and all messages can be read or modified on the network.',
      remediation: 'Use SASL_SSL (security.protocol=SASL_SSL and SASL_SSL:// listeners) with a truststore, and prefer SCRAM or OAUTHBEARER over PLAIN.',
      tests: {
        bad: ['security.protocol=SASL_PLAINTEXT', 'spring.kafka.security.protocol=SASL_PLAINTEXT', 'listeners=SASL_PLAINTEXT://0.0.0.0:9092'],
        good: ['security.protocol=SASL_SSL', 'listeners=SASL_SSL://0.0.0.0:9093']
      }
    },
    {
      id: 'cfg-rabbitmq-guest-remote',
      title: 'RabbitMQ default guest account allowed from remote hosts',
      cwe: 'CWE-1392', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*loopback_users(?:\.guest)?\s*=\s*(?:none|false)\b/,
      description: 'RabbitMQ normally restricts the default guest/guest account to localhost. Lifting the restriction lets anyone on the network log in with the well-known default credentials and read or publish messages.',
      remediation: 'Keep loopback_users.guest = true, delete the guest user and create dedicated users with strong passwords and limited permissions.',
      tests: {
        bad: ['loopback_users = none', 'loopback_users.guest = false'],
        good: ['loopback_users.guest = true', 'default_user = app']
      }
    },
    {
      id: 'cfg-grafana-anonymous-auth',
      title: 'Grafana anonymous access enabled',
      cwe: 'CWE-306', severity: 'medium', confidence: 'medium', owasp: A07, category: 'Broken Authentication',
      spansLines: true, windowSize: 10,
      pattern: /^[ \t]*\[auth\.anonymous\][^\[]{0,600}?\n[ \t]*enabled[ \t]*=[ \t]*true\b/,
      description: 'Anonymous access lets anyone who reaches Grafana view dashboards, query data sources and, depending on org_role, edit content without logging in. Check that this is an intentionally public instance.',
      remediation: 'Set enabled = false under [auth.anonymous], or limit it to a dedicated organisation with the Viewer role and no sensitive data sources.',
      tests: {
        bad: ['[auth.anonymous]\nenabled = true\norg_role = Viewer', '[auth.anonymous]\norg_name = Main Org.\nenabled = true'],
        good: ['[auth.anonymous]\nenabled = false', '[auth.anonymous]\nenabled = false\n[server]\nenabled = true']
      }
    },
    {
      id: 'cfg-mosquitto-allow-anonymous',
      title: 'MQTT broker allows anonymous clients',
      cwe: 'CWE-306', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /^\s*allow_anonymous\s+true\b/,
      description: 'allow_anonymous true lets any client connect without credentials and, without ACLs, subscribe to every topic (#) and publish commands to devices.',
      remediation: 'Set allow_anonymous false, configure password_file or an auth plugin, and restrict topics with an acl_file.',
      tests: {
        bad: ['allow_anonymous true', '  allow_anonymous true'],
        good: ['allow_anonymous false', 'password_file /mosquitto/config/passwd']
      }
    },
    {
      id: 'cfg-vsftpd-anonymous',
      title: 'Anonymous FTP access or uploads enabled',
      cwe: 'CWE-284', severity: 'medium', confidence: 'high', owasp: A01, category: 'Broken Access Control',
      pattern: /^\s*(?:anonymous_enable|anon_upload_enable|anon_mkdir_write_enable|anon_other_write_enable)\s*=\s*YES\b/i,
      description: 'Anonymous FTP lets anyone download the shared files without credentials, and anonymous write options let them upload or modify content, which is abused for malware hosting and data tampering.',
      remediation: 'Set anonymous_enable=NO and the anon_*_enable options to NO, and use authenticated SFTP or FTPS accounts instead.',
      tests: {
        bad: ['anonymous_enable=YES', 'anon_upload_enable=YES'],
        good: ['anonymous_enable=NO', 'local_enable=YES']
      }
    },
    {
      id: 'cfg-squid-open-proxy',
      title: 'Squid proxy allows requests from anyone',
      cwe: 'CWE-441', severity: 'high', confidence: 'high',
      pattern: /^\s*http_access\s+allow\s+all\b/,
      description: 'http_access allow all turns Squid into an open proxy: anyone can relay traffic through your network to internal services (SSRF) or use your IP address for abuse.',
      remediation: 'Allow only your client networks (acl localnet src 10.0.0.0/8, http_access allow localnet) and end the rules with http_access deny all.',
      tests: {
        bad: ['http_access allow all', '  http_access allow all'],
        good: ['http_access allow localnet', 'http_access deny all']
      }
    },
    {
      id: 'cfg-bind-open-recursion',
      title: 'DNS server provides recursion to any client',
      cwe: 'CWE-406', severity: 'medium', confidence: 'high', category: 'Denial of Service',
      pattern: /^\s*allow-(?:recursion|query-cache)\s*\{\s*(?:any|0\.0\.0\.0\/0)\s*;/,
      description: 'An open resolver answers recursive queries for the whole internet, so it is abused for DNS amplification DDoS attacks and is easier to target with cache poisoning.',
      remediation: 'Restrict recursion to internal clients, for example allow-recursion { 127.0.0.1; 10.0.0.0/8; };.',
      tests: {
        bad: ['allow-recursion { any; };', '    allow-query-cache { any; };'],
        good: ['allow-recursion { 127.0.0.1; 10.0.0.0/8; };', 'allow-query { any; };']
      }
    },
    {
      id: 'cfg-bind-zone-transfer-any',
      title: 'DNS zone transfers allowed to any host',
      cwe: 'CWE-200', severity: 'medium', confidence: 'high', category: 'Sensitive Data Exposure',
      pattern: /^\s*allow-transfer\s*\{\s*(?:any|0\.0\.0\.0\/0)\s*;/,
      description: 'allow-transfer { any; } lets anyone download the complete zone (AXFR), revealing every internal host name and address and simplifying reconnaissance.',
      remediation: 'Allow transfers only to the secondary servers, ideally authenticated with TSIG keys (allow-transfer { key transfer-key; };).',
      tests: {
        bad: ['allow-transfer { any; };', '        allow-transfer { any; };'],
        good: ['allow-transfer { 192.0.2.53; };', 'allow-transfer { none; };']
      }
    },
    {
      id: 'cfg-samba-legacy-protocol',
      title: 'Samba allows SMB1 or LANMAN/NTLMv1 authentication',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:(?:server|client)\s+min\s+protocol\s*=\s*(?:NT1|LANMAN[12]?|CORE(?:PLUS)?)\b|(?:ntlm|lanman)\s+auth\s*=\s*(?:yes|true|1)\b)/i,
      description: 'SMB1 and LANMAN or NTLMv1 authentication use broken cryptography: password hashes can be cracked or relayed and SMB1 has a history of wormable vulnerabilities.',
      remediation: 'Set server min protocol = SMB2_10 (or SMB3), ntlm auth = ntlmv2-only and lanman auth = no.',
      tests: {
        bad: ['server min protocol = NT1', '   lanman auth = yes', 'ntlm auth = yes'],
        good: ['server min protocol = SMB3', 'ntlm auth = ntlmv2-only']
      }
    },
    {
      id: 'cfg-openvpn-weak-cipher',
      title: 'OpenVPN uses no encryption, a weak cipher or MD5 authentication',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:cipher|data-ciphers(?:-fallback)?)\s+[^\n#]{0,200}?\b(?:none|BF-CBC|DES-CBC|DES-EDE3-CBC|DES-EDE-CBC|RC2-[\w-]{1,20}|CAST5-CBC|DESX-CBC)\b|^\s*auth\s+(?:none|MD5)\b/i,
      description: 'cipher none, Blowfish, DES or RC2 (64-bit block ciphers vulnerable to SWEET32) or auth none/MD5 leave tunnel traffic readable or forgeable by an attacker on the path.',
      remediation: 'Use data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305 and auth SHA256 (or stronger).',
      tests: {
        bad: ['cipher BF-CBC', 'data-ciphers AES-256-GCM:DES-EDE3-CBC', 'auth none'],
        good: ['cipher AES-256-GCM', 'data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305', 'auth SHA256']
      }
    },
    {
      id: 'cfg-krb5-weak-crypto',
      title: 'Kerberos allows weak encryption types',
      cwe: 'CWE-327', severity: 'medium', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*allow_weak_crypto\s*=\s*(?:true|yes|1)\b|^\s*(?:permitted|default_tkt|default_tgs)_enctypes\s*=\s*[^\n#]{0,300}?(?<![-\w])(?:des|des3|rc4|arcfour)(?:-[\w-]{1,40})?\b/i,
      description: 'DES, 3DES and RC4 encryption types make Kerberos tickets crackable offline (Kerberoasting with RC4 is fast) and allow downgrade attacks.',
      remediation: 'Set allow_weak_crypto = false and permit only AES enctypes (aes256-cts-hmac-sha384-192, aes128-cts-hmac-sha256-128, aes256-cts-hmac-sha1-96).',
      tests: {
        bad: ['allow_weak_crypto = true', 'permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac'],
        good: ['allow_weak_crypto = false', 'permitted_enctypes = aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128']
      }
    },
    {
      id: 'cfg-ldap-tls-reqcert-disabled',
      title: 'LDAP client does not verify the server certificate',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /^\s*(?:ldap_)?tls_reqcert\s*(?:=\s*|\s+)(?:never|allow)\b|^\s*ldap_auth_disable_tls_never_use_in_production\s*=\s*true\b/i,
      description: 'TLS_REQCERT never/allow (OpenLDAP, SSSD) accepts any certificate, so an attacker can impersonate the directory, capture bind passwords and return forged user or group data.',
      remediation: 'Use TLS_REQCERT demand (ldap_tls_reqcert = demand) with TLS_CACERT pointing to the directory CA, and never disable TLS for authentication.',
      tests: {
        bad: ['TLS_REQCERT never', 'ldap_tls_reqcert = allow', 'ldap_auth_disable_tls_never_use_in_production = true'],
        good: ['TLS_REQCERT demand', 'ldap_tls_reqcert = hard']
      }
    },
  ]),
];
