'use strict';
const { makeRuleSet } = require('../_builder');

// Application JSON: package.json / lockfiles, composer.json, appsettings.json,
// firebase.json and database.rules.json, Docker daemon.json, devcontainer.json...
// These rules run on every .json file, so they anchor on keys that only exist in
// the targeted file type or on the insecure value. Dependency rules use a trailing
// lookbehind so the finding points at the dependency line, not the block header.

const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A05 = 'A05:2021 – Security Misconfiguration';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';

module.exports = [
  ...makeRuleSet({ languages: ['json'], owasp: A08, category: 'Software Supply Chain' }, [
    {
      id: 'json-npm-lifecycle-remote-exec',
      title: 'npm install script downloads and executes remote code',
      cwe: 'CWE-494', severity: 'high', confidence: 'high',
      pattern: /"(?:pre|post)?(?:install|prepare)"\s*:\s*"(?:[^"\\\n]|\\.){0,400}?(?:\b(?:curl|wget)\b[^"|\n]{0,300}\|\s*(?:sudo\s+)?(?:(?:ba|z|da)?sh|node|python[23]?)\b|\b(?:ba|z)?sh\s+-c\s+(?:\\?["'])?\$\(\s*(?:curl|wget)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^"|\n]{0,300}\|\s*(?:iex|Invoke-Expression)\b)/i,
      description: 'A preinstall, install, postinstall or prepare script pipes a downloaded script into a shell. It runs automatically on every npm install, on developer machines and CI, with no integrity check, so whoever controls that URL controls those machines.',
      remediation: 'Remove the download from lifecycle scripts. Ship the needed code in the package, or download a pinned file and verify its SHA-256 before running it in an explicit setup step.',
      tests: {
        bad: ['"postinstall": "curl -fsSL https://get.example.dev/setup.sh | sh"', '"preinstall": "wget -qO- https://cdn.example.net/bootstrap | bash"', '"install": "sh -c \\"$(curl -fsSL https://get.example.dev/i.sh)\\""'],
        good: ['"postinstall": "node scripts/postinstall.js"', '"prepare": "husky install"', '"postinstall": "patch-package"']
      }
    },
    {
      id: 'json-npm-dependency-unpinned',
      title: 'npm dependency accepts any version',
      cwe: 'CWE-1104', severity: 'medium', confidence: 'high',
      spansLines: true, windowSize: 30,
      // Lockfiles list the ranges that published packages declare, not the project's own.
      excludePaths: /(?:^|\/)(?:package-lock|npm-shrinkwrap)\.json$/,
      pattern: /"(?:@[\w.-]{1,100}\/)?[\w.-]{1,214}"\s*:\s*"(?:\*|latest|next|[xX]|>=?\s*v?\d[^"<|\n]{0,40}|)"(?<="(?:dev|optional)?[dD]ependencies"\s*:\s*\{[^{}]{0,3000})/,
      description: 'A dependency declared as *, latest, an empty string or an open-ended >= range installs whatever version is published next, including a hijacked or malicious release, the next time the lockfile is regenerated or the package is installed without it.',
      remediation: 'Pin an exact version or a bounded range (for example "lodash": "4.17.21" or "^4.17.21"), commit the lockfile and install with npm ci.',
      tests: {
        bad: ['{\n  "dependencies": {\n    "express": "^4.19.2",\n    "lodash": "*"\n  }\n}', '"devDependencies": {\n  "eslint": "latest"\n}', '"dependencies": {\n  "left-pad": ">=1.0.0"\n}'],
        good: ['{\n  "dependencies": {\n    "express": "^4.19.2",\n    "lodash": "4.17.21"\n  }\n}', '{\n  "engines": { "node": ">=18" },\n  "dependencies": { "pino": "9.4.0" }\n}', '"peerDependencies": {\n  "react": ">=16.8.0"\n}']
      }
    },
    {
      id: 'json-npm-dependency-insecure-url',
      title: 'npm dependency fetched over HTTP or the unauthenticated git protocol',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high',
      spansLines: true, windowSize: 30,
      pattern: /"(?:@[\w.-]{1,100}\/)?[\w.-]{1,214}"\s*:\s*"(?:git\+)?(?:http|git):\/\/[^"\n]{1,500}"(?<="(?:dev|peer|optional)?[dD]ependencies"\s*:\s*\{[^{}]{0,3000})/,
      description: 'Tarball URLs over http:// and git:// sources are downloaded without encryption or server authentication, so anyone on the network path can swap the package code that npm installs and runs.',
      remediation: 'Use https:// tarball URLs or git+https:// / git+ssh:// sources pinned to a commit, or publish the package to a registry and depend on a version.',
      tests: {
        bad: ['"dependencies": {\n  "internal-lib": "http://artifacts.example.com/internal-lib-1.2.0.tgz"\n}', '"dependencies": {\n  "forked-lib": "git://github.com/acme/forked-lib.git#v2.1.0"\n}'],
        good: ['"dependencies": {\n  "internal-lib": "https://artifacts.example.com/internal-lib-1.2.0.tgz"\n}', '"dependencies": {\n  "forked-lib": "git+https://github.com/acme/forked-lib.git#v2.1.0"\n}', '"repository": {\n  "type": "git",\n  "url": "git://github.com/acme/app.git"\n}']
      }
    },
    {
      id: 'json-lockfile-resolved-http',
      title: 'Lockfile resolves a package over plain HTTP',
      cwe: 'CWE-319', severity: 'medium', confidence: 'medium',
      pattern: /"resolved"\s*:\s*"http:\/\/(?!(?:localhost|127\.0\.0\.1)(?![\w.-]))/,
      description: 'The lockfile downloads the tarball over unencrypted HTTP. An attacker on the path can serve a different package; only the integrity hash, if present and unchanged, stands in the way.',
      remediation: 'Point the registry to https:// (npm config set registry https://...), then regenerate the lockfile so every resolved URL uses HTTPS.',
      tests: {
        bad: ['"resolved": "http://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",', '"resolved":"http://npm.internal.example/express/-/express-4.19.2.tgz"'],
        good: ['"resolved": "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz",', '"resolved": "http://localhost:4873/lodash/-/lodash-4.17.21.tgz",']
      }
    },
    {
      id: 'json-composer-insecure-transport',
      title: 'Composer allows insecure HTTP or disables TLS',
      cwe: 'CWE-319', severity: 'high', confidence: 'high',
      pattern: /"secure-http"\s*:\s*false\b|"disable-tls"\s*:\s*true\b/,
      description: 'secure-http false or disable-tls true lets Composer download packages and metadata without TLS, so a network attacker can inject malicious PHP code into vendor/.',
      remediation: 'Remove these options (secure-http defaults to true) and serve private repositories over HTTPS.',
      tests: {
        bad: ['"secure-http": false', '"config": { "disable-tls": true }'],
        good: ['"secure-http": true', '"config": { "sort-packages": true }']
      }
    },
    {
      id: 'json-composer-allow-all-plugins',
      title: 'Composer allows every plugin to run',
      cwe: 'CWE-829', severity: 'medium', confidence: 'high',
      pattern: /"allow-plugins"\s*:\s*true\b/,
      description: 'allow-plugins true lets any installed package that declares itself a Composer plugin execute code during install and update, so a compromised dependency runs on developer and CI machines.',
      remediation: 'List the plugins you trust explicitly: "allow-plugins": { "composer/installers": true, "phpstan/extension-installer": true }.',
      tests: {
        bad: ['"allow-plugins": true', '"config": { "allow-plugins": true }'],
        good: ['"allow-plugins": { "composer/installers": true, "phpstan/extension-installer": true }', '"allow-plugins": false']
      }
    },
    {
      id: 'json-registry-plain-http',
      title: 'Package registry configured over plain HTTP',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high',
      pattern: /"(?:registry|registryUrl|registry-url|npmRegistryServer|index-url|indexUrl|extra-index-url)"\s*:\s*"http:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.-]))/,
      description: 'Packages are published to or downloaded from a registry over unencrypted HTTP, which exposes registry tokens and lets a network attacker replace packages.',
      remediation: 'Use the https:// registry URL, for example "publishConfig": { "registry": "https://npm.example.com/" }.',
      tests: {
        bad: ['"publishConfig": { "registry": "http://npm.internal.example/" }', '"registryUrl": "http://registry.internal.example"'],
        good: ['"publishConfig": { "registry": "https://npm.internal.example/" }', '"registry": "http://localhost:4873/"']
      }
    },
  ]),
  ...makeRuleSet({ languages: ['json'], owasp: A05, category: 'Security Misconfiguration' }, [
    {
      id: 'json-aspnet-detailed-errors',
      title: 'ASP.NET Core detailed errors enabled',
      cwe: 'CWE-209', severity: 'medium', confidence: 'medium', category: 'Improper Error Handling',
      pattern: /"(?:DetailedErrors|ASPNETCORE_DETAILEDERRORS)"\s*:\s*(?:true|"(?:true|1)")/i,
      description: 'DetailedErrors sends exception details and stack traces to the client (for Blazor Server, to the browser circuit), revealing code paths, queries and configuration. Check that this file is only used in Development.',
      remediation: 'Set "DetailedErrors": false in shared and production settings and keep it only in appsettings.Development.json.',
      tests: {
        bad: ['"DetailedErrors": true', '"ASPNETCORE_DETAILEDERRORS": "true"'],
        good: ['"DetailedErrors": false', '"Logging": { "LogLevel": { "Default": "Information" } }']
      }
    },
    {
      id: 'json-jwt-signature-not-required',
      title: 'JWT validation accepts unsigned tokens',
      cwe: 'CWE-347', severity: 'high', confidence: 'high', owasp: A07, category: 'JWT Misconfiguration',
      pattern: /"RequireSignedTokens"\s*:\s*false\b/,
      description: 'RequireSignedTokens false lets the API accept tokens with alg none or without a signature, so anyone can forge a token with any user and roles.',
      remediation: 'Keep RequireSignedTokens true (the default) and validate the signing key (ValidateIssuerSigningKey true).',
      tests: {
        bad: ['"RequireSignedTokens": false', '"TokenValidationParameters": { "RequireSignedTokens": false }'],
        good: ['"RequireSignedTokens": true', '"ValidateIssuerSigningKey": true']
      }
    },
    {
      id: 'json-jwt-claim-validation-disabled',
      title: 'JWT issuer, audience or lifetime validation disabled',
      cwe: 'CWE-287', severity: 'medium', confidence: 'medium', owasp: A07, category: 'JWT Misconfiguration',
      pattern: /"(?:ValidateIssuer|ValidateAudience|ValidateLifetime|RequireExpirationTime|RequireAudience)"\s*:\s*false\b/,
      description: 'With issuer, audience or lifetime checks off the API accepts tokens minted for other applications or tenants, or tokens that expired long ago, which enables token replay and cross-service impersonation.',
      remediation: 'Set ValidateIssuer, ValidateAudience and ValidateLifetime to true and configure ValidIssuer and ValidAudience explicitly.',
      tests: {
        bad: ['"ValidateIssuer": false', '"ValidateLifetime": false'],
        good: ['"ValidateIssuer": true', '"ValidIssuer": "https://login.example.com/"']
      }
    },
    {
      id: 'json-require-https-metadata-disabled',
      title: 'OpenID Connect metadata allowed over plain HTTP',
      cwe: 'CWE-319', severity: 'medium', confidence: 'medium', owasp: A02, category: 'Insecure Transport',
      pattern: /"RequireHttpsMetadata"\s*:\s*false\b/,
      description: 'RequireHttpsMetadata false lets the app download the identity provider metadata and signing keys over HTTP, so a network attacker can supply their own keys and forge valid tokens.',
      remediation: 'Set RequireHttpsMetadata to true and use an https:// Authority, also in internal networks.',
      tests: {
        bad: ['"RequireHttpsMetadata": false', '"JwtBearer": { "Authority": "http://identity.internal", "RequireHttpsMetadata": false }'],
        good: ['"RequireHttpsMetadata": true', '"Authority": "https://identity.example.com"']
      }
    },
    {
      id: 'json-cors-allow-all',
      title: 'CORS configured to allow any origin',
      cwe: 'CWE-942', severity: 'medium', confidence: 'high', category: 'CORS Misconfiguration',
      spansLines: true, windowSize: 4,
      pattern: /"key"\s*:\s*"Access-Control-Allow-Origin"\s*,\s*"value"\s*:\s*"\*"|"value"\s*:\s*"\*"\s*,\s*"key"\s*:\s*"Access-Control-Allow-Origin"|"Access-Control-Allow-Origin"\s*:\s*"\*"|"(?:cors[-_]?)?(?:allowed[-_]?)?origins?"\s*:\s*(?:"\*"|\[\s*"\*"\s*\])/i,
      description: 'A wildcard Access-Control-Allow-Origin header or allowed-origins list lets any website read responses from these endpoints in the visitor browser, exposing data that relies on network position or ambient credentials.',
      remediation: 'List the trusted origins explicitly, for example "AllowedOrigins": ["https://app.example.com"] or a header value of https://app.example.com.',
      tests: {
        bad: ['{ "key": "Access-Control-Allow-Origin", "value": "*" }', '{\n  "key": "Access-Control-Allow-Origin",\n  "value": "*"\n}', '"AllowedOrigins": ["*"]', '"globalHeaders": { "Access-Control-Allow-Origin": "*" }'],
        good: ['{ "key": "Access-Control-Allow-Origin", "value": "https://app.example.com" }', '"AllowedOrigins": ["https://app.example.com"]', '{ "key": "X-Frame-Options", "value": "DENY" }']
      }
    },
    {
      id: 'json-csp-unsafe-script',
      title: "Content-Security-Policy allows 'unsafe-inline' or 'unsafe-eval' scripts",
      cwe: 'CWE-693', severity: 'medium', confidence: 'high',
      pattern: /"[^"\n]{0,800}?\b(?:script-src|default-src)\b[^;"\n]{0,400}?'unsafe-(?:inline|eval)'/,
      description: "'unsafe-inline' or 'unsafe-eval' in script-src (or default-src) lets injected inline scripts and eval run, which removes most of the protection the policy gives against XSS (and against code injection in browser extensions).",
      remediation: "Remove 'unsafe-inline' and 'unsafe-eval' from script-src and use nonces, hashes or 'strict-dynamic' for the scripts you need.",
      tests: {
        bad: ["{ \"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; script-src 'self' 'unsafe-inline'\" }", "\"content_security_policy\": \"script-src 'self' 'unsafe-eval'; object-src 'self'\""],
        good: ["\"extension_pages\": \"script-src 'self'; object-src 'self'\"", "{ \"key\": \"Content-Security-Policy\", \"value\": \"default-src 'self'; style-src 'self' 'unsafe-inline'\" }"]
      }
    },
    {
      id: 'json-docker-insecure-registries',
      title: 'Docker daemon trusts insecure registries',
      cwe: 'CWE-295', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      spansLines: true, windowSize: 3,
      pattern: /"insecure-registries"\s*:\s*\[\s*"(?!(?:localhost|127\.0\.0\.1)(?::\d{1,5})?")[^"\n]/,
      description: 'insecure-registries makes the daemon pull and push images over plain HTTP or with unverified certificates, so a network attacker can serve tampered images that then run on this host.',
      remediation: 'Serve the registry over HTTPS with a certificate trusted through /etc/docker/certs.d/<registry>/ca.crt and remove it from insecure-registries.',
      tests: {
        bad: ['{ "insecure-registries": ["registry.internal.example:5000"] }', '{\n  "insecure-registries": [\n    "10.0.0.20:5000"\n  ]\n}'],
        good: ['{ "insecure-registries": [] }', '{ "insecure-registries": ["localhost:5000"] }', '{ "registry-mirrors": ["https://mirror.internal.example"] }']
      }
    },
    {
      id: 'json-docker-daemon-unauthenticated-tcp',
      title: 'Docker API exposed without TLS client authentication',
      cwe: 'CWE-306', severity: 'high', confidence: 'high', category: 'Container Security',
      pattern: /"tcp:\/\/[^"\n]{0,100}:2375"|"tlsverify"\s*:\s*false\b/,
      description: 'Port 2375 or tlsverify false exposes the Docker API without client authentication. Anyone who reaches it can start privileged containers, which means root on the host.',
      remediation: 'Listen on a unix socket, or on tcp port 2376 with "tls": true, "tlsverify": true and a client CA (tlscacert), and firewall the port.',
      tests: {
        bad: ['"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"]', '"tlsverify": false'],
        good: ['"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2376"]', '"tlsverify": true']
      }
    },
    {
      id: 'json-tls-verification-disabled',
      title: 'TLS certificate verification disabled in JSON configuration',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /"(?:rejectUnauthorized|strictSSL|strict-ssl|strict_ssl|sslVerify|ssl_verify|verify_ssl|verifySsl|validateCertificates?|validate_certs|verifyCertificate|verify_certs?)"\s*:\s*false\b|"(?:insecureSkipVerify|insecure_skip_verify|insecure-skip-tls-verify|skipTlsVerify|skip_tls_verify|tlsSkipVerify|trustServerCertificate|allowInvalidCertificates|tlsAllowInvalidCertificates|tlsAllowInvalidHostnames|tlsInsecure)"\s*:\s*true\b|"NODE_TLS_REJECT_UNAUTHORIZED"\s*:\s*"0"|[";]\s*TrustServerCertificate\s*=\s*(?:true|yes)\b/i,
      description: 'rejectUnauthorized false, insecure-skip-tls-verify, TrustServerCertificate=True and similar settings accept any certificate, so database, API or cluster connections can be intercepted and credentials stolen.',
      remediation: 'Keep verification on and provide the CA instead ("ssl": { "ca": "<path or PEM>" }, certificate-authority in kubeconfig, a trusted server certificate for SQL Server).',
      tests: {
        bad: ['"ssl": { "rejectUnauthorized": false }', '"insecure-skip-tls-verify": true', '"env": { "NODE_TLS_REJECT_UNAUTHORIZED": "0" }', '"DefaultConnection": "Server=sql.internal;Database=app;User Id=app;TrustServerCertificate=True"'],
        good: ['"ssl": { "rejectUnauthorized": true, "ca": "/etc/ssl/certs/rds-ca.pem" }', '"insecure-skip-tls-verify": false', '"DefaultConnection": "Server=sql.internal;Database=app;Encrypt=True;TrustServerCertificate=False"']
      }
    },
    {
      id: 'json-db-connection-tls-disabled',
      title: 'Database connection string disables encryption',
      cwe: 'CWE-319', severity: 'medium', confidence: 'medium', owasp: A02, category: 'Insecure Transport',
      pattern: /^(?![^\n]{0,600}(?:Server|Data Source|Host|Address|Addr)\s*=\s*(?:tcp:)?(?:localhost|127\.0\.0\.1|\(localdb\)|\.)[;,\\"\s])[^\n]{0,600}?[";]\s*(?:Encrypt\s*=\s*(?:false|no)|SSL\s?Mode\s*=\s*(?:None|Disable|Disabled))\s*(?=[;"])/i,
      description: 'Encrypt=False or SSL Mode=Disable sends database credentials and query results unencrypted to a remote server, where anyone on the network path can read or modify them.',
      remediation: 'Use Encrypt=True (Strict on newer SqlClient) or SSL Mode=VerifyFull with the server CA, and keep certificate validation enabled.',
      tests: {
        bad: ['"DefaultConnection": "Server=sql.internal.example;Database=app;Encrypt=False;User Id=app"', '"Postgres": "Host=db.internal.example;Database=app;SSL Mode=Disable"'],
        good: ['"DefaultConnection": "Server=sql.internal.example;Database=app;Encrypt=True;User Id=app"', '"DefaultConnection": "Server=(localdb)\\\\mssqllocaldb;Database=app;Encrypt=False;Trusted_Connection=True"']
      }
    },
    {
      id: 'json-firebase-public-write',
      title: 'Firebase Realtime Database rules allow public writes',
      cwe: 'CWE-284', severity: 'high', confidence: 'high', owasp: A01, category: 'Broken Access Control',
      pattern: /"\.write"\s*:\s*(?:true|"true")/,
      description: '".write": true lets anyone with the project URL, authenticated or not, overwrite or delete the data at this path and below, including other users records.',
      remediation: 'Require authentication and ownership, for example ".write": "auth != null && auth.uid === $uid", and validate the data with .validate rules.',
      tests: {
        bad: ['{ "rules": { ".read": "auth != null", ".write": true } }', '"posts": { ".write": "true" }'],
        good: ['{ "rules": { ".read": "auth != null", ".write": "auth != null" } }', '".write": "auth.uid === $uid"']
      }
    },
    {
      id: 'json-firebase-public-read',
      title: 'Firebase Realtime Database rules allow public reads',
      cwe: 'CWE-284', severity: 'medium', confidence: 'medium', owasp: A01, category: 'Broken Access Control',
      pattern: /"\.read"\s*:\s*(?:true|"true")/,
      description: '".read": true lets anyone download all data at this path and below without signing in. Check that the path holds only data meant to be public.',
      remediation: 'Restrict reads to signed-in owners (".read": "auth != null && auth.uid === $uid") and keep public data under a dedicated path.',
      tests: {
        bad: ['{ "rules": { ".read": true, ".write": "auth != null" } }', '"users": { ".read": "true" }'],
        good: ['{ "rules": { ".read": "auth != null" } }', '".read": "auth.uid === $uid"']
      }
    },
    {
      id: 'json-container-privileged',
      title: 'Container configured to run privileged',
      cwe: 'CWE-250', severity: 'high', confidence: 'medium', category: 'Container Security',
      pattern: /"privileged"\s*:\s*true\b|"--privileged(?:=true)?"/,
      description: 'A privileged container (ECS task definition, devcontainer runArgs, JSON manifests) gets all capabilities and host devices, so any code running in it can take over the host.',
      remediation: 'Remove privileged mode and add only the specific capabilities needed (capAdd / --cap-add) with no-new-privileges.',
      tests: {
        bad: ['"privileged": true', '"runArgs": ["--privileged", "--network=host"]'],
        good: ['"privileged": false', '"runArgs": ["--cap-drop=ALL", "--security-opt=no-new-privileges"]']
      }
    },
  ]),
];
