'use strict';

// Spring (Java): Spring Security config, CORS, password encoders, request
// mapping and HTTP firewall settings. Kotlin Spring code is covered where the
// call shapes are the same.
const { makeRuleSet, r } = require('../_builder');

const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const AUTH = 'A07:2021 – Identification and Authentication Failures';

const JK = { languages: ['java', 'kotlin'] };

module.exports = [
  ...makeRuleSet({ ...JK, category: 'CORS Misconfiguration', owasp: MISCONF, cwe: 'CWE-942' }, [
    r('spring-cors-any-origin-with-credentials', 'CORS allows any origin pattern together with credentials', 'CWE-942', 'high', 'high',
      /(?:\.allowedOriginPatterns\s*\(\s*"\*"\s*\)|\.addAllowedOriginPattern\s*\(\s*"\*"\s*\)|\.setAllowedOriginPatterns\s*\(\s*(?:List\.of|listOf|Arrays\.asList|Collections\.singletonList)\s*\(\s*"\*"\s*\)\s*\))[\s\S]{0,300}?(?:\.allowCredentials\s*\(\s*true\s*\)|\.setAllowCredentials\s*\(\s*true\s*\)|\ballowCredentials\s*=\s*true)|(?:\.allowCredentials\s*\(\s*true\s*\)|\.setAllowCredentials\s*\(\s*true\s*\))[\s\S]{0,300}?(?:\.allowedOriginPatterns\s*\(\s*"\*"\s*\)|\.addAllowedOriginPattern\s*\(\s*"\*"\s*\))/,
      'With an origin pattern of "*" and credentials allowed, Spring echoes back any Origin, so every website can send authenticated requests and read the responses.',
      'List the exact trusted origins (allowedOrigins("https://app.example.com")) when credentials are allowed.',
      ['registry.addMapping("/api/**").allowedOriginPatterns("*").allowCredentials(true);', 'config.addAllowedOriginPattern("*");\nconfig.setAllowCredentials(true);'],
      ['registry.addMapping("/api/**").allowedOrigins("https://app.example.com").allowCredentials(true);', 'registry.addMapping("/public/**").allowedOriginPatterns("*");'],
      { spansLines: true, windowSize: 6 }),
    r('spring-crossorigin-all-origins', '@CrossOrigin without origin restriction', 'CWE-942', 'medium', 'high',
      /@CrossOrigin(?:\s*\(\s*\))?\s*$|@CrossOrigin\s*\([^)\n]*"\*"/,
      '@CrossOrigin with no origins (or "*") lets every website call this endpoint from a browser and read the response.',
      'Specify the allowed origins: @CrossOrigin(origins = "https://app.example.com").',
      ['@CrossOrigin', '@CrossOrigin(origins = "*")'],
      ['@CrossOrigin(origins = "https://app.example.com")', '@CrossOrigin(origins = {"https://app.example.com", "https://admin.example.com"})']),
    r('spring-cors-config-any-origin', 'CORS configuration allows every origin', 'CWE-942', 'low', 'medium',
      /\.addAllowedOrigin\s*\(\s*"\*"\s*\)|\.setAllowedOrigins\s*\(\s*(?:List\.of|listOf|Arrays\.asList|Collections\.singletonList)\s*\(\s*"\*"\s*\)\s*\)|\.allowedOrigins\s*\(\s*"\*"\s*\)|\.applyPermitDefaultValues\s*\(\s*\)/,
      'Any website can read responses from these endpoints in a visitor\'s browser. That is acceptable for public data but not for user-specific APIs.',
      'Restrict allowed origins to your own front-ends for anything that is not public.',
      ['config.addAllowedOrigin("*");', 'registry.addMapping("/**").allowedOrigins("*");'],
      ['config.addAllowedOrigin("https://app.example.com");'])
  ]),

  ...makeRuleSet({ ...JK, category: 'Broken Access Control', owasp: BAC, cwe: 'CWE-862' }, [
    r('spring-permit-all-requests', 'Spring Security permits every request', 'CWE-862', 'high', 'high',
      /\.(?:anyRequest\s*\(\s*\)|(?:antMatchers|requestMatchers|mvcMatchers)\s*\(\s*"\/\*\*"\s*\))\s*\.permitAll\s*\(\s*\)|\bauthorize\s*\(\s*anyRequest\s*,\s*permitAll\s*\)/,
      'The catch-all authorization rule allows anonymous access to every endpoint, including any that were meant to be protected.',
      'End the chain with anyRequest().authenticated() and open only specific public paths with permitAll().',
      ['http.authorizeHttpRequests(auth -> auth.anyRequest().permitAll());', '.antMatchers("/**").permitAll()'],
      ['http.authorizeHttpRequests(auth -> auth.requestMatchers("/public/**").permitAll().anyRequest().authenticated());']),
    r('spring-web-ignoring-everything', 'Spring Security ignores every path', 'CWE-862', 'high', 'high',
      /\.ignoring\s*\(\s*\)\s*\.(?:antMatchers|requestMatchers|mvcMatchers)\s*\(\s*"\/\*\*"/,
      'web.ignoring() removes the whole security filter chain (authentication, CSRF, headers) for the matched paths; "/**" means everything.',
      'Ignore only static resources (for example "/css/**"), and protect the rest with authorization rules.',
      ['return (web) -> web.ignoring().requestMatchers("/**");'],
      ['return (web) -> web.ignoring().requestMatchers("/css/**", "/images/**");'])
  ]),

  ...makeRuleSet({ ...JK, category: 'Security Misconfiguration', owasp: MISCONF }, [
    r('spring-security-headers-disabled', 'Spring Security response headers disabled', 'CWE-693', 'medium', 'high',
      /\.headers\s*\(\s*\)\s*\.disable\s*\(\s*\)|\.headers\s*\(\s*(\w+)\s*->\s*\1\.disable\s*\(\s*\)\s*\)|\.headers\s*\(\s*\w*Configurer::disable\s*\)/,
      'Disabling the headers turns off X-Content-Type-Options, X-Frame-Options, HSTS and cache control protections for every response.',
      'Keep the default headers and only adjust the specific header you need to change.',
      ['http.headers().disable();', 'http.headers(headers -> headers.disable());'],
      ['http.headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives("default-src \'self\'")));']),
    r('spring-frame-options-disabled', 'X-Frame-Options protection disabled', 'CWE-1021', 'medium', 'high',
      /\.frameOptions\s*\(\s*\)\s*\.disable\s*\(\s*\)|\.frameOptions\s*\(\s*(\w+)\s*->\s*\1\.disable\s*\(\s*\)\s*\)|\.frameOptions\s*\(\s*\w*(?:FrameOptionsConfig|Configurer)::disable\s*\)/,
      'Without X-Frame-Options (or CSP frame-ancestors) other sites can frame the application and trick users into clicking (clickjacking). This is often left over from H2 console setups.',
      'Use frameOptions().sameOrigin() or deny(), and limit any relaxation to development profiles.',
      ['http.headers().frameOptions().disable();', 'http.headers(h -> h.frameOptions(f -> f.disable()));'],
      ['http.headers(h -> h.frameOptions(f -> f.sameOrigin()));'], { category: 'Clickjacking' }),
    r('spring-security-debug-enabled', 'Spring Security debug mode enabled', 'CWE-489', 'medium', 'high',
      /@EnableWebSecurity\s*\(\s*debug\s*=\s*true\s*\)/,
      'Debug mode logs every request with headers and session details and prints the security filter chain, which leaks sensitive information.',
      'Remove debug = true outside local development.',
      ['@EnableWebSecurity(debug = true)'],
      ['@EnableWebSecurity']),
    r('spring-http-firewall-relaxed', 'Spring StrictHttpFirewall protections relaxed', 'CWE-41', 'medium', 'high',
      /\.setAllowUrlEncodedSlash\s*\(\s*true\s*\)|\.setAllowSemicolon\s*\(\s*true\s*\)|\.setAllowUrlEncodedPercent\s*\(\s*true\s*\)|\.setAllowBackSlash\s*\(\s*true\s*\)|\.setAllowUrlEncodedPeriod\s*\(\s*true\s*\)|\.setAllowUrlEncodedDoubleSlash\s*\(\s*true\s*\)|\bnew\s+DefaultHttpFirewall\s*\(/,
      'The firewall normally rejects encoded slashes, semicolons and backslashes because they are used to bypass path-based authorization rules.',
      'Keep StrictHttpFirewall defaults; if one option is unavoidable, add tests proving the authorization rules still hold.',
      ['firewall.setAllowUrlEncodedSlash(true);', 'web.httpFirewall(new DefaultHttpFirewall());'],
      ['StrictHttpFirewall firewall = new StrictHttpFirewall();'])
  ]),

  ...makeRuleSet({ ...JK, category: 'CSRF', owasp: BAC, cwe: 'CWE-352' }, [
    r('spring-csrf-ignore-everything', 'CSRF protection ignored for every path', 'CWE-352', 'medium', 'high',
      /\.ignoringRequestMatchers\s*\(\s*"\/\*\*"\s*\)|\.ignoringAntMatchers\s*\(\s*"\/\*\*"\s*\)/,
      'Excluding "/**" from CSRF checks is equivalent to disabling CSRF protection for the whole application.',
      'Exclude only stateless endpoints that do not use cookies (for example "/api/webhooks/**").',
      ['http.csrf(csrf -> csrf.ignoringRequestMatchers("/**"));'],
      ['http.csrf(csrf -> csrf.ignoringRequestMatchers("/api/webhooks/**"));']),
    r('spring-request-mapping-any-method', 'Handler method accepts every HTTP method', 'CWE-352', 'low', 'medium',
      /@RequestMapping\s*\(\s*(?:value\s*=\s*|path\s*=\s*)?"[^"\n]*"\s*\)\s*\n\s*(?:@\w+(?:\([^)\n]*\))?\s*\n\s*)?(?:public|protected|private)\s+(?!class\b|abstract\s+class\b|final\s+class\b|interface\b)[\w<>,?\s]+\(/,
      'A method-level @RequestMapping without method= also answers GET, so a state-changing action can be triggered by a simple link or image tag, which bypasses CSRF tokens.',
      'Use @PostMapping/@PutMapping/@DeleteMapping (or method = RequestMethod.POST) for actions that change data.',
      ['@RequestMapping("/account/delete")\npublic String deleteAccount(Principal user) {'],
      ['@PostMapping("/account/delete")\npublic String deleteAccount(Principal user) {', '@RequestMapping("/api")\npublic class ApiController {'],
      { spansLines: true, windowSize: 4 })
  ]),

  ...makeRuleSet({ ...JK, category: 'Broken Authentication', owasp: AUTH }, [
    r('spring-noop-password-encoder', 'Passwords stored in plain text (NoOpPasswordEncoder)', 'CWE-256', 'high', 'high',
      /\bNoOpPasswordEncoder\b/,
      'NoOpPasswordEncoder stores and compares passwords as plain text, so a database leak exposes every password directly.',
      'Use PasswordEncoderFactories.createDelegatingPasswordEncoder() or BCryptPasswordEncoder/Argon2PasswordEncoder.',
      ['return NoOpPasswordEncoder.getInstance();'],
      ['return PasswordEncoderFactories.createDelegatingPasswordEncoder();']),
    r('spring-weak-password-encoder', 'Deprecated digest-based password encoder', 'CWE-916', 'high', 'high',
      /\b(?:StandardPasswordEncoder|Md5PasswordEncoder|ShaPasswordEncoder|LdapShaPasswordEncoder|MessageDigestPasswordEncoder|Md4PasswordEncoder)\b/,
      'These encoders use fast MD4/MD5/SHA digests, so stolen hashes can be brute-forced quickly.',
      'Use BCryptPasswordEncoder, Argon2PasswordEncoder or the delegating encoder, and upgrade stored hashes on login.',
      ['return new StandardPasswordEncoder(secret);', 'PasswordEncoder enc = new MessageDigestPasswordEncoder("SHA-256");'],
      ['return new BCryptPasswordEncoder(12);', 'return Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8();']),
    r('spring-bcrypt-low-strength', 'BCryptPasswordEncoder strength below 10', 'CWE-916', 'medium', 'high',
      /\bBCryptPasswordEncoder\s*\(\s*[4-9]\s*[,)]/,
      'A low bcrypt cost makes each password guess cheap for an attacker who obtains the hashes.',
      'Use the default strength (10) or higher, for example new BCryptPasswordEncoder(12).',
      ['return new BCryptPasswordEncoder(4);'],
      ['return new BCryptPasswordEncoder(12);', 'return new BCryptPasswordEncoder();']),
    r('spring-session-fixation-none', 'Session fixation protection disabled', 'CWE-384', 'medium', 'high',
      /\.sessionFixation\s*\(\s*\)\s*\.none\s*\(\s*\)|\.sessionFixation\s*\(\s*(\w+)\s*->\s*\1\.none\s*\(\s*\)\s*\)/,
      'Keeping the same session id after login lets an attacker who planted that id ride the authenticated session.',
      'Use the default changeSessionId() (or migrateSession()).',
      ['http.sessionManagement().sessionFixation().none();', 'http.sessionManagement(s -> s.sessionFixation(f -> f.none()));'],
      ['http.sessionManagement(s -> s.sessionFixation(f -> f.changeSessionId()));'])
  ])
];
