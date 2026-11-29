'use strict';

// Codifaa DAST: a passive scan of a web site you control (Max and Enterprise,
// in the CLI and the GitHub Action; the license and the attestation are
// dast-cli.js's job).
//
// What it does: reads what the site already shows any visitor, its response
// headers, the cookies it sets, its TLS certificate and two public files
// (/.well-known/security.txt and the verification file), and reports the
// settings that leave it exposed. What it never does: send attack payloads,
// fuzz parameters, guess paths, crawl links, log in, or follow the site
// anywhere else. At most MAX_REQUESTS ordinary GET requests per scan, one at
// a time, at least MIN_INTERVAL_MS apart, from the machine that runs it,
// each with a User-Agent that names the tool. Nothing else is sent to the
// site, apart from a connection test before the first request (the host's
// addresses are tried in turn, 4 at most, to find one that answers: a
// connection opened and closed, with nothing sent on it).
//
// Safety, in the order it's applied:
//   1. http:// and https:// URLs only, without a user name or password.
//   2. The host is resolved once. Every request, the ownership check
//      included, goes to that one address, on a socket opened here (no
//      agent, no proxy, no second DNS lookup), so a DNS answer that changes
//      between the check and the scan (DNS rebinding) changes nothing.
//      Addresses that are never a site you test are refused before anything
//      is sent: 0.0.0.0/8, link-local and cloud metadata (169.254.0.0/16,
//      fe80::/10, and the metadata addresses that sit elsewhere), multicast,
//      reserved, and ::, also when an IPv4 address is carried inside an IPv6
//      one (mapped, translated, NAT64, 6to4).
//   3. Ownership. Unless the URL names this machine (localhost, 127.0.0.0/8,
//      ::1), the site must serve VERIFICATION_PATH with the token of this
//      license key and host, from that same address. A DNS record alone
//      proves the name, not the server behind it: a name pointed at someone
//      else's server can't pass.
//   4. Redirects are never followed to another host or another port. Only
//      http to https on the same host is followed (up to MAX_REDIRECTS);
//      anything else is noted in the report and not visited. The requester
//      itself refuses any address outside the site's own origin (and its
//      http or https twin on the default ports).
//   5. Bounded: a time limit per request, bodies read up to MAX_BODY_BYTES,
//      a deadline for the whole scan, and a User-Agent that names the tool.
//      Every request settles, whatever the site answers or doesn't.
//
// Nothing here talks to codifaa.com. The site scanned, its address and the
// findings stay on the machine that runs the scan.

const crypto = require('crypto');
const dns = require('dns');
const http = require('http');
const https = require('https');
const net = require('net');
const tls = require('tls');

const MAX_REQUESTS = 10;
const MIN_INTERVAL_MS = 500;
const TIMEOUT_MS = 10000;
const DEADLINE_MS = 90000;
const MAX_BODY_BYTES = 512 * 1024;
const MAX_TOKEN_FILE_BYTES = 4096;
const MAX_SECURITY_TXT_BYTES = 64 * 1024;
const MAX_REDIRECTS = 3;
const REDIRECT_STATUSES = [301, 302, 303, 307, 308];
const VERIFICATION_PATH = '/.well-known/codifaa-dast.txt';
// what the verification line starts with (a label, not a secret)
const LINE_PREFIX = 'codifaa-dast-verification=';
// a made-up origin no site lists: copying it back means copying any origin
const PROBE_ORIGIN = 'https://cors-check.codifaa.invalid';
// a certificate is reported as expiring in the last quarter of its life, and
// never more than this many days ahead (so a 6-day or 45-day certificate,
// renewed late in its life, isn't reported every day)
const EXPIRY_WARNING_DAYS = 21;
const DAY_MS = 86400000;
const HSTS_MIN_SECONDS = 15552000; // 180 days
const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1 };

class DastError extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

// ---- What each check reports, in English and French ------------------------

const CHECKS = {
  'dast-plain-http': {
    severity: 'medium', cwe: 'CWE-319', category: 'Transport',
    en: ['Site served over plain HTTP', 'Everything sent between the site and its visitors, passwords and session cookies included, can be read or changed on the network.', 'Serve the site over HTTPS only (a free Let’s Encrypt certificate is enough) and redirect http:// to https://.'],
    fr: ['Site servi en HTTP non chiffré', 'Tout ce qui passe entre le site et ses visiteurs, mots de passe et témoins de session compris, peut être lu ou modifié sur le réseau.', 'Servez le site en HTTPS seulement (un certificat gratuit de Let’s Encrypt suffit) et redirigez http:// vers https://.']
  },
  'dast-no-https-redirect': {
    severity: 'medium', cwe: 'CWE-319', category: 'Transport',
    en: ['The http:// version does not redirect to HTTPS', 'A visitor who types the address without https:// stays on an unencrypted connection.', 'Answer every http:// request with a permanent redirect (301 or 308) to the same page in https://.'],
    fr: ['La version http:// ne redirige pas vers HTTPS', 'Un visiteur qui tape l’adresse sans https:// reste sur une connexion non chiffrée.', 'Répondez à chaque requête http:// par une redirection permanente (301 ou 308) vers la même page en https://.']
  },
  'dast-hsts-missing': {
    severity: 'medium', cwe: 'CWE-319', category: 'Transport',
    en: ['No HSTS header (Strict-Transport-Security)', 'Without HSTS, a browser can be brought back to plain HTTP on a hostile network (SSL stripping).', 'Send Strict-Transport-Security: max-age=31536000; includeSubDomains with every HTTPS response, once the whole site works in HTTPS.'],
    fr: ['Aucun en-tête HSTS (Strict-Transport-Security)', 'Sans HSTS, un navigateur peut être ramené en HTTP non chiffré sur un réseau hostile (SSL stripping).', 'Envoyez Strict-Transport-Security: max-age=31536000; includeSubDomains avec chaque réponse HTTPS, une fois tout le site en HTTPS.']
  },
  'dast-hsts-short': {
    severity: 'low', cwe: 'CWE-319', category: 'Transport',
    en: ['HSTS lasts less than 180 days', 'A short HSTS lifetime leaves returning visitors unprotected sooner.', 'Raise max-age to at least 15552000 (180 days); 31536000 (one year) is common.'],
    fr: ['HSTS dure moins de 180 jours', 'Une durée HSTS courte laisse plus vite sans protection les visiteurs qui reviennent.', 'Portez max-age à au moins 15552000 (180 jours)\u00A0; 31536000 (un an) est courant.']
  },
  'dast-csp-missing': {
    severity: 'medium', cwe: 'CWE-693', category: 'Headers',
    en: ['No Content-Security-Policy', 'A CSP limits what an injected script (XSS) can load and run.', 'Add a Content-Security-Policy header, for example default-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'self\' to start, then allow only the sources your pages need.'],
    fr: ['Aucune politique Content-Security-Policy', 'Une CSP limite ce qu’un script injecté (XSS) peut charger et exécuter.', 'Ajoutez un en-tête Content-Security-Policy, par exemple default-src \'self\'; object-src \'none\'; base-uri \'self\'; frame-ancestors \'self\' pour commencer, puis autorisez seulement les sources dont vos pages ont besoin.']
  },
  'dast-csp-weak': {
    severity: 'low', cwe: 'CWE-693', category: 'Headers',
    en: ['The Content-Security-Policy allows unsafe script sources', 'With these sources, the policy no longer stops most injected scripts.', 'Remove \'unsafe-inline\', \'unsafe-eval\' and * from script-src (or default-src); use nonces or hashes for the inline scripts you need.'],
    fr: ['La Content-Security-Policy autorise des sources de script dangereuses', 'Avec ces sources, la politique n’arrête plus la plupart des scripts injectés.', 'Retirez \'unsafe-inline\', \'unsafe-eval\' et * de script-src (ou default-src)\u00A0; utilisez des nonces ou des empreintes pour les scripts en ligne nécessaires.']
  },
  'dast-csp-no-script-rule': {
    severity: 'low', cwe: 'CWE-693', category: 'Headers',
    en: ['The Content-Security-Policy sets no rule for scripts', 'Without script-src or default-src, the policy does not limit what an injected script (XSS) can load and run.', 'Add default-src \'self\' (or script-src \'self\') to the policy, then allow only the sources your pages need.'],
    fr: ['La Content-Security-Policy ne fixe aucune règle pour les scripts', 'Sans script-src ni default-src, la politique ne limite pas ce qu’un script injecté (XSS) peut charger et exécuter.', 'Ajoutez default-src \'self\' (ou script-src \'self\') à la politique, puis autorisez seulement les sources dont vos pages ont besoin.']
  },
  'dast-clickjacking': {
    severity: 'medium', cwe: 'CWE-1021', category: 'Headers',
    en: ['Any site can show this page in a frame (clickjacking)', 'Another site can show this page in an invisible frame and trick visitors into clicking its buttons.', 'Send Content-Security-Policy: frame-ancestors \'self\' (or X-Frame-Options: DENY for older browsers).'],
    fr: ['N’importe quel site peut afficher cette page dans un cadre (détournement de clic)', 'Un autre site peut afficher cette page dans un cadre invisible et amener les visiteurs à cliquer sur ses boutons.', 'Envoyez Content-Security-Policy: frame-ancestors \'self\' (ou X-Frame-Options: DENY pour les anciens navigateurs).']
  },
  'dast-nosniff-missing': {
    severity: 'low', cwe: 'CWE-693', category: 'Headers',
    en: ['No X-Content-Type-Options: nosniff', 'Browsers may guess a file’s type and run an uploaded or text file as a script.', 'Send X-Content-Type-Options: nosniff with every response.'],
    fr: ['Aucun X-Content-Type-Options: nosniff', 'Les navigateurs peuvent deviner le type d’un fichier et exécuter un fichier téléversé ou un fichier texte comme un script.', 'Envoyez X-Content-Type-Options: nosniff avec chaque réponse.']
  },
  'dast-cookie-insecure': {
    severity: 'medium', cwe: 'CWE-614', category: 'Cookies',
    en: ['Cookie without the Secure attribute', 'The cookie can travel unencrypted and be read on the network.', 'Add Secure to these cookies so they are never sent over plain HTTP.'],
    fr: ['Témoin sans l’attribut Secure', 'Le témoin peut circuler sans chiffrement et être lu sur le réseau.', 'Ajoutez Secure à ces témoins pour qu’ils ne soient jamais envoyés en HTTP non chiffré.']
  },
  'dast-cookie-httponly': {
    severity: 'low', cwe: 'CWE-1004', category: 'Cookies',
    en: ['Cookie readable by JavaScript (no HttpOnly)', 'An injected script (XSS) can steal it.', 'Add HttpOnly to session and sign-in cookies; leave it off only for cookies your own scripts must read.'],
    fr: ['Témoin lisible par JavaScript (sans HttpOnly)', 'Un script injecté (XSS) peut le voler.', 'Ajoutez HttpOnly aux témoins de session et de connexion\u00A0; ne l’omettez que pour les témoins que vos propres scripts doivent lire.']
  },
  'dast-cookie-samesite': {
    severity: 'low', cwe: 'CWE-1275', category: 'Cookies',
    en: ['Cookie without SameSite', 'Without it, the protection against cross-site request forgery depends on each browser’s defaults.', 'Add SameSite=Lax (or Strict) to these cookies; use SameSite=None only with Secure, for cookies that must work across sites.'],
    fr: ['Témoin sans SameSite', 'Sans lui, la protection contre la falsification de requêtes intersites dépend des réglages par défaut de chaque navigateur.', 'Ajoutez SameSite=Lax (ou Strict) à ces témoins\u00A0; n’utilisez SameSite=None qu’avec Secure, pour les témoins qui doivent fonctionner entre sites.']
  },
  'dast-server-version': {
    severity: 'low', cwe: 'CWE-200', category: 'Information disclosure',
    en: ['The Server header gives a software version', 'A version number tells attackers which known vulnerabilities to try.', 'Have the web server send only its name, or nothing (for example server_tokens off for nginx, ServerTokens Prod for Apache).'],
    fr: ['L’en-tête Server donne une version de logiciel', 'Un numéro de version indique aux attaquants quelles vulnérabilités connues essayer.', 'Faites envoyer au serveur web seulement son nom, ou rien (par exemple server_tokens off pour nginx, ServerTokens Prod pour Apache).']
  },
  'dast-powered-by': {
    severity: 'low', cwe: 'CWE-200', category: 'Information disclosure',
    en: ['Headers name the framework (X-Powered-By)', 'Naming the framework and its version tells attackers which known vulnerabilities to try.', 'Remove X-Powered-By, X-AspNet-Version and X-AspNetMvc-Version (for example app.disable(\'x-powered-by\') in Express, expose_php = Off for PHP).'],
    fr: ['Des en-têtes nomment le cadriciel (X-Powered-By)', 'Nommer le cadriciel et sa version indique aux attaquants quelles vulnérabilités connues essayer.', 'Retirez X-Powered-By, X-AspNet-Version et X-AspNetMvc-Version (par exemple app.disable(\'x-powered-by\') avec Express, expose_php = Off pour PHP).']
  },
  'dast-generator-version': {
    severity: 'low', cwe: 'CWE-200', category: 'Information disclosure',
    en: ['The page names its CMS and version (meta generator)', 'The exact version tells attackers which known vulnerabilities of that CMS to try.', 'Remove the generator meta tag (most CMS have a setting or a plugin for it), and keep the CMS up to date.'],
    fr: ['La page nomme son CMS et sa version (balise meta generator)', 'La version exacte indique aux attaquants quelles vulnérabilités connues de ce CMS essayer.', 'Retirez la balise meta generator (la plupart des CMS ont un réglage ou une extension pour cela), et gardez le CMS à jour.']
  },
  'dast-cors-credentials': {
    severity: 'high', cwe: 'CWE-942', category: 'CORS',
    en: ['CORS trusts any origin, with credentials', 'Any site a signed-in visitor opens can read this site’s responses with the visitor’s cookies.', 'Send Access-Control-Allow-Origin only for a fixed list of your own origins, never by copying the request’s Origin header.'],
    fr: ['CORS fait confiance à n’importe quelle origine, avec les identifiants', 'N’importe quel site ouvert par un visiteur connecté peut lire les réponses de ce site avec les témoins du visiteur.', 'N’envoyez Access-Control-Allow-Origin que pour une liste fixe de vos propres origines, jamais en recopiant l’en-tête Origin de la requête.']
  },
  'dast-cors-reflect': {
    severity: 'low', cwe: 'CWE-942', category: 'CORS',
    en: ['CORS copies back any Origin', 'Any site can read these responses from a visitor’s browser (without the visitor’s cookies).', 'Send Access-Control-Allow-Origin only for a fixed list of your own origins, never by copying the request’s Origin header.'],
    fr: ['CORS recopie n’importe quelle origine', 'N’importe quel site peut lire ces réponses depuis le navigateur d’un visiteur (sans les témoins du visiteur).', 'N’envoyez Access-Control-Allow-Origin que pour une liste fixe de vos propres origines, jamais en recopiant l’en-tête Origin de la requête.']
  },
  'dast-tls-invalid': {
    severity: 'high', cwe: 'CWE-295', category: 'TLS',
    en: ['The TLS certificate is not trusted', 'Browsers show a warning, and visitors who click through can’t tell your site from an impostor.', 'Install a certificate from a recognized authority that covers this exact host name, with its full chain. For a site that uses your organization’s own authority, run the scan with the NODE_EXTRA_CA_CERTS environment variable set to that authority’s certificate file.'],
    fr: ['Le certificat TLS n’est pas reconnu', 'Les navigateurs affichent un avertissement, et les visiteurs qui passent outre ne peuvent plus distinguer votre site d’un imposteur.', 'Installez un certificat d’une autorité reconnue qui couvre ce nom d’hôte exact, avec sa chaîne complète. Pour un site qui utilise l’autorité de votre propre organisation, lancez l’analyse avec la variable d’environnement NODE_EXTRA_CA_CERTS réglée sur le fichier du certificat de cette autorité.']
  },
  'dast-tls-expired': {
    severity: 'high', cwe: 'CWE-298', category: 'TLS',
    en: ['The TLS certificate has expired', 'Browsers block the site behind a warning.', 'Renew the certificate now and automate the renewal (for example with Let’s Encrypt).'],
    fr: ['Le certificat TLS est expiré', 'Les navigateurs bloquent le site derrière un avertissement.', 'Renouvelez le certificat maintenant et automatisez le renouvellement (par exemple avec Let’s Encrypt).']
  },
  'dast-tls-expiring': {
    severity: 'medium', cwe: 'CWE-298', category: 'TLS',
    en: ['The TLS certificate expires soon', 'It is in the last part of its life and has not been renewed. Once it expires, browsers block the site behind a warning.', 'Renew it, and automate renewals so it never lapses.'],
    fr: ['Le certificat TLS expire bientôt', 'Il est dans la dernière partie de sa durée de vie et n’a pas été renouvelé. Une fois expiré, les navigateurs bloquent le site derrière un avertissement.', 'Renouvelez-le, et automatisez les renouvellements pour qu’il n’expire jamais.']
  },
  'dast-tls-old-protocol': {
    severity: 'medium', cwe: 'CWE-327', category: 'TLS',
    en: ['The server still accepts an outdated TLS version', 'TLS 1.0 and 1.1 have known weaknesses and are no longer accepted by current browsers.', 'Turn off TLS 1.0 and 1.1, and keep TLS 1.2 and 1.3.'],
    fr: ['Le serveur accepte encore une version de TLS dépassée', 'TLS 1.0 et 1.1 ont des faiblesses connues et ne sont plus acceptés par les navigateurs actuels.', 'Désactivez TLS 1.0 et 1.1, et gardez TLS 1.2 et 1.3.']
  },
  'dast-mixed-content': {
    severity: 'medium', cwe: 'CWE-319', category: 'Transport',
    en: ['The HTTPS page loads scripts, styles or frames over HTTP', 'Browsers block these resources or, when they load, anyone on the network can change them.', 'Load every script, style sheet and frame over https://.'],
    fr: ['La page HTTPS charge des scripts, des styles ou des cadres en HTTP', 'Les navigateurs bloquent ces ressources ou, quand elles se chargent, n’importe qui sur le réseau peut les modifier.', 'Chargez chaque script, feuille de style et cadre en https://.']
  },
  'dast-security-txt-missing': {
    severity: 'low', cwe: '', category: 'Disclosure policy',
    en: ['No /.well-known/security.txt', 'People who find a problem on your site don’t know where to report it.', 'Publish a security.txt file (RFC 9116) with at least a Contact: line and an Expires: line.'],
    fr: ['Aucun fichier /.well-known/security.txt', 'Les personnes qui trouvent un problème sur votre site ne savent pas où le signaler.', 'Publiez un fichier security.txt (RFC 9116) avec au moins une ligne Contact: et une ligne Expires:.']
  }
};

// The few words of evidence that aren't a header or a value copied from the
// site, and what a certificate error means.
const WORDS = {
  en: {
    cookies: 'cookies:',
    to: 'to',
    noContact: 'HTTP 200, without a Contact: line',
    validUntil: (day, left) => `valid until ${day} (${left} day(s) left)`,
    tls: {
      CERT_HAS_EXPIRED: 'expired',
      CERT_NOT_YET_VALID: 'not valid yet',
      DEPTH_ZERO_SELF_SIGNED_CERT: 'self-signed',
      SELF_SIGNED_CERT_IN_CHAIN: 'self-signed authority in the chain',
      ERR_TLS_CERT_ALTNAME_INVALID: 'issued for another name',
      UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'incomplete chain or unknown authority',
      UNABLE_TO_GET_ISSUER_CERT: 'incomplete chain or unknown authority',
      UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'incomplete chain or unknown authority',
      CERT_REVOKED: 'revoked'
    }
  },
  fr: {
    cookies: 'témoins\u00A0:',
    to: 'vers',
    noContact: 'HTTP 200, sans ligne Contact:',
    validUntil: (day, left) => `valide jusqu’au ${day} (${left} jour(s) restant(s))`,
    tls: {
      CERT_HAS_EXPIRED: 'expiré',
      CERT_NOT_YET_VALID: 'pas encore valide',
      DEPTH_ZERO_SELF_SIGNED_CERT: 'autosigné',
      SELF_SIGNED_CERT_IN_CHAIN: 'autorité autosignée dans la chaîne',
      ERR_TLS_CERT_ALTNAME_INVALID: 'émis pour un autre nom',
      UNABLE_TO_VERIFY_LEAF_SIGNATURE: 'chaîne incomplète ou autorité inconnue',
      UNABLE_TO_GET_ISSUER_CERT: 'chaîne incomplète ou autorité inconnue',
      UNABLE_TO_GET_ISSUER_CERT_LOCALLY: 'chaîne incomplète ou autorité inconnue',
      CERT_REVOKED: 'révoqué'
    }
  }
};
const wordsFor = (lang) => WORDS[lang === 'fr' ? 'fr' : 'en'];

// evidence comes from the scanned site: no control characters, no invisible
// or text-direction characters, bounded
const range = (from, to) => String.fromCharCode(from) + '-' + String.fromCharCode(to);
const UNPRINTABLE = new RegExp('[' + range(0x00, 0x1f) + range(0x7f, 0x9f) + String.fromCharCode(0xad, 0x61c, 0x180e) + range(0x200b, 0x200f) +
  range(0x2028, 0x202e) + range(0x2060, 0x2064) + range(0x2066, 0x2069) + String.fromCharCode(0xfeff) + range(0xfff9, 0xfffb) + ']', 'g');
function clean(value, max = 200) {
  const text = String(value === undefined || value === null ? '' : value).replace(UNPRINTABLE, ' ').trim();
  return text.length > max ? `${text.slice(0, max)}…` : text;
}

function finding(id, lang, details = {}) {
  const check = CHECKS[id];
  const [title, description, remediation] = check[lang === 'fr' ? 'fr' : 'en'];
  return {
    ruleId: id,
    title,
    category: check.category,
    cwe: check.cwe,
    severity: check.severity,
    confidence: 'high',
    url: clean(details.url || '', 300),
    evidence: clean(details.evidence || ''),
    description,
    remediation
  };
}

// ---- Targets and addresses ---------------------------------------------------

function canonicalHost(host) {
  return String(host || '').toLowerCase().replace(/^\[|\]$/g, '').replace(/\.$/, '');
}

function hostForUrl(host) {
  return net.isIPv6(host) ? `[${host}]` : host;
}

// scheme://host[:port] of a URL object, the host written one way (lower
// case, no final dot), the port only when it isn't the scheme's own
function originOf(url) {
  return `${url.protocol}//${hostForUrl(canonicalHost(url.hostname))}${url.port ? `:${url.port}` : ''}`;
}

/**
 * Reads the URL to scan.
 * @returns {{href: string, protocol: string, host: string, port: number, defaultPort: boolean, origin: string}}
 * @throws {DastError} 'bad_target'
 */
function parseTarget(input) {
  const text = String(input === undefined || input === null ? '' : input).trim();
  if (!text || text.length > 2048) throw new DastError('bad_target', 'Give the full address of the site, starting with https:// (or http://).');
  let url;
  try {
    url = new URL(text);
  } catch {
    throw new DastError('bad_target', 'Not a valid address: give the full address of the site, starting with https:// (or http://).');
  }
  if (url.protocol !== 'http:' && url.protocol !== 'https:') throw new DastError('bad_target', 'Only http:// and https:// addresses can be scanned.');
  if (url.username || url.password) throw new DastError('bad_target', 'Remove the user name and password from the address: the DAST never signs in.');
  const host = canonicalHost(url.hostname);
  if (!host) throw new DastError('bad_target', 'The address has no host name.');
  // a name a site can have: labels of letters, digits, hyphens and
  // underscores (international names arrive here in their ASCII form)
  if (!net.isIP(host) && (host.length > 253 || !host.split('.').every((label) => /^[a-z0-9_-]{1,63}$/.test(label)))) {
    throw new DastError('bad_target', 'The host name in this address is not one a site can have.');
  }
  if (url.port === '0') throw new DastError('bad_target', 'Port 0 is not a port a site can answer on.');
  url.hash = '';
  const secure = url.protocol === 'https:';
  return {
    href: url.href,
    protocol: url.protocol,
    host,
    port: url.port ? Number(url.port) : (secure ? 443 : 80),
    defaultPort: !url.port,
    origin: originOf(url)
  };
}

function ipv4Number(ip) {
  return ip.split('.').reduce((n, part) => n * 256 + Number(part), 0);
}

function inIpv4(ip, base, bits) {
  const size = 2 ** (32 - bits);
  return Math.floor(ipv4Number(ip) / size) === Math.floor(ipv4Number(base) / size);
}

// the 8 groups of an IPv6 address, an IPv4 tail included (::ffff:1.2.3.4)
function ipv6Groups(ip) {
  let text = String(ip).toLowerCase();
  const zone = text.indexOf('%');
  if (zone >= 0) text = text.slice(0, zone);
  const tail = /(\d{1,3}(?:\.\d{1,3}){3})$/.exec(text);
  if (tail) {
    const n = ipv4Number(tail[1]);
    text = `${text.slice(0, text.length - tail[1].length)}${Math.floor(n / 65536).toString(16)}:${(n % 65536).toString(16)}`;
  }
  const halves = text.split('::');
  const head = halves[0] ? halves[0].split(':') : [];
  const rest = halves.length > 1 && halves[1] ? halves[1].split(':') : [];
  const zeros = halves.length > 1 ? 8 - head.length - rest.length : 0;
  return [...head, ...Array(Math.max(zeros, 0)).fill('0'), ...rest].map((g) => parseInt(g, 16) || 0);
}

// Never a site you test: unspecified, link-local and cloud metadata
// (169.254.0.0/16), the IETF's protocol addresses (192.0.0.0/24, where one
// cloud puts its metadata), multicast, reserved, and two cloud metadata
// addresses that sit inside ordinary ranges.
const REFUSED_IPV4 = [['0.0.0.0', 8], ['169.254.0.0', 16], ['192.0.0.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
  ['100.100.100.200', 32], ['168.63.129.16', 32]];

function classifyIpv4(ip) {
  if (inIpv4(ip, '127.0.0.0', 8)) return 'loopback';
  return REFUSED_IPV4.some(([base, bits]) => inIpv4(ip, base, bits)) ? 'refused' : 'allowed';
}

/**
 * 'loopback' (this machine), 'refused' (never a site you test: unspecified,
 * link-local and cloud metadata, multicast, reserved) or 'allowed'.
 * An IPv4 address written inside an IPv6 one is judged as that IPv4 address.
 * Only the mapped form (::ffff:a.b.c.d) can be this machine: the others
 * (::a.b.c.d, ::ffff:0:a.b.c.d, NAT64, 6to4) send the packet to a translator
 * or a tunnel, so a loopback address inside them is refused.
 */
function classifyAddress(address) {
  const kind = net.isIP(String(address).replace(/%.*$/, ''));
  if (kind === 4) return classifyIpv4(address);
  if (kind !== 6) return 'refused';
  const g = ipv6Groups(address);
  const ipv4 = (high, low) => `${high >> 8}.${high & 255}.${low >> 8}.${low & 255}`;
  const carried = (ip) => (classifyIpv4(ip) === 'allowed' ? 'allowed' : 'refused');
  const zeroUntil = (n) => g.slice(0, n).every((x) => x === 0);
  if (zeroUntil(7) && g[7] === 1) return 'loopback';
  if (zeroUntil(8)) return 'refused';
  if (zeroUntil(5) && g[5] === 0xffff) return classifyIpv4(ipv4(g[6], g[7]));
  if (zeroUntil(4) && g[4] === 0xffff && g[5] === 0) return carried(ipv4(g[6], g[7]));
  if (zeroUntil(6)) return carried(ipv4(g[6], g[7]));
  if (g[0] === 0x64 && g[1] === 0xff9b && g.slice(2, 6).every((x) => x === 0)) return carried(ipv4(g[6], g[7]));
  if (g[0] === 0x2002) return carried(ipv4(g[1], g[2]));
  // a cloud's metadata, DNS and time services (fd00:ec2::/32)
  if (g[0] === 0xfd00 && g[1] === 0x0ec2) return 'refused';
  // Google Cloud's metadata server in IPv6 (fd20:ce::254, in fd20:ce::/32)
  if (g[0] === 0xfd20 && g[1] === 0x00ce) return 'refused';
  if ((g[0] & 0xffc0) === 0xfe80) return 'refused';
  if ((g[0] & 0xff00) === 0xff00) return 'refused';
  return 'allowed';
}

// the URL itself names this machine: localhost or a loopback address
function namesThisMachine(host) {
  if (host === 'localhost') return true;
  return net.isIP(host) ? classifyAddress(host) === 'loopback' : false;
}

const systemResolve = (host) => dns.promises.lookup(host, { all: true, verbatim: true });

/**
 * Resolves the host once. Refuses the whole target when any of its addresses
 * is refused (a name that also points at cloud metadata is never scanned).
 * @returns {Promise<Array<{address: string, family: number, local: boolean}>>}
 *   up to 4 addresses to try, IPv4 first (CI runners often have no IPv6 route).
 *   local: the URL names this machine and the address is loopback, so no
 *   ownership file is needed
 */
async function resolveTarget(target, { resolve = systemResolve } = {}) {
  let answers;
  if (net.isIP(target.host)) {
    answers = [{ address: target.host, family: net.isIP(target.host) }];
  } else {
    try {
      answers = await resolve(target.host);
    } catch (err) {
      throw new DastError('unresolved', `${target.host} could not be resolved (${clean(err && (err.code || err.message), 60)}). Nothing was sent.`);
    }
  }
  answers = (Array.isArray(answers) ? answers : []).filter((a) => a && net.isIP(String(a.address)));
  if (!answers.length) throw new DastError('unresolved', `${target.host} could not be resolved. Nothing was sent.`);
  const refused = answers.find((a) => classifyAddress(a.address) === 'refused');
  if (refused) {
    const subject = net.isIP(target.host) ? target.host : `${target.host} resolves to ${refused.address}, which`;
    throw new DastError('refused_address', `${subject} is an address that is never a site you can test (link-local, cloud metadata, multicast or reserved). Nothing was sent.`);
  }
  const seen = new Set();
  return answers
    .map((a) => ({ address: String(a.address), family: net.isIP(String(a.address)) }))
    .filter((a) => !seen.has(a.address) && seen.add(a.address))
    .sort((a, b) => a.family - b.family)
    .slice(0, 4)
    .map((a) => Object.assign(a, { local: classifyAddress(a.address) === 'loopback' && namesThisMachine(target.host) }));
}

/**
 * The first of these addresses that accepts a connection on the port (a
 * plain TCP connection, nothing sent), or null. Every request of the scan
 * then goes to that one address.
 */
async function pickReachable(candidates, port, timeoutMs = 5000) {
  for (const candidate of candidates) {
    const ok = await new Promise((resolve) => {
      const socket = net.connect({ host: candidate.address, port });
      const done = (value) => {
        socket.destroy();
        resolve(value);
      };
      socket.setTimeout(timeoutMs, () => done(false));
      socket.once('connect', () => done(true));
      socket.once('error', () => done(false));
      socket.once('close', () => done(false));
    });
    if (ok) return candidate;
  }
  return null;
}

// ---- Ownership token -----------------------------------------------------------

/**
 * The line the site must serve at VERIFICATION_PATH: tied to one license key
 * and one host, and says nothing about the key (a SHA-256 hash of it).
 */
function verificationToken(licenseKey, host) {
  return crypto.createHash('sha256')
    .update(`codifaa-dast-v1\n${String(licenseKey || '').trim()}\n${canonicalHost(host)}`)
    .digest('hex')
    .slice(0, 40);
}

function verificationLine(licenseKey, host) {
  return `${LINE_PREFIX}${verificationToken(licenseKey, host)}`;
}

function verificationUrl(target) {
  return `${target.origin}${VERIFICATION_PATH}`;
}

// ---- Requests: one address, one at a time, bounded ------------------------------

// A socket to the pinned address, opened here: no agent, no connection kept
// for later, no proxy and no second DNS lookup, whatever Node.js is set up
// to do by default.
// In HTTPS the certificate is checked against the site's name (or its IP
// address) and the public authorities, but a wrong certificate does not
// stop the connection (rejectUnauthorized: false): it is what the scan is
// there to report, with the rest of the site. This is safe here because
// nothing secret ever travels on these connections: no cookie, no password,
// no license key, only the requests any visitor sends.
function openSocket(url, pinned, tlsOptions = {}) {
  const secure = url.protocol === 'https:';
  const host = canonicalHost(url.hostname);
  const port = url.port ? Number(url.port) : (secure ? 443 : 80);
  if (!secure) return net.connect({ host: pinned.address, port });
  const options = Object.assign({ host: pinned.address, port, rejectUnauthorized: false }, tlsOptions);
  if (!net.isIP(host)) options.servername = host;
  return tls.connect(options);
}

function tlsDetails(socket) {
  if (!socket || typeof socket.getPeerCertificate !== 'function') return null;
  let cert = {};
  let protocol = '';
  try { cert = socket.getPeerCertificate() || {}; } catch { cert = {}; }
  try { protocol = socket.getProtocol() || ''; } catch { protocol = ''; }
  const error = socket.authorizationError;
  return {
    authorized: socket.authorized === true,
    error: error ? String(error.code || error) : '',
    validFrom: typeof cert.valid_from === 'string' ? cert.valid_from : '',
    validTo: typeof cert.valid_to === 'string' ? cert.valid_to : '',
    protocol: String(protocol)
  };
}

// a TLS handshake that failed, said in words
const explainError = (error) => (/^(EPROTO|ERR_SSL_)/.test(String(error))
  ? `${error}: the TLS handshake failed. This port may not speak HTTPS, or the server may only accept TLS versions that are no longer supported`
  : String(error));

/**
 * One GET. Always settles, within timeoutMs, with what was received:
 *   { error } when no answer came (refused, reset, not HTTP, too slow, a
 *     protocol switch), or
 *   { status, headers, body, truncated, incomplete, tls }: truncated when the
 *     body was cut at maxBody, incomplete when it stopped before its end
 *     (too slow, or the connection was cut).
 */
function requestOnce(url, pinned, { timeoutMs, maxBody, userAgent, headers, ca }) {
  return new Promise((resolve) => {
    const secure = url.protocol === 'https:';
    const host = canonicalHost(url.hostname);
    let finished = false;
    let timer = null;
    let req = null;
    let answer = null; // once the headers are in: what has been received so far
    const finish = (value) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      resolve(value);
    };
    // Called when the answer ends and from every way a request can stop
    // short (an error, the time limit, a closed connection, a protocol
    // switch). The first call settles the request, so it can never hang.
    const settle = (problem) => {
      if (!answer) {
        finish({ error: clean(problem || 'no answer', 60) });
        return;
      }
      finish({
        status: answer.res.statusCode,
        headers: answer.res.headers,
        body: Buffer.concat(answer.chunks).toString('utf8'),
        truncated: answer.truncated,
        incomplete: Boolean(problem),
        tls: answer.tls
      });
    };
    // the whole request, from the connection to the last byte
    timer = setTimeout(() => {
      settle('timeout');
      if (req) req.destroy();
    }, timeoutMs);
    try {
      req = (secure ? https : http).request({
        method: 'GET',
        host,
        port: url.port ? Number(url.port) : (secure ? 443 : 80),
        path: `${url.pathname || '/'}${url.search}`,
        headers: Object.assign({
          Host: `${hostForUrl(host)}${url.port ? `:${url.port}` : ''}`,
          'User-Agent': userAgent,
          Accept: 'text/html,application/xhtml+xml,*/*;q=0.8',
          'Accept-Encoding': 'identity',
          Connection: 'close'
        }, headers),
        createConnection: () => openSocket(url, pinned, ca ? { ca } : {})
      }, (res) => {
        answer = { res, chunks: [], truncated: false, tls: secure ? tlsDetails(res.socket) : null };
        let size = 0;
        res.on('data', (chunk) => {
          if (size >= maxBody) return;
          const room = maxBody - size;
          answer.chunks.push(chunk.length > room ? chunk.subarray(0, room) : chunk);
          size += Math.min(chunk.length, room);
          if (size >= maxBody) {
            answer.truncated = true;
            settle();
            res.destroy();
          }
        });
        res.on('end', () => settle());
        res.on('error', () => settle('cut off'));
        res.on('close', () => settle('cut off'));
      });
    } catch (err) {
      settle((err && (err.code || err.message)) || 'error');
      return;
    }
    // "101 Switching Protocols" to a plain GET: never asked for, never taken
    req.on('upgrade', (res, socket) => {
      settle('unexpected protocol switch (HTTP 101)');
      socket.destroy();
    });
    req.on('error', (err) => settle((err && (err.code || err.message)) || 'error'));
    req.on('close', () => settle('closed without an answer'));
    req.end();
  });
}

/**
 * Every request of one scan goes through here: the pinned address, the
 * site's own origin only, one at a time, at most maxRequests, minIntervalMs
 * between the end of one request and the start of the next, and a deadline
 * for the whole scan. options.ca (tests): certificates to trust instead of
 * the public authorities.
 */
function createRequester(target, pinned, options = {}) {
  const minIntervalMs = options.minIntervalMs === undefined ? MIN_INTERVAL_MS : options.minIntervalMs;
  const maxRequests = options.maxRequests || MAX_REQUESTS;
  const timeoutMs = options.timeoutMs || TIMEOUT_MS;
  const maxBody = options.maxBodyBytes || MAX_BODY_BYTES;
  // Names the tool and where to ask about it. The authorization is the
  // user's own declaration (--authorized), and is said to be just that.
  const userAgent = `Codifaa-DAST/${options.version || '1'} (+https://codifaa.com; passive scan; the person running it declared they are authorized to test this site)`;
  const deadline = Date.now() + (options.deadlineMs || DEADLINE_MS);
  // The site's own origin, and its http or https twin when it is on the
  // default port (the redirect to HTTPS, the look at plain HTTP). Nothing
  // else, not even another port of the same host.
  const origins = new Set([target.origin]);
  if (target.defaultPort) origins.add(`${target.protocol === 'https:' ? 'http:' : 'https:'}//${hostForUrl(target.host)}`);
  const sent = [];
  const skipped = new Set();
  let last = 0;
  // one at a time: each request waits for the one before it to be over
  let line = Promise.resolve();
  const inTurn = (work) => {
    const result = line.then(work);
    line = result.then(() => {}, () => {});
    return result;
  };
  // may this request go, and when? { url } or { skipped }
  const admit = async (urlText) => {
    const url = new URL(urlText);
    if (canonicalHost(url.hostname) !== target.host || !origins.has(originOf(url))) {
      throw new DastError('internal', 'A request outside the site scanned was refused.');
    }
    const skip = (why) => {
      skipped.add(why);
      return { skipped: why };
    };
    if (sent.length >= maxRequests) return skip('budget');
    const wait = last + minIntervalMs - Date.now();
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
    if (Date.now() > deadline) return skip('deadline');
    return { url };
  };
  return {
    sent,
    skipped,
    get count() { return sent.length; },
    get(urlText, headers = {}) {
      return inTurn(async () => {
        const go = await admit(urlText);
        if (go.skipped) return go;
        sent.push({ url: go.url.href, at: Date.now() });
        try {
          // the scan's deadline holds for a request already started too: it
          // gets at most what's left of it
          const limit = Math.max(1, Math.min(timeoutMs, deadline - Date.now()));
          return await requestOnce(go.url, pinned, { timeoutMs: limit, maxBody, userAgent, headers, ca: options.ca });
        } finally {
          last = Date.now();
        }
      });
    }
  };
}

/**
 * GET VERIFICATION_PATH from the pinned address: 200, with the token line.
 * A redirect is not followed for this check.
 * @returns {Promise<{ok: boolean, reason: string}>}
 */
async function verifyOwnership(target, requester, licenseKey) {
  const res = await requester.get(verificationUrl(target));
  if (res.skipped) return { ok: false, reason: 'the scan ran out of time' };
  if (res.error) return { ok: false, reason: `the site could not be reached (${explainError(res.error)})` };
  if (res.status !== 200) {
    return { ok: false, reason: `${VERIFICATION_PATH} answered HTTP ${res.status}${res.status >= 300 && res.status < 400 ? ' (a redirect: it is not followed for this check)' : ''}` };
  }
  if (!bodyReadable(res)) {
    return { ok: false, reason: `${VERIFICATION_PATH} was sent compressed (${clean(headerOf(res, 'content-encoding'), 30)}) although it was asked for as it is` };
  }
  const expected = verificationLine(licenseKey, target.host);
  const lines = res.body.slice(0, MAX_TOKEN_FILE_BYTES).split(/\r?\n/).map((line) => line.trim());
  if (!lines.includes(expected)) return { ok: false, reason: `${VERIFICATION_PATH} does not contain the line for this license key and this host` };
  return { ok: true, reason: '' };
}

// ---- The checks, on answers already received (no network here) ---------------

const headerOf = (res, name) => {
  const value = res && res.headers ? res.headers[name] : undefined;
  return Array.isArray(value) ? value.join(', ') : (value === undefined ? '' : String(value));
};

// the values of a header that was sent several times or lists several, lower case
const listOf = (value) => String(value).split(',').map((v) => v.trim().toLowerCase()).filter(Boolean);

// the body can be read as text: not compressed (the scan asks for it as it is)
const bodyReadable = (res) => ['', 'identity'].includes(headerOf(res, 'content-encoding').trim().toLowerCase());

const isHtml = (res) => {
  const type = headerOf(res, 'content-type').toLowerCase();
  return !type || type.includes('html');
};

// The page's tags of these names: what stands between the name and the next
// ">", when that is at most 2,000 characters. The page is read once from
// start to end, whatever it contains (the position of the next ">" is kept,
// not looked up again for every "<"), so a hostile page can't make it slow.
function tagsOf(body, names, limit = 2000) {
  const text = String(body || '');
  const opening = new RegExp(`<(${names})\\b`, 'gi');
  const found = [];
  let close = -2; // where the next ">" is; -1 once there is none left
  let match;
  while (found.length < limit && (match = opening.exec(text))) {
    const start = opening.lastIndex;
    if (close < start) close = text.indexOf('>', start);
    if (close === -1) break;
    if (close - start <= 2000) {
      found.push({ name: match[1].toLowerCase(), attrs: text.slice(start, close) });
      opening.lastIndex = close + 1;
    }
  }
  return found;
}

function attributeOf(attrs, name) {
  const match = new RegExp(`(?:^|\\s)${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i').exec(attrs);
  if (!match) return null;
  return match[1] !== undefined ? match[1] : (match[2] !== undefined ? match[2] : match[3]);
}

function cspDirectives(policy) {
  const map = new Map();
  for (const part of String(policy).split(';')) {
    const tokens = part.trim().split(/\s+/).filter(Boolean);
    if (tokens.length && !map.has(tokens[0].toLowerCase())) map.set(tokens[0].toLowerCase(), tokens.slice(1));
  }
  return map;
}

// What one policy lets scripts load: its script-src, or its default-src when
// it has none. null when the policy has neither (it says nothing of scripts).
function scriptRule(policy) {
  const name = policy.has('script-src') ? 'script-src' : (policy.has('default-src') ? 'default-src' : '');
  if (!name) return null;
  const sources = policy.get(name).map((s) => s.toLowerCase());
  // with a nonce or a hash, browsers ignore 'unsafe-inline'; with
  // 'strict-dynamic' as well, they also ignore host names and schemes
  const trusted = sources.some((s) => /^'(nonce-|sha(256|384|512)-)/.test(s));
  const dynamic = trusted && sources.includes('\'strict-dynamic\'');
  const risky = sources.filter((s) => s === '\'unsafe-eval\'' || (s === '\'unsafe-inline\'' && !trusted) || (!dynamic && /^(\*|https?:|data:)$/.test(s)));
  return { name, risky };
}

/** Security headers of the page itself. */
function headerFindings(res, { secure, local, url, lang }) {
  const out = [];
  const html = isHtml(res);
  const readable = bodyReadable(res);
  const tags = html && readable ? tagsOf(res.body, 'meta|script|iframe|link') : [];
  const metas = tags.filter((t) => t.name === 'meta');
  // every policy applies at once: the header's (several, separated by
  // commas) and the ones in the page's own meta tags
  const headerPolicies = headerOf(res, 'content-security-policy').split(',').map(cspDirectives).filter((p) => p.size);
  const metaPolicies = metas
    .filter((t) => String(attributeOf(t.attrs, 'http-equiv') || '').toLowerCase() === 'content-security-policy')
    .map((t) => cspDirectives(attributeOf(t.attrs, 'content') || ''))
    .filter((p) => p.size);
  const policies = [...headerPolicies, ...metaPolicies];
  if (secure && !local) {
    const hsts = headerOf(res, 'strict-transport-security');
    if (!hsts) out.push(finding('dast-hsts-missing', lang, { url }));
    else {
      const age = /max-age\s*=\s*"?(\d+)/i.exec(hsts);
      if (!age || Number(age[1]) < HSTS_MIN_SECONDS) out.push(finding('dast-hsts-short', lang, { url, evidence: `Strict-Transport-Security: ${hsts}` }));
    }
  }
  if (html) {
    // (when the HTML couldn't be read, a policy in a meta tag can't be ruled out)
    if (!policies.length && readable) out.push(finding('dast-csp-missing', lang, { url }));
    // sandbox without allow-scripts runs no script at all (in a header:
    // browsers ignore sandbox in a meta tag)
    const sandboxed = headerPolicies.some((p) => p.has('sandbox') && !p.get('sandbox').some((s) => s.toLowerCase() === 'allow-scripts'));
    if (policies.length && !sandboxed) {
      const rules = policies.map(scriptRule).filter(Boolean);
      if (!rules.length) {
        out.push(finding('dast-csp-no-script-rule', lang, { url, evidence: policies.map((p) => [...p.keys()].join(' ')).join(', ') }));
      } else if (rules.every((rule) => rule.risky.length)) {
        // a script has to pass every policy: unsafe only when none of them holds
        out.push(finding('dast-csp-weak', lang, { url, evidence: `${rules[0].name} ${rules[0].risky.join(' ')}` }));
      }
    }
    // Several X-Frame-Options values: the page is protected as soon as one
    // says deny or sameorigin. frame-ancestors counts in a header only
    // (browsers ignore it in a meta tag), and not when it lets every site in.
    const frameOptions = listOf(headerOf(res, 'x-frame-options'));
    const ancestors = headerPolicies.some((p) => p.has('frame-ancestors') && !p.get('frame-ancestors').some((s) => /^(\*|https?:)$/i.test(s)));
    if (!ancestors && !frameOptions.includes('deny') && !frameOptions.includes('sameorigin')) out.push(finding('dast-clickjacking', lang, { url }));
  }
  // sent twice, browsers read the first value
  if (listOf(headerOf(res, 'x-content-type-options'))[0] !== 'nosniff') out.push(finding('dast-nosniff-missing', lang, { url }));
  const server = headerOf(res, 'server').slice(0, 300);
  if (/\d+\.\d+/.test(server)) out.push(finding('dast-server-version', lang, { url, evidence: `Server: ${server}` }));
  const named = ['x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'].filter((h) => headerOf(res, h));
  if (named.length) out.push(finding('dast-powered-by', lang, { url, evidence: named.map((h) => `${h}: ${headerOf(res, h)}`).join('; ') }));
  if (html) {
    const generator = metas.find((t) => String(attributeOf(t.attrs, 'name') || '').toLowerCase() === 'generator');
    const content = generator ? attributeOf(generator.attrs, 'content') : null;
    if (content && /\d+\.\d+/.test(content)) out.push(finding('dast-generator-version', lang, { url, evidence: `generator: ${content}` }));
    // (a policy that upgrades or blocks plain HTTP resources settles it)
    if (secure && !local && !policies.some((p) => p.has('upgrade-insecure-requests') || p.has('block-all-mixed-content'))) {
      const insecure = tags.map((t) => {
        if (t.name === 'script' || t.name === 'iframe') return attributeOf(t.attrs, 'src');
        if (t.name === 'link' && /\bstylesheet\b/i.test(String(attributeOf(t.attrs, 'rel') || ''))) return attributeOf(t.attrs, 'href');
        return null;
      }).find((src) => src && /^http:\/\//i.test(src.trim()));
      if (insecure) out.push(finding('dast-mixed-content', lang, { url, evidence: insecure.trim() }));
    }
  }
  return out;
}

/** Cookies set along the way to the page: one finding per problem, with the cookie names (never their values). */
function cookieFindings(responses, { secure, local, url, lang, now = Date.now() }) {
  const words = wordsFor(lang);
  const missing = { secure: [], httponly: [], samesite: [] };
  for (const res of responses) {
    const raw = res && res.headers ? res.headers['set-cookie'] : undefined;
    for (const cookie of Array.isArray(raw) ? raw : (raw ? [raw] : [])) {
      const parts = String(cookie).split(';').map((p) => p.trim());
      const name = clean(parts[0].split('=')[0], 60) || '(no name)';
      const attributes = parts.slice(1).map((p) => p.toLowerCase());
      // a cookie being deleted (already expired) has nothing left to protect
      const valueOf = (prefix) => {
        const at = attributes.findIndex((a) => a.startsWith(prefix));
        return at < 0 ? null : parts[at + 1].slice(prefix.length);
      };
      const maxAge = valueOf('max-age=');
      const expires = valueOf('expires=');
      if (maxAge !== null ? Number(maxAge) <= 0 : (expires !== null && Date.parse(expires) < now)) continue;
      if (secure && !local && !attributes.includes('secure')) missing.secure.push(name);
      if (!attributes.includes('httponly')) missing.httponly.push(name);
      if (!attributes.some((a) => a.startsWith('samesite='))) missing.samesite.push(name);
    }
  }
  const names = (list) => `${words.cookies} ${[...new Set(list)].slice(0, 10).join(', ')}`;
  const out = [];
  if (missing.secure.length) out.push(finding('dast-cookie-insecure', lang, { url, evidence: names(missing.secure) }));
  if (missing.httponly.length) out.push(finding('dast-cookie-httponly', lang, { url, evidence: names(missing.httponly) }));
  if (missing.samesite.length) out.push(finding('dast-cookie-samesite', lang, { url, evidence: names(missing.samesite) }));
  return out;
}

/** The certificate of the HTTPS connection (not judged for this machine's own test certificates). */
function tlsFindings(tls, { local, url, lang, now = Date.now() }) {
  if (!tls || local) return [];
  const words = wordsFor(lang);
  const out = [];
  const expires = Date.parse(tls.validTo);
  if (!tls.authorized) {
    const code = tls.error || 'not trusted';
    out.push(finding(code === 'CERT_HAS_EXPIRED' ? 'dast-tls-expired' : 'dast-tls-invalid', lang, { url, evidence: words.tls[code] ? `${code} (${words.tls[code]})` : code }));
  } else if (Number.isFinite(expires)) {
    // Reported in the last quarter of its life, and never more than
    // EXPIRY_WARNING_DAYS ahead: 21 days for a 90-day certificate, 11 for a
    // 45-day one, 40 hours for a 6-day one.
    const issued = Date.parse(tls.validFrom);
    const life = Number.isFinite(issued) && expires > issued ? expires - issued : Infinity;
    const left = expires - now;
    if (left < Math.min(EXPIRY_WARNING_DAYS * DAY_MS, life / 4)) {
      out.push(finding(left <= 0 ? 'dast-tls-expired' : 'dast-tls-expiring', lang, {
        url, evidence: words.validUntil(new Date(expires).toISOString().slice(0, 10), Math.max(0, Math.floor(left / DAY_MS)))
      }));
    }
  }
  // The version this very connection used. Node.js refuses TLS 1.0 and 1.1
  // unless it is started with a lower minimum (--tls-min-v1.0), so this is
  // only seen then. The scan never asks a server which old versions it
  // would take: that would not be a request an ordinary visitor sends. A
  // server that speaks nothing newer stops the scan with a handshake error
  // that says so (explainError).
  if (/^(SSLv\d|TLSv1(\.1)?)$/.test(tls.protocol)) out.push(finding('dast-tls-old-protocol', lang, { url, evidence: tls.protocol }));
  return out;
}

/** The answer to the same page asked with a made-up Origin. */
function corsFindings(res, { url, lang }) {
  if (!res || res.error || res.skipped) return [];
  const allowed = headerOf(res, 'access-control-allow-origin').trim();
  if (allowed.toLowerCase() !== PROBE_ORIGIN) return [];
  const credentials = headerOf(res, 'access-control-allow-credentials').trim().toLowerCase() === 'true';
  return [finding(credentials ? 'dast-cors-credentials' : 'dast-cors-reflect', lang, { url, evidence: `Access-Control-Allow-Origin: ${allowed}${credentials ? '; Access-Control-Allow-Credentials: true' : ''}` })];
}

/**
 * /.well-known/security.txt: there, with a Contact line. A redirect that
 * wasn't followed (to another site, often the www one or a central page) is
 * not judged.
 */
function securityTxtFindings(res, { url, lang }) {
  if (!res || res.error || res.skipped) return [];
  if (res.status >= 300 && res.status < 400) return [];
  // (spaces and tabs only before and after the name: a pattern that also
  // took line breaks there would be slow on a file full of empty lines)
  const found = res.status === 200 && bodyReadable(res) && /^[ \t]*contact[ \t]*:/im.test(String(res.body || '').slice(0, MAX_SECURITY_TXT_BYTES));
  if (found) return [];
  return [finding('dast-security-txt-missing', lang, { url, evidence: res.status === 200 ? wordsFor(lang).noContact : `HTTP ${res.status}` })];
}

// where a Location header leads, or null when it can't be read
function locationOf(res, base) {
  const location = headerOf(res, 'location');
  if (!location) return null;
  try {
    return new URL(location, base || undefined);
  } catch {
    return null;
  }
}

/**
 * http://host/ when the site is in HTTPS: it should redirect to https://.
 * Reported when plain HTTP serves a page (2xx) or redirects to another
 * http:// address. A closed port 80, an error page (4xx, 5xx) or a redirect
 * that can't be read serve nothing in plain HTTP: not reported.
 */
function httpRedirectFindings(res, { url, lang }) {
  if (!res || res.error || res.skipped) return [];
  if (res.status >= 300 && res.status < 400) {
    const to = locationOf(res, url);
    if (!to || to.protocol !== 'http:') return [];
    return [finding('dast-no-https-redirect', lang, { url, evidence: `HTTP ${res.status} ${wordsFor(lang).to} ${originOf(to)}` })];
  }
  if (res.status < 200 || res.status >= 300) return [];
  return [finding('dast-no-https-redirect', lang, { url, evidence: `HTTP ${res.status}` })];
}

// Where a redirect may be followed: the same origin, or http to https on the
// same host with the default ports. Anything else is noted, never visited.
function redirectTarget(from, location, target) {
  let next;
  try {
    next = new URL(location, from);
  } catch {
    return { follow: false, to: '' };
  }
  next.hash = '';
  // (a user name or password in a redirect is never sent, shown or kept)
  next.username = '';
  next.password = '';
  const current = new URL(from);
  const sameHost = canonicalHost(next.hostname) === target.host;
  const sameOrigin = sameHost && next.protocol === current.protocol && next.port === current.port;
  const upgrade = sameHost && current.protocol === 'http:' && next.protocol === 'https:' && !current.port && !next.port;
  const web = next.protocol === 'http:' || next.protocol === 'https:';
  if (web && (sameOrigin || upgrade)) return { follow: true, url: next.href };
  // shown in the report's note: where it leads, never the whole address
  return { follow: false, to: clean(web ? originOf(next) : next.protocol, 120) };
}

// What the report says besides its findings: where the scan stopped, and why
// a check could not run.
const NOTES = {
  en: {
    redirect: (to) => (to
      ? `The page redirects to ${to}, another site, port or protocol: not followed, not scanned. Scan that address to check it.`
      : 'The page redirects to an address that cannot be read: not followed.'),
    hopFailed: (to, why) => `The page redirects to ${to}, which did not answer (${why}): the checks stop at the redirect.`,
    tooMany: `More than ${MAX_REDIRECTS} redirects: stopped there.`,
    status: (code) => `The page answered HTTP ${code}: the findings describe that answer, which may not be the page your visitors see.`,
    truncated: `The page is larger than ${Math.round(MAX_BODY_BYTES / 1024)} KB: only its beginning was read.`,
    incomplete: 'The page did not arrive in full (too slow, or the connection was cut): the checks used what was received.',
    compressed: 'The page was sent compressed although the scan asked for it as it is: its HTML was not read (meta tags, mixed content).',
    budget: `Request limit reached (${MAX_REQUESTS}): some checks did not run.`,
    deadline: `Time limit reached (${Math.round(DEADLINE_MS / 1000)} s): some checks did not run.`
  },
  fr: {
    redirect: (to) => (to
      ? `La page redirige vers ${to}, un autre site, port ou protocole\u00A0: redirection non suivie, non analysée. Analysez cette adresse pour la vérifier.`
      : 'La page redirige vers une adresse illisible\u00A0: redirection non suivie.'),
    hopFailed: (to, why) => `La page redirige vers ${to}, qui n’a pas répondu (${why})\u00A0: les vérifications s’arrêtent à la redirection.`,
    tooMany: `Plus de ${MAX_REDIRECTS} redirections\u00A0: arrêt à ce point.`,
    status: (code) => `La page a répondu HTTP ${code}\u00A0: les constatations décrivent cette réponse, qui n’est peut-être pas la page que voient vos visiteurs.`,
    truncated: `La page dépasse ${Math.round(MAX_BODY_BYTES / 1024)} Ko\u00A0: seul son début a été lu.`,
    incomplete: 'La page n’est pas arrivée en entier (trop lente, ou connexion coupée)\u00A0: les vérifications ont utilisé ce qui a été reçu.',
    compressed: 'La page a été envoyée compressée alors que l’analyse la demandait telle quelle\u00A0: son HTML n’a pas été lu (balises meta, contenu mixte).',
    budget: `Limite de requêtes atteinte (${MAX_REQUESTS})\u00A0: certaines vérifications n’ont pas été faites.`,
    deadline: `Limite de temps atteinte (${Math.round(DEADLINE_MS / 1000)} s)\u00A0: certaines vérifications n’ont pas été faites.`
  }
};

/**
 * The scan itself, once the address is pinned and ownership is settled
 * (verifyOwnership, or local). Uses the same requester, so its budget and
 * pace include the ownership check.
 *
 * Requests, in order: the page (and up to MAX_REDIRECTS redirects of its own
 * site), the same page asked with a made-up Origin, security.txt (and one
 * redirect of its own site), and http://host/ when the site is in HTTPS on
 * the default port: 8 at most, 9 with the ownership check, under the limit
 * of MAX_REQUESTS that the requester enforces whatever happens.
 * @returns {Promise<object>} the report (findings, summary, notes)
 */
async function scanSite(target, pinned, requester, { lang = 'en', local = false, now = Date.now } = {}) {
  const N = NOTES[lang === 'fr' ? 'fr' : 'en'];
  const notes = [];
  const chain = [];
  let current = target.href;
  let res = null;
  for (let hop = 0; ; hop++) {
    res = await requester.get(current);
    if (res.skipped || res.error) break;
    chain.push({ url: current, res });
    const location = headerOf(res, 'location');
    if (!REDIRECT_STATUSES.includes(res.status) || !location) break;
    if (hop >= MAX_REDIRECTS) {
      notes.push(N.tooMany);
      break;
    }
    const next = redirectTarget(current, location, target);
    if (!next.follow) {
      notes.push(N.redirect(next.to));
      break;
    }
    current = next.url;
  }
  if (!chain.length) {
    throw new DastError('unreachable', `${target.href} could not be reached (${res.error ? explainError(res.error) : `stopped: ${res.skipped}`}).`);
  }
  // a redirect of the site's own that was followed to an address that didn't answer
  if (res.error) notes.push(N.hopFailed(clean(originOf(new URL(current)), 120), res.error));

  const last = chain[chain.length - 1];
  const page = last.url;
  const pageUrl = new URL(page);
  const secure = pageUrl.protocol === 'https:';
  const status = last.res.status;
  // The last answer is itself a redirect (to another site, or to an address
  // that didn't answer): its headers say nothing about a page.
  const redirecting = status >= 300 && status < 400;
  const context = { secure, local, url: page, lang, now: now() };
  const findings = [];

  // plain HTTP, unless all this address does is send its visitors to HTTPS
  const leadsTo = redirecting ? locationOf(last.res, page) : null;
  if (!secure && !local && !(leadsTo && leadsTo.protocol === 'https:')) findings.push(finding('dast-plain-http', lang, { url: page }));
  findings.push(...tlsFindings(chain.map((c) => c.res.tls).find(Boolean), context));
  if (!redirecting) {
    findings.push(...headerFindings(last.res, context));
    if (status >= 400) notes.push(N.status(status));
    if (last.res.truncated) notes.push(N.truncated);
    else if (last.res.incomplete) notes.push(N.incomplete);
    if (isHtml(last.res) && !bodyReadable(last.res)) notes.push(N.compressed);
  }
  findings.push(...cookieFindings(chain.map((c) => c.res), context));

  if (!redirecting) {
    const cors = await requester.get(page, { Origin: PROBE_ORIGIN });
    findings.push(...corsFindings(cors, { url: page, lang }));
  }
  if (!local) {
    if (!redirecting) {
      let file = `${originOf(pageUrl)}/.well-known/security.txt`;
      let answer = await requester.get(file);
      // moved within the site itself (say, to a longer path): one more look
      const moved = !answer.error && !answer.skipped && REDIRECT_STATUSES.includes(answer.status) && headerOf(answer, 'location')
        ? redirectTarget(file, headerOf(answer, 'location'), target)
        : null;
      if (moved && moved.follow && moved.url !== file) {
        file = moved.url;
        answer = await requester.get(file);
      }
      findings.push(...securityTxtFindings(answer, { url: file, lang }));
    }
    if (secure && target.protocol === 'https:' && target.defaultPort) {
      const plain = `http://${hostForUrl(target.host)}/`;
      findings.push(...httpRedirectFindings(await requester.get(plain), { url: plain, lang }));
    }
  }
  if (requester.skipped.has('budget')) notes.push(N.budget);
  if (requester.skipped.has('deadline')) notes.push(N.deadline);

  findings.sort((a, b) => SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || a.ruleId.localeCompare(b.ruleId));
  const summary = { total: findings.length, critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of findings) summary[f.severity] += 1;
  return {
    tool: 'Codifaa DAST',
    target: target.href,
    scanned: page,
    status,
    address: pinned.address,
    ownership: local ? 'this machine' : 'verified',
    requests: requester.count,
    findings,
    summary,
    notes
  };
}

module.exports = {
  CHECKS,
  DastError,
  MAX_REQUESTS,
  MIN_INTERVAL_MS,
  PROBE_ORIGIN,
  VERIFICATION_PATH,
  classifyAddress,
  cookieFindings,
  corsFindings,
  createRequester,
  headerFindings,
  httpRedirectFindings,
  parseTarget,
  pickReachable,
  redirectTarget,
  resolveTarget,
  scanSite,
  securityTxtFindings,
  tlsFindings,
  verificationLine,
  verificationToken,
  verificationUrl,
  verifyOwnership
};