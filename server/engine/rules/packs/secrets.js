'use strict';

// Hardcoded secrets for every language: provider tokens with unique prefixes,
// credentials in URLs and connection strings, secrets in config formats, and
// generic hardcoded passwords for languages the core secret-generic-password
// rule doesn't cover.
//
// Test tokens are generated at load time (fill) so this file never has a
// complete token literal in it.
const { makeRuleSet } = require('../_builder');

const ALL = require('../../languages').LANGUAGES.map((l) => l.id);
const CORE13 = ['javascript', 'typescript', 'python', 'java', 'php', 'csharp', 'go', 'ruby', 'c_cpp', 'kotlin', 'swift', 'rust', 'sql'];
const NOT_CORE = ALL.filter((l) => !CORE13.includes(l));

const CRED = { owasp: 'A07:2021 – Identification and Authentication Failures', category: 'Hardcoded Secrets', languages: ALL, cwe: 'CWE-798', severity: 'high', confidence: 'high' };
const KEYS = { owasp: 'A02:2021 – Cryptographic Failures', category: 'Hardcoded Secrets', languages: ALL, cwe: 'CWE-321', severity: 'high', confidence: 'high' };

// Builds a RegExp from regex literals and strings.
const R = (...parts) => new RegExp(parts.map((p) => (p instanceof RegExp ? p.source : p)).join(''));
const Ri = (...parts) => new RegExp(parts.map((p) => (p instanceof RegExp ? p.source : p)).join(''), 'i');

// goes right after a token prefix, rejects placeholder bodies (xxxxxx, ***,
// 0000000000, EXAMPLE, your_...)
const NP = /(?![\w.+\/=%-]{0,100}?(?:[xX]{6}|\*{3}|0{10}|EXAMPLE|[Ee]xample|REDACTED|[Rr]edacted|[Pp]laceholder|[Yy]our[_-]|1234567890))/;

// Deterministic pseudo-random token bodies for the tests.
const ALNUM = 'Qm7ZpK2xLw9VbN4cRt6YhG3jSd8FkA1eUo5TnB0vHs';
const HEX = '0123456789abcdef';
const LOWER = 'abcdefghijklmnopqrstuvwxyz0123456789';
const UPPER = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
const LETTERS = 'aBcDeFgHiJkLmNoPqRsTuVwXyZ';
function fill(n, alphabet) {
  const a = alphabet || ALNUM;
  let s = '';
  for (let i = 0; i < n; i += 1) s += a[(i * 5 + 2) % a.length];
  return s;
}
const AWSK = 'wJa1rXUtn' + 'FEMI/K7MDENG/bPxRfiCY' + 'zQ93kLm1pR';

const fix = (where) => 'Revoke and rotate the credential in ' + where + ', purge it from the git history, and load it at runtime from an environment variable or a secret manager (Vault, AWS Secrets Manager, Azure Key Vault).';

const rules = [];

// ---------------------------------------------------------------- cloud, VCS, chat, payments
rules.push(...makeRuleSet(CRED, [
  {
    id: 'secret-aws-secret-access-key', title: 'AWS secret access key hardcoded', severity: 'critical',
    pattern: Ri(/(?<![a-z0-9])(?:aws_?secret_?(?:access_?)?key|secret_?access_?key)["']?\s*(?:=>|:=|[:=])\s*["']?(?=[a-z]{0,39}[0-9\/+])(?![a-z0-9\/+]{0,40}EXAMPLE)[a-z0-9\/+]{40}(?![a-z0-9\/+=])/),
    description: 'A 40 character AWS secret access key is assigned in source or configuration. With the matching key id anyone who reads the repository can call AWS APIs as this identity and reach its data and infrastructure.',
    remediation: fix('AWS IAM') + ' Prefer IAM roles, instance profiles or OIDC federation over long lived keys.',
    tests: {
      bad: ['const awsSecretAccessKey = "' + AWSK + '";', { lang: 'config', code: 'aws_secret_access_key = ' + AWSK }, { lang: 'python', code: 'AWS_SECRET_ACCESS_KEY = "' + AWSK + '"' }],
      good: ['const awsSecretAccessKey = process.env.AWS_SECRET_ACCESS_KEY;', { lang: 'config', code: 'aws_secret_access_key = ' + 'wJalrXUtnFEMI/K7MDENG/bPxRfiCY' + 'EXAMPLEKEY' }, { lang: 'yaml', code: 'aws_secret_access_key: ${AWS_SECRET_ACCESS_KEY}' }]
    }
  },
  {
    id: 'secret-github-classic-pat', title: 'GitHub personal access token (ghp_) hardcoded',
    pattern: R(/\bghp_/, NP, /[A-Za-z0-9]{36,}/),
    description: 'A classic GitHub personal access token is embedded in the code. It acts as the user on every repository and organization the token scopes allow, so a leak exposes private code and lets an attacker push malicious commits.',
    remediation: fix('GitHub settings (Developer settings, Personal access tokens)') + ' Use a fine grained token or a GitHub App with minimal scopes.',
    tests: {
      bad: ['const token = "' + 'ghp_' + fill(36) + '";', { lang: 'yaml', code: '  GITHUB_TOKEN: ' + 'ghp_' + fill(36) }],
      good: ['const token = process.env.GITHUB_TOKEN;', 'const token = "' + 'ghp_' + 'x'.repeat(36) + '";', { lang: 'yaml', code: '  GITHUB_TOKEN: ${{ secrets.GITHUB_TOKEN }}' }]
    }
  },
  {
    id: 'secret-github-oauth-token', title: 'GitHub OAuth access token (gho_) hardcoded',
    pattern: R(/\bgho_/, NP, /[A-Za-z0-9]{36,}/),
    description: 'A GitHub OAuth access token issued to an OAuth app is embedded in the code. Anyone holding it acts as the authorizing user with the granted scopes.',
    remediation: fix('the GitHub OAuth app (revoke the user authorization)') + ' Store per user tokens encrypted in a database, never in code.',
    tests: {
      bad: ['headers.Authorization = "token ' + 'gho_' + fill(36) + '";', { lang: 'python', code: 'TOKEN = "' + 'gho_' + fill(38) + '"' }],
      good: ['headers.Authorization = "token " + session.githubToken;', { lang: 'python', code: 'TOKEN = "' + 'gho_' + 'abc123' + '"' }]
    }
  },
  {
    id: 'secret-github-app-token', title: 'GitHub App user or installation token (ghu_, ghs_) hardcoded',
    pattern: R(/\bgh[us]_/, NP, /[A-Za-z0-9]{36,}/),
    description: 'A GitHub App user to server (ghu_) or installation (ghs_) token is embedded in the code. Until it expires it grants the app permissions on the installed repositories.',
    remediation: 'Generate installation tokens at runtime from the app private key held in a secret manager, never commit them, and revoke the leaked token through the GitHub API.',
    tests: {
      bad: ['const auth = "' + 'ghs_' + fill(36) + '";', { lang: 'shell', code: 'git clone https://x-access-token:' + 'ghu_' + fill(36) + '@github.com/acme/app.git' }],
      good: ['const { token } = await app.getInstallationOctokit(installationId);', { lang: 'shell', code: 'git clone https://x-access-token:${GH_TOKEN}@github.com/acme/app.git' }]
    }
  },
  {
    id: 'secret-github-refresh-token', title: 'GitHub refresh token (ghr_) hardcoded',
    pattern: R(/\bghr_/, NP, /[A-Za-z0-9]{36,}/),
    description: 'A GitHub App refresh token is embedded in the code. It can be exchanged for new user access tokens for months, giving long term access to the user account.',
    remediation: fix('the GitHub App settings (revoke the user authorization)') + ' Keep refresh tokens encrypted server side.',
    tests: {
      bad: ['const refresh = "' + 'ghr_' + fill(76) + '";', { lang: 'json', code: '{ "refresh_token": "' + 'ghr_' + fill(76) + '" }' }],
      good: ['const refresh = await tokenStore.get(userId);', { lang: 'json', code: '{ "refresh_token": "' + 'ghr_' + '<redacted>' + '" }' }]
    }
  },
  {
    id: 'secret-github-fine-grained-pat', title: 'GitHub fine grained personal access token hardcoded',
    pattern: R(/\bgithub_pat_/, NP, /[A-Za-z0-9]{22}_[A-Za-z0-9]{59}/),
    description: 'A GitHub fine grained personal access token is embedded in the code. Anyone who reads it gets the repository and organization permissions it was granted.',
    remediation: fix('GitHub settings (Fine grained tokens)') + '',
    tests: {
      bad: ['const pat = "' + 'github_pat_' + fill(22) + '_' + fill(59) + '";', { lang: 'config', code: 'GH_TOKEN=' + 'github_pat_' + fill(22, UPPER) + '_' + fill(59) }],
      good: ['const pat = process.env.GH_TOKEN;', { lang: 'config', code: 'GH_TOKEN=' + 'github_pat_' + '...' }]
    }
  },
  {
    id: 'secret-gitlab-pat', title: 'GitLab personal, project or group access token (glpat-) hardcoded',
    pattern: R(/\bglpat-/, NP, /[A-Za-z0-9_-]{20,}/),
    description: 'A GitLab access token is embedded in the code. It grants API, repository and registry access with the token scopes, often including write access to source code.',
    remediation: fix('GitLab (User settings or project Access tokens)') + ' Use CI_JOB_TOKEN inside pipelines.',
    tests: {
      bad: ['const gl = new Gitlab({ token: "' + 'glpat-' + fill(20) + '" });', { lang: 'yaml', code: '  private_token: ' + 'glpat-' + fill(20, LOWER) }],
      good: ['const gl = new Gitlab({ token: process.env.GITLAB_TOKEN });', 'const gl = new Gitlab({ token: "' + 'glpat-' + 'x'.repeat(20) + '" });']
    }
  },
  {
    id: 'secret-gitlab-deploy-token', title: 'GitLab deploy token (gldt-) hardcoded',
    pattern: R(/\bgldt-/, NP, /[A-Za-z0-9_-]{20,}/),
    description: 'A GitLab deploy token is embedded in the code. It lets anyone clone the repository and pull or push container and package registry images.',
    remediation: fix('GitLab (Settings, Repository, Deploy tokens)') + '',
    tests: {
      bad: [{ lang: 'shell', code: 'docker login -u deployer -p ' + 'gldt-' + fill(20) + ' registry.gitlab.com' }, 'const t = "' + 'gldt-' + fill(24) + '";'],
      good: [{ lang: 'shell', code: 'echo "$DEPLOY_TOKEN" | docker login -u deployer --password-stdin registry.gitlab.com' }, 'const t = process.env.GITLAB_DEPLOY_TOKEN;']
    }
  },
  {
    id: 'secret-gitlab-runner-token', title: 'GitLab runner authentication token (glrt-) hardcoded',
    pattern: R(/\bglrt-/, NP, /[A-Za-z0-9_-]{20,}/),
    description: 'A GitLab runner authentication token is embedded in configuration. With it an attacker can register a rogue runner, receive CI jobs and steal their secrets and source code.',
    remediation: fix('GitLab (reset the runner token)') + ' Pass the token to gitlab-runner register from a protected variable.',
    tests: {
      bad: [{ lang: 'config', code: 'token = "' + 'glrt-' + fill(20) + '"' }, { lang: 'yaml', code: 'runnerToken: ' + 'glrt-' + 't1_' + fill(24) }],
      good: [{ lang: 'config', code: 'token = "${RUNNER_TOKEN}"' }, { lang: 'yaml', code: 'runnerToken: ""' }]
    }
  },
  {
    id: 'secret-slack-bot-token', title: 'Slack bot token (xoxb-) hardcoded',
    pattern: R(/\bxoxb-/, NP, /\d{8,14}-(?:\d{8,14}-)?[A-Za-z0-9]{24,}/),
    description: 'A Slack bot token is embedded in the code. It lets anyone read and post messages, list channels and download files in the workspace as the bot.',
    remediation: fix('the Slack app configuration (OAuth and Permissions, rotate tokens)') + '',
    tests: {
      bad: ['const slack = new WebClient("' + 'xoxb-' + '7302918465031-' + '8429105736214-' + fill(24) + '");', { lang: 'python', code: 'client = WebClient(token="' + 'xoxb-' + '730291846503-' + fill(24) + '")' }],
      good: ['const slack = new WebClient(process.env.SLACK_BOT_TOKEN);', { lang: 'python', code: 'client = WebClient(token="' + 'xoxb-' + 'your-bot-token' + '")' }]
    }
  },
  {
    id: 'secret-slack-user-token', title: 'Slack user token (xoxp-) hardcoded',
    pattern: R(/\bxoxp-/, NP, /\d{8,14}-\d{8,14}-\d{8,14}-[A-Za-z0-9]{28,34}/),
    description: 'A Slack user token is embedded in the code. It acts as the human user who installed the app, with access to their private channels and direct messages.',
    remediation: fix('the Slack app configuration (revoke the user token)') + '',
    tests: {
      bad: ['const t = "' + 'xoxp-' + '7302918465031-' + '8429105736214-' + '9518206347325-' + fill(32, HEX) + '";', { lang: 'yaml', code: 'slack_token: ' + 'xoxp-' + '73029184650-' + '84291057362-' + '95182063473-' + fill(32, HEX) }],
      good: ['const t = process.env.SLACK_USER_TOKEN;', { lang: 'yaml', code: 'slack_token: ' + 'xoxp-' + 'xxxxxxxxxxxx' }]
    }
  },
  {
    id: 'secret-slack-workspace-token', title: 'Slack workspace access token (xoxa-) hardcoded',
    pattern: R(/\bxoxa-/, NP, /(?:\d-)?[A-Za-z0-9]{10,48}/),
    description: 'A legacy Slack workspace app access token is embedded in the code. It grants workspace wide API access with the app scopes.',
    remediation: fix('the Slack app configuration') + '',
    tests: {
      bad: ['const t = "' + 'xoxa-' + '2-' + '730291846503' + '-' + fill(32) + '";', { lang: 'config', code: 'SLACK_TOKEN=' + 'xoxa-' + fill(40) }],
      good: ['const t = process.env.SLACK_TOKEN;', { lang: 'config', code: 'SLACK_TOKEN=' + 'xoxa-' + 'your-token' }]
    }
  },
  {
    id: 'secret-slack-refresh-token', title: 'Slack refresh token (xoxr-) hardcoded',
    pattern: R(/\bxoxr-/, NP, /(?:\d-)?[A-Za-z0-9]{10,48}/),
    description: 'A Slack refresh token is embedded in the code. It can be exchanged for fresh access tokens, so the leak gives lasting access to the workspace.',
    remediation: fix('the Slack app configuration') + ' Store refresh tokens encrypted server side.',
    tests: {
      bad: ['const refresh = "' + 'xoxr-' + fill(40) + '";', { lang: 'json', code: '{ "refresh_token": "' + 'xoxr-' + '1-' + fill(30) + '" }' }],
      good: ['const refresh = await tokens.load("slack");', { lang: 'json', code: '{ "refresh_token": "' + 'xoxr-' + '***' + '" }' }]
    }
  },
  {
    id: 'secret-slack-config-token', title: 'Slack configuration token (xoxe) hardcoded',
    pattern: R(/\bxoxe(?:\.xox[bp])?-\d-/, NP, /[A-Za-z0-9]{140,}/),
    description: 'A Slack app configuration access or refresh token is embedded in the code. It can create and modify Slack apps, including their scopes and redirect URLs.',
    remediation: fix('Slack (app configuration tokens page)') + '',
    tests: {
      bad: ['const cfg = "' + 'xoxe.xoxp-' + '1-' + fill(166) + '";', { lang: 'config', code: 'SLACK_CONFIG_REFRESH=' + 'xoxe-' + '1-' + fill(146) }],
      good: ['const cfg = process.env.SLACK_CONFIG_TOKEN;', { lang: 'config', code: 'SLACK_CONFIG_REFRESH=' + 'xoxe-' + '1-' + 'abc' }]
    }
  },
  {
    id: 'secret-slack-app-token', title: 'Slack app level token (xapp-) hardcoded',
    pattern: R(/\bxapp-\d-[A-Z0-9]{8,12}-\d{10,14}-/, NP, /[A-Za-z0-9]{32,}/),
    description: 'A Slack app level token is embedded in the code. It opens Socket Mode connections and receives every event the app subscribes to.',
    remediation: fix('the Slack app configuration (Basic Information, App level tokens)') + '',
    tests: {
      bad: ['const app = new App({ appToken: "' + 'xapp-' + '1-' + 'A05B2C7D9E1F' + '-' + '7302918465031' + '-' + fill(64, HEX) + '", socketMode: true });', { lang: 'python', code: 'SLACK_APP_TOKEN = "' + 'xapp-' + '1-' + 'A05B2C7D9' + '-' + '7302918465031' + '-' + fill(64, HEX) + '"' }],
      good: ['const app = new App({ appToken: process.env.SLACK_APP_TOKEN, socketMode: true });', { lang: 'python', code: 'SLACK_APP_TOKEN = os.environ["SLACK_APP_TOKEN"]' }]
    }
  },
  {
    id: 'secret-slack-webhook-url', title: 'Slack incoming webhook URL hardcoded',
    pattern: R(/hooks\.slack\.com\/services\//, NP, /T[A-Z0-9]{6,12}\/B[A-Z0-9]{6,12}\/[A-Za-z0-9]{24}/),
    description: 'A Slack incoming webhook URL is embedded in the code. The URL is the credential: anyone who has it can post arbitrary messages, including phishing links, into the channel.',
    remediation: fix('Slack (regenerate the incoming webhook)') + '',
    tests: {
      bad: ['const url = "https://hooks.slack.com/services/' + 'T04ABCD12E/B05FGH34IJ/' + fill(24) + '";', { lang: 'yaml', code: '  webhook: https://hooks.slack.com/services/' + 'T04ABCD12E/B05FGH34IJ/' + fill(24) }],
      good: ['const url = process.env.SLACK_WEBHOOK_URL;', 'const url = "https://hooks.slack.com/services/' + 'T00000000/B00000000/' + 'X'.repeat(24) + '";']
    }
  },
  {
    id: 'secret-stripe-live-secret-key', title: 'Stripe live secret key (sk_live_) hardcoded', severity: 'critical',
    pattern: R(/\bsk_live_/, NP, /[0-9a-zA-Z]{24,}/),
    description: 'A Stripe live mode secret key is embedded in the code. It allows charges, refunds, payouts and full read access to customer and payment data on the production account.',
    remediation: fix('the Stripe dashboard (Developers, API keys, roll key)') + ' Use restricted keys with minimal permissions.',
    tests: {
      bad: ['const stripe = require("stripe")("' + 'sk_live_' + fill(24) + '");', { lang: 'python', code: 'stripe.api_key = "' + 'sk_live_' + fill(99) + '"' }],
      good: ['const stripe = require("stripe")(process.env.STRIPE_SECRET_KEY);', { lang: 'python', code: 'stripe.api_key = "' + 'sk_live_' + '...' + '"' }]
    }
  },
  {
    id: 'secret-stripe-restricted-key', title: 'Stripe live restricted key (rk_live_) hardcoded',
    pattern: R(/\brk_live_/, NP, /[0-9a-zA-Z]{24,}/),
    description: 'A Stripe live mode restricted key is embedded in the code. Within its permissions it can read or modify production payments and customer data.',
    remediation: fix('the Stripe dashboard (Developers, API keys)') + '',
    tests: {
      bad: ['const stripe = new Stripe("' + 'rk_live_' + fill(24) + '");', { lang: 'ruby', code: 'Stripe.api_key = "' + 'rk_live_' + fill(30) + '"' }],
      good: ['const stripe = new Stripe(process.env.STRIPE_RESTRICTED_KEY);', { lang: 'ruby', code: 'Stripe.api_key = ENV.fetch("STRIPE_RESTRICTED_KEY")' }]
    }
  },
  {
    id: 'secret-stripe-test-secret-key', title: 'Stripe test secret key (sk_test_) hardcoded', severity: 'low',
    pattern: R(/\bsk_test_(?!4eC39HqLyjWDarjtT1zdp7dc|BQokikJOvBiI2HlWgH4olfQ2)/, NP, /[0-9a-zA-Z]{24,}/),
    description: 'A Stripe test mode secret key is embedded in the code. It cannot move real money but exposes test data and webhooks, and committed keys tend to be swapped for live keys in the same place.',
    remediation: 'Load Stripe keys from the environment even in development and roll the test key in the Stripe dashboard if the repository is shared.',
    tests: {
      bad: ['const stripe = require("stripe")("' + 'sk_test_' + fill(24) + '");', { lang: 'php', code: '\\Stripe\\Stripe::setApiKey("' + 'sk_test_' + fill(40) + '");' }],
      good: ['const stripe = require("stripe")(process.env.STRIPE_TEST_KEY);', 'const stripe = require("stripe")("' + 'sk_test_' + '4eC39HqLyjWDarjtT1zdp7dc' + '");']
    }
  },
  {
    id: 'secret-twilio-api-key', title: 'Twilio API key SID hardcoded', severity: 'medium',
    pattern: R(/(?:[Tt]wilio|TWILIO)[^\n]{0,80}?\bSK[0-9a-fA-F]{32}\b/),
    description: 'A Twilio API key SID (SK followed by 32 hex characters) is hardcoded next to Twilio code. The matching API secret is usually stored alongside it, and together they allow sending SMS and calls billed to the account.',
    remediation: 'Load the Twilio API key SID and secret from environment variables or a secret manager, and delete the key in the Twilio console if the secret was committed too.',
    tests: {
      bad: ['const client = twilio("' + 'SK' + fill(32, HEX) + '", apiSecret, { accountSid });', { lang: 'config', code: 'TWILIO_API_KEY=' + 'SK' + fill(32, HEX) }],
      good: ['const client = twilio(process.env.TWILIO_API_KEY, process.env.TWILIO_API_SECRET, { accountSid });', { lang: 'config', code: 'TWILIO_API_KEY=SKxxxxxxxx' }]
    }
  },
  {
    id: 'secret-twilio-auth-token', title: 'Twilio auth token or API secret hardcoded', severity: 'critical',
    pattern: Ri(/(?<![a-z0-9])twilio_?(?:auth_?token|api_?secret)["']?\s*(?:=>|:=|[:=])\s*["']?/, NP, /[0-9a-z]{32}(?![0-9a-z])|["']AC[0-9a-f]{32}["']\s*,\s*["'][0-9a-f]{32}["']/),
    description: 'A Twilio auth token or API secret is hardcoded. With it anyone can send SMS and voice calls billed to the account, read message logs and change phone number configuration.',
    remediation: fix('the Twilio console (rotate the auth token)') + '',
    tests: {
      bad: ['const client = twilio("AC' + fill(32, HEX) + '", "' + fill(32, '9876543210fedcba') + '");', { lang: 'config', code: 'TWILIO_AUTH_TOKEN=' + fill(32, HEX) }],
      good: ['const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);', { lang: 'config', code: 'TWILIO_AUTH_TOKEN=${TWILIO_AUTH_TOKEN}' }]
    }
  },
  {
    id: 'secret-sendgrid-api-key', title: 'SendGrid API key hardcoded',
    pattern: R(/\bSG\./, NP, /[\w-]{22}\.[\w-]{43}(?![\w-])/),
    description: 'A SendGrid API key is embedded in the code. Attackers use leaked keys to send phishing and spam from the verified domain and to read contact lists.',
    remediation: fix('SendGrid (Settings, API Keys)') + '',
    tests: {
      bad: ['sgMail.setApiKey("' + 'SG.' + fill(22) + '.' + fill(43) + '");', { lang: 'python', code: 'sg = SendGridAPIClient("' + 'SG.' + fill(22) + '.' + fill(43) + '")' }],
      good: ['sgMail.setApiKey(process.env.SENDGRID_API_KEY);', { lang: 'python', code: 'sg = SendGridAPIClient(os.environ.get("SENDGRID_API_KEY"))' }]
    }
  },
  {
    id: 'secret-mailgun-api-key', title: 'Mailgun API key hardcoded',
    pattern: R(/(?:[Mm]ailgun|MAILGUN)[^\n]{0,100}?(?:\bkey-[0-9a-f]{32}\b|\b[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8}\b)|\bapi:key-[0-9a-f]{32}\b/),
    description: 'A Mailgun private API key is hardcoded. It lets anyone send email from the account domains and read stored messages and logs.',
    remediation: fix('the Mailgun control panel (API security)') + '',
    tests: {
      bad: ['const mg = mailgun.client({ username: "api", key: "key-' + fill(32, HEX) + '" });', { lang: 'config', code: 'MAILGUN_API_KEY=' + fill(32, HEX) + '-' + fill(8, HEX) + '-' + fill(8, '89abcdef') }],
      good: ['const mg = mailgun.client({ username: "api", key: process.env.MAILGUN_API_KEY });', { lang: 'config', code: 'MAILGUN_API_KEY=key-xxxxxxxx' }]
    }
  },
  {
    id: 'secret-mailchimp-api-key', title: 'Mailchimp API key hardcoded',
    pattern: /\b(?!0{8})[0-9a-f]{32}-us\d{1,2}\b/,
    description: 'A Mailchimp marketing API key (32 hex characters and a datacenter suffix) is hardcoded. It exposes the audience lists and lets an attacker send campaigns from the account.',
    remediation: fix('Mailchimp (Account, Extras, API keys)') + '',
    tests: {
      bad: ['mailchimp.setConfig({ apiKey: "' + fill(32, HEX) + '-us21", server: "us21" });', { lang: 'yaml', code: 'mailchimp_key: ' + fill(32, HEX) + '-us6' }],
      good: ['mailchimp.setConfig({ apiKey: process.env.MAILCHIMP_API_KEY, server: "us21" });', { lang: 'yaml', code: 'mailchimp_key: ' + '0'.repeat(32) + '-us6' }]
    }
  },
]));

// ---------------------------------------------------------------- Google, Azure, package registries
const AZ_EMU = 'Eby8vdM02xNOcqFl' + 'qUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==';
const UUID = fill(8, HEX) + '-' + fill(4, HEX) + '-4' + fill(3, HEX) + '-a' + fill(3, HEX) + '-' + fill(12, HEX);
rules.push(...makeRuleSet(CRED, [
  {
    id: 'secret-google-api-key', title: 'Google API key hardcoded', severity: 'medium',
    pattern: R(/\bAIza/, NP, /[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/),
    description: 'A Google API key (AIza...) is hardcoded. Unrestricted keys let anyone consume paid Google APIs (Maps, Gemini, Translate) on the project bill; keys shipped in web or mobile clients must be restricted.',
    remediation: 'Move server keys to a secret manager, restrict every key by API and by referrer, app or IP in the Google Cloud console, and regenerate keys that were committed.',
    tests: {
      bad: ['const key = "AIza' + fill(35) + '";', { lang: 'python', code: 'genai.configure(api_key="AIza' + fill(35) + '")' }],
      good: ['const key = process.env.GOOGLE_API_KEY;', 'const key = "AIza' + 'Sy' + 'X'.repeat(33) + '";']
    }
  },
  {
    id: 'secret-google-oauth-client-secret', title: 'Google OAuth client secret (GOCSPX-) hardcoded',
    pattern: R(/\bGOCSPX-/, NP, /[\w-]{28}(?![\w-])/),
    description: 'A Google OAuth client secret is hardcoded. With the client id an attacker can impersonate the application in OAuth flows and exchange stolen authorization codes for user tokens.',
    remediation: fix('the Google Cloud console (Credentials, reset secret)') + '',
    tests: {
      bad: ['const oauth = new google.auth.OAuth2(CLIENT_ID, "GOCSPX-' + fill(28) + '", REDIRECT);', { lang: 'json', code: '{ "web": { "client_secret": "GOCSPX-' + fill(28) + '" } }' }],
      good: ['const oauth = new google.auth.OAuth2(CLIENT_ID, process.env.GOOGLE_CLIENT_SECRET, REDIRECT);', { lang: 'json', code: '{ "web": { "client_secret": "GOCSPX-<secret>" } }' }]
    }
  },
  {
    id: 'secret-firebase-fcm-server-key', title: 'Firebase Cloud Messaging server key hardcoded',
    pattern: R(/\bAAAA[A-Za-z0-9_-]{7}:APA91b/, NP, /[A-Za-z0-9_-]{100,}/),
    description: 'A legacy Firebase Cloud Messaging server key is hardcoded. It lets anyone send push notifications to every user of the app, a common phishing vector.',
    remediation: 'Delete the legacy server key in the Firebase console, migrate to the HTTP v1 API with a service account held in a secret manager, and never ship server keys in clients.',
    tests: {
      bad: ['headers: { Authorization: "key=AAAA' + fill(7) + ':APA91b' + fill(134) + '" }', { lang: 'kotlin', code: 'val serverKey = "AAAA' + fill(7) + ':APA91b' + fill(134) + '"' }],
      good: ['headers: { Authorization: "Bearer " + (await auth.getAccessToken()).token }', { lang: 'kotlin', code: 'val serverKey = BuildConfig.FCM_PROXY_URL' }]
    }
  },
  {
    id: 'secret-azure-storage-account-key', title: 'Azure storage or Cosmos DB account key hardcoded', severity: 'critical',
    pattern: /\bAccountKey=(?!Eby8vdM02xNOcqFl|C2y6yDjf5\/R\+ob0N8A)[A-Za-z0-9+\/]{86}==/,
    description: 'An Azure storage or Cosmos DB account key is hardcoded in a connection string. The account key grants full control of every blob, queue, table, file share or database in the account.',
    remediation: fix('the Azure portal (Access keys, rotate key)') + ' Prefer managed identities with Azure RBAC over account keys.',
    tests: {
      bad: ['const conn = "DefaultEndpointsProtocol=https;AccountName=acmeprod;AccountKey=' + fill(86) + '==;EndpointSuffix=core.windows.net";', { lang: 'json', code: '{ "Storage": "DefaultEndpointsProtocol=https;AccountName=acme;AccountKey=' + fill(86, LOWER) + '==" }' }],
      good: ['const conn = process.env.AZURE_STORAGE_CONNECTION_STRING;', 'const dev = "DefaultEndpointsProtocol=http;AccountName=devstoreaccount1;AccountKey=' + AZ_EMU + '";']
    }
  },
  {
    id: 'secret-azure-sas-token', title: 'Azure shared access signature (SAS) token hardcoded',
    pattern: R(/[?&=;]sv=\d{4}-\d{2}-\d{2}&[^\s"'<>]{0,600}?\bsig=/, NP, /[A-Za-z0-9%+\/=]{40,}|[?&]sig=[A-Za-z0-9%+\/=]{40,}&[^\s"'<>]{0,600}?\bsv=\d{4}-\d{2}-\d{2}/),
    description: 'A signed Azure SAS URL or token is hardcoded. Until it expires anyone holding it gets the granted permissions (often read, write and delete) on the storage resource.',
    remediation: 'Generate short lived user delegation SAS tokens at runtime, keep account keys in Key Vault, and rotate the signing key to invalidate the leaked SAS.',
    tests: {
      bad: ['const url = "https://acme.blob.core.windows.net/backups?sv=2022-11-02&ss=b&srt=sco&sp=rwdlac&se=2027-01-01T00:00:00Z&spr=https&sig=' + fill(43) + '%3D";', { lang: 'yaml', code: 'sas: "?sp=r&sig=' + fill(43) + '%3D&sv=2022-11-02&sr=b"' }],
      good: ['const url = blobClient.url + "?" + await sasFromUserDelegationKey();', 'const docs = "https://acme.blob.core.windows.net/c?sv=2022-11-02&sp=r&sig=<signature>";']
    }
  },
  {
    id: 'secret-azure-ad-client-secret', title: 'Microsoft Entra ID (Azure AD) client secret hardcoded',
    pattern: /(?<![\w~.-])[A-Za-z0-9_~.-]{3}\dQ~[A-Za-z0-9_~.-]{31,34}(?![\w~.-])/,
    description: 'A Microsoft Entra ID application client secret (the 40 character value containing Q~) is hardcoded. It lets anyone obtain tokens as the application and use every Graph or Azure permission granted to it.',
    remediation: fix('Entra ID (App registrations, Certificates and secrets)') + ' Prefer managed identities or certificate credentials.',
    tests: {
      bad: ['const cred = new ClientSecretCredential(tenantId, clientId, "' + 'k9P' + '8Q~' + fill(34) + '");', { lang: 'csharp', code: 'var secret = "' + 'a_B' + '7Q~' + fill(34) + '";' }],
      good: ['const cred = new DefaultAzureCredential();', { lang: 'csharp', code: 'var secret = config["AzureAd:ClientSecret"];' }]
    }
  },
  {
    id: 'secret-npm-access-token', title: 'npm access token (npm_) hardcoded',
    pattern: R(/\bnpm_/, NP, /[A-Za-z0-9]{36}(?![A-Za-z0-9])/),
    description: 'An npm access token is hardcoded. Publish capable tokens let an attacker push a malicious version of every package the account maintains, a direct supply chain compromise.',
    remediation: fix('npmjs.com (Access Tokens)') + ' Use granular, read only or trusted publishing tokens in CI.',
    tests: {
      bad: ['const npmToken = "npm_' + fill(36) + '";', { lang: 'config', code: '//registry.npmjs.org/:_authToken=npm_' + fill(36) }],
      good: ['const npmToken = process.env.NPM_TOKEN;', { lang: 'config', code: '//registry.npmjs.org/:_authToken=${NPM_TOKEN}' }]
    }
  },
  {
    id: 'secret-npmrc-auth-token', title: 'Registry credential hardcoded in .npmrc or .yarnrc.yml', cwe: 'CWE-260',
    pattern: R(/:_(?:authToken|auth|password)\s*=\s*["']?(?![$%{<])/, NP, /[A-Za-z0-9+\/=._-]{16,}|\bnpmAuthToken\s*:\s*["']?(?![$%{<])/, NP, /[A-Za-z0-9._-]{16,}/),
    description: 'A package registry token or password is written in .npmrc or .yarnrc.yml. Anyone with the repository can install private packages or publish as the account.',
    remediation: 'Reference an environment variable instead (_authToken=${NPM_TOKEN}, npmAuthToken: "${NPM_TOKEN}"), keep user level .npmrc out of the repository and rotate the token.',
    tests: {
      bad: ['fs.writeFileSync(".npmrc", "//npm.pkg.github.com/:_authToken=' + UUID + '\\n");', { lang: 'yaml', code: '    npmAuthToken: ' + UUID }],
      good: ['fs.writeFileSync(".npmrc", "//npm.pkg.github.com/:_authToken=${NODE_AUTH_TOKEN}\\n");', { lang: 'yaml', code: '    npmAuthToken: "${NPM_AUTH_TOKEN}"' }]
    }
  },
  {
    id: 'secret-pypi-upload-token', title: 'PyPI or TestPyPI upload token hardcoded',
    pattern: R(/\bpypi-AgE(?:IcHlwaS5vcmc|NdGVzdC5weXBpLm9yZw)/, NP, /[\w-]{50,}/),
    description: 'A PyPI API token is hardcoded. It can upload new releases of the project, letting an attacker publish a malicious package version to every downstream user.',
    remediation: fix('pypi.org (Account settings, API tokens)') + ' Use PyPI trusted publishing from CI.',
    tests: {
      bad: [{ lang: 'config', code: 'password = pypi-' + 'AgEIcHlwaS5vcmc' + fill(70) }, { lang: 'python', code: 'TWINE_PASSWORD = "pypi-' + 'AgENdGVzdC5weXBpLm9yZw' + fill(60) + '"' }],
      good: [{ lang: 'config', code: 'password = ${PYPI_TOKEN}' }, { lang: 'python', code: 'TWINE_PASSWORD = os.environ["PYPI_TOKEN"]' }]
    }
  },
  {
    id: 'secret-rubygems-api-key', title: 'RubyGems API key (rubygems_) hardcoded',
    pattern: /\brubygems_[0-9a-f]{48}\b/,
    description: 'A RubyGems API key is hardcoded. It can push and yank gem versions owned by the account, enabling a supply chain attack on every user of those gems.',
    remediation: fix('rubygems.org (Settings, API keys)') + ' Enable MFA for push and use trusted publishing.',
    tests: {
      bad: [{ lang: 'yaml', code: ':rubygems_api_key: rubygems_' + fill(48, HEX) }, { lang: 'ruby', code: 'ENV["GEM_HOST_API_KEY"] = "rubygems_' + fill(48, HEX) + '"' }],
      good: [{ lang: 'yaml', code: ':rubygems_api_key: <%= ENV["GEM_HOST_API_KEY"] %>' }, { lang: 'ruby', code: 'key = ENV.fetch("GEM_HOST_API_KEY")' }]
    }
  },
  {
    id: 'secret-nuget-api-key', title: 'NuGet API key (oy2) hardcoded', confidence: 'medium',
    pattern: /\boy2[a-z0-9]{43}\b/,
    description: 'A nuget.org API key is hardcoded. It can push new versions of the owner packages, letting an attacker distribute malicious builds.',
    remediation: fix('nuget.org (API Keys)') + ' Scope keys to specific packages and push from CI with a protected secret.',
    tests: {
      bad: [{ lang: 'shell', code: 'dotnet nuget push pkg.nupkg --api-key oy2' + fill(43, LOWER) + ' --source https://api.nuget.org/v3/index.json' }, { lang: 'csharp', code: 'const string NugetKey = "oy2' + fill(43, LOWER) + '";' }],
      good: [{ lang: 'shell', code: 'dotnet nuget push pkg.nupkg --api-key "$NUGET_API_KEY" --source https://api.nuget.org/v3/index.json' }, { lang: 'csharp', code: 'var nugetKey = Environment.GetEnvironmentVariable("NUGET_API_KEY");' }]
    }
  },
  {
    id: 'secret-docker-hub-token', title: 'Docker Hub access token (dckr_pat_, dckr_oat_) hardcoded',
    pattern: R(/\bdckr_(?:pat|oat)_/, NP, /[A-Za-z0-9_-]{27,}/),
    description: 'A Docker Hub personal or organization access token is hardcoded. Write scoped tokens let an attacker overwrite published images that downstream systems pull and run.',
    remediation: fix('Docker Hub (Account settings, Personal access tokens)') + ' Pipe it to docker login --password-stdin.',
    tests: {
      bad: [{ lang: 'shell', code: 'docker login -u acme -p dckr_pat_' + fill(27) }, { lang: 'yaml', code: '  DOCKERHUB_TOKEN: dckr_pat_' + fill(27) }],
      good: [{ lang: 'shell', code: 'echo "$DOCKERHUB_TOKEN" | docker login -u acme --password-stdin' }, { lang: 'yaml', code: '  DOCKERHUB_TOKEN: ${{ secrets.DOCKERHUB_TOKEN }}' }]
    }
  },
]));

// ---------------------------------------------------------------- hosting, commerce, messaging, AI
rules.push(...makeRuleSet(CRED, [
  {
    id: 'secret-digitalocean-pat', title: 'DigitalOcean personal access token (dop_v1_) hardcoded', severity: 'critical',
    pattern: /\bdop_v1_[a-f0-9]{64}\b/,
    description: 'A DigitalOcean personal access token is hardcoded. A write scoped token controls every droplet, database, Kubernetes cluster and Space in the team.',
    remediation: fix('the DigitalOcean control panel (API, Tokens)') + '',
    tests: {
      bad: ['const client = createApiClient({ token: "dop_v1_' + fill(64, HEX) + '" });', { lang: 'terraform', code: 'provider "digitalocean" {\n  token = "dop_v1_' + fill(64, HEX) + '"\n}' }],
      good: ['const client = createApiClient({ token: process.env.DIGITALOCEAN_TOKEN });', { lang: 'terraform', code: 'provider "digitalocean" {\n  token = var.do_token\n}' }]
    }
  },
  {
    id: 'secret-digitalocean-oauth-token', title: 'DigitalOcean OAuth or refresh token (doo_v1_, dor_v1_) hardcoded',
    pattern: /\bdo[or]_v1_[a-f0-9]{64}\b/,
    description: 'A DigitalOcean OAuth access or refresh token is hardcoded. It grants API access to the authorizing team with the granted scopes.',
    remediation: fix('DigitalOcean (revoke the OAuth authorization)') + '',
    tests: {
      bad: ['const t = "doo_v1_' + fill(64, HEX) + '";', { lang: 'json', code: '{ "refresh_token": "dor_v1_' + fill(64, HEX) + '" }' }],
      good: ['const t = await oauthStore.accessToken(teamId);', { lang: 'json', code: '{ "refresh_token": "dor_v1_..." }' }]
    }
  },
  {
    id: 'secret-shopify-access-token', title: 'Shopify Admin API access token (shpat_, shpca_, shppa_) hardcoded',
    pattern: /\bshp(?:at|ca|pa)_[a-fA-F0-9]{32}\b/,
    description: 'A Shopify Admin API access token for a custom, private or public app is hardcoded. It reads and modifies orders, customers and products of the store.',
    remediation: fix('the Shopify admin (Apps, uninstall or rotate the app credentials)') + '',
    tests: {
      bad: ['const shopify = new Shopify({ shopName: "acme", accessToken: "shpat_' + fill(32, HEX) + '" });', { lang: 'ruby', code: 'session = ShopifyAPI::Auth::Session.new(shop: shop, access_token: "shppa_' + fill(32, HEX) + '")' }],
      good: ['const shopify = new Shopify({ shopName: "acme", accessToken: process.env.SHOPIFY_ACCESS_TOKEN });', { lang: 'ruby', code: 'session = ShopifyAPI::Auth::Session.new(shop: shop, access_token: ENV["SHOPIFY_TOKEN"])' }]
    }
  },
  {
    id: 'secret-shopify-shared-secret', title: 'Shopify app shared secret (shpss_) hardcoded',
    pattern: /\bshpss_[a-fA-F0-9]{32}\b/,
    description: 'A Shopify app shared secret is hardcoded. It signs webhooks and OAuth requests, so an attacker can forge webhook calls to the app and complete OAuth flows as it.',
    remediation: fix('the Shopify Partner dashboard (rotate the API secret key)') + '',
    tests: {
      bad: ['const apiSecretKey = "shpss_' + fill(32, HEX) + '";', { lang: 'python', code: 'SHOPIFY_API_SECRET = "shpss_' + fill(32, HEX) + '"' }],
      good: ['const apiSecretKey = process.env.SHOPIFY_API_SECRET;', { lang: 'python', code: 'SHOPIFY_API_SECRET = os.getenv("SHOPIFY_API_SECRET")' }]
    }
  },
  {
    id: 'secret-square-access-token', title: 'Square production access token (sq0atp-) hardcoded', severity: 'critical',
    pattern: R(/\bsq0atp-/, NP, /[0-9A-Za-z_-]{22}(?![0-9A-Za-z_-])/),
    description: 'A Square production access token is hardcoded. It can take payments, issue refunds and read customer and transaction data of the seller account.',
    remediation: fix('the Square Developer dashboard (revoke and regenerate the access token)') + '',
    tests: {
      bad: ['const client = new Client({ accessToken: "sq0atp-' + fill(22) + '" });', { lang: 'config', code: 'SQUARE_ACCESS_TOKEN=sq0atp-' + fill(22) }],
      good: ['const client = new Client({ accessToken: process.env.SQUARE_ACCESS_TOKEN });', { lang: 'config', code: 'SQUARE_ACCESS_TOKEN=sq0atp-' + 'x'.repeat(22) }]
    }
  },
  {
    id: 'secret-square-application-secret', title: 'Square OAuth application secret (sq0csp-) hardcoded',
    pattern: R(/\bsq0csp-/, NP, /[0-9A-Za-z_-]{43}(?![0-9A-Za-z_-])/),
    description: 'A Square OAuth application secret is hardcoded. It lets an attacker exchange authorization codes and refresh tokens for sellers who authorized the app.',
    remediation: fix('the Square Developer dashboard (replace the application secret)') + '',
    tests: {
      bad: ['const appSecret = "sq0csp-' + fill(43) + '";', { lang: 'yaml', code: 'square_client_secret: sq0csp-' + fill(43) }],
      good: ['const appSecret = process.env.SQUARE_APP_SECRET;', { lang: 'yaml', code: 'square_client_secret: ${SQUARE_APP_SECRET}' }]
    }
  },
  {
    id: 'secret-braintree-access-token', title: 'Braintree production access token hardcoded', severity: 'critical',
    pattern: /\baccess_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}\b/,
    description: 'A Braintree (PayPal) production access token is hardcoded. It can create transactions and refunds and read payment data for the merchant account.',
    remediation: fix('the Braintree control panel (API keys)') + '',
    tests: {
      bad: ['const gateway = new braintree.BraintreeGateway({ accessToken: "access_token$production$' + fill(16, LOWER) + '$' + fill(32, HEX) + '" });', { lang: 'php', code: '$gateway = new Braintree\\Gateway(["accessToken" => "access_token$production$' + fill(16, LOWER) + '$' + fill(32, HEX) + '"]);' }],
      good: ['const gateway = new braintree.BraintreeGateway({ accessToken: process.env.BRAINTREE_ACCESS_TOKEN });', 'const gateway = new braintree.BraintreeGateway({ accessToken: "access_token$sandbox$' + fill(16, LOWER) + '$' + fill(32, HEX) + '" });']
    }
  },
  {
    id: 'secret-discord-webhook-url', title: 'Discord webhook URL hardcoded',
    pattern: R(/\bhttps?:\/\/(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d{17,20}\//, NP, /[A-Za-z0-9_-]{60,68}/),
    description: 'A Discord webhook URL with its token is hardcoded. Anyone holding it can post messages, including phishing links, as the webhook or delete it.',
    remediation: fix('Discord (channel settings, Integrations, Webhooks)') + '',
    tests: {
      bad: ['await fetch("https://discord.com/api/webhooks/' + '1184736920517382946/' + fill(68) + '", { method: "POST", body });', { lang: 'python', code: 'WEBHOOK = "https://discordapp.com/api/webhooks/' + '918273645019283746/' + fill(68) + '"' }],
      good: ['await fetch(process.env.DISCORD_WEBHOOK_URL, { method: "POST", body });', { lang: 'python', code: 'WEBHOOK = os.environ["DISCORD_WEBHOOK_URL"]' }]
    }
  },
  {
    id: 'secret-telegram-bot-token', title: 'Telegram bot token hardcoded',
    pattern: R(/(?:(?<![\w:])|(?<=\bbot))\d{8,10}:AA/, NP, /[A-Za-z0-9_-]{33}(?![A-Za-z0-9_-])/),
    description: 'A Telegram bot API token is hardcoded. It gives full control of the bot: reading every message sent to it and messaging all of its users.',
    remediation: 'Revoke the token with @BotFather (/revoke), load the new one from an environment variable or secret manager, and purge the old one from the git history.',
    tests: {
      bad: ['const bot = new Telegraf("7302918465:AA' + fill(33) + '");', { lang: 'python', code: 'URL = f"https://api.telegram.org/bot7302918465:AA' + fill(33) + '/sendMessage"' }],
      good: ['const bot = new Telegraf(process.env.BOT_TOKEN);', 'const docs = "123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11";']
    }
  },
  {
    id: 'secret-openai-api-key', title: 'OpenAI API key hardcoded',
    pattern: R(/\bsk-(?:proj|svcacct|admin)-/, NP, /[A-Za-z0-9_-]{40,}|\bsk-[A-Za-z0-9_-]{16,200}T3BlbkFJ[A-Za-z0-9_-]{16,200}/),
    description: 'An OpenAI API key is hardcoded. Attackers use leaked keys to run their own workloads on the account bill and to read stored files, assistants and fine tuning data.',
    remediation: fix('the OpenAI platform (API keys)') + ' Call the API from a backend, never from client code.',
    tests: {
      bad: ['const openai = new OpenAI({ apiKey: "sk-proj-' + fill(74) + 'T3Blbk' + 'FJ' + fill(74) + '" });', { lang: 'python', code: 'openai.api_key = "sk-' + fill(20) + 'T3Blbk' + 'FJ' + fill(20) + '"' }],
      good: ['const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });', { lang: 'python', code: 'openai.api_key = "sk-proj-..."' }]
    }
  },
  {
    id: 'secret-anthropic-api-key', title: 'Anthropic API key (sk-ant-) hardcoded',
    pattern: R(/\bsk-ant-(?:api|admin|oat|sid)\d{2}-/, NP, /[A-Za-z0-9_-]{80,}/),
    description: 'An Anthropic API key is hardcoded. Anyone holding it can run requests billed to the organization and, for admin keys, manage workspace members and keys.',
    remediation: fix('the Anthropic Console (API keys)') + '',
    tests: {
      bad: ['const client = new Anthropic({ apiKey: "sk-ant-' + 'api03-' + fill(93) + 'AA" });', { lang: 'config', code: 'ANTHROPIC_API_KEY=sk-ant-' + 'admin01-' + fill(93) }],
      good: ['const client = new Anthropic({ apiKey: process.env.ANTHROPIC_API_KEY });', { lang: 'config', code: 'ANTHROPIC_API_KEY=sk-ant-api03-...' }]
    }
  },
  {
    id: 'secret-huggingface-token', title: 'Hugging Face access token (hf_) hardcoded',
    pattern: R(/\bhf_/, NP, /[A-Za-z]{34}(?![A-Za-z0-9_])/),
    description: 'A Hugging Face user access token is hardcoded. Write tokens let an attacker replace models and datasets that other projects download and load.',
    remediation: fix('Hugging Face (Settings, Access Tokens)') + '',
    tests: {
      bad: [{ lang: 'python', code: 'login(token="hf_' + fill(34, LETTERS) + '")' }, 'const hf = new HfInference("hf_' + fill(34, LETTERS) + '");'],
      good: [{ lang: 'python', code: 'login(token=os.environ["HF_TOKEN"])' }, 'const hf = new HfInference("hf_' + 'x'.repeat(34) + '");']
    }
  },
  {
    id: 'secret-replicate-api-token', title: 'Replicate API token (r8_) hardcoded',
    pattern: R(/\br8_/, NP, /[A-Za-z0-9]{37}(?![A-Za-z0-9])/),
    description: 'A Replicate API token is hardcoded. It runs paid model predictions on the account and exposes its private models and deployments.',
    remediation: fix('Replicate (Account, API tokens)') + '',
    tests: {
      bad: ['const replicate = new Replicate({ auth: "r8_' + fill(37) + '" });', { lang: 'python', code: 'client = replicate.Client(api_token="r8_' + fill(37) + '")' }],
      good: ['const replicate = new Replicate({ auth: process.env.REPLICATE_API_TOKEN });', { lang: 'python', code: 'client = replicate.Client(api_token=os.environ["REPLICATE_API_TOKEN"])' }]
    }
  },
  {
    id: 'secret-groq-api-key', title: 'Groq API key (gsk_) hardcoded',
    pattern: R(/\bgsk_/, NP, /[A-Za-z0-9]{52}(?![A-Za-z0-9])/),
    description: 'A Groq API key is hardcoded. Anyone holding it can run inference billed to the account and exhaust its rate limits.',
    remediation: fix('the Groq console (API Keys)') + '',
    tests: {
      bad: ['const groq = new Groq({ apiKey: "gsk_' + fill(52) + '" });', { lang: 'python', code: 'client = Groq(api_key="gsk_' + fill(52) + '")' }],
      good: ['const groq = new Groq({ apiKey: process.env.GROQ_API_KEY });', { lang: 'python', code: 'client = Groq(api_key=os.environ.get("GROQ_API_KEY"))' }]
    }
  },
  {
    id: 'secret-linear-api-key', title: 'Linear API key (lin_api_) hardcoded',
    pattern: R(/\blin_api_/, NP, /[A-Za-z0-9]{40}(?![A-Za-z0-9])/),
    description: 'A Linear personal API key is hardcoded. It reads and edits every issue, project and comment the user can access, often including security reports.',
    remediation: fix('Linear (Settings, API, Personal API keys)') + '',
    tests: {
      bad: ['const linear = new LinearClient({ apiKey: "lin_api_' + fill(40) + '" });', { lang: 'yaml', code: 'linear_token: lin_api_' + fill(40) }],
      good: ['const linear = new LinearClient({ apiKey: process.env.LINEAR_API_KEY });', { lang: 'yaml', code: 'linear_token: lin_api_<token>' }]
    }
  },
  {
    id: 'secret-notion-integration-token', title: 'Notion integration token hardcoded',
    pattern: R(/\bntn_/, NP, /[A-Za-z0-9]{40,}|(?:[Nn]otion|NOTION)[^\n]{0,80}?\bsecret_[A-Za-z0-9]{43}(?![A-Za-z0-9])/),
    description: 'A Notion internal integration token is hardcoded. It reads and edits every page and database shared with the integration.',
    remediation: fix('Notion (Settings, Connections, refresh the integration secret)') + '',
    tests: {
      bad: ['const notion = new Client({ auth: "ntn_' + fill(46) + '" });', { lang: 'python', code: 'notion = Client(auth="secret_' + fill(43) + '")' }],
      good: ['const notion = new Client({ auth: process.env.NOTION_TOKEN });', { lang: 'python', code: 'stripe_secret = "secret_' + fill(43) + '"' }]
    }
  },
  {
    id: 'secret-atlassian-api-token', title: 'Atlassian API token (ATATT3) hardcoded',
    pattern: R(/\bATATT3/, NP, /[A-Za-z0-9_=-]{186}/),
    description: 'An Atlassian Cloud API token is hardcoded. It acts as the user in Jira, Confluence and Bitbucket Cloud, exposing tickets, documentation and source code.',
    remediation: fix('id.atlassian.com (Security, API tokens)') + '',
    tests: {
      bad: ['const jira = new JiraApi({ username: "ci@acme.io", password: "ATATT3' + 'xFfGF0' + fill(180) + '" });', { lang: 'config', code: 'JIRA_API_TOKEN=ATATT3' + 'xFfGF0' + fill(180) }],
      good: ['const jira = new JiraApi({ username: "ci@acme.io", password: process.env.JIRA_API_TOKEN });', { lang: 'config', code: 'JIRA_API_TOKEN=ATATT3xFfGF0...' }]
    }
  },
  {
    id: 'secret-postman-api-key', title: 'Postman API key (PMAK-) hardcoded',
    pattern: /\bPMAK-[a-f0-9]{24}-[a-f0-9]{34}\b/,
    description: 'A Postman API key is hardcoded. It exposes every workspace, collection and environment of the user, which frequently store further API secrets.',
    remediation: fix('Postman (Settings, API keys)') + '',
    tests: {
      bad: ['headers["X-Api-Key"] = "PMAK-' + fill(24, HEX) + '-' + fill(34, HEX) + '";', { lang: 'shell', code: 'newman run "https://api.getpostman.com/collections/1?apikey=PMAK-' + fill(24, HEX) + '-' + fill(34, HEX) + '"' }],
      good: ['headers["X-Api-Key"] = process.env.POSTMAN_API_KEY;', { lang: 'shell', code: 'newman run "https://api.getpostman.com/collections/1?apikey=${POSTMAN_API_KEY}"' }]
    }
  },
  {
    id: 'secret-new-relic-key', title: 'New Relic user API key or insert key hardcoded',
    pattern: /\bNRAK-[A-Z0-9]{27}\b|\bNRII-[A-Za-z0-9_-]{32}(?![A-Za-z0-9_-])/,
    description: 'A New Relic user API key (NRAK-) or Insights insert key (NRII-) is hardcoded. User keys query all telemetry and change account configuration; insert keys let an attacker forge monitoring data.',
    remediation: fix('New Relic (API keys)') + '',
    tests: {
      bad: ['const nr = new NerdGraph({ apiKey: "NRAK-' + fill(27, UPPER) + '" });', { lang: 'yaml', code: 'insert_key: NRII-' + fill(32) }],
      good: ['const nr = new NerdGraph({ apiKey: process.env.NEW_RELIC_API_KEY });', { lang: 'yaml', code: 'insert_key: ${NEW_RELIC_INSERT_KEY}' }]
    }
  },
  {
    id: 'secret-sentry-auth-token', title: 'Sentry auth token (sntrys_, sntryu_) hardcoded',
    pattern: /\bsntrys_eyJ[A-Za-z0-9+\/=]{20,400}_[A-Za-z0-9+\/]{43}|\bsntryu_[a-f0-9]{64}\b/,
    description: 'A Sentry organization or user auth token is hardcoded. It uploads source maps and releases and, depending on scopes, reads issues whose events often contain personal data and secrets.',
    remediation: fix('Sentry (Settings, Auth Tokens)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'SENTRY_AUTH_TOKEN=sntrys_eyJ' + fill(80) + '_' + fill(43) }, 'sentryWebpackPlugin({ authToken: "sntryu_' + fill(64, HEX) + '" })'],
      good: [{ lang: 'config', code: 'SENTRY_AUTH_TOKEN=${SENTRY_AUTH_TOKEN}' }, 'sentryWebpackPlugin({ authToken: process.env.SENTRY_AUTH_TOKEN })']
    }
  },
  {
    id: 'secret-mapbox-secret-token', title: 'Mapbox secret access token (sk.eyJ) hardcoded',
    pattern: R(/\bsk\.eyJ/, NP, /[A-Za-z0-9_-]{20,300}\.[A-Za-z0-9_-]{22}(?![A-Za-z0-9_-])/),
    description: 'A Mapbox secret token (sk.) is hardcoded. Unlike public pk. tokens it can carry write and upload scopes over styles, tilesets and datasets, and usage is billed to the account.',
    remediation: fix('Mapbox (Account, Access tokens)') + ' Ship only scoped public pk. tokens to clients.',
    tests: {
      bad: ['const MAPBOX_UPLOAD = "sk.eyJ1Ijoi' + fill(40) + '.' + fill(22) + '";', { lang: 'config', code: 'MAPBOX_DOWNLOADS_TOKEN=sk.eyJ1Ijoi' + fill(60) + '.' + fill(22) }],
      good: ['mapboxgl.accessToken = "pk.eyJ1Ijoi' + fill(40) + '.' + fill(22) + '";', { lang: 'config', code: 'MAPBOX_DOWNLOADS_TOKEN=${MAPBOX_SECRET_TOKEN}' }]
    }
  },
  {
    id: 'secret-doppler-token', title: 'Doppler token (dp.pt., dp.st., dp.sa.) hardcoded',
    pattern: R(/\bdp\.(?:pt|st|ct|sa|scim|audit)\.(?:[a-z0-9_-]{2,35}\.)?/, NP, /[A-Za-z0-9]{40,}/),
    description: 'A Doppler personal, service or service account token is hardcoded. Doppler stores the other secrets of the project, so this one token unlocks all of them.',
    remediation: fix('the Doppler dashboard (Access, revoke token)') + ' Inject it only through the CI or orchestrator secret store.',
    tests: {
      bad: [{ lang: 'dockerfile', code: 'ENV DOPPLER_TOKEN=dp.st.prd.' + fill(40) }, 'const doppler = new DopplerSDK({ accessToken: "dp.pt.' + fill(43) + '" });'],
      good: [{ lang: 'dockerfile', code: 'RUN --mount=type=secret,id=doppler_token doppler run -- npm run build' }, 'const doppler = new DopplerSDK({ accessToken: process.env.DOPPLER_TOKEN });']
    }
  },
]));

// ---------------------------------------------------------------- infrastructure, data, payments (2)
rules.push(...makeRuleSet(CRED, [
  {
    id: 'secret-vault-token', title: 'HashiCorp Vault token (hvs., hvb.) hardcoded',
    pattern: R(/\bhv[sbr]\./, NP, /[A-Za-z0-9_-]{24,}/),
    description: 'A HashiCorp Vault token is hardcoded. It reads every secret its policies allow, which for root or admin tokens means the whole secret store.',
    remediation: 'Revoke the token (vault token revoke), authenticate workloads with AppRole, Kubernetes or cloud IAM auth methods instead of static tokens, and purge it from the git history.',
    tests: {
      bad: ['const vault = require("node-vault")({ endpoint, token: "hvs.' + fill(91) + '" });', { lang: 'config', code: 'VAULT_TOKEN=hvs.' + fill(24) }],
      good: ['const vault = require("node-vault")({ endpoint, token: process.env.VAULT_TOKEN });', { lang: 'config', code: 'VAULT_TOKEN=hvs.xxxxxxxx' }]
    }
  },
  {
    id: 'secret-terraform-cloud-token', title: 'Terraform Cloud or Enterprise API token (atlasv1) hardcoded',
    pattern: R(/\b[A-Za-z0-9]{14}\.atlasv1\./, NP, /[A-Za-z0-9_=-]{60,}/),
    description: 'A Terraform Cloud API token is hardcoded. It can read state files full of infrastructure secrets and queue applies that change production infrastructure.',
    remediation: fix('Terraform Cloud (User or Team settings, Tokens)') + ' Use dynamic provider credentials and TF_TOKEN_ environment variables.',
    tests: {
      bad: [{ lang: 'terraform', code: 'credentials "app.terraform.io" {\n  token = "' + fill(14) + '.atlasv1.' + fill(67) + '"\n}' }, { lang: 'config', code: 'TFE_TOKEN=' + fill(14, LOWER) + '.atlasv1.' + fill(70) }],
      good: [{ lang: 'terraform', code: 'provider "tfe" {\n  token = var.tfe_token\n}' }, { lang: 'config', code: 'TFE_TOKEN=${TFE_TOKEN}' }]
    }
  },
  {
    id: 'secret-pulumi-access-token', title: 'Pulumi access token (pul-) hardcoded',
    pattern: /\bpul-[a-f0-9]{40}\b/,
    description: 'A Pulumi access token is hardcoded. It reads stack state (including decrypted secrets for the service backend) and runs updates against cloud infrastructure.',
    remediation: fix('Pulumi Cloud (Access Tokens)') + ' Use OIDC token exchange from CI.',
    tests: {
      bad: [{ lang: 'yaml', code: '  PULUMI_ACCESS_TOKEN: pul-' + fill(40, HEX) }, { lang: 'config', code: 'PULUMI_ACCESS_TOKEN=pul-' + fill(40, HEX) }],
      good: [{ lang: 'yaml', code: '  PULUMI_ACCESS_TOKEN: ${{ secrets.PULUMI_ACCESS_TOKEN }}' }, { lang: 'config', code: 'PULUMI_ACCESS_TOKEN=pul-xxxxxxxx' }]
    }
  },
  {
    id: 'secret-grafana-cloud-token', title: 'Grafana Cloud access policy token (glc_) hardcoded',
    pattern: R(/\bglc_/, NP, /[A-Za-z0-9+\/]{32,400}={0,2}/),
    description: 'A Grafana Cloud access policy token is hardcoded. Depending on scopes it reads metrics, logs and traces (which often contain personal data) or writes forged telemetry.',
    remediation: fix('Grafana Cloud (Access Policies)') + '',
    tests: {
      bad: ['const token = "glc_eyJvIjoi' + fill(60) + '==";', { lang: 'yaml', code: '      password: glc_eyJvIjoi' + fill(90) }],
      good: ['const token = process.env.GRAFANA_CLOUD_TOKEN;', { lang: 'yaml', code: '      password: ${GRAFANA_CLOUD_TOKEN}' }]
    }
  },
  {
    id: 'secret-grafana-service-account-token', title: 'Grafana service account token (glsa_) hardcoded',
    pattern: /\bglsa_[A-Za-z0-9]{32}_[A-Fa-f0-9]{8}\b/,
    description: 'A Grafana service account token is hardcoded. It acts with the service account role on dashboards, data sources and alerting, and data source credentials can be abused through it.',
    remediation: fix('Grafana (Administration, Service accounts)') + '',
    tests: {
      bad: ['const grafana = axios.create({ headers: { Authorization: "Bearer glsa_' + fill(32) + '_' + fill(8, HEX) + '" } });', { lang: 'config', code: 'GRAFANA_TOKEN=glsa_' + fill(32) + '_' + fill(8, HEX) }],
      good: ['const grafana = axios.create({ headers: { Authorization: "Bearer " + process.env.GRAFANA_TOKEN } });', { lang: 'config', code: 'GRAFANA_TOKEN=glsa_<token>' }]
    }
  },
  {
    id: 'secret-supabase-key', title: 'Supabase access token or secret key (sbp_, sb_secret_) hardcoded',
    pattern: /\bsbp_[a-f0-9]{40}\b|\bsb_secret_[A-Za-z0-9_-]{20,}/,
    description: 'A Supabase management access token or secret API key is hardcoded. Secret keys bypass row level security and read or write every table; management tokens control the projects.',
    remediation: fix('the Supabase dashboard (API keys or Access tokens)') + ' Only the publishable or anon key belongs in client code.',
    tests: {
      bad: ['const supabase = createClient(url, "sb_secret_' + fill(31) + '");', { lang: 'config', code: 'SUPABASE_ACCESS_TOKEN=sbp_' + fill(40, HEX) }],
      good: ['const supabase = createClient(url, process.env.SUPABASE_SECRET_KEY);', 'const supabase = createClient(url, "sb_publishable_' + fill(31) + '");']
    }
  },
  {
    id: 'secret-planetscale-api-token', title: 'PlanetScale service or OAuth token hardcoded',
    pattern: R(/\bpscale_(?:tkn|oauth)_/, NP, /[\w=.-]{32,64}/),
    description: 'A PlanetScale service token or OAuth token is hardcoded. It can create branches, deploy schema changes and create database passwords for the organization.',
    remediation: fix('PlanetScale (Settings, Service tokens)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'PLANETSCALE_SERVICE_TOKEN=pscale_tkn_' + fill(43) }, 'const t = "pscale_tkn_' + fill(43) + '";'],
      good: [{ lang: 'config', code: 'PLANETSCALE_SERVICE_TOKEN=${PSCALE_TOKEN}' }, 'const t = process.env.PLANETSCALE_SERVICE_TOKEN;']
    }
  },
  {
    id: 'secret-planetscale-password', title: 'PlanetScale database password (pscale_pw_) hardcoded',
    pattern: R(/\bpscale_pw_/, NP, /[\w=.-]{32,64}/),
    description: 'A PlanetScale database password is hardcoded. It gives direct read and write access to the database branch, usually production data.',
    remediation: 'Delete the password in the PlanetScale console, create a new one and inject it through the environment or a secret manager.',
    tests: {
      bad: [{ lang: 'config', code: 'DATABASE_PASSWORD=pscale_pw_' + fill(43) }, { lang: 'python', code: 'conn = MySQLdb.connect(host=HOST, user=USER, passwd="pscale_pw_' + fill(43) + '")' }],
      good: [{ lang: 'config', code: 'DATABASE_PASSWORD=${PLANETSCALE_PASSWORD}' }, { lang: 'python', code: 'conn = MySQLdb.connect(host=HOST, user=USER, passwd=os.environ["DATABASE_PASSWORD"])' }]
    }
  },
  {
    id: 'secret-databricks-token', title: 'Databricks personal access token (dapi) hardcoded',
    pattern: /\bdapi[a-f0-9]{32}(?:-\d)?\b/,
    description: 'A Databricks personal access token is hardcoded. It runs jobs and notebooks and reads every table and secret scope the user can access.',
    remediation: fix('the Databricks workspace (User settings, Access tokens)') + ' Prefer OAuth machine to machine credentials.',
    tests: {
      bad: [{ lang: 'python', code: 'w = WorkspaceClient(host=HOST, token="dapi' + fill(32, HEX) + '")' }, { lang: 'config', code: 'DATABRICKS_TOKEN=dapi' + fill(32, HEX) + '-2' }],
      good: [{ lang: 'python', code: 'w = WorkspaceClient(host=HOST, token=os.environ["DATABRICKS_TOKEN"])' }, { lang: 'config', code: 'DATABRICKS_TOKEN=dapi...' }]
    }
  },
  {
    id: 'secret-dynatrace-token', title: 'Dynatrace API token (dt0c01.) hardcoded',
    pattern: /\bdt0c01\.[A-Z0-9]{24}\.[A-Z0-9]{64}\b/,
    description: 'A Dynatrace API token is hardcoded. With its scopes it reads monitoring data, changes configuration or deploys OneAgent extensions.',
    remediation: fix('Dynatrace (Access tokens)') + '',
    tests: {
      bad: ['headers.Authorization = "Api-Token dt0c01.' + fill(24, UPPER) + '.' + fill(64, UPPER) + '";', { lang: 'yaml', code: 'apiToken: dt0c01.' + fill(24, UPPER) + '.' + fill(64, UPPER) }],
      good: ['headers.Authorization = "Api-Token " + process.env.DT_API_TOKEN;', { lang: 'yaml', code: 'apiToken: dt0c01.XXXXXXXX.XXXXXXXX' }]
    }
  },
  {
    id: 'secret-contentful-pat', title: 'Contentful management token (CFPAT-) hardcoded',
    pattern: R(/\bCFPAT-/, NP, /[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])/),
    description: 'A Contentful personal access token for the Content Management API is hardcoded. It can modify or delete all content and publish defaced pages.',
    remediation: fix('Contentful (Settings, CMA tokens)') + '',
    tests: {
      bad: ['const client = contentful.createClient({ accessToken: "CFPAT-' + fill(43) + '" });', { lang: 'config', code: 'CONTENTFUL_MANAGEMENT_TOKEN=CFPAT-' + fill(43) }],
      good: ['const client = contentful.createClient({ accessToken: process.env.CONTENTFUL_MANAGEMENT_TOKEN });', { lang: 'config', code: 'CONTENTFUL_MANAGEMENT_TOKEN=CFPAT-<token>' }]
    }
  },
  {
    id: 'secret-flutterwave-secret-key', title: 'Flutterwave live secret key (FLWSECK-) hardcoded', severity: 'critical',
    pattern: /\bFLWSECK-[a-f0-9]{32}-X(?![A-Za-z0-9])/,
    description: 'A Flutterwave live secret key is hardcoded. It initiates charges, transfers and refunds on the production merchant account.',
    remediation: fix('the Flutterwave dashboard (Settings, API keys)') + '',
    tests: {
      bad: ['const flw = new Flutterwave(publicKey, "FLWSECK-' + fill(32, HEX) + '-X");', { lang: 'php', code: '$secret = "FLWSECK-' + fill(32, HEX) + '-X";' }],
      good: ['const flw = new Flutterwave(publicKey, process.env.FLW_SECRET_KEY);', 'const flw = new Flutterwave(publicKey, "FLWSECK_TEST-' + fill(32, HEX) + '-X");']
    }
  },
  {
    id: 'secret-shippo-live-token', title: 'Shippo live API token (shippo_live_) hardcoded',
    pattern: /\bshippo_live_[a-f0-9]{40}\b/,
    description: 'A Shippo live API token is hardcoded. It buys shipping labels billed to the account and exposes customer names and addresses.',
    remediation: fix('Shippo (Settings, API)') + '',
    tests: {
      bad: ['const shippo = new Shippo({ apiKeyHeader: "ShippoToken shippo_live_' + fill(40, HEX) + '" });', { lang: 'python', code: 'shippo.config.api_key = "shippo_live_' + fill(40, HEX) + '"' }],
      good: ['const shippo = new Shippo({ apiKeyHeader: "ShippoToken " + process.env.SHIPPO_TOKEN });', { lang: 'python', code: 'shippo.config.api_key = "shippo_test_' + fill(40, HEX) + '"' }]
    }
  },
  {
    id: 'secret-plaid-production-token', title: 'Plaid production access token hardcoded', severity: 'critical',
    pattern: /\baccess-production-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\b/,
    description: 'A Plaid production access token is hardcoded. With the client credentials it reads the linked bank accounts, balances and transactions of a real user.',
    remediation: 'Remove the access token with /item/remove, store per user access tokens encrypted in the database, and never put them in code.',
    tests: {
      bad: ['const accessToken = "access-production-' + UUID + '";', { lang: 'ruby', code: 'response = client.accounts_get(Plaid::AccountsGetRequest.new(access_token: "access-production-' + UUID + '"))' }],
      good: ['const accessToken = await items.decryptAccessToken(itemId);', 'const accessToken = "access-sandbox-' + UUID + '";']
    }
  },
  {
    id: 'secret-tencent-cloud-secret-id', title: 'Tencent Cloud SecretId (AKID) hardcoded',
    pattern: /\bAKID[A-Za-z0-9]{32}(?![A-Za-z0-9])/,
    description: 'A Tencent Cloud API SecretId is hardcoded, and its SecretKey is almost always stored next to it. Together they call Tencent Cloud APIs with the permissions of the account or sub user.',
    remediation: fix('the Tencent Cloud CAM console (API keys)') + ' Prefer CAM roles for workloads.',
    tests: {
      bad: [{ lang: 'python', code: 'cred = credential.Credential("AKID' + fill(32) + '", secret_key)' }, 'const client = new CvmClient({ credential: { secretId: "AKID' + fill(32) + '", secretKey } });'],
      good: [{ lang: 'python', code: 'cred = credential.EnvironmentVariableCredential().get_credential()' }, 'const client = new CvmClient({ credential: { secretId: process.env.TENCENTCLOUD_SECRET_ID, secretKey } });']
    }
  },
  {
    id: 'secret-sonarqube-token', title: 'SonarQube or SonarCloud token (sqp_, squ_, sqa_) hardcoded',
    pattern: /\bsq[pua]_[a-f0-9]{40}\b/,
    description: 'A SonarQube or SonarCloud token is hardcoded. It reads analysis results that list the unfixed vulnerabilities of the code base and, for user tokens, administers projects.',
    remediation: fix('SonarQube (My Account, Security)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'sonar.token=sqp_' + fill(40, HEX) }, { lang: 'shell', code: 'sonar-scanner -Dsonar.login=squ_' + fill(40, HEX) }],
      good: [{ lang: 'config', code: 'sonar.token=${env.SONAR_TOKEN}' }, { lang: 'shell', code: 'sonar-scanner -Dsonar.token="$SONAR_TOKEN"' }]
    }
  },
  {
    id: 'secret-buildkite-token', title: 'Buildkite API access token (bkua_) hardcoded',
    pattern: /\bbkua_[a-f0-9]{40}\b/,
    description: 'A Buildkite user API token is hardcoded. It can trigger builds, read logs and artifacts that often hold secrets, and change pipeline definitions.',
    remediation: fix('Buildkite (Personal settings, API access tokens)') + '',
    tests: {
      bad: ['const bk = new Buildkite({ token: "bkua_' + fill(40, HEX) + '" });', { lang: 'yaml', code: 'buildkite_token: bkua_' + fill(40, HEX) }],
      good: ['const bk = new Buildkite({ token: process.env.BUILDKITE_API_TOKEN });', { lang: 'yaml', code: 'buildkite_token: "{{ lookup(\'env\', \'BUILDKITE_API_TOKEN\') }}"' }]
    }
  },
]));

// ---------------------------------------------------------------- SaaS, social, identity, context based keys
const B32 = 'abcdefghijklmnopqrstuvwxyz234567';
rules.push(...makeRuleSet(CRED, [
  {
    id: 'secret-prefect-api-key', title: 'Prefect Cloud API key (pnu_) hardcoded',
    pattern: R(/\bpnu_/, NP, /[A-Za-z0-9]{36}(?![A-Za-z0-9])/),
    description: 'A Prefect Cloud API key is hardcoded. It runs and edits flows and reads their blocks, which store credentials for databases and clouds.',
    remediation: fix('Prefect Cloud (API keys)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'PREFECT_API_KEY=pnu_' + fill(36) }, { lang: 'yaml', code: '  PREFECT_API_KEY: pnu_' + fill(36) }],
      good: [{ lang: 'config', code: 'PREFECT_API_KEY=${PREFECT_API_KEY}' }, { lang: 'yaml', code: '  PREFECT_API_KEY: ${{ secrets.PREFECT_API_KEY }}' }]
    }
  },
  {
    id: 'secret-brevo-api-key', title: 'Brevo (Sendinblue) API or SMTP key hardcoded',
    pattern: /\bx(?:keysib|smtpsib)-[a-f0-9]{64}-[A-Za-z0-9]{16}\b/,
    description: 'A Brevo (formerly Sendinblue) API or SMTP key is hardcoded. It sends email and SMS from the account domains and exports contact lists.',
    remediation: fix('Brevo (SMTP and API settings)') + '',
    tests: {
      bad: ['const brevo = new Brevo.TransactionalEmailsApi(); brevo.setApiKey(0, "xkeysib-' + fill(64, HEX) + '-' + fill(16) + '");', { lang: 'config', code: 'SMTP_PASSWORD=xsmtpsib-' + fill(64, HEX) + '-' + fill(16) }],
      good: ['brevo.setApiKey(0, process.env.BREVO_API_KEY);', { lang: 'config', code: 'SMTP_PASSWORD=${BREVO_SMTP_KEY}' }]
    }
  },
  {
    id: 'secret-twitter-bearer-token', title: 'X (Twitter) app bearer token hardcoded',
    pattern: /(?:[Tt]witter|TWITTER|[Bb]earer|BEARER)[\w ."':=>(,-]{0,40}(?<!A)A{20,24}[B-Za-z0-9%][A-Za-z0-9%]{60,}/,
    description: 'An X (Twitter) API app only bearer token is hardcoded. It calls the API as the application, consuming its paid quota and reading data available to the app.',
    remediation: fix('the X developer portal (regenerate the bearer token)') + '',
    tests: {
      bad: ['const client = new TwitterApi("' + 'A'.repeat(21) + 'MLheAAAAAAA0%2BuSeid%2BU' + fill(60) + '");', { lang: 'python', code: 'TWITTER_BEARER_TOKEN = "' + 'A'.repeat(22) + 'Ad3f' + fill(80) + '"' }],
      good: ['const client = new TwitterApi(process.env.TWITTER_BEARER_TOKEN);', 'const blank = "data:image/png;base64,' + 'A'.repeat(120) + '";']
    }
  },
  {
    id: 'secret-facebook-access-token', title: 'Facebook access token or app access token hardcoded',
    pattern: /\bEAACEdEose0cBA[0-9A-Za-z]{20,}|\b\d{15,17}\|[a-f0-9]{32}\b/,
    description: 'A Facebook Graph API user access token or an app access token (app id|app secret) is hardcoded. It acts as the user or the application on the Graph API.',
    remediation: fix('Meta for Developers (reset the app secret, invalidate the token)') + '',
    tests: {
      bad: ['const token = "EAACEdEose0cBA' + fill(150) + '";', { lang: 'python', code: 'graph = facebook.GraphAPI(access_token="1048576320164527|' + fill(32, HEX) + '")' }],
      good: ['const token = await session.facebookToken();', { lang: 'python', code: 'graph = facebook.GraphAPI(access_token=os.environ["FB_APP_ID"] + "|" + os.environ["FB_APP_SECRET"])' }]
    }
  },
  {
    id: 'secret-facebook-app-secret', title: 'Facebook (Meta) app secret hardcoded',
    pattern: Ri(/(?<![a-z0-9])(?:facebook|fb|meta)_?app_?secret["']?\s*(?:=>|:=|[:=])\s*["']?[a-f0-9]{32}(?![a-z0-9])/),
    description: 'A Facebook (Meta) app secret is hardcoded. It mints app access tokens, signs requests and validates webhooks, so it lets an attacker act as the app.',
    remediation: fix('Meta for Developers (Settings, Basic, reset app secret)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'FACEBOOK_APP_SECRET=' + fill(32, HEX) }, 'const fbAppSecret = "' + fill(32, HEX) + '";'],
      good: [{ lang: 'config', code: 'FACEBOOK_APP_SECRET=${FACEBOOK_APP_SECRET}' }, 'const fbAppSecret = process.env.FB_APP_SECRET;']
    }
  },
  {
    id: 'secret-teams-webhook-url', title: 'Microsoft Teams or Power Automate webhook URL hardcoded',
    pattern: /\.webhook\.office\.com\/webhookb2\/[0-9a-f-]{36}@[0-9a-f-]{36}\/IncomingWebhook\/[0-9a-f]{32}\/[0-9a-f-]{36}|outlook\.office(?:365)?\.com\/webhook\/[0-9a-f-]{36}@[0-9a-f-]{36}\/IncomingWebhook\/[0-9a-f]{32}\/[0-9a-f-]{36}|\.logic\.azure\.com(?::443)?\/workflows\/[0-9a-f]{32}\/triggers\/[\w%-]{1,80}\/paths\/invoke\?[^\s"'<>]{0,300}?\bsig=[\w%-]{40,}/,
    description: 'A Microsoft Teams incoming webhook or a signed Power Automate workflow URL is hardcoded. The URL is the credential: anyone with it can post messages, including phishing, into the channel.',
    remediation: 'Remove and recreate the webhook or regenerate the workflow trigger URL, then load it from configuration secrets instead of code.',
    tests: {
      bad: ['const hook = "https://acme.webhook.office.com/webhookb2/' + UUID + '@' + UUID + '/IncomingWebhook/' + fill(32, HEX) + '/' + UUID + '";', { lang: 'yaml', code: 'teams_url: https://prod-27.westus.logic.azure.com:443/workflows/' + fill(32, HEX) + '/triggers/manual/paths/invoke?api-version=2016-06-01&sp=%2Ftriggers%2Fmanual%2Frun&sv=1.0&sig=' + fill(43) }],
      good: ['const hook = process.env.TEAMS_WEBHOOK_URL;', { lang: 'yaml', code: 'teams_url: ${TEAMS_WEBHOOK_URL}' }]
    }
  },
  {
    id: 'secret-jfrog-artifactory-token', title: 'JFrog Artifactory API key or access token hardcoded',
    pattern: /\bAKCp[A-Za-z0-9]{69}\b|\bcmVmdGtuOjAxOj[A-Za-z0-9]{40,}/,
    description: 'A JFrog Artifactory API key or reference access token is hardcoded. It downloads private artifacts and, with deploy rights, replaces binaries that builds consume.',
    remediation: fix('the JFrog Platform (Identity and Access, Access Tokens)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'ARTIFACTORY_API_KEY=AKCp' + fill(69) }, 'const headers = { "X-JFrog-Art-Api": "' + 'cmVmdGtuOjAxOjE3' + fill(50) + '" };'],
      good: [{ lang: 'config', code: 'ARTIFACTORY_API_KEY=${ARTIFACTORY_API_KEY}' }, 'const headers = { "X-JFrog-Art-Api": process.env.JFROG_TOKEN };']
    }
  },
  {
    id: 'secret-bitbucket-app-password', title: 'Bitbucket app password (ATBB) hardcoded',
    pattern: R(/\bATBB/, NP, /[A-Za-z0-9_=.-]{28,}/),
    description: 'A Bitbucket Cloud app password is hardcoded. It authenticates Git and API calls as the user, exposing private repositories and allowing pushes.',
    remediation: fix('Bitbucket (Personal settings, App passwords)') + ' Prefer repository or workspace access tokens.',
    tests: {
      bad: [{ lang: 'shell', code: 'git clone https://acme-ci:ATBB' + fill(32) + '@bitbucket.org/acme/app.git' }, 'const appPassword = "ATBB' + fill(32) + '";'],
      good: [{ lang: 'shell', code: 'git clone "https://acme-ci:${BITBUCKET_APP_PASSWORD}@bitbucket.org/acme/app.git"' }, 'const appPassword = process.env.BITBUCKET_APP_PASSWORD;']
    }
  },
  {
    id: 'secret-okta-api-token', title: 'Okta API token hardcoded',
    pattern: /\bSSWS\s+00[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])|(?:okta|OKTA|Okta)[\w.-]{0,30}["']?\s*(?:=>|:=|[:=])\s*["']?00[A-Za-z0-9_-]{40}(?![A-Za-z0-9_-])/,
    description: 'An Okta API token is hardcoded. It acts with the admin rights of the user who created it and can manage users, reset factors and change sign on policies.',
    remediation: fix('the Okta admin console (Security, API, Tokens)') + ' Prefer OAuth service apps with scoped grants.',
    tests: {
      bad: ['headers.Authorization = "SSWS 00' + fill(40) + '";', { lang: 'config', code: 'OKTA_API_TOKEN=00' + fill(40) }],
      good: ['headers.Authorization = "SSWS " + process.env.OKTA_API_TOKEN;', { lang: 'config', code: 'OKTA_API_TOKEN=${OKTA_API_TOKEN}' }]
    }
  },
  {
    id: 'secret-google-oauth-refresh-token', title: 'Google OAuth refresh token (1//0) hardcoded',
    pattern: R(/(?<![\w\/])1\/\/0/, NP, /[A-Za-z0-9_-]{40,}/),
    description: 'A Google OAuth refresh token is hardcoded. It mints new access tokens indefinitely for the Google account and scopes that were authorized, such as Gmail or Drive.',
    remediation: 'Revoke the token (oauth2.googleapis.com/revoke or the account security page), keep refresh tokens encrypted server side and load them at runtime.',
    tests: {
      bad: ['oauth2Client.setCredentials({ refresh_token: "1//0' + fill(60) + '" });', { lang: 'json', code: '{ "refresh_token": "1//0' + fill(98) + '" }' }],
      good: ['oauth2Client.setCredentials({ refresh_token: await tokens.refreshFor(userId) });', { lang: 'json', code: '{ "refresh_token": "1//0..." }' }]
    }
  },
  {
    id: 'secret-google-oauth-access-token', title: 'Google OAuth access token (ya29.) hardcoded', severity: 'medium',
    pattern: R(/\bya29\./, NP, /[A-Za-z0-9_-]{50,}/),
    description: 'A Google OAuth access token is hardcoded. It is short lived but gives the scopes of the user or service account until it expires, and its presence suggests tokens are being copied into code.',
    remediation: 'Obtain access tokens at runtime from the Google auth library, never paste them into code, and revoke the leaked token.',
    tests: {
      bad: ['const headers = { Authorization: "Bearer ya29.' + fill(120) + '" };', { lang: 'shell', code: 'curl -H "Authorization: Bearer ya29.' + fill(120) + '" https://www.googleapis.com/drive/v3/files' }],
      good: ['const headers = { Authorization: "Bearer " + (await auth.getAccessToken()) };', { lang: 'shell', code: 'curl -H "Authorization: Bearer $(gcloud auth print-access-token)" https://www.googleapis.com/drive/v3/files' }]
    }
  },
  {
    id: 'secret-alibaba-access-key-id', title: 'Alibaba Cloud AccessKey ID (LTAI) hardcoded',
    pattern: /\bLTAI[A-Za-z0-9]{12,20}\b/,
    description: 'An Alibaba Cloud AccessKey ID is hardcoded and its AccessKey secret usually sits next to it. Together they call Alibaba Cloud APIs with the permissions of the RAM user.',
    remediation: fix('the Alibaba Cloud RAM console') + ' Prefer RAM roles and STS tokens for workloads.',
    tests: {
      bad: [{ lang: 'python', code: 'client = AcsClient("LTAI' + fill(20) + '", secret, "cn-hangzhou")' }, { lang: 'yaml', code: 'access_key_id: LTAI' + fill(16) }],
      good: [{ lang: 'python', code: 'client = AcsClient(os.environ["ALIBABA_CLOUD_ACCESS_KEY_ID"], secret, "cn-hangzhou")' }, { lang: 'yaml', code: 'access_key_id: ${ALIBABA_CLOUD_ACCESS_KEY_ID}' }]
    }
  },
  {
    id: 'secret-cloudflare-api-token', title: 'Cloudflare API token or global API key hardcoded', confidence: 'medium',
    pattern: Ri(/(?<![a-z0-9])(?:cloudflare|cf)_?api_?(?:token|key)["']?\s*(?:=>|:=|[:=])\s*["']?/, NP, /(?:[a-z0-9_-]{40}|[a-f0-9]{37})(?![a-z0-9_-])/),
    description: 'A Cloudflare API token or global API key is assigned literally. It can change DNS records, TLS settings and Workers, which allows traffic interception for every zone it covers.',
    remediation: fix('the Cloudflare dashboard (My Profile, API Tokens)') + ' Use scoped API tokens instead of the global key.',
    tests: {
      bad: [{ lang: 'config', code: 'CLOUDFLARE_API_TOKEN=' + fill(40) }, 'const cfApiKey = "' + fill(37, HEX) + '";'],
      good: [{ lang: 'config', code: 'CLOUDFLARE_API_TOKEN=${CLOUDFLARE_API_TOKEN}' }, 'const cfApiKey = process.env.CF_API_KEY;']
    }
  },
  {
    id: 'secret-datadog-api-key', title: 'Datadog API or application key hardcoded', confidence: 'medium',
    pattern: Ri(/(?<![a-z0-9])(?:dd|datadog)_?(?:api|app(?:lication)?)_?key["']?\s*(?:=>|:=|[:=])\s*["']?/, NP, /(?:[a-f0-9]{40}|[a-f0-9]{32})(?![a-z0-9])/),
    description: 'A Datadog API key (32 hex) or application key (40 hex) is assigned literally. API keys submit forged metrics and logs; application keys read all monitoring data and change monitors.',
    remediation: fix('Datadog (Organization settings, API and Application keys)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'DD_API_KEY=' + fill(32, HEX) }, { lang: 'python', code: 'datadog_app_key = "' + fill(40, HEX) + '"' }],
      good: [{ lang: 'config', code: 'DD_API_KEY=${DD_API_KEY}' }, { lang: 'python', code: 'datadog_app_key = os.environ["DD_APP_KEY"]' }]
    }
  },
  {
    id: 'secret-heroku-api-key', title: 'Heroku API key hardcoded', confidence: 'medium',
    pattern: Ri(/(?<![a-z0-9])heroku_?(?:api_?)?(?:key|token)["']?\s*(?:=>|:=|[:=])\s*["']?/, NP, /(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|HRKU-[A-Za-z0-9_-]{20,})(?![a-z0-9-])/),
    description: 'A Heroku API key is assigned literally. It deploys code, reads config vars (which hold the other secrets of the apps) and scales or deletes apps.',
    remediation: fix('the Heroku dashboard (Account settings, API key)') + '',
    tests: {
      bad: [{ lang: 'config', code: 'HEROKU_API_KEY=' + UUID }, 'const herokuApiKey = "' + UUID + '";'],
      good: [{ lang: 'config', code: 'HEROKU_API_KEY=${HEROKU_API_KEY}' }, 'const herokuApiKey = process.env.HEROKU_API_KEY;']
    }
  },
  {
    id: 'secret-azure-devops-pat', title: 'Azure DevOps personal access token hardcoded', confidence: 'medium',
    pattern: Ri(/(?<![a-z0-9])(?:azure_?devops(?:_ext)?_?pat|ado_?pat|azdo_?(?:pat|token)|vsts_?(?:pat|token))["']?\s*(?:=>|:=|[:=])\s*["']?/, NP, /(?:[a-z2-7]{52}|[a-z0-9]{84})(?![a-z0-9])/),
    description: 'An Azure DevOps personal access token is assigned literally. It acts as the user on repositories, pipelines, artifacts and variable groups of the organization.',
    remediation: fix('Azure DevOps (User settings, Personal access tokens)') + ' Use System.AccessToken or workload identity federation in pipelines.',
    tests: {
      bad: [{ lang: 'config', code: 'AZURE_DEVOPS_EXT_PAT=' + fill(52, B32) }, { lang: 'powershell', code: '$adoPat = "' + fill(52, B32) + '"' }],
      good: [{ lang: 'config', code: 'AZURE_DEVOPS_EXT_PAT=$(System.AccessToken)' }, { lang: 'powershell', code: '$adoPat = $env:AZURE_DEVOPS_EXT_PAT' }]
    }
  },
]));

// ---------------------------------------------------------------- private keys and key material
const PEM = (kind) => '-----BEGIN ' + (kind ? kind + ' ' : '') + 'PRIVATE' + ' KEY-----';
const PEM_END = (kind) => '-----END ' + (kind ? kind + ' ' : '') + 'PRIVATE' + ' KEY-----';
const b64 = (s) => Buffer.from(s).toString('base64');
const HARDHAT0 = 'ac0974bec39a17e3' + '6ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80';
rules.push(...makeRuleSet(KEYS, [
  {
    id: 'secret-gcp-service-account-key', title: 'Google Cloud service account private key embedded', severity: 'critical',
    pattern: /["']private_key["']\s*:\s*["']-----BEGIN (?:RSA )?PRIVATE KEY-----\\n[A-Za-z0-9+\/=]{40}/,
    description: 'A Google Cloud service account key (the private_key of a credentials JSON) is embedded in the code or repository. It authenticates as the service account with all of its IAM roles until the key is deleted.',
    remediation: 'Delete the key in IAM (Service accounts, Keys), use workload identity or attached service accounts instead of key files, and purge the file from the git history.',
    tests: {
      bad: [{ lang: 'json', code: '{ "type": "service_' + 'account", "private_key_id": "' + fill(40, HEX) + '", "private_key": "' + PEM() + '\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC' + fill(40) + '\\n' + PEM_END() + '\\n" }' }, { lang: 'python', code: 'creds = {"type": "service_' + 'account", "private_key": "' + PEM() + '\\nMIIE' + fill(60) + '\\n"}' }],
      good: [{ lang: 'json', code: '{ "type": "service_' + 'account", "private_key": "' + PEM() + '\\n...\\n' + PEM_END() + '\\n" }' }, { lang: 'python', code: 'creds = service_account.Credentials.from_service_account_file(os.environ["GOOGLE_APPLICATION_CREDENTIALS"])' }]
    }
  },
  {
    id: 'secret-private-key-block-config', title: 'PEM private key embedded in configuration or script', severity: 'critical', languages: NOT_CORE,
    spansLines: true, windowSize: 6,
    pattern: /-----BEGIN (?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED|PGP) )?PRIVATE KEY(?: BLOCK)?-----(?:[\s"'|+,;]|\\[rn]){0,60}(?:[A-Za-z-]{2,30}: [^\n"'\\]{1,80}(?:\\r)?(?:\\n|\n)(?:[\s"'|+,;]|\\[rn]){0,60}){0,3}[A-Za-z0-9+\/]{40}/,
    description: 'A PEM private key with its key material is embedded in a manifest, IaC file or script. Anyone who reads the repository can impersonate the server or user, decrypt traffic or sign as the key owner.',
    remediation: 'Remove the key, generate a new key pair, and mount private keys from a secret store (Kubernetes Secret created out of band, Vault, cloud KMS or secret manager) at deploy time.',
    tests: {
      bad: [{ lang: 'yaml', code: 'stringData:\n  tls.key: |\n    ' + PEM('RSA') + '\n    MIIEpAIBAAKCAQEA' + fill(48) + '\n    ' + PEM_END('RSA') }, { lang: 'terraform', code: 'private_key = <<EOF\n' + PEM('OPENSSH') + '\nb3BlbnNzaC1rZXktdjEAAAAA' + fill(40) + '\n' + PEM_END('OPENSSH') + '\nEOF' }],
      good: [{ lang: 'yaml', code: 'stringData:\n  tls.key: |\n    ' + PEM() + '\n    ...\n    ' + PEM_END() }, { lang: 'terraform', code: 'private_key = file(var.private_key_path)' }]
    }
  },
  {
    id: 'secret-base64-private-key', title: 'Base64 encoded PEM private key embedded', severity: 'critical',
    pattern: /\bLS0tLS1CRUdJTi[A-Za-z0-9+\/]{0,40}?(?:UFJJVkFURSBLRV|BSSVZBVEUgS0VZ|QUklWQVRFIEtFW)[A-Za-z0-9+\/]{20,}/,
    description: 'A base64 encoded PEM private key (LS0tLS1CRUdJTi...) is embedded, typically in a kubeconfig client-key-data, a Kubernetes Secret or an environment variable. Base64 is not encryption: the key is fully exposed.',
    remediation: 'Rotate the key pair or client certificate, keep kubeconfigs and Secret manifests out of the repository, and use a secret store or sealed or external secrets instead.',
    tests: {
      bad: [{ lang: 'yaml', code: '    client-key-data: ' + b64(PEM('RSA') + '\nMIIEpAIBAAKCAQEA' + fill(64) + '\n' + PEM_END('RSA') + '\n') }, 'const key = Buffer.from("' + b64(PEM() + '\nMIIEvQIBADANBg' + fill(64) + '\n') + '", "base64");'],
      good: [{ lang: 'yaml', code: '    client-certificate-data: ' + b64('-----BEGIN CERTIFICATE-----\nMIIC' + fill(64) + '\n-----END CERTIFICATE-----\n') }, 'const key = Buffer.from(process.env.TLS_KEY_B64, "base64");']
    }
  },
  {
    id: 'secret-putty-private-key', title: 'PuTTY private key file (PPK) embedded',
    pattern: /PuTTY-User-Key-File-[23]:\s*(?:ssh-(?:rsa|dss|ed25519|ed448)|ecdsa-sha2-nistp\d{3})/,
    description: 'A PuTTY private key file is committed or embedded. Unless it is passphrase protected, anyone with the repository can log in to every server that trusts the key.',
    remediation: 'Remove the key from the authorized_keys of every server, generate a new key pair, and keep private keys in an SSH agent or secret store, never in the repository.',
    tests: {
      bad: [{ lang: 'config', code: 'PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: deploy@acme' }, { lang: 'yaml', code: 'ppk: |\n  PuTTY-User-Key-File-2: ssh-rsa\n  Encryption: none' }],
      good: [{ lang: 'config', code: 'IdentityFile ~/.ssh/deploy_ed25519' }, 'const header = "PuTTY-User-Key-File-";']
    }
  },
  {
    id: 'secret-age-secret-key', title: 'age encryption secret key (AGE-SECRET-KEY-1) hardcoded',
    pattern: /\bAGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}\b/,
    description: 'An age (or SOPS age) secret key is hardcoded. It decrypts every file and SOPS secret encrypted to the matching recipient.',
    remediation: 'Generate a new age identity, re-encrypt the secrets to the new recipient, and supply the identity through SOPS_AGE_KEY_FILE from a secret store.',
    tests: {
      bad: [{ lang: 'config', code: 'SOPS_AGE_KEY=AGE-SECRET-KEY-1' + fill(58, 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L') }, 'const identity = "AGE-SECRET-KEY-1' + fill(58, 'QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L') + '";'],
      good: [{ lang: 'config', code: 'SOPS_AGE_KEY_FILE=/run/secrets/age.key' }, 'const recipient = "age1' + fill(58, 'qpzry9x8gf2tvdw0s3jn54khce6mua7l') + '";']
    }
  },
  {
    id: 'secret-hex-private-key', title: 'Hex encoded wallet or signing private key hardcoded', severity: 'critical',
    pattern: Ri(/(?<![a-z0-9])(?:private_?key|priv_?key|deployer_?key|wallet_?key|signer_?key|eth_?key)["']?\s*(?:=>|:=|[:=])\s*["']?(?:0x)?(?!ac0974bec39a17e3)[a-f0-9]{64}(?![a-z0-9])|\baccounts\s*:\s*\[\s*["'](?:0x)?(?!ac0974bec39a17e3)[a-f0-9]{64}["']/),
    description: 'A 32 byte hex private key (Ethereum wallet, deployer or signing key) is hardcoded. Whoever reads it controls the wallet funds and every contract role held by that address.',
    remediation: 'Move funds and contract roles to a new key, load deployer keys from an encrypted keystore, hardware wallet or secret manager, and use the public Hardhat or Anvil test keys only for local networks.',
    tests: {
      bad: ['module.exports = { networks: { mainnet: { url: RPC_URL, accounts: ["0x' + fill(64, HEX) + '"] } } };', { lang: 'config', code: 'PRIVATE_KEY=0x' + fill(64, HEX) }],
      good: ['module.exports = { networks: { mainnet: { url: RPC_URL, accounts: [process.env.DEPLOYER_PRIVATE_KEY] } } };', { lang: 'config', code: 'PRIVATE_KEY=0x' + HARDHAT0 }]
    }
  },
  {
    id: 'secret-wallet-mnemonic', title: 'Wallet seed phrase (mnemonic) hardcoded', severity: 'critical',
    pattern: Ri(/(?<![a-z0-9])(?:mnemonic|seed_?phrase|recovery_?phrase|secret_?phrase)["']?\s*(?:=>|:=|[:=])\s*["'](?!test test test)(?:[a-z]{3,8} ){11,23}[a-z]{3,8}["']/),
    description: 'A 12 to 24 word wallet seed phrase is hardcoded. It derives every private key of the wallet, so anyone who reads it can drain all of its accounts.',
    remediation: 'Treat the wallet as compromised: move funds and roles to a new wallet, and load mnemonics only from an encrypted keystore or secret manager at runtime.',
    tests: {
      bad: ['const mnemonic = "cargo velvet orbit lunar ripple timber walnut frost glide hazard museum quarry";', { lang: 'config', code: 'MNEMONIC="cargo velvet orbit lunar ripple timber walnut frost glide hazard museum quarry"' }],
      good: ['const mnemonic = process.env.MNEMONIC;', 'const hardhat = { mnemonic: "test test test test test test test test test test test junk" };']
    }
  },
]));

// ---------------------------------------------------------------- credentials in URLs, connection strings and command lines
const KW_PH = /(?![$%{<*\[]|(?:password|passwd|pass|pwd|secret|changeme|change_me|changeit|example|dummy|placeholder|redacted|your[_-]?\w{0,20}|x{3,}|\.{3})(?![\w-]))/;
const HOSTOK = /(?!localhost\b|127\.0\.0\.1\b|0\.0\.0\.0\b|\[::1\]|host\.docker\.internal\b|[\w.-]{0,100}\bexample\.(?:com|org|net)\b)[\w.\[\]-]{1,253}/;
const GIT_HOSTS = /(?:github\.com|gitlab\.com|bitbucket\.org|dev\.azure\.com|visualstudio\.com|codeberg\.org|gitea\.com)\b/;
const urlCred = (scheme) => Ri(/(?<![\w+.-])/, scheme, /:\/\/[^\s:@\/"'`<>{}$]{0,64}:/, KW_PH, /[^\s:@\/"'`<>]{1,128}@/, HOSTOK);
const urlRule = (id, name, scheme, gain, bad, good) => ({
  id, title: name + ' connection URL with embedded password',
  pattern: urlCred(scheme),
  description: 'A ' + name + ' URL carries a literal password (scheme://user:password@host). Anyone who reads the code, logs or crash reports gets ' + gain + '.',
  remediation: 'Build the URL from an environment variable or secret manager value (DATABASE_URL style), rotate the password, and use IAM or certificate authentication where the service supports it.',
  tests: { bad, good }
});
rules.push(...makeRuleSet({ ...CRED, cwe: 'CWE-259' }, [
  urlRule('secret-postgres-url-password', 'PostgreSQL', /postgres(?:ql)?(?:\+\w{1,20})?/, 'direct read and write access to the database',
    ['const db = new Pool({ connectionString: "postgres://app:S3cr3t-Pa55@db.internal.acme.io:5432/app" });', { lang: 'config', code: 'DATABASE_URL=postgresql://app:Zq8vT2mW@prod-db.acme.io:5432/app' }],
    ['const db = new Pool({ connectionString: process.env.DATABASE_URL });', { lang: 'config', code: 'DATABASE_URL=postgres://postgres:postgres@localhost:5432/app_test' }, 'const url = `postgres://app:${process.env.DB_PASSWORD}@db:5432/app`;']),
  urlRule('secret-mysql-url-password', 'MySQL or MariaDB', /(?:mysql|mariadb)(?:2|x)?(?:\+\w{1,20})?/, 'direct read and write access to the database',
    [{ lang: 'python', code: 'engine = create_engine("mysql+pymysql://report:Vt5-qL9x@mysql.internal:3306/sales")' }, { lang: 'yaml', code: 'url: mysql://shop:Rk2!w8Qz@10.0.4.12:3306/shop' }],
    [{ lang: 'python', code: 'engine = create_engine(os.environ["DATABASE_URL"])' }, { lang: 'yaml', code: 'url: mysql://root:password@db:3306/app' }]),
  urlRule('secret-mongodb-url-password', 'MongoDB', /mongodb(?:\+srv)?/, 'access to every database the user can reach',
    ['await mongoose.connect("mongodb+srv://api:Mx82kQ-z@cluster0.ab1cd.mongodb.net/shop?retryWrites=true");', { lang: 'json', code: '{ "mongoUri": "mongodb://admin:Pq9z-4kLw@mongo-0.mongo:27017/admin" }' }],
    ['await mongoose.connect(process.env.MONGODB_URI);', 'await mongoose.connect("mongodb+srv://api:<password>@cluster0.ab1cd.mongodb.net/shop");']),
  urlRule('secret-redis-url-password', 'Redis', /rediss?/, 'every cached session, token and queue entry, and often code execution through Redis commands',
    ['const redis = new Redis("rediss://:Hq7-mZ82kLp@cache.acme.io:6380/0");', { lang: 'config', code: 'REDIS_URL=redis://default:Tw4kQ9zM@redis-12345.cloud.redislabs.com:12345' }],
    ['const redis = new Redis(process.env.REDIS_URL);', { lang: 'config', code: 'REDIS_URL=redis://localhost:6379/0' }]),
  urlRule('secret-amqp-url-password', 'AMQP (RabbitMQ)', /amqps?/, 'the ability to read, inject and delete queued messages',
    ['const conn = await amqp.connect("amqps://orders:Tz9-wQ4k@mq.acme.io:5671/prod");', { lang: 'yaml', code: 'broker_url: amqp://celery:Lk2w8Qz7@rabbitmq.prod.svc:5672/' }],
    ['const conn = await amqp.connect(process.env.AMQP_URL);', { lang: 'yaml', code: 'broker_url: amqp://guest:guest@localhost:5672/' }]),
  urlRule('secret-ftp-url-password', 'FTP or SFTP', /s?ftps?/, 'read and write access to the file server',
    ['const ftpUrl = "ftp://backup:Kp4-z8Qw@files.acme.io/nightly/";', { lang: 'python', code: 'urllib.request.urlretrieve("ftps://partner:Qz8-mK3w@ftp.partner.io/export.csv", "export.csv")' }],
    ['const ftpUrl = "ftp://files.acme.io/pub/";', { lang: 'python', code: 'ftp.login(user=os.environ["FTP_USER"], passwd=os.environ["FTP_PASSWORD"])' }]),
  {
    id: 'secret-http-basic-auth-url', title: 'HTTP URL with embedded username and password', confidence: 'medium',
    pattern: Ri(/(?<![\w+.-])https?:\/\/[^\s:@\/"'`<>{}$]{1,64}:/, KW_PH, /[^\s:@\/"'`<>]{1,128}@/, '(?![\\w.-]{0,100}?' + GIT_HOSTS.source + ')', HOSTOK),
    description: 'An http(s) URL embeds a literal password (https://user:password@host). The credential leaks through code, logs, proxies and browser history, and grants whatever the account can do on that service.',
    remediation: 'Pass credentials in an Authorization header built from secrets at runtime, or use a credential helper, and rotate the password.',
    tests: {
      bad: ['const feed = await fetch("https://reporter:Lm93-qZx@reports.acme.io/feed.xml");', { lang: 'config', code: 'PIP_INDEX_URL=https://ci:Wd8!kQ2z@nexus.acme.io/repository/pypi/simple' }],
      good: ['const feed = await fetch("https://reports.acme.io/feed.xml", { headers: { Authorization: authHeader } });', { lang: 'config', code: 'PIP_INDEX_URL=https://${NEXUS_USER}:${NEXUS_PASSWORD}@nexus.acme.io/repository/pypi/simple' }, 'const docs = "https://user:password@api.example.com/v1";']
    }
  },
  {
    id: 'secret-git-credentials-url', title: 'Git remote URL with embedded credentials', cwe: 'CWE-798',
    pattern: Ri(/(?<![\w+.-])https?:\/\/[^\s:@\/"'`<>{}$]{1,64}:/, KW_PH, /[^\s:@\/"'`<>]{1,128}@(?:[\w-]+\.)?/, GIT_HOSTS),
    description: 'A Git hosting URL embeds a password or token (as in .git-credentials or a clone URL). It gives access to the private repositories of the account and ends up in .git/config, CI logs and process lists.',
    remediation: 'Use a credential helper, SSH deploy keys or the CI provided token variable (https://x-access-token:${TOKEN}@...), and revoke the leaked token or app password.',
    tests: {
      bad: [{ lang: 'config', code: 'https://acme-bot:' + 'ghp_' + fill(36) + '@github.com' }, { lang: 'shell', code: 'git clone https://deploy:Wq82-vLp4@gitlab.com/acme/infra.git' }],
      good: [{ lang: 'shell', code: 'git clone "https://x-access-token:${GITHUB_TOKEN}@github.com/acme/app.git"' }, { lang: 'shell', code: 'git clone https://github.com/acme/app.git' }]
    }
  },
  {
    id: 'secret-jdbc-url-password', title: 'JDBC URL with embedded password',
    pattern: Ri(/\bjdbc:[a-z0-9]{2,20}:[^\s"'<>]{0,300}?[?;&:]password=/, KW_PH, /[^&;\s"'<>]{1,128}|\bjdbc:oracle:thin:[\w$#.-]{1,64}\//, KW_PH, /[^@\s"'<>\/]{1,128}@/),
    description: 'A JDBC URL carries a literal database password (password= parameter or Oracle user/password@ form). It gives direct access to the database to anyone who reads the code or configuration.',
    remediation: 'Remove the password from the URL, pass it through DataSource properties read from the environment or a secret manager, and rotate it.',
    tests: {
      bad: [{ lang: 'java', code: 'String url = "jdbc:mysql://db.acme.io:3306/shop?user=shop&password=Wv9rT4kq&useSSL=true";' }, { lang: 'yaml', code: 'url: jdbc:sqlserver://sql01:1433;databaseName=hr;user=hr_app;password=Hr-2024-xK9' }, { lang: 'java', code: 'String url = "jdbc:oracle:thin:scott/T1ger-prod@db01:1521:orcl";' }],
      good: [{ lang: 'java', code: 'String url = "jdbc:mysql://db.acme.io:3306/shop?useSSL=true";' }, { lang: 'yaml', code: 'url: jdbc:postgresql://db:5432/app?user=app&password=${DB_PASSWORD}' }]
    }
  },
  {
    id: 'secret-adonet-connection-string-password', title: 'Connection string with hardcoded Password or Pwd', languages: ALL.filter((l) => l !== 'sql'),
    pattern: Ri(/(?:^|[;"'\s])(?:user\s?id|uid|user(?:name)?)\s*=\s*[^;"'\n]{1,64};\s*(?:password|pwd)\s*=\s*/, KW_PH, /[^;"'\s]{1,128}|(?:^|[;"'\s])(?:password|pwd)\s*=\s*/, KW_PH, /[^;"'\s]{1,128};[^"'\n]{0,200}?(?:user\s?id|uid)\s*=/),
    description: 'An ADO.NET or ODBC style connection string (User ID=...;Password=...) contains a literal password. It grants direct access to the database server to anyone who reads it.',
    remediation: 'Use Integrated Security or managed identities, or inject the password from user secrets, environment variables or Key Vault, and rotate it.',
    tests: {
      bad: ['const conn = "Server=sql.acme.io;Database=app;User Id=app_user;Password=Qx7vR2mL9p;";', { lang: 'csharp', code: 'var cs = "Data Source=db01;Initial Catalog=Sales;User ID=sa;Password=Pr0d-Sa-2024;";' }, { lang: 'xml', code: '<add name="Db" connectionString="Password=Kq83zP;Persist Security Info=True;User ID=sa;Initial Catalog=App;Data Source=db01" />' }],
      good: ['const conn = "Server=sql.acme.io;Database=app;Integrated Security=true;";', { lang: 'csharp', code: 'var cs = $"Server=db01;Database=Sales;User Id={user};Password={password};";' }]
    }
  },
  {
    id: 'secret-go-dsn-password', title: 'Go SQL DSN with hardcoded password',
    pattern: Ri(/["'`=\s][\w.-]{0,64}:/, KW_PH, /[^\s:@\/"'`<>]{1,128}@tcp\((?!localhost\b|127\.0\.0\.1\b|\[?::1)[^)\s"'`]{1,200}\)/),
    description: 'A Go database DSN (user:password@tcp(host)/db) contains a literal password. It grants direct access to the database to anyone who reads the code.',
    remediation: 'Build the DSN with mysql.Config from values read from the environment or a secret manager, and rotate the password.',
    tests: {
      bad: [{ lang: 'go', code: 'db, err := sql.Open("mysql", "app:Tq84-zKw@tcp(mysql.internal:3306)/orders?parseTime=true")' }, { lang: 'yaml', code: 'dsn: "orders:Vb2k9Qw@tcp(10.0.3.7:3306)/orders"' }],
      good: [{ lang: 'go', code: 'dsn := fmt.Sprintf("%s:%s@tcp(%s)/orders", user, pass, host)' }, { lang: 'go', code: 'db, err := sql.Open("mysql", "root:password@tcp(127.0.0.1:3306)/test")' }]
    }
  },
]));

// ---------------------------------------------------------------- secrets in configuration formats
// key names that hold secrets, the key has to end with one of them
// (DB_PASSWORD, apiKey, client.secret)
const CFG_KEY = /(?:[pP]ass(?:word|wd|phrase)|PASS(?:WORD|WD|PHRASE)|(?<![A-Za-z])pass|(?<![A-Z])Pass|(?<![A-Za-z])PASS|[pP]wd|PWD|[sS]ecret(?:[_.-]?[kK]ey(?:[_.-]?[bB]ase)?)?|SECRET(?:[_.-]?KEY(?:[_.-]?BASE)?)?|[tT]oken|TOKEN|[aA]pi[_.-]?[kK]ey|API[_.-]?KEY|[aA]ccess[_.-]?[kK]ey|ACCESS[_.-]?KEY|[pP]rivate[_.-]?[kK]ey|PRIVATE[_.-]?KEY|[cC]lient[_.-]?[sS]ecret|CLIENT[_.-]?SECRET)/;
// value can't be empty, a reference (${VAR}, $(VAR), %VAR%, {{ }}, <...>, !Ref,
// @KeyVault, ENC(), vault:), a path or a placeholder word
const VAL_PH = /(?![$%{<*&!@|>\[~(\/]|\.\.?\/|ENC\(|vault:|ref\+|arn:aws|sm:\/\/|[xX*.#?]{3}|(?:[yY]our|YOUR|[mM]y|MY)[_-]|(?:[eE]xample|EXAMPLE|[dD]ummy|DUMMY|[cC]hange_?[mM]e|CHANGE_?ME|changeit|[pP]laceholder|PLACEHOLDER|[rR]edacted|REDACTED|[rR]eplace_?[mM]e|REPLACE_?ME|[tT]odo|TODO|TBD|FIXME|[nN]one|NONE|[nN]ull|NULL|nil|[tT]rue|TRUE|[fF]alse|FALSE|[yY]es|[nN]o|undefined|[pP]assword|PASSWORD|[sS]ecret|SECRET|[tT]oken|TOKEN|string|str|text|required|optional|hidden|masked|sensitive|empty|blank|[tT]est|TEST|read|write|read-all|write-all|latest)(?![\w-])|[~^>=<]{0,2}v?\d+(?:\.(?:\d+|x|\*)){1,3}(?:-[\w.]+)?(?:\+[\w.]+)?(?=["'\s,;}\]]|$))/;
const VAL_CT = /(?![^\s"'<>]{0,80}?(?:[eE]xample|EXAMPLE|[xX]{4}|\*{3}|[cC]hange_?[mM]e|CHANGE_?ME|[dD]ummy|DUMMY|[pP]laceholder|PLACEHOLDER|[rR]edacted|REDACTED|[yY]our[_-]|YOUR[_-]|\$\{|\{\{))/;
// secret-looking value: a lowercase word (admin, letmein) or anything with a
// digit or symbol. Capitalized words (UI labels, translations) are skipped.
const VAL = /(?:[a-z]{4,40}(?=["'\s,;}\]<]|$)|(?=[^\s"'<>]{0,120}?[0-9!@#$%^&*+=?~])[^\s"'<>]{4,200})/;
const CFG = { ...CRED, cwe: 'CWE-260', confidence: 'medium' };
const cfgFix = 'Replace the literal with a reference resolved at deploy time (environment variable, ${VAR} placeholder, Kubernetes Secret, Vault or cloud secret manager), rotate the credential and purge it from the git history.';
rules.push(...makeRuleSet(CFG, [
  {
    id: 'secret-config-file-password', title: 'Password or secret hardcoded in .env, .properties, .ini or .toml file', languages: ['config'],
    pattern: R(/^\s*(?:export\s+)?["']?[\w.-]{0,80}?/, CFG_KEY, /["']?\s*[=:]\s*["']?/, VAL_PH, VAL_CT, VAL),
    description: 'A configuration file assigns a literal password, token or API key. Config files are committed, copied into images and shared, so the credential reaches everyone with repository or artifact access.',
    remediation: cfgFix,
    tests: {
      bad: ['spring.datasource.password=Pr0d-Db!2024', '[pypi]\nusername = acme\npassword = Hx8-kq2Lm9', 'export SESSION_SECRET=keyboard cat'],
      good: ['spring.datasource.password=${DB_PASSWORD}', 'PASSWORD_MIN_LENGTH=12', 'login.password=Passwort', 'DB_PASSWORD=', 'API_KEY=your_api_key_here']
    }
  },
  {
    id: 'secret-yaml-password', title: 'Password or secret hardcoded in YAML configuration', languages: ['yaml'],
    pattern: R(/^\s*(?:-\s+)?(?![Ee]xisting|EXISTING)["']?[\w.-]{0,80}?/, CFG_KEY, /["']?\s*:\s+["']?/, VAL_PH, VAL_CT, VAL, '|^\\s*-\\s+["\']?[\\w.-]{0,80}?', CFG_KEY, /\s*=\s*/, VAL_PH, VAL_CT, VAL),
    description: 'A YAML file (application config, Compose file, Kubernetes Secret, Helm values, CI pipeline) assigns a literal password, token or API key that everyone with repository access can read.',
    remediation: cfgFix + ' In CI use the platform secret store (${{ secrets.NAME }}).',
    tests: {
      bad: ['spring:\n  datasource:\n    password: Pr0d-Db!2024', 'environment:\n  - POSTGRES_PASSWORD=Pg-2024-xQ9', 'stringData:\n  api-key: ' + 'c2stbGl2ZS1hYmMxMjM='],
      good: ['    password: ${DB_PASSWORD}', '  POSTGRES_PASSWORD: example', '  password: "{{ vault_db_password }}"', '  existingSecret: postgres-credentials-2024', 'MasterUserPassword: !Ref DBPassword', 'password: Passwort', 'permissions:\n  id-token: write', '  jsonwebtoken: ^9.0.2']
    }
  },
  {
    id: 'secret-json-password', title: 'Password or secret hardcoded in JSON configuration', languages: ['json'],
    pattern: R(/"[\w.-]{0,80}?/, CFG_KEY, /"\s*:\s*"/, VAL_PH, VAL_CT, VAL, /"/),
    description: 'A JSON configuration file (appsettings.json, config.json, local settings) assigns a literal password, token or API key that everyone with repository or package access can read.',
    remediation: cfgFix + ' For .NET use user secrets in development and Key Vault references in production.',
    tests: {
      bad: ['{ "Smtp": { "Host": "smtp.acme.io", "Password": "Sm7p!Relay2024" } }', '{ "api_key": "a8f3k29dk3lq0" }'],
      good: ['{ "Smtp": { "Password": "" } }', '{ "password": "Contraseña" }', '{ "apiKey": "@Microsoft.KeyVault(SecretUri=https://kv.vault.azure.net/secrets/api)" }', '{ "password": "string" }', '{ "dependencies": { "jsonwebtoken": "9.0.2", "csrf-token": "^1.4.0" } }']
    }
  },
  {
    id: 'secret-xml-password', title: 'Password or secret hardcoded in XML configuration', languages: ['xml'],
    pattern: R(/<(?:[\w-]+:)?[\w.-]{0,60}?/, CFG_KEY, />\s*/, VAL_PH, VAL_CT, VAL, /\s*<\/|\s[\w.:-]{0,60}?/, CFG_KEY, /\s*=\s*"/, VAL_PH, VAL_CT, VAL, /"|(?:key|name)\s*=\s*"[\w.:-]{0,60}?/, CFG_KEY, /"\s+value\s*=\s*"/, VAL_PH, VAL_CT, VAL, /"|name\s*=\s*"[\w.:-]{0,60}?/, CFG_KEY, /"[^>]{0,100}>\s*/, VAL_PH, VAL_CT, VAL, /\s*<\//),
    description: 'An XML configuration (Maven settings.xml, web.config appSettings, Spring beans, Android resources) contains a literal password, token or API key that everyone with repository or package access can read.',
    remediation: cfgFix + ' Maven supports ${env.NAME}; .NET supports configuration builders and Key Vault.',
    tests: {
      bad: ['<server>\n  <id>nexus</id>\n  <password>Nx-2024!deploy</password>\n</server>', '<add key="StripeApiKey" value="rk9Fq2LmZ7xW" />', '<property name="password" value="Spr1ng!Db" />', '<string name="maps_api_key">k8Fq2LmZ7xW9pR</string>'],
      good: ['<password>${env.NEXUS_PASSWORD}</password>', '<add key="StripeApiKey" value="" />', '<string name="password">Passwort</string>', '<input type="password" autocomplete="current-password" />']
    }
  },
  {
    id: 'secret-terraform-password', title: 'Password or secret hardcoded in Terraform', languages: ['terraform'], cwe: 'CWE-259',
    pattern: R(/^\s*[\w-]{0,60}?(?:password|passwd|secret|secret_key|secret_string|access_key|token|api_key|apikey|client_secret|auth_token|sas_token)\s*=\s*"/, VAL_PH, VAL_CT, VAL, /"/),
    description: 'A Terraform resource or provider argument is set to a literal password, key or token. The value is committed and also stored in plain text in the state file.',
    remediation: 'Use variables marked sensitive fed from the CI secret store, random_password resources or data sources that read Vault or the cloud secret manager, and rotate the credential.',
    tests: {
      bad: ['resource "aws_db_instance" "main" {\n  username = "admin"\n  password = "Sup3rS3cret!"\n}', 'provider "aws" {\n  secret_key = "' + AWSK + '"\n}'],
      good: ['  password = var.db_password', '  password = random_password.db.result', '  password = "${var.db_password}"']
    }
  },
  {
    id: 'secret-terraform-variable-default', title: 'Terraform secret variable with a hardcoded default', languages: ['terraform'], cwe: 'CWE-259',
    spansLines: true, windowSize: 8,
    pattern: R(/\bvariable\s+"[\w-]{0,60}(?:password|passwd|secret|token|api_key|apikey|private_key|access_key|client_secret)"\s*\{[^}]{0,300}?\bdefault\s*=\s*"/, VAL_PH, VAL_CT, VAL, /"/),
    description: 'A Terraform variable meant for a secret declares a literal default value, so the secret is committed and silently used whenever the caller does not override it.',
    remediation: 'Remove the default, mark the variable sensitive = true and supply it from TF_VAR_ environment variables set by the CI secret store.',
    tests: {
      bad: ['variable "db_password" {\n  type    = string\n  default = "Pg-Prod-2024!"\n}'],
      good: ['variable "db_password" {\n  type      = string\n  sensitive = true\n}', 'variable "db_password" {\n  default = ""\n}']
    }
  },
  {
    id: 'secret-dockerfile-env-secret', title: 'Secret baked into a Docker image through ENV or ARG', languages: ['dockerfile'], cwe: 'CWE-798',
    pattern: R(/^\s*(?:ENV|ARG)\s+(?:[^\n]{0,300}?\s)?["']?[\w.-]{0,80}?/, CFG_KEY, /["']?(?:\s*=\s*|\s+)["']?/, VAL_PH, VAL_CT, VAL),
    description: 'A Dockerfile sets a literal password, token or key with ENV or ARG. The value is stored in the image layers and history, so anyone who can pull the image can read it with docker history or inspect.',
    remediation: 'Use BuildKit secret mounts (RUN --mount=type=secret) for build time secrets and inject runtime secrets from the orchestrator, then rotate the leaked value.',
    tests: {
      bad: ['ENV DB_PASSWORD=Pr0d-Db!2024', 'ENV NODE_ENV=production API_KEY=' + 'k8Fq2LmZ7xW9', 'ENV APP_SECRET s3cr3t-value-42'],
      good: ['ARG NPM_TOKEN', 'ENV DB_PASSWORD_FILE=/run/secrets/db_password', 'RUN --mount=type=secret,id=npm_token npm ci']
    }
  },
  {
    id: 'secret-netrc-password', title: 'Plain text password in .netrc credentials',
    pattern: R(/\b(?:machine\s+[\w.-]+|default)\s+login\s+\S+\s+password\s+/, VAL_PH, VAL_CT, VAL, '|^\\s*password\\s+', VAL_PH, VAL_CT, VAL, /\s*$/),
    description: 'A .netrc entry stores a plain text password or token for a host. Tools such as curl, git, pip and ftp send it automatically, and anyone who reads the file can log in to that host.',
    remediation: 'Keep .netrc out of the repository and images, generate it at runtime from a secret store with mode 600, or use a credential helper, and rotate the password.',
    tests: {
      bad: [{ lang: 'config', code: 'machine api.heroku.com login ci@acme.io password Hk82-zQw9pL' }, { lang: 'config', code: 'machine github.com\n  login acme-bot\n  password Gh-Pat-2024x' }, { lang: 'shell', code: 'echo "machine github.com login bot password Pw82-kQz" > ~/.netrc' }],
      good: [{ lang: 'config', code: 'machine api.heroku.com login ci@acme.io password ${HEROKU_API_KEY}' }, { lang: 'shell', code: 'printf "machine github.com login bot password %s\\n" "$GH_TOKEN" > ~/.netrc' }]
    }
  },
  {
    id: 'secret-docker-config-auth', title: 'Registry credentials in Docker config.json or dockerconfigjson', confidence: 'high',
    spansLines: true, windowSize: 10, prefilter: /"auths"|dockerconfigjson|"identitytoken"/,
    pattern: /"auths"\s*:\s*\{[\s\S]{0,300}?"auth"\s*:\s*"(?![$%{<*])[A-Za-z0-9+\/]{12,}={0,2}"|\.dockerconfigjson["']?\s*:\s*["']?eyJhdXRocyI6[A-Za-z0-9+\/=]{20,}|"identitytoken"\s*:\s*"[^"\s]{20,}"/,
    description: 'A Docker client config or Kubernetes dockerconfigjson secret contains registry credentials. The auth value is only base64 of user:password, so anyone who reads it can pull and push images.',
    remediation: 'Use docker credential helpers (credsStore or credHelpers), create image pull secrets from the CI secret store instead of committing them, and rotate the registry password or token.',
    tests: {
      bad: [{ lang: 'json', code: '{\n  "auths": {\n    "registry.acme.io": {\n      "auth": "' + b64('ci-bot:Rk82-pQz9wL') + '"\n    }\n  }\n}' }, { lang: 'yaml', code: 'data:\n  .dockerconfigjson: ' + b64('{"auths":{"ghcr.io":{"auth":"' + b64('bot:Tq9-kLm2') + '"}}}') }],
      good: [{ lang: 'json', code: '{\n  "auths": {\n    "ghcr.io": {}\n  },\n  "credsStore": "desktop"\n}' }, { lang: 'json', code: '{ "credHelpers": { "123456789012.dkr.ecr.us-east-1.amazonaws.com": "ecr-login" } }' }]
    }
  },
  {
    id: 'secret-redis-requirepass', title: 'Redis password hardcoded with requirepass or masterauth',
    pattern: R(/(?:^\s*|\s--)(?:requirepass|masterauth)\s+["']?/, VAL_PH, VAL_CT, VAL),
    description: 'A Redis server password is written literally in redis.conf or on the redis-server command line. Anyone who reads it can connect, dump all keys and often gain code execution through Redis features.',
    remediation: 'Load the password from a mounted secret (include a generated config file or use ACL files with hashed passwords), keep it out of command lines, and rotate it.',
    tests: {
      bad: [{ lang: 'config', code: 'requirepass Rd-2024!cache' }, { lang: 'yaml', code: '    command: redis-server --requirepass Rd82kQz9' }],
      good: [{ lang: 'config', code: 'requirepass ${REDIS_PASSWORD}' }, { lang: 'yaml', code: '    command: redis-server --requirepass "$REDIS_PASSWORD"' }]
    }
  },
]));

// ---------------------------------------------------------------- generic secrets for languages without a core generic rule
const EXTRA10 = ['objc', 'dart', 'vbnet', 'groovy', 'perl', 'lua', 'elixir', 'powershell', 'solidity', 'apex'];
const PWKEY = /(?:[pP]ass(?:word|wd|phrase)|PASS(?:WORD|WD|PHRASE)|[pP]wd|PWD)/;
const SECKEY = /(?:[sS]ecret(?:[_-]?[kK]ey(?:[_-]?[bB]ase)?)?|SECRET(?:_?KEY(?:_?BASE)?)?|[aA]pi[_-]?[kK]ey|API_?KEY|[aA](?:ccess|uth)[_-]?[tT]oken|(?:ACCESS|AUTH)_?TOKEN|[cC]lient[_-]?[sS]ecret|CLIENT_?SECRET|[pP]rivate[_-]?[kK]ey|PRIVATE_?KEY)/;
const ASSIGN = /(?![A-Za-z0-9])["']?\s*(?:[aA][sS]\s+[sS][tT][rR][iI][nN][gG]\s*)?(?:=>|:=|=|:)\s*@?["']/;
rules.push(...makeRuleSet({ ...CRED, confidence: 'medium' }, [
  {
    id: 'secret-generic-password-more-langs', title: 'Hardcoded password', languages: EXTRA10, cwe: 'CWE-259',
    pattern: R(/(?<![A-Za-z0-9])[@$]?\w{0,40}?/, PWKEY, ASSIGN, VAL_PH, VAL_CT, /[^"'\s]{4,}["']/),
    description: 'A variable, constant, map entry or parameter named like a password is assigned a string literal. Anyone with access to the source or the compiled artifact can read it and log in with it.',
    remediation: 'Read the password at runtime from the environment, the platform keychain or a secret manager (Named Credentials in Apex, Keychain in Objective-C, SecretManagement in PowerShell) and rotate it.',
    tests: {
      bad: ['NSString *password = @"Pr0d-Api!2024";', { lang: 'perl', code: 'my $password = \'S3cret-42\';' }, { lang: 'powershell', code: '$Password = "P@ssw0rd2024"' }, { lang: 'vbnet', code: 'Dim dbPassword As String = "Vb-Net!2024"' }, { lang: 'lua', code: 'local password = "luaPass99"' }],
      good: ['NSString *password = [keychain stringForKey:@"password"];', { lang: 'perl', code: 'my $password = $ENV{DB_PASSWORD};' }, { lang: 'powershell', code: '$Password = Read-Host -AsSecureString' }, { lang: 'dart', code: 'final password = Platform.environment[\'DB_PASSWORD\'];' }, { lang: 'groovy', code: 'def password = credentials(\'db-password\')' }]
    }
  },
  {
    id: 'secret-generic-api-key-more-langs', title: 'Hardcoded API key, token or client secret', languages: EXTRA10,
    pattern: R(/(?<![A-Za-z0-9])[@$]?\w{0,40}?/, SECKEY, ASSIGN, VAL_PH, VAL_CT, /[^"'\s]{6,}["']/),
    description: 'A variable, constant or map entry named like an API key, access token or client secret is assigned a string literal, exposing the credential to everyone with the source or the shipped artifact.',
    remediation: 'Load the value at runtime from the environment or a secret manager (Named Credentials or protected custom metadata in Apex, runtime config in Elixir releases) and rotate the exposed key.',
    tests: {
      bad: [{ lang: 'dart', code: 'const apiKey = \'k8Fq2LmZ7xW9pR\';' }, { lang: 'groovy', code: 'environment { API_KEY = \'gr8-k2Lm-Zq7xW\' }' }, { lang: 'apex', code: 'String clientSecret = \'Ap3x-Cl1ent-S3cret\';' }, { lang: 'elixir', code: 'config :app, App.Endpoint, secret_key_base: "' + fill(64) + '"' }],
      good: [{ lang: 'dart', code: 'const apiKey = String.fromEnvironment(\'API_KEY\');' }, { lang: 'apex', code: 'String clientSecret = settings.Client_Secret__c;' }, { lang: 'elixir', code: 'config :app, App.Endpoint, secret_key_base: System.fetch_env!("SECRET_KEY_BASE")' }]
    }
  },
  {
    id: 'secret-elixir-module-attribute', title: 'Secret hardcoded in an Elixir module attribute', languages: ['elixir'],
    pattern: R(/@\w{0,40}?(?:password|secret(?:_key(?:_base)?)?|api_key|token|access_token|private_key)\s+"/, VAL_PH, VAL_CT, /[^"\s]{4,}"/),
    description: 'An Elixir module attribute holds a literal password, token or key. Module attributes are compiled into the BEAM files, so the secret ships with every release.',
    remediation: 'Read secrets at runtime in config/runtime.exs with System.fetch_env!/1 or from a secret manager, and rotate the exposed value.',
    tests: {
      bad: ['@api_key "pk9Lm2Qz7xW4"', 'defmodule Pay do\n  @secret_key_base "' + fill(64) + '"\nend'],
      good: ['@api_key Application.compile_env(:pay, :api_key)', '@token_ttl 3600']
    }
  },
  {
    id: 'secret-powershell-securestring-plaintext', title: 'Plain text password converted with ConvertTo-SecureString', languages: ['powershell'], cwe: 'CWE-259', confidence: 'high',
    pattern: Ri(/\bConvertTo-SecureString\s+(?:-String\s+)?["'](?![$])[^"'\n]{4,}["'][^\n]{0,60}?-AsPlainText/),
    description: 'A literal password is turned into a SecureString with -AsPlainText. The secret is still in clear text in the script, its history and transcripts.',
    remediation: 'Retrieve credentials with Get-Secret (SecretManagement), Get-Credential or a managed identity, and rotate the exposed password.',
    tests: {
      bad: ['$cred = ConvertTo-SecureString "Adm1n!Pass" -AsPlainText -Force', '$sec = ConvertTo-SecureString -String \'Svc-2024!x\' -AsPlainText -Force'],
      good: ['$cred = ConvertTo-SecureString $env:SVC_PASSWORD -AsPlainText -Force', '$cred = Read-Host "Password" -AsSecureString']
    }
  },
]));

// ---------------------------------------------------------------- headers, command lines, JWTs, AWS key ids outside the core languages
const JWT = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' + '.' + Buffer.from('{"sub":"svc-backup","role":"admin","iat":1717000000}').toString('base64url') + '.' + fill(43);
const JWTIO = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9' + '.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ' + '.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';
rules.push(...makeRuleSet(CRED, [
  {
    id: 'secret-aws-access-key-id-config', title: 'AWS access key ID hardcoded in configuration or script', severity: 'critical', languages: NOT_CORE,
    pattern: /(?<![0-9A-Z])(?:AKIA|ASIA)[0-9A-Z]{16}(?![0-9A-Z])(?<!EXAMPLE)/,
    description: 'An AWS access key ID is hardcoded in a script, IaC or configuration file. The matching secret key is almost always stored next to it, giving API access to the AWS account.',
    remediation: fix('AWS IAM (deactivate and delete the access key)') + ' Prefer IAM roles and OIDC federation.',
    tests: {
      bad: ['export AWS_ACCESS_KEY_ID=AKIA' + fill(16, UPPER), { lang: 'yaml', code: 'aws_access_key_id: ASIA' + fill(16, UPPER) }],
      good: ['export AWS_ACCESS_KEY_ID="$(vault kv get -field=id aws/ci)"', { lang: 'yaml', code: 'aws_access_key_id: AKIAIOSFODNN7' + 'EXAMPLE' }]
    }
  },
  {
    id: 'secret-jwt-literal', title: 'Signed JSON Web Token hardcoded', severity: 'medium', confidence: 'medium',
    pattern: /(?<![\w.-])eyJ[A-Za-z0-9_-]{10,}\.eyJ(?!zdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIi)[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}/,
    description: 'A complete signed JWT is embedded in the code or configuration. Until it expires (some never do, such as Supabase service keys) anyone can replay it to call the API with its claims.',
    remediation: 'Issue tokens at runtime, load long lived service tokens from a secret manager, and revoke the leaked token or rotate its signing key.',
    tests: {
      bad: ['const token = "' + JWT + '";', { lang: 'config', code: 'SUPABASE_SERVICE_ROLE_KEY=' + JWT }],
      good: ['const token = jwt.sign(payload, signingKey, { expiresIn: "15m" });', 'const sample = "' + JWTIO + '";']
    }
  },
  {
    id: 'secret-authorization-basic-literal', title: 'Hardcoded HTTP Basic credentials in Authorization header', confidence: 'medium',
    pattern: /\b[aA]uthorization["']?\s*[:,=]\s*["']?Basic\s+(?!dXNlcjpwYXNzd29yZA|dXNlcm5hbWU6cGFzc3dvcmQ)(?![A-Za-z0-9+\/]{0,80}(?:[xX]{6}|EXAMPLE))[A-Za-z0-9+\/]{8,}={0,2}(?=["'\s,;)]|$)/,
    description: 'An Authorization header carries a literal Basic credential. The value is only base64 of user:password, so anyone who reads the code recovers the password.',
    remediation: 'Build the header at runtime from credentials read from the environment or a secret manager, prefer token based auth, and rotate the password.',
    tests: {
      bad: ['fetch(url, { headers: { Authorization: "Basic ' + b64('svc-report:Lk92-mQz!') + '" } });', { lang: 'shell', code: 'curl -H "Authorization: Basic ' + b64('deploy:Tq8-zLw2') + '" https://api.acme.io/v1/report' }],
      good: ['fetch(url, { headers: { Authorization: "Basic " + Buffer.from(user + ":" + pass).toString("base64") } });', 'const docs = { Authorization: "Basic dXNlcjpwYXNzd29yZA==" };']
    }
  },
  {
    id: 'secret-authorization-bearer-literal', title: 'Hardcoded bearer token in Authorization header', confidence: 'medium',
    pattern: /\b[Bb]earer\s+(?!eyJ)(?![A-Za-z0-9._~+\/-]{0,80}(?:[xX]{6}|\.{3}|EXAMPLE|[eE]xample|[Yy]our|YOUR|TOKEN|[tT]oken))[A-Za-z0-9._~+\/-]{20,1000}=*(?=["'`])/,
    description: 'A literal bearer token is written into an Authorization header string. Anyone who reads the code can call the API with the identity and scopes of that token.',
    remediation: 'Obtain the token at runtime (OAuth client credentials, environment variable or secret manager), never paste tokens into code, and revoke the exposed one.',
    tests: {
      bad: ['const res = await fetch(url, { headers: { Authorization: "Bearer ' + fill(40) + '" } });', { lang: 'python', code: 'headers = {"Authorization": "Bearer ' + fill(32) + '"}' }],
      good: ['const res = await fetch(url, { headers: { Authorization: `Bearer ${token}` } });', 'const res = await fetch(url, { headers: { Authorization: "Bearer " + token } });', { lang: 'python', code: 'headers = {"Authorization": "Bearer <YOUR_TOKEN>"}' }]
    }
  },
  {
    id: 'secret-curl-user-password', title: 'Credentials passed literally to curl -u', confidence: 'medium', // gitleaks:allow (the rule's title, not a credential)
    pattern: Ri(/\bcurl\b[^\n]{0,200}?\s(?:-u|--user|--proxy-user)(?:\s+|=)?["']?(?![$%{<])[^\s:"'$]{1,64}:/, KW_PH, /[^\s"'$@]{3,128}/),
    description: 'A curl command passes a literal user:password with -u or --user. The password is stored in scripts, CI logs and shell history and is visible to other users in the process list.',
    remediation: 'Read the credential from an environment variable or a netrc file generated from a secret store (curl --netrc-file), and rotate the password.',
    tests: {
      bad: [{ lang: 'shell', code: 'curl -u admin:Vb83-kQz https://jenkins.acme.io/api/json' }, { lang: 'dockerfile', code: 'RUN curl --user deploy:Pq72xLm9 -O https://nexus.acme.io/repo/app.jar' }],
      good: [{ lang: 'shell', code: 'curl -u "admin:${JENKINS_TOKEN}" https://jenkins.acme.io/api/json' }, { lang: 'shell', code: 'curl --user-agent "acme-bot:1.0" https://api.acme.io' }]
    }
  },
  {
    id: 'secret-cli-password-argument', title: 'Password passed literally to docker login or sshpass', confidence: 'medium',
    pattern: Ri(/\bdocker\s+login\b[^\n]{0,200}?\s(?:-p|--password)(?:\s+|=)["']?/, KW_PH, /[^\s"'$]{3,128}|\bsshpass\s+-p\s*["']?/, KW_PH, /[^\s"'$]{3,128}/),
    description: 'A password is given literally on the docker login or sshpass command line. It is stored in scripts and CI logs and visible to every user through the process list.',
    remediation: 'Use docker login --password-stdin fed from a secret variable, sshpass -e with SSHPASS set from a secret store, or key based SSH authentication.',
    tests: {
      bad: [{ lang: 'shell', code: 'docker login -u ci -p ' + 'Hk82-zQw9 registry.acme.io' }, { lang: 'yaml', code: '  - sshpass -p "' + 'Zr7!kM2q" ssh deploy@10.0.0.5 ./release.sh' }],
      good: [{ lang: 'shell', code: 'echo "$REGISTRY_PASSWORD" | docker login -u ci --password-stdin registry.acme.io' }, { lang: 'shell', code: 'sshpass -e ssh deploy@10.0.0.5 ./release.sh' }]
    }
  },
]));

module.exports = rules;

module.exports = rules;
