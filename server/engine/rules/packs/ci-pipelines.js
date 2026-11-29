'use strict';
const { makeRuleSet } = require('../_builder');

// GitHub Actions workflows and GitLab CI pipelines. Every rule runs on every YAML
// file, so patterns anchor on syntax that only exists on these platforms
// (${{ }} expressions, uses:, runs-on:, $CI_* variables).

const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A03 = 'A03:2021 – Injection';
const A05 = 'A05:2021 – Security Misconfiguration';
const A08 = 'A08:2021 – Software and Data Integrity Failures';
const A09 = 'A09:2021 – Security Logging and Monitoring Failures';

const raw = String.raw;
const R = (s, ...v) => new RegExp(raw(s, ...v));
const Rm = (s, ...v) => new RegExp(raw(s, ...v), 'm');
const END = raw`(?=[ \t]*(?:[,}\]\n]|$))`;
const T = raw`["']?(?:true|True|TRUE|yes|Yes|YES|on|On|ON|1)["']?` + END;
const K = (k) => raw`(?<![\w.-])["']?` + k + raw`["']?:[ \t]*`;

// Attacker controlled GitHub event fields (issue, PR, comment, commit and branch text).
const GH_TAINT = raw`\$\{\{[^}\n]{0,200}?(?<![\w.])github\.(?:head_ref|event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label|repo\.default_branch))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages[^}\n]{0,40}?\.page_name|commits[^}\n]{0,40}?\.(?:message|author\.(?:email|name))|head_commit\.(?:message|author\.(?:email|name))|workflow_run\.(?:head_branch|display_title|head_commit\.(?:message|author\.(?:email|name)))))(?![\w.])`;
// key: | block scalar (as "- key:" list item or plain key) whose content lines contain the tainted expression, or key: inline value.
const SCRIPT_SINK = (key) =>
  raw`^([ \t]*)-([ \t]+)` + key + raw`:[ \t]*[|>][-+0-9]{0,2}[ \t]*\n(?:\1[ \t]\2[ \t]+\S[^\n]{0,500}\n|[ \t]*\n){0,28}?\1[ \t]\2[ \t]+\S[^\n]{0,500}?` + GH_TAINT +
  raw`|^([ \t]*)` + key + raw`:[ \t]*[|>][-+0-9]{0,2}[ \t]*\n(?:\3[ \t]+\S[^\n]{0,500}\n|[ \t]*\n){0,28}?\3[ \t]+\S[^\n]{0,500}?` + GH_TAINT +
  raw`|(?<![\w.-])` + key + raw`:[ \t]*(?![|>])[^\n]{0,500}?` + GH_TAINT;
const CHECKOUT_OF = (expr) => raw`(?:(?<![\w.-])ref:[ \t]*["']?(?:refs/pull/)?|\b(?:git[ \t]+(?:checkout|switch|fetch)|gh[ \t]+pr[ \t]+checkout)\b[^\n]{0,120}?)\$\{\{[ \t]*(?:` + expr + raw`)[ \t]*\}\}`;
const GL_TAINT = raw`\$\{?CI_(?:COMMIT_(?:MESSAGE|TITLE|DESCRIPTION|BRANCH|REF_NAME|TAG_MESSAGE|AUTHOR)|MERGE_REQUEST_(?:TITLE|DESCRIPTION|SOURCE_BRANCH_NAME))(?![A-Z_])`;
const SHELL_EVAL = raw`(?:\beval\b|\b(?:ba|z|da|k)?sh[ \t]+-c\b)`;

module.exports = makeRuleSet({ languages: ['yaml'] }, [
  {
    id: 'gha-run-expression-injection', title: 'GitHub Actions run step interpolates attacker controlled event data', owasp: A03, category: 'Command Injection',
    cwe: 'CWE-78', severity: 'high', confidence: 'high', spansLines: true, windowSize: 30,
    pattern: Rm`${SCRIPT_SINK('run')}`,
    description: 'The ${{ }} expression is pasted into the shell script before it runs, so an issue title, PR body, comment or branch name containing $(...) or quotes executes commands on the runner with the job token and secrets.',
    remediation: 'Pass the value through an environment variable (env: TITLE: ${{ github.event.issue.title }}) and use "$TITLE" in the script.',
    tests: {
      bad: ['- name: Greet\n  run: echo "Thanks for ${{ github.event.issue.title }}"', 'steps:\n  - run: |\n      echo "Building"\n      git checkout "${{ github.head_ref }}"', 'steps:\n  - name: Log\n    run: |\n      echo "${{ github.event.head_commit.message }}" >> notes.txt'],
      good: ['- name: Greet\n  env:\n    TITLE: ${{ github.event.issue.title }}\n  run: echo "Thanks for $TITLE"', 'steps:\n  - run: |\n      echo "Building"\n    env:\n      BODY: ${{ github.event.comment.body }}', '- run: echo "PR number ${{ github.event.pull_request.number }}"']
    }
  },
  {
    id: 'gha-github-script-expression-injection', title: 'actions/github-script code interpolates attacker controlled event data', owasp: A03, category: 'Code Injection',
    cwe: 'CWE-94', severity: 'high', confidence: 'high', spansLines: true, windowSize: 30,
    pattern: Rm`${SCRIPT_SINK('script')}`,
    description: 'The ${{ }} expression is pasted into the JavaScript source of actions/github-script, so a crafted title, body or branch name closes the string literal and runs arbitrary code with the workflow token.',
    remediation: 'Read the value at runtime from context.payload (context.payload.issue.title) or from process.env instead of an expression inside script.',
    tests: {
      bad: ['- uses: actions/github-script@v7\n  with:\n    script: |\n      const title = "${{ github.event.issue.title }}";\n      console.log(title);', '  with:\n    script: core.setOutput("body", "${{ github.event.comment.body }}")'],
      good: ['- uses: actions/github-script@v7\n  with:\n    script: |\n      const title = context.payload.issue.title;\n      console.log(title);', '  with:\n    script: core.setOutput("number", "${{ github.event.issue.number }}")']
    }
  },
  {
    id: 'gha-privileged-trigger-checkout-pr-head', title: 'pull_request_target or issue_comment workflow checks out pull request code', owasp: A08, category: 'CI/CD Security',
    cwe: 'CWE-829', severity: 'critical', confidence: 'medium', spansLines: true, windowSize: 30,
    pattern: R`(?<![\w.-])(?:pull_request_target|issue_comment)(?![\w-])[\s\S]{0,2500}?${CHECKOUT_OF(raw`github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.(?:pull_request\.|issue\.)?number`)}`,
    description: 'pull_request_target and issue_comment workflows run with repository secrets and a write token; checking out the pull request head then building or testing it executes code from any fork with those privileges ("pwn request").',
    remediation: 'Use the pull_request trigger for building untrusted code, or split the work: build in pull_request and consume only artifacts (treated as data) in a privileged workflow.',
    tests: {
      bad: ['on:\n  pull_request_target:\n    types: [opened]\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}', 'on: issue_comment\njobs:\n  bench:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: gh pr checkout ${{ github.event.issue.number }}'],
      good: ['on:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: ${{ github.event.pull_request.head.sha }}', 'on:\n  pull_request_target:\njobs:\n  label:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: actions/labeler@v5']
    }
  },
  {
    id: 'gha-workflow-run-checkout-head', title: 'workflow_run job checks out the triggering branch', owasp: A08, category: 'CI/CD Security',
    cwe: 'CWE-829', severity: 'high', confidence: 'medium',
    pattern: R`${CHECKOUT_OF(raw`github\.event\.workflow_run\.head_(?:sha|branch)`)}`,
    description: 'workflow_run jobs run with secrets and a write token even when the triggering run came from a fork; checking out its head commit and executing it lets a pull request author run code with those privileges.',
    remediation: 'Do not execute code from the triggering head in workflow_run jobs; download its artifacts and treat them as untrusted data.',
    tests: {
      bad: ['- uses: actions/checkout@v4\n  with:\n    ref: ${{ github.event.workflow_run.head_sha }}', '- run: git fetch origin && git checkout ${{ github.event.workflow_run.head_branch }}'],
      good: ['- uses: actions/checkout@v4\n  with:\n    ref: ${{ github.event.repository.default_branch }}', '- uses: actions/download-artifact@v4\n  with:\n    run-id: ${{ github.event.workflow_run.id }}']
    }
  },
  {
    id: 'gha-permissions-write-all', title: 'Workflow token granted write-all permissions', owasp: A01, category: 'Excessive Privileges',
    cwe: 'CWE-269', severity: 'medium', confidence: 'high',
    pattern: R`${K('permissions')}["']?write-all["']?${END}`,
    description: 'permissions: write-all gives the GITHUB_TOKEN write access to code, packages, releases and settings, so any compromised step or injected command can push code or publish artifacts.',
    remediation: 'Set permissions: contents: read at workflow level and grant individual write scopes only to the jobs that need them.',
    tests: {
      bad: ['permissions: write-all', 'jobs:\n  release:\n    permissions: write-all'],
      good: ['permissions:\n  contents: read', 'permissions: read-all']
    }
  },
  {
    id: 'gha-unsecure-commands-enabled', title: 'Deprecated set-env or add-path workflow commands enabled', owasp: A03, category: 'CI/CD Security',
    cwe: 'CWE-77', severity: 'high', confidence: 'high',
    pattern: R`${K('ACTIONS_ALLOW_UNSECURE_COMMANDS')}${T}|::(?:set-env|add-path)(?:[ \t]|::)`,
    description: 'set-env and add-path are parsed from log output, so any step that prints attacker controlled text can set environment variables such as LD_PRELOAD or NODE_OPTIONS and take over later steps (CVE-2020-15228).',
    remediation: 'Remove ACTIONS_ALLOW_UNSECURE_COMMANDS and write to the $GITHUB_ENV and $GITHUB_PATH files instead.',
    tests: {
      bad: ['env:\n  ACTIONS_ALLOW_UNSECURE_COMMANDS: true', '- run: echo "::add-path::/opt/tools/bin"'],
      good: ['- run: echo "/opt/tools/bin" >> "$GITHUB_PATH"', '- run: echo "MODE=release" >> "$GITHUB_ENV"']
    }
  },
  {
    id: 'gha-third-party-action-unpinned', title: 'Third-party action not pinned to a commit SHA', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-829', severity: 'medium', confidence: 'high',
    pattern: R`(?<![\w.-])uses:[ \t]*["']?(?!(?:actions|github)/|\.{1,2}/|docker://)[\w.-]{1,100}/[\w./-]{1,200}@(?![0-9a-f]{40}(?![\w.-]))[\w./-]{1,100}["']?${END}`,
    description: 'Tags and branches of third-party actions are mutable: if the action repository is compromised (as with tj-actions/changed-files) the new code runs in your workflow with its secrets and token.',
    remediation: 'Pin third-party actions to a full 40 character commit SHA (uses: owner/action@<sha> # v1.2.3) and update them with Dependabot.',
    tests: {
      bad: ['steps:\n  - uses: tj-actions/changed-files@v45', '- uses: "aws-actions/configure-aws-credentials@main"'],
      good: ['- uses: tj-actions/changed-files@' + 'a1b2c3d4e5'.repeat(4), '- uses: actions/checkout@v4', '- uses: ./.github/actions/setup']
    }
  },
  {
    id: 'gha-self-hosted-runner-pull-request', title: 'Self-hosted runner used by a pull_request workflow', owasp: A05, category: 'CI/CD Security',
    cwe: 'CWE-668', severity: 'medium', confidence: 'low', spansLines: true, windowSize: 30,
    pattern: R`(?<![\w.-])pull_request(?![\w.-])[\s\S]{0,2500}?(?<![\w.-])runs-on:[ \t]*[^\n]{0,80}?(?<![\w-])self-hosted(?![\w-])`,
    description: 'In a public repository any fork pull request can run code on a self-hosted runner, which usually persists between jobs and sits inside the internal network. Check that the repository is private or the runner is ephemeral and isolated.',
    remediation: 'Use GitHub hosted runners for pull_request workflows, or ephemeral, network isolated self-hosted runners with approval required for outside contributors.',
    tests: {
      bad: ['on:\n  pull_request:\n    branches: [main]\njobs:\n  test:\n    runs-on: self-hosted', 'on: [push, pull_request]\njobs:\n  build:\n    runs-on: [self-hosted, linux, x64]'],
      good: ['on:\n  push:\n    branches: [main]\njobs:\n  deploy:\n    runs-on: self-hosted', 'on:\n  pull_request:\njobs:\n  test:\n    runs-on: ubuntu-24.04']
    }
  },
  {
    id: 'gha-tojson-secrets', title: 'All repository secrets serialized with toJSON(secrets)', owasp: A01, category: 'Sensitive Data Exposure',
    cwe: 'CWE-200', severity: 'medium', confidence: 'high',
    pattern: R`\$\{\{[ \t]*toJSON\([ \t]*secrets[ \t]*\)`,
    description: 'toJSON(secrets) hands every secret of the repository and organization to a single step, so one compromised tool or log statement leaks all of them at once.',
    remediation: 'Pass only the specific secrets a step needs, one environment variable each (NPM_TOKEN: ${{ secrets.NPM_TOKEN }}).',
    tests: {
      bad: ['env:\n  ALL_SECRETS: ${{ toJSON(secrets) }}', "- run: echo '${{ toJSON(secrets) }}' > secrets.json"],
      good: ['env:\n  NPM_TOKEN: ${{ secrets.NPM_TOKEN }}', "- run: echo '${{ toJSON(github.event.inputs) }}'"]
    }
  },
  {
    id: 'gitlab-ci-var-eval-injection', title: 'GitLab CI commit or merge request text evaluated by a shell', owasp: A03, category: 'Command Injection',
    cwe: 'CWE-78', severity: 'high', confidence: 'high',
    pattern: R`${SHELL_EVAL}[^\n]{0,300}?${GL_TAINT}`,
    description: 'Commit messages, merge request titles and branch names are chosen by whoever pushes; passing them to eval or sh -c re-parses them as shell code, so $(...) in a title runs on the runner with the job secrets.',
    remediation: 'Never eval these variables: use them as quoted arguments ("$CI_COMMIT_MESSAGE") or write them to a file and read it as data.',
    tests: {
      bad: ['script:\n  - eval "deploy $CI_COMMIT_MESSAGE"', 'script:\n  - bash -c "echo ${CI_MERGE_REQUEST_TITLE}"'],
      good: ['script:\n  - echo "$CI_COMMIT_MESSAGE"', 'script:\n  - eval "$(ssh-agent -s)"']
    }
  },
  {
    id: 'gitlab-ci-var-unquoted', title: 'GitLab CI commit or merge request text used unquoted', owasp: A03, category: 'Command Injection',
    cwe: 'CWE-88', severity: 'medium', confidence: 'low',
    pattern: R`^[ \t]*-[ \t]+(?![^\n]{0,300}?${SHELL_EVAL})[^"'\n]{0,300}?(?<![\w"'])\$\{?CI_(?:COMMIT_(?:MESSAGE|TITLE|DESCRIPTION|TAG_MESSAGE)|MERGE_REQUEST_(?:TITLE|DESCRIPTION))(?![A-Z_])`,
    description: 'An unquoted commit message or merge request title is split into words and globbed, so its author can inject extra options (such as -o or --upload-pack) into the command. Check the command that receives it.',
    remediation: 'Always double quote these variables ("$CI_COMMIT_MESSAGE") and end options with -- before passing them to tools.',
    tests: {
      bad: ['script:\n  - git tag -a v1 -m $CI_COMMIT_MESSAGE', 'script:\n  - ./notify.sh $CI_MERGE_REQUEST_TITLE'],
      good: ['script:\n  - ./notify.sh "$CI_MERGE_REQUEST_TITLE"', 'script:\n  - echo "Commit: ${CI_COMMIT_TITLE}"']
    }
  },
  {
    id: 'gitlab-dind-tls-disabled', title: 'Docker-in-Docker daemon used without TLS', owasp: A02, category: 'Insecure Transport',
    cwe: 'CWE-319', severity: 'medium', confidence: 'high',
    pattern: R`${K('DOCKER_TLS_CERTDIR')}(?:""|'')${END}|${K('DOCKER_HOST')}["']?tcp://[^\s"':]{1,200}:2375(?!\d)`,
    description: 'An empty DOCKER_TLS_CERTDIR or a tcp://...:2375 DOCKER_HOST runs the Docker daemon API without TLS or authentication, so any process that reaches it controls the daemon and the images it builds.',
    remediation: 'Set DOCKER_TLS_CERTDIR: "/certs" and DOCKER_HOST: tcp://docker:2376 with DOCKER_TLS_VERIFY: 1 (the dind default).',
    tests: {
      bad: ['variables:\n  DOCKER_TLS_CERTDIR: ""', 'variables:\n  DOCKER_HOST: tcp://docker:2375'],
      good: ['variables:\n  DOCKER_TLS_CERTDIR: "/certs"', 'variables:\n  DOCKER_HOST: tcp://docker:2376\n  DOCKER_TLS_VERIFY: 1']
    }
  },
  {
    id: 'gitlab-ci-debug-trace', title: 'GitLab CI debug trace enabled', owasp: A09, category: 'Sensitive Data Exposure',
    cwe: 'CWE-532', severity: 'medium', confidence: 'high',
    pattern: R`${K('CI_DEBUG_(?:TRACE|SERVICES)')}${T}`,
    description: 'CI_DEBUG_TRACE prints every command and the value of all job variables, including credentials, to the job log that every project member (or the public) can read.',
    remediation: 'Remove CI_DEBUG_TRACE and CI_DEBUG_SERVICES from committed configuration and enable them only temporarily on a private pipeline run.',
    tests: {
      bad: ['variables:\n  CI_DEBUG_TRACE: "true"', 'deploy:\n  variables:\n    CI_DEBUG_SERVICES: "true"'],
      good: ['variables:\n  CI_DEBUG_TRACE: "false"', 'variables:\n  FF_SCRIPT_SECTIONS: "true"']
    }
  },
  {
    id: 'gitlab-include-remote-no-integrity', title: 'Remote CI template included without an integrity hash', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-829', severity: 'medium', confidence: 'medium', spansLines: true, windowSize: 3,
    pattern: R`(?<![\w.-])(?:remote|include):[ \t]*["']?https?://[^\s"']{1,300}\.ya?ml["']?${END}(?![^\n]{0,200}\n[ \t]*integrity:)`,
    description: 'A remote include fetches pipeline code from a URL at every run; whoever controls that URL (or the network, for http) can change the jobs that run with your CI variables.',
    remediation: 'Add integrity: sha256-... to the remote include, or include a template from a project pinned to a tag or commit (include: project/ref/file).',
    tests: {
      bad: ['include:\n  - remote: "https://gitlab.example.com/ci/templates/raw/main/build.yml"', "include: 'https://example.com/ci/deploy.yml'"],
      good: ['include:\n  - remote: "https://gitlab.example.com/ci/templates/raw/main/build.yml"\n    integrity: "sha256-L3GAoKaw0Arw6hDCKeKQlV1QPEgHYxGBHsH4zG1IY8"', 'include:\n  - project: platform/ci-templates\n    ref: v2.3.1\n    file: /build.yml']
    }
  },
]);
