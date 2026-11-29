'use strict';

// Ansible playbooks, roles and inventories (YAML, INI inventories are scanned
// as config). On top of the generic YAML rules (validate_certs, world-writable
// modes, get_url without checksum, curl | sh, sshd settings, SELinux,
// disable_gpg_check, privileged containers, password literals).
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';

const YML = { languages: ['yaml'] };
// play keywords, or a task: a list item that's a module call (maybe after a "-
// name:" line, with blank or comment lines in between). Kubernetes, Compose and
// CI files don't look like this.
const MODULE = String.raw`(?:ansible\.builtin\.\w+|ansible\.(?:posix|windows)\.\w+|community\.\w+\.\w+|amazon\.aws\.\w+|azure\.azcollection\.\w+|apt|apt_repository|yum|yum_repository|dnf|package|service|systemd|copy|template|lineinfile|blockinfile|user|group|shell|raw|command|debug|git|uri|get_url|unarchive|pip|ufw|sysctl|mysql_user|postgresql_\w+|docker_\w+|ec2_\w+|win_\w+)`;
const ANSIBLE_FILE = new RegExp(String.raw`(?:^|\n)[ \t]*(?:-[ \t]+)?(?:hosts|tasks|handlers|become_user|gather_facts|vars_files|register|notify|delegate_to|changed_when|failed_when|with_items)[ \t]*:|(?:^|\n)[ \t]*-[ \t]+(?:name:[^\n]*\n(?:[ \t]*\r?\n){0,20}[ \t]+)?${MODULE}[ \t]*:`);
const YES = String.raw`["']?(?:yes|Yes|YES|true|True|TRUE|on|On)["']?`;
const NO = String.raw`["']?(?:no|No|NO|false|False|FALSE|off|Off|0)["']?(?=[\s,}\]]|$)`;
const SAFE_FILTER = String.raw`(?![^}\n]{0,100}\|[ \t]*(?:quote|int|float|bool)\b)`;

module.exports = [
  // ================================================================ Command injection and secrets in tasks
  r('ansible-shell-unquoted-variable', 'Variable interpolated into a shell command without | quote', 'CWE-78', 'medium', 'medium',
    new RegExp(String.raw`(?<![\w.-])(?:ansible\.builtin\.|ansible\.windows\.)?(?:shell|raw|win_shell)[ \t]*:[ \t]*(?:[|>][-+]?[ \t]*\n(?:[ \t]+(?![ \t])[^\n]{0,300}\n){0,10}?[ \t]+(?![ \t])[^\n{]{0,300}?|\n(?:[ \t]+(?![ \t])[^\n]{0,300}\n){0,3}?[ \t]+cmd[ \t]*:[ \t]*[^\n{]{0,300}?|[^\n{]{0,300}?)(?:\{\{[^}\n]{0,120}\}\}[^\n{]{0,300}?){0,4}(?<!\$)\{\{${SAFE_FILTER}[^}\n]{0,120}\}\}`),
    'The shell, raw and win_shell modules run the line through a shell; a variable coming from inventory, facts, extra vars or a registered result can inject ; | $( ) and run other commands on the host.',
    'Use the command module (no shell) or a dedicated module, and quote every interpolated value with {{ var | quote }}.',
    [
      '- name: Archive logs\n  shell: tar czf /backup/{{ archive_name }}.tgz /var/log/app',
      { lang: 'yaml', code: '- name: Rotate\n  ansible.builtin.shell: |\n    cd /srv/app\n    ./rotate.sh {{ rotate_args }}\n  register: out', line: 2 }
    ],
    [
      '- name: Archive logs\n  shell: tar czf /backup/{{ archive_name | quote }}.tgz /var/log/app',
      '- name: Archive logs\n  command: tar czf /backup/{{ archive_name }}.tgz /var/log/app',
      '- name: Wait\n  shell: sleep {{ delay | int }}'
    ],
    { ...YML, category: 'Command Injection', owasp: INJ, spansLines: true, windowSize: 14, requireFileMatches: ANSIBLE_FILE, prefilter: /shell|raw/ }),
  r('ansible-secret-task-without-no-log', 'Task passes a password without no_log', 'CWE-532', 'medium', 'medium',
    /^[ \t]+(?:password|login_password|url_password|ldap_password)[ \t]*:[ \t]*["']?\{\{(?<=\b(?:user|mysql_user|postgresql_user|win_user|win_domain_user|htpasswd|docker_login|ldap_passwd|uri|mssql_login|rabbitmq_user|ansible\.builtin\.(?:user|uri)|ansible\.windows\.win_user|community\.\w{1,40}\.\w{1,40}_(?:user|login))[ \t]*:[ \t]*\n(?:[ \t]+(?![ \t])[^\n]{0,200}\n){0,8}[ \t]+\w{1,20}[ \t]*:[ \t]*["']?\{\{)(?<!no_log[ \t]*:[ \t]*["']?(?:true|yes|True|Yes)["']?[ \t]*\n(?:[^\n]{0,200}\n){0,12}[ \t]+\w{1,20}[ \t]*:[ \t]*["']?\{\{)(?![^\n]{0,200}\n(?:[^\n]{0,200}\n){0,8}?[ \t]*no_log[ \t]*:[ \t]*["']?(?:true|yes|True|Yes))/m,
    'Without no_log: true, Ansible prints the module arguments (including the password) in verbose output, callback plugins and AWX / Tower job logs.',
    'Add no_log: true to every task that handles a password or token.',
    [{ lang: 'yaml', code: '- name: Create database user\n  community.mysql.mysql_user:\n    name: app\n    password: "{{ app_db_password }}"\n    priv: "app.*:SELECT,INSERT"', line: 4 }],
    ['- name: Create database user\n  community.mysql.mysql_user:\n    name: app\n    password: "{{ app_db_password }}"\n    priv: "app.*:SELECT,INSERT"\n  no_log: true', '- name: Create database user\n  no_log: true\n  community.mysql.mysql_user:\n    name: app\n    password: "{{ app_db_password }}"'],
    { ...YML, category: 'Sensitive Data Exposure', owasp: LOGGING, spansLines: true, windowSize: 14, requireFileMatches: ANSIBLE_FILE, prefilter: /password/ }),
  r('ansible-connection-password-literal', 'Ansible connection or become password written in clear text', 'CWE-798', 'high', 'high',
    /(?<![\w.-])ansible_(?:ssh_|become_|sudo_|su_|winrm_)?pass(?:word)?(?:[ \t]*:[ \t]*|=)(?!["']?\{\{|!vault|["']?\$ANSIBLE_VAULT|["']?lookup\b)["']?[^\s"'{}#]{3,}/,
    'The SSH, WinRM or sudo password for managed hosts is stored in clear text in the inventory or vars, where anyone with repository access can use it.',
    'Encrypt it with ansible-vault (!vault | or vault_* variables), or use SSH keys and become without a stored password.',
    ['all:\n  vars:\n    ansible_ssh_pass: Adm1n2024', { lang: 'config', code: '[web]\nweb1.example.com ansible_user=deploy ansible_password=Deploy#99', path: 'inventory/hosts.ini' }, 'ansible_become_pass: "S3cretSudo"'],
    ['all:\n  vars:\n    ansible_ssh_pass: "{{ vault_ssh_pass }}"', 'ansible_become_pass: !vault |\n  $ANSIBLE_VAULT;1.1;AES256', { lang: 'config', code: '[web]\nweb1.example.com ansible_user=deploy', path: 'inventory/hosts.ini' }],
    { languages: ['yaml', 'config'], category: 'Hardcoded Secrets', owasp: AUTH }),
  ...makeRuleSet({ ...YML, owasp: CRYPTO }, [
    r('ansible-password-hash-md5', 'User password hashed with MD5 crypt', 'CWE-916', 'medium', 'high',
      /\|[ \t]*password_hash\s*\(\s*["'](?:md5|md5_crypt)["']/,
      'MD5-crypt hashes are fast to crack; the hash stored in /etc/shadow (and often in the repository) gives the password away.',
      'Use password_hash(\'sha512\') (or yescrypt where supported) with a fixed salt variable.',
      ['password: "{{ user_password | password_hash(\'md5\') }}"'],
      ['password: "{{ user_password | password_hash(\'sha512\', password_salt) }}"'],
      { category: 'Weak Cryptography' }),
    r('ansible-password-hash-literal', 'Literal password hashed in the playbook', 'CWE-798', 'high', 'high',
      /\{\{\s*["'][^"'{}\n]{3,}["']\s*\|[ \t]*password_hash\b/,
      'The clear-text password is written in the playbook; hashing it at run time does not hide it from anyone who reads the file.',
      'Keep the password in ansible-vault and hash the vaulted variable: {{ vault_user_password | password_hash(\'sha512\') }}.',
      ['password: "{{ \'Welcome2024!\' | password_hash(\'sha512\') }}"'],
      ['password: "{{ vault_user_password | password_hash(\'sha512\') }}"'],
      { category: 'Hardcoded Secrets', owasp: AUTH })
  ]),

  // ================================================================ Package and source integrity
  ...makeRuleSet({ ...YML, category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-494' }, [
    r('ansible-apt-trusted-repository', 'APT repository marked trusted=yes', 'CWE-494', 'high', 'high',
      /\[[^\]\n]{0,200}\btrusted=yes\b[^\]\n]{0,200}\]/,
      'trusted=yes disables signature verification for the repository, so anyone who can alter the mirror or the traffic can install packages as root.',
      'Remove trusted=yes and add the repository key with signed-by=/usr/share/keyrings/<repo>.gpg.',
      ['repo: "deb [trusted=yes] http://packages.internal/apt stable main"'],
      ['repo: "deb [signed-by=/usr/share/keyrings/internal.gpg] https://packages.internal/apt stable main"']),
    r('ansible-repo-gpgcheck-disabled', 'Package repository with GPG checking disabled', 'CWE-494', 'high', 'high',
      new RegExp(String.raw`(?<![\w.-])gpgcheck[ \t]*:[ \t]*${NO}`),
      'Packages from this repository are installed without signature verification, so a compromised mirror or network position yields root code execution.',
      'Set gpgcheck: yes and provide gpgkey for the repository.',
      ['- name: Add repo\n  yum_repository:\n    name: internal\n    baseurl: https://repo.internal/el9\n    gpgcheck: no'],
      ['- name: Add repo\n  yum_repository:\n    name: internal\n    baseurl: https://repo.internal/el9\n    gpgcheck: yes\n    gpgkey: https://repo.internal/RPM-GPG-KEY']),
    r('ansible-pip-insecure-index', 'pip uses an untrusted or plain HTTP index', 'CWE-494', 'medium', 'high',
      /--trusted-host[ =]["']?[\w.-]|--(?:extra-)?index-url[ =]["']?http:\/\/(?!localhost\b|127\.0\.0\.1\b)/,
      'Packages are fetched without TLS validation or over plain HTTP, so they can be replaced in transit and run code on install.',
      'Use an HTTPS index with a valid certificate (install the internal CA) and pin package hashes with --require-hashes.',
      ['    extra_args: "--trusted-host pypi.internal --index-url http://pypi.internal/simple"'],
      ['    extra_args: "--index-url https://pypi.internal/simple --require-hashes"']),
    r('ansible-unarchive-remote-http', 'Remote archive unpacked from plain HTTP', 'CWE-494', 'medium', 'medium',
      /(?<![\w.-])(?:ansible\.builtin\.)?unarchive[ \t]*:(?:[ \t]*\n(?:[ \t]+(?![ \t])[^\n]*\n){0,5}?[ \t]+src[ \t]*:[ \t]*["']?|[^\n]*?\bsrc=["']?)http:\/\/(?!localhost\b|127\.0\.0\.1\b)/,
      'The archive is downloaded over HTTP without an integrity check and unpacked on the host, so its content can be replaced in transit.',
      'Download over HTTPS with get_url and a checksum, then unarchive the verified local file.',
      [{ lang: 'yaml', code: '- name: Install tool\n  unarchive:\n    src: http://downloads.example.com/tool.tar.gz\n    dest: /opt/tool\n    remote_src: yes', line: 2 }],
      ['- name: Install tool\n  unarchive:\n    src: /tmp/tool.tar.gz\n    dest: /opt/tool\n    remote_src: yes'],
      { spansLines: true, windowSize: 8, prefilter: /unarchive/ })
  ]),
  r('ansible-repo-sslverify-disabled', 'Package repository TLS verification disabled', 'CWE-295', 'high', 'high',
    new RegExp(String.raw`(?<![\w.-])sslverify[ \t]*:[ \t]*${NO}`),
    'The package manager accepts any certificate for this repository, so a man in the middle can serve malicious packages.',
    'Keep sslverify: yes and add the repository CA (sslcacert) if it uses a private certificate.',
    ['    sslverify: no', '    sslverify: false'],
    ['    sslverify: yes', '    sslcacert: /etc/pki/tls/certs/internal-ca.pem'],
    { ...YML, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }),

  // ================================================================ Databases and accounts
  r('ansible-mysql-global-all-privileges', 'MySQL user granted all privileges on all databases', 'CWE-250', 'high', 'medium',
    /(?<![\w.-])priv[ \t]*:[ \t]*["']?\*\.\*:(?:ALL(?:\s+PRIVILEGES)?\b|[A-Z,\s]*\bGRANT\b)/,
    'The account receives every privilege on every database (or can grant privileges), so a leaked application credential compromises the whole server.',
    'Grant only the privileges the application needs on its own database: priv: "app.*:SELECT,INSERT,UPDATE".',
    ['    priv: "*.*:ALL"', "    priv: '*.*:ALL,GRANT'"],
    ['    priv: "app.*:SELECT,INSERT,UPDATE,DELETE"'],
    { ...YML, category: 'Excessive Privileges', owasp: BAC }),
  r('ansible-pg-hba-trust', 'PostgreSQL client authentication set to trust', 'CWE-287', 'high', 'high',
    /(?<![\w.-])method[ \t]*:[ \t]*["']?trust\b|(?<![\w.-])line[ \t]*:[ \t]*["']?(?:host|hostssl|hostnossl|local)\s+\S+\s+\S+\s+(?:\S+\s+)?trust\b/,
    'trust lets matching clients log in as any database user without a password.',
    'Use method: scram-sha-256 (or cert / peer for local system accounts).',
    ['- name: Allow app network\n  community.postgresql.postgresql_pg_hba:\n    dest: /etc/postgresql/16/main/pg_hba.conf\n    contype: host\n    source: 10.0.0.0/16\n    method: trust', '- lineinfile:\n    path: /etc/postgresql/16/main/pg_hba.conf\n    line: "host all all 0.0.0.0/0 trust"'],
    ['- name: Allow app network\n  community.postgresql.postgresql_pg_hba:\n    dest: /etc/postgresql/16/main/pg_hba.conf\n    contype: host\n    source: 10.0.0.0/16\n    method: scram-sha-256'],
    { ...YML, category: 'Broken Authentication', owasp: AUTH, requireFileMatches: /pg_hba/ }),
  r('ansible-user-empty-password', 'Local account created with an empty password', 'CWE-258', 'high', 'high',
    /(?<![\w.-])(?:ansible\.builtin\.)?user[ \t]*:[ \t]*\n(?:[ \t]+(?![ \t])[^\n]*\n){0,6}?[ \t]+password[ \t]*:[ \t]*(?:""|'')[ \t]*$/m,
    'An empty password hash lets anyone log in to the account where password logins are allowed.',
    'Lock the password (password_lock: true) and use SSH keys, or set a vaulted hashed password.',
    [{ lang: 'yaml', code: '- name: Create kiosk user\n  user:\n    name: kiosk\n    password: ""\n    shell: /bin/bash', line: 2 }],
    ['- name: Create kiosk user\n  user:\n    name: kiosk\n    password_lock: true\n    shell: /bin/bash'],
    { ...YML, category: 'Broken Authentication', owasp: AUTH, spansLines: true, windowSize: 8, prefilter: /password/ }),
  r('ansible-sudoers-nopasswd-all', 'sudo rule grants every command without a password', 'CWE-250', 'medium', 'medium',
    /\bNOPASSWD[ \t]*:[ \t]*ALL\b/,
    'Anyone who obtains the account (or runs code as it) becomes root without knowing any password.',
    'Limit NOPASSWD to the specific commands the account needs, and validate sudoers changes with visudo -cf %s.',
    ['- name: Allow deploy\n  lineinfile:\n    path: /etc/sudoers.d/deploy\n    line: "deploy ALL=(ALL) NOPASSWD: ALL"'],
    ['- name: Allow deploy\n  lineinfile:\n    path: /etc/sudoers.d/deploy\n    line: "deploy ALL=(root) NOPASSWD: /usr/bin/systemctl restart app"'],
    { ...YML, category: 'Excessive Privileges', owasp: BAC, requireFileMatches: ANSIBLE_FILE }),

  // ================================================================ Host hardening
  r('ansible-aslr-disabled', 'Address space layout randomization disabled', 'CWE-693', 'high', 'high',
    /kernel\.randomize_va_space["']?[\s\S]{0,150}?\bvalue[ \t]*[:=][ \t]*["']?0\b|kernel\.randomize_va_space[ \t]*=[ \t]*0\b/,
    'Without ASLR, memory corruption bugs in any service on the host become much easier to exploit.',
    'Keep kernel.randomize_va_space at 2.',
    [{ lang: 'yaml', code: '- sysctl:\n    name: kernel.randomize_va_space\n    value: "0"\n    state: present', line: 2 }],
    ['- sysctl:\n    name: kernel.randomize_va_space\n    value: "2"\n    state: present'],
    { ...YML, category: 'Security Misconfiguration', owasp: MISCONF, spansLines: true, windowSize: 4, prefilter: /randomize_va_space/ }),
  r('ansible-host-firewall-disabled', 'Host firewall disabled or stopped', 'CWE-693', 'medium', 'medium',
    /(?<![\w.-])(?:community\.general\.)?ufw[ \t]*:(?:[ \t]*\n(?:[ \t]+(?![ \t])[^\n]*\n){0,4}?[ \t]+state[ \t]*:[ \t]*["']?|[^\n]*?\bstate=)disabled\b|(?<![\w.-])(?:community\.windows\.)?win_firewall[ \t]*:[ \t]*\n(?:[ \t]+(?![ \t])[^\n]*\n){0,4}?[ \t]+state[ \t]*:[ \t]*["']?disabled\b|(?<![\w.-])name[ \t]*:[ \t]*["']?(?:firewalld|ufw|iptables|nftables|netfilter-persistent)["']?[ \t]*\n(?:[ \t]+(?![ \t])[^\n]*\n){0,4}?[ \t]+state[ \t]*:[ \t]*["']?stopped\b/,
    'The host firewall is turned off, exposing every listening service on the machine to the network.',
    'Keep the firewall enabled and open only the required ports.',
    [{ lang: 'yaml', code: '- name: Disable firewall\n  ufw:\n    state: disabled', line: 2 }, { lang: 'yaml', code: '- service:\n    name: firewalld\n    state: stopped\n    enabled: no', line: 2 }],
    ['- name: Enable firewall\n  ufw:\n    state: enabled\n    policy: deny', '- service:\n    name: firewalld\n    state: started\n    enabled: yes'],
    { ...YML, category: 'Security Misconfiguration', owasp: MISCONF, spansLines: true, windowSize: 7, requireFileMatches: ANSIBLE_FILE, prefilter: /ufw|win_firewall|firewalld|iptables|nftables|netfilter/ }),
  r('ansible-windows-smbv1-enabled', 'SMBv1 enabled on Windows hosts', 'CWE-327', 'high', 'high',
    /(?<![\w.-])name[ \t]*:[ \t]*["']?(?:SMB1Protocol|FS-SMB1)["']?[\s\S]{0,150}?\bstate[ \t]*:[ \t]*["']?(?:present|enabled)\b|\bstate[ \t]*:[ \t]*["']?(?:present|enabled)["']?[\s\S]{0,150}?\bname[ \t]*:[ \t]*["']?(?:SMB1Protocol|FS-SMB1)\b/,
    'SMBv1 is obsolete and was the vector of EternalBlue / WannaCry; enabling it exposes the host to remote code execution and relay attacks.',
    'Keep SMB1Protocol absent (state: absent / disabled) and use SMB 3.',
    [{ lang: 'yaml', code: '- win_optional_feature:\n    name: SMB1Protocol\n    state: present', line: 2 }],
    ['- win_optional_feature:\n    name: SMB1Protocol\n    state: absent'],
    { ...YML, category: 'Security Misconfiguration', owasp: MISCONF, spansLines: true, windowSize: 5, prefilter: /SMB1/ }),
  r('ansible-windows-uac-disabled', 'Windows UAC disabled through the registry', 'CWE-250', 'high', 'high',
    /\bEnableLUA["']?[\s\S]{0,200}?\bdata[ \t]*:[ \t]*["']?0\b|\bdata[ \t]*:[ \t]*["']?0["']?[\s\S]{0,200}?\bname[ \t]*:[ \t]*["']?EnableLUA\b/,
    'With EnableLUA = 0 every administrator process runs with full privileges, so any code an admin runs (or that exploits them) owns the machine.',
    'Keep EnableLUA = 1 (UAC enabled) and grant administrative rights only to the accounts that need them.',
    [{ lang: 'yaml', code: '- win_regedit:\n    path: HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\n    name: EnableLUA\n    data: 0\n    type: dword', line: 3 }],
    ['- win_regedit:\n    path: HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\n    name: EnableLUA\n    data: 1\n    type: dword'],
    { ...YML, category: 'Excessive Privileges', owasp: BAC, spansLines: true, windowSize: 6, prefilter: /EnableLUA/ }),

  // ================================================================ Transport, git, logs, cloud
  r('ansible-uri-credentials-over-http', 'HTTP credentials sent with the uri module over plain HTTP', 'CWE-319', 'medium', 'high',
    /(?<![\w.-])url[ \t]*:[ \t]*["']?http:\/\/(?!localhost\b|127\.0\.0\.1\b)[^\n]*(?=(?:\n[ \t]+(?![ \t])[^\n]*){0,8}?\n[ \t]+(?:url_password[ \t]*:|force_basic_auth[ \t]*:[ \t]*["']?(?:yes|true|True)))|(?=url[ \t]*:)(?<=(?:url_password[ \t]*:|force_basic_auth[ \t]*:[ \t]*["']?(?:yes|true|True))[^\n]{0,300}\n(?:[^\n]{0,300}\n){0,8}[ \t]{0,40})url[ \t]*:[ \t]*["']?http:\/\/(?!localhost\b|127\.0\.0\.1\b)/,
    'Basic credentials are sent over HTTP, where anyone on the network path can read them.',
    'Use an https:// URL (with validate_certs left on).',
    [{ lang: 'yaml', code: '- name: Call API\n  uri:\n    url: http://api.internal/v1/deploy\n    method: POST\n    url_username: deploy\n    url_password: "{{ vault_api_password }}"\n    force_basic_auth: yes', line: 3 }],
    ['- name: Call API\n  uri:\n    url: https://api.internal/v1/deploy\n    method: POST\n    url_username: deploy\n    url_password: "{{ vault_api_password }}"\n    force_basic_auth: yes'],
    { ...YML, category: 'Insecure Transport', owasp: CRYPTO, spansLines: true, windowSize: 10, requireFileMatches: /(?:^|\n)[ \t]*(?:-[ \t]+)?(?:ansible\.builtin\.)?uri[ \t]*:/ }),
  r('ansible-git-insecure-source', 'Git checkout over plain HTTP or with host keys auto-accepted', 'CWE-319', 'medium', 'medium',
    /(?<![\w.-])repo[ \t]*:[ \t]*["']?http:\/\/(?!localhost\b|127\.0\.0\.1\b)|(?<![\w.-])accept_hostkey[ \t]*:[ \t]*["']?(?:yes|true|True)\b/,
    'Code is fetched over unauthenticated HTTP, or any SSH host key is accepted, so a man in the middle can serve modified code that is then deployed.',
    'Clone over https:// or SSH with known_hosts managed (known_hosts module) and pin a tag or commit with version.',
    [{ lang: 'yaml', code: '- name: Deploy code\n  git:\n    repo: http://git.internal/app.git\n    dest: /srv/app', line: 3 }, { lang: 'yaml', code: '- git:\n    repo: git@github.com:org/app.git\n    dest: /srv/app\n    accept_hostkey: yes', line: 4 }],
    ['- name: Deploy code\n  git:\n    repo: https://git.internal/app.git\n    dest: /srv/app\n    version: v2.4.1'],
    { ...YML, category: 'Insecure Transport', owasp: CRYPTO, requireFileMatches: /(?:^|\n)[ \t]*(?:-[ \t]+)?(?:ansible\.builtin\.)?git[ \t]*:/ }),
  r('ansible-debug-secret', 'Secret printed with the debug module', 'CWE-532', 'medium', 'medium',
    /(?<![\w.-])(?:ansible\.builtin\.)?debug[ \t]*:(?:[ \t]*\n(?:[ \t]+(?![ \t])[^\n]*\n){0,2}?[ \t]+(?:var[ \t]*:[ \t]*["']?[\w.]*(?:password|passwd|secret|token|api_key|private_key)\w*|msg[ \t]*:[^\n]*\{\{[^}\n]*(?:password|passwd|secret|token|api_key|private_key)[^}\n]*\}\})|[^\n]*?\bvar=[\w.]*(?:password|passwd|secret|token|api_key|private_key))/,
    'The value is written to the play output and to every log or job history that captures it.',
    'Remove the debug task or print only non-secret facts; mark tasks handling secrets with no_log: true.',
    [{ lang: 'yaml', code: '- debug:\n    var: db_password', line: 1 }, '- debug: var=vault_api_token', { lang: 'yaml', code: '- name: Show\n  debug:\n    msg: "token is {{ api_token }}"', line: 2 }],
    ['- debug:\n    var: deploy_version', '- debug:\n    msg: "Deployed {{ app_name }}"'],
    { ...YML, category: 'Sensitive Data Exposure', owasp: LOGGING, spansLines: true, windowSize: 4, requireFileMatches: ANSIBLE_FILE, prefilter: /debug/ }),
  r('ansible-cloud-admin-port-open', 'Cloud security rule opens SSH or RDP to the internet', 'CWE-284', 'high', 'high',
    /(?<![\w.-])cidr_ip[ \t]*:[ \t]*["']?0\.0\.0\.0\/0(?=[^\n]{0,200}\n(?:(?![ \t]*-[ \t])[^\n]{0,200}\n){0,5}?(?![ \t]*-[ \t])[^\n]{0,200}\b(?:ports|from_port|to_port)[ \t]*:[ \t]*(?:\[[^\]\n]{0,40})?["']?(?:22|3389)\b)|(?=cidr_ip[ \t]*:)(?<=\b(?:ports|from_port|to_port)[ \t]*:[ \t]*(?:\[[^\]\n]{0,40})?["']?(?:22|3389)\b[^\n]{0,200}\n(?:(?![ \t]*-[ \t])[^\n]{0,200}\n){0,5}[ \t]{0,40})cidr_ip[ \t]*:[ \t]*["']?0\.0\.0\.0\/0|(?<![\w.-])source_address_prefix[ \t]*:[ \t]*["']?(?:\*|Internet|0\.0\.0\.0\/0)["']?(?=[^\n]{0,200}\n(?:(?![ \t]*-[ \t])[^\n]{0,200}\n){0,5}?[^\n]{0,200}\bdestination_port_range[ \t]*:[ \t]*["']?(?:22|3389)\b)/,
    'SSH or RDP is reachable from any address, exposing the instances to brute force and remote exploits.',
    'Restrict the source to admin ranges (VPN) or use a bastion / session manager instead of open admin ports.',
    [{ lang: 'yaml', code: '- amazon.aws.ec2_security_group:\n    name: web\n    rules:\n      - proto: tcp\n        ports: [22]\n        cidr_ip: 0.0.0.0/0', line: 6 }, { lang: 'yaml', code: '      - name: ssh\n        source_address_prefix: "*"\n        destination_port_range: 22\n        access: Allow', line: 2 }],
    ['- amazon.aws.ec2_security_group:\n    name: web\n    rules:\n      - proto: tcp\n        ports: [443]\n        cidr_ip: 0.0.0.0/0\n      - proto: tcp\n        ports: [22]\n        cidr_ip: 10.20.0.0/24'],
    { ...YML, category: 'Cloud Misconfiguration', owasp: BAC, spansLines: true, windowSize: 7, prefilter: /cidr_ip|source_address_prefix/ }),
  r('ansible-s3-public-acl', 'S3 object or bucket made public', 'CWE-284', 'high', 'high',
    /(?<![\w.-])(?:permission|acl|canned_acl|object_acl)[ \t]*:[ \t]*["']?public-read(?:-write)?\b|^[ \t]*-[ \t]*["']?public-read(?:-write)?["']?[ \t]*$/m,
    'public-read (or public-read-write) lets anyone on the internet read (or overwrite) the object or bucket.',
    'Keep objects private and share them with pre-signed URLs or a CDN origin access control.',
    ['- amazon.aws.s3_object:\n    bucket: reports\n    object: /q3.pdf\n    src: q3.pdf\n    mode: put\n    permission: public-read'],
    ['- amazon.aws.s3_object:\n    bucket: reports\n    object: /q3.pdf\n    src: q3.pdf\n    mode: put\n    permission: private'],
    { ...YML, category: 'Cloud Misconfiguration', owasp: BAC, requireFileMatches: /\bs3_(?:object|bucket)\b|\baws_s3\b/ })
];
