'use strict';
const { makeRuleSet } = require('../_builder');

// Docker Compose, CloudFormation (YAML), Ansible, cloud-init, Azure Pipelines and
// application configuration files. Every rule runs on every YAML file, so patterns
// anchor on keys, flags or values that only exist on the targeted platform.

const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A03 = 'A03:2021 – Injection';
const A05 = 'A05:2021 – Security Misconfiguration';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';

const raw = String.raw;
const R = (s, ...v) => new RegExp(raw(s, ...v));
const END = raw`(?=[ \t]*(?:[,}\]\n]|$))`;
const T = raw`["']?(?:true|True|TRUE|yes|Yes|YES|on|On|ON)["']?` + END;
const F = raw`["']?(?:false|False|FALSE|no|No|NO|off|Off|OFF)["']?` + END;
const K = (k) => raw`(?<![\w.-])["']?` + k + raw`["']?:[ \t]*`;
const HOSTV = raw`["']?host["']?` + END;
const LIST_ITEM_OR_V = raw`(?:^[ \t]*-[ \t]*["']?|(?:-v|--volume)[ \t=]+["']?)`;
const SOCK = raw`(?:/var)?/run/(?:[\w-]{1,30}/){0,2}(?:docker|containerd|crio|podman)\.sock`;
const HOST_PATHS = raw`(?:/|(?:/etc(?!/(?:localtime|timezone|ssl|pki|ca-certificates|machine-id|os-release|hosts|resolv\.conf)(?![\w.-]))|/proc|/sys|/root|/boot|/var/lib/(?:docker|kubelet|containerd))(?:/[^\s"':]{0,200})?|/dev/?)`;
const CAPS = 'ALL|all|SYS_ADMIN|sys_admin|SYS_MODULE|sys_module|SYS_PTRACE|sys_ptrace|SYS_RAWIO|sys_rawio|DAC_READ_SEARCH|dac_read_search|BPF|bpf|MAC_ADMIN|mac_admin|MAC_OVERRIDE|mac_override';
const CAP = raw`["']?(?<![\w])(?:CAP_|cap_)?(?:` + CAPS + raw`)(?![\w])`;
const TASK_LINES = (n) => raw`(?:\n(?![ \t]*-[ \t])[^\n]{0,300}){0,` + n + '}?';
const TLS_OFF_KEYS = 'NODE_TLS_REJECT_UNAUTHORIZED|PYTHONHTTPSVERIFY';
const VAL_END = raw`["']?(?=[\s,}\]]|$)`;

const rules = [];

rules.push(...makeRuleSet({ languages: ['yaml'] }, [
  // ---------------------------------------------------------------- Docker Compose
  {
    id: 'compose-network-mode-host', title: 'Container uses the host network (network_mode: host)', owasp: A05, category: 'Container Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'high',
    pattern: R`${K('network_mode')}${HOSTV}|--net(?:work)?[= ]["']?host(?![\w-])`,
    description: 'With host networking the container shares the host network stack: it can bind any host port, reach services listening on localhost and sniff host traffic, with no network isolation.',
    remediation: 'Remove network_mode: host and publish only the needed ports on a user defined bridge network.',
    tests: {
      bad: ['services:\n  app:\n    network_mode: host', 'script:\n  - docker run --network host myimage:1.0'],
      good: ['services:\n  app:\n    networks: [backend]', 'services:\n  app:\n    network_mode: "service:vpn"']
    }
  },
  {
    id: 'compose-host-pid-ipc', title: 'Container shares the host PID, IPC, UTS or cgroup namespace', owasp: A05, category: 'Container Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'high',
    pattern: R`${K('(?:pid|ipc|uts|cgroup)')}${HOSTV}|--(?:pid|ipc|uts|cgroupns)[= ]["']?host(?![\w-])`,
    description: 'Sharing the host PID or IPC namespace lets the container see, signal and inspect host processes (and their environment secrets) or read host shared memory.',
    remediation: 'Remove pid: host, ipc: host, uts: host and cgroup: host; share namespaces only between containers of the same service.',
    tests: {
      bad: ['services:\n  agent:\n    pid: host', 'services:\n  app:\n    ipc: "host"'],
      good: ['services:\n  app:\n    ipc: shareable', 'app:\n  pid: /var/run/app.pid']
    }
  },
  {
    id: 'compose-userns-host', title: 'User namespace remapping disabled for the container (userns_mode: host)', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'medium', confidence: 'high',
    pattern: R`${K('userns_mode')}${HOSTV}|--userns[= ]["']?host(?![\w-])`,
    description: 'userns_mode: host opts the container out of daemon user namespace remapping, so root in the container is root on the host again.',
    remediation: 'Remove userns_mode: host and run the container as a non-root user.',
    tests: {
      bad: ['services:\n  app:\n    userns_mode: host', 'script:\n  - docker run --userns=host tool:2.1'],
      good: ['services:\n  app:\n    user: "10001:10001"', 'services:\n  app:\n    read_only: true']
    }
  },
  {
    id: 'compose-cap-add-dangerous', title: 'Container adds a capability that enables escape (SYS_ADMIN, ALL...)', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'high', confidence: 'high', spansLines: true, windowSize: 14,
    pattern: R`${K('cap_add')}(?:\[[^\]\n]{0,200}?|\n(?:[ \t]*-[ \t]*["']?[A-Za-z_]{2,32}["']?[ \t]*\n){0,12}[ \t]*-[ \t]*)${CAP}|--cap-add[= ]${CAP}`,
    description: 'SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, DAC_READ_SEARCH, BPF or ALL give the container kernel level powers (mounting, module loading, tracing host processes) that are well known container escape paths.',
    remediation: 'Use cap_drop: [ALL] and add back only narrow capabilities such as NET_BIND_SERVICE.',
    tests: {
      bad: ['services:\n  app:\n    cap_add:\n      - SYS_ADMIN', 'services:\n  app:\n    cap_add: ["NET_BIND_SERVICE", "ALL"]', 'script:\n  - docker run --cap-add=SYS_PTRACE debug:1.0'],
      good: ['services:\n  app:\n    cap_drop:\n      - ALL\n    cap_add:\n      - NET_BIND_SERVICE', 'services:\n  app:\n    cap_drop: ["ALL"]']
    }
  },
  {
    id: 'compose-security-opt-unconfined', title: 'Container seccomp, AppArmor or SELinux confinement disabled', owasp: A05, category: 'Container Security',
    cwe: 'CWE-693', severity: 'medium', confidence: 'high',
    pattern: R`(?<![\w-])(?:seccomp|apparmor|systempaths)[:=]["']?unconfined(?![\w-])|(?<![\w-])label[:=]["']?disable(?![\w-])`,
    description: 'seccomp:unconfined, apparmor:unconfined, systempaths=unconfined and label:disable remove the kernel level sandboxes that block most container escape techniques.',
    remediation: 'Keep the runtime default profiles; if a syscall is missing, ship a custom seccomp profile (seccomp=./profile.json) that allows only it.',
    tests: {
      bad: ['security_opt:\n  - seccomp:unconfined', 'security_opt: ["apparmor=unconfined", "label=disable"]', 'script:\n  - docker run --security-opt seccomp=unconfined app:1.2'],
      good: ['security_opt:\n  - no-new-privileges:true', 'security_opt:\n  - seccomp=./seccomp-profile.json']
    }
  },
  {
    id: 'compose-runtime-socket-mount', title: 'Container runtime socket bind mounted into a container', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'critical', confidence: 'high', spansLines: true, windowSize: 4,
    pattern: R`${LIST_ITEM_OR_V}${SOCK}:|(?<![\w.-])source:[ \t]*["']?${SOCK}["']?${END}`,
    description: 'A container with docker.sock (or containerd/crio/podman sockets) mounted can start privileged containers on the host, which is full root access to the machine for anyone who compromises it.',
    remediation: 'Do not mount the runtime socket; use a filtering socket proxy with read only endpoints, rootless Docker or a dedicated build service.',
    tests: {
      bad: ['volumes:\n  - /var/run/docker.sock:/var/run/docker.sock', 'script:\n  - docker run -v /var/run/docker.sock:/var/run/docker.sock tool:1.0', 'volumes:\n  - type: bind\n    source: /var/run/docker.sock\n    target: /var/run/docker.sock'],
      good: ['volumes:\n  - ./data:/var/lib/postgresql/data', 'volumes:\n  - docker-certs:/certs/client:ro']
    }
  },
  {
    id: 'compose-sensitive-host-mount', title: 'Host root or system directory bind mounted into a container', owasp: A05, category: 'Container Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'medium', spansLines: true, windowSize: 4,
    pattern: R`${LIST_ITEM_OR_V}${HOST_PATHS}:|(?<![\w.-])source:[ \t]*["']?${HOST_PATHS}["']?${END}`,
    description: 'Bind mounting /, /etc, /proc, /sys, /root, /dev or the Docker and kubelet data directories exposes host credentials and kernel interfaces; with write access a compromised container takes over the host.',
    remediation: 'Mount only application directories (./data:/data), read-only where possible, and keep host system paths out of containers.',
    tests: {
      bad: ['volumes:\n  - /:/rootfs:ro', 'volumes:\n  - /etc:/host/etc', 'script:\n  - docker run -v /proc:/host/proc agent:3.1'],
      good: ['volumes:\n  - /etc/localtime:/etc/localtime:ro', 'volumes:\n  - /srv/app/data:/data']
    }
  },
  {
    id: 'compose-device-host-memory-or-disk', title: 'Host memory or raw disk device passed into a container', owasp: A05, category: 'Container Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'medium',
    pattern: R`(?:^[ \t]*-[ \t]*["']?|--device[= ]["']?)/dev/(?:mem|kmem|port)(?=[:"'\s]|$)|(?:^[ \t]*-[ \t]*["']?|--device[= ]["']?)/dev/(?:sd[a-z]|nvme\d{1,2}n\d{1,2}|xvd[a-z]|vd[a-z]|hd[a-z])(?:p?\d{1,2})?:/dev/`,
    description: '/dev/mem, /dev/kmem and raw block devices give the container direct access to host physical memory or disks, bypassing every file permission and allowing host takeover.',
    remediation: 'Remove the device mapping; give the container a volume or a specific, non-storage device it needs.',
    tests: {
      bad: ['devices:\n  - /dev/mem:/dev/mem', 'devices:\n  - "/dev/sda:/dev/xvda:rwm"'],
      good: ['devices:\n  - /dev/dri:/dev/dri', 'devices:\n  - /dev/ttyUSB0:/dev/ttyUSB0']
    }
  },
  {
    id: 'compose-user-root', title: 'Service configured to run as root (user: root)', owasp: A05, category: 'Excessive Privileges',
    cwe: 'CWE-250', severity: 'medium', confidence: 'medium',
    pattern: R`${K('user')}["']?(?:root|0)(?::(?:root|0))?["']?${END}`,
    description: 'user: root (or 0) runs the process as UID 0, so any code execution in it gets root inside the container and an easier path to the host through mounts or kernel bugs.',
    remediation: 'Run as a dedicated unprivileged user (user: "10001:10001") and fix file ownership in the image instead.',
    tests: {
      bad: ['services:\n  app:\n    image: app:1.4\n    user: root', 'services:\n  worker:\n    user: "0:0"'],
      good: ['services:\n  app:\n    user: "10001:10001"', 'services:\n  app:\n    user: app']
    }
  },
  // ---------------------------------------------------------------- Ansible
  {
    id: 'ansible-validate-certs-disabled', title: 'Ansible module disables TLS certificate validation', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-295', severity: 'high', confidence: 'high',
    pattern: R`(?<![\w.-])validate_certs(?::[ \t]*|=)["']?(?:false|False|FALSE|no|No|NO|off|0)${VAL_END}`,
    description: 'validate_certs: no accepts any certificate, so a man in the middle can feed tampered downloads, packages or API responses to the managed hosts and capture the credentials sent.',
    remediation: 'Remove validate_certs: no and trust the internal CA on the controller or pass ca_path/client_cert where the module supports it.',
    tests: {
      bad: ['- get_url:\n    url: https://repo.example.com/tool.tar.gz\n    dest: /opt/tool.tar.gz\n    validate_certs: no', '- uri: url=https://api.example.com/health validate_certs=false'],
      good: ['- get_url:\n    url: https://repo.example.com/tool.tar.gz\n    dest: /opt/tool.tar.gz\n    validate_certs: yes', '- uri:\n    url: https://api.example.com/health\n    ca_path: /etc/pki/internal-ca.pem']
    }
  },
  {
    id: 'ansible-world-writable-mode', title: 'File or directory made world-writable', owasp: A01, category: 'Insecure File Permissions',
    cwe: 'CWE-732', severity: 'medium', confidence: 'high',
    pattern: R`${K('mode')}["']?(?:0?(?:[02-7])?[0-7]{2}[2367]|(?:[ugo]{1,3}=[rwxXst]{0,5},){0,2}[ugo]{0,3}[ao][+=][rxXst]{0,4}w[rxXst]{0,4})["']?${END}`,
    description: 'A mode such as 0777, 0666 or o+w lets every local user modify the file, so any compromised service account can replace scripts, configuration or binaries and escalate.',
    remediation: 'Use the least permissive mode that works (0644 for files, 0755 or 0750 for directories) and give write access through owner or group.',
    tests: {
      bad: ['- file:\n    path: /srv/app/uploads\n    state: directory\n    mode: "0777"', '- copy:\n    src: app.conf\n    dest: /etc/app.conf\n    mode: o+w'],
      good: ['- copy:\n    src: app.conf\n    dest: /etc/app.conf\n    mode: "0640"', '- file:\n    path: /tmp/build\n    state: directory\n    mode: "1777"']
    }
  },
  {
    id: 'ansible-get-url-http-no-checksum', title: 'File downloaded over HTTP without a checksum', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-494', severity: 'high', confidence: 'medium', spansLines: true, windowSize: 14,
    pattern: R`(?<![\w.-])(?:ansible\.builtin\.)?get_url:(?:[ \t]+[^\n]{0,300}?(?<![\w])url=http://(?![^\n]{0,300}checksum=)|[ \t]*(?!${TASK_LINES(12)}\n[ \t]+checksum:)${TASK_LINES(12)}\n[ \t]+url:[ \t]*["']?http://)`,
    description: 'get_url over plain HTTP with no checksum installs whatever a man in the middle returns; if the file is a script, package or binary that is code execution on every managed host.',
    remediation: 'Download over HTTPS and add checksum: sha256:<digest> so tampered files are rejected.',
    tests: {
      bad: ['- name: Fetch installer\n  get_url:\n    url: http://downloads.example.com/agent.sh\n    dest: /tmp/agent.sh\n    mode: "0755"', '- get_url: url=http://downloads.example.com/agent.sh dest=/tmp/agent.sh'],
      good: ['- name: Fetch installer\n  get_url:\n    url: http://downloads.example.com/agent.sh\n    dest: /tmp/agent.sh\n    checksum: sha256:' + 'ab12'.repeat(16), '- get_url:\n    url: https://downloads.example.com/agent.sh\n    dest: /tmp/agent.sh']
    }
  },
  {
    id: 'ansible-signing-key-over-http', title: 'Package signing key fetched over HTTP', owasp: A08, category: 'Insecure Transport',
    cwe: 'CWE-319', severity: 'high', confidence: 'high', spansLines: true, windowSize: 10,
    pattern: R`(?<![\w.-])(?:ansible\.builtin\.)?(?:apt_key|rpm_key):(?:[^\n]{0,300}?(?<![\w])(?:url|key)=["']?http://|${TASK_LINES(8)}\n[ \t]+(?:url|key):[ \t]*["']?http://)`,
    description: 'The signing key is the root of trust for every package from the repository; fetching it over HTTP lets a man in the middle install his own key and then serve signed malicious packages.',
    remediation: 'Fetch keys over HTTPS (or ship them with the role) and pin the expected fingerprint with the id/fingerprint option.',
    tests: {
      bad: ['- apt_key:\n    url: http://packages.example.com/gpg.key\n    state: present', '- rpm_key: key=http://packages.example.com/RPM-GPG-KEY state=present'],
      good: ['- apt_key:\n    url: https://packages.example.com/gpg.key\n    state: present', '- rpm_key: key=/etc/pki/rpm-gpg/RPM-GPG-KEY state=present']
    }
  },
  // ---------------------------------------------------------------- Scripts and host configuration in any YAML
  {
    id: 'yml-curl-pipe-shell', title: 'Remote script piped straight into a shell or interpreter', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-494', severity: 'medium', confidence: 'high',
    pattern: R`\b(?:curl|wget)\b[^\n|]{0,300}\|[ \t]*(?:sudo[ \t]+(?:-[A-Za-z]{1,3}[ \t]+){0,3})?(?:(?:ba|z|k|da)?sh|python[0-9.]{0,4}|perl|ruby|node)(?![\w.-])|\b(?:ba|z|k|da)?sh[ \t]+(?:-[a-z]{1,3}[ \t]+)?(?:<\(|-c[ \t]+["']?\$\()[ \t]*(?:curl|wget)\b|\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^\n|]{0,300}\|[ \t]*(?:iex|Invoke-Expression)\b`,
    description: 'Piping a downloaded script into a shell runs whatever the server (or anyone who compromises it) returns at that moment, with the pipeline secrets or host privileges, and leaves nothing to review.',
    remediation: 'Download the script to a file, verify its SHA-256 against a pinned value (sha256sum -c), then run it; better, install a versioned package.',
    tests: {
      bad: ['script:\n  - curl -fsSL https://get.example.com/install.sh | bash', '- run: wget -qO- https://example.com/setup | sudo -E bash -', '- shell: sh -c "$(curl -fsSL https://raw.example.com/install.sh)"'],
      good: ['script:\n  - curl -fsSLo install.sh https://get.example.com/install.sh\n  - echo "${INSTALL_SHA256}  install.sh" | sha256sum -c -\n  - bash install.sh', '- run: curl -fsSL https://example.com/data.json | jq .version']
    }
  },
  {
    id: 'yml-download-tls-disabled', title: 'Download tool run with TLS verification disabled', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-295', severity: 'medium', confidence: 'high',
    pattern: R`\bcurl\b[^\n|;&]{0,200}?[ \t](?:-[a-zA-Z]{0,8}k[a-zA-Z]{0,8}|--insecure)(?![\w-])|\bwget\b[^\n|;&]{0,200}?[ \t]--no-check-certificate(?![\w-])|\bhttp\.sslVerify[ \t=]+["']?false\b|\bstrict-ssl[ \t=]+["']?false\b|--trusted-host[ \t=]`,
    description: 'curl -k, wget --no-check-certificate, git http.sslVerify false, npm strict-ssl false and pip --trusted-host accept any certificate, so a man in the middle can swap the artifacts or dependencies the job installs.',
    remediation: 'Keep verification on and trust the internal CA explicitly (curl --cacert, git http.sslCAInfo, npm cafile, pip --cert).',
    tests: {
      bad: ['script:\n  - curl -sk https://artifacts.internal/build.zip -o build.zip', '- run: git config --global http.sslVerify false', '- shell: wget --no-check-certificate https://example.com/tool.tgz'],
      good: ['script:\n  - curl -fsSL --cacert /etc/ssl/certs/internal-ca.pem https://artifacts.internal/build.zip -o build.zip', '- run: git config --global http.sslCAInfo /etc/ssl/certs/internal-ca.pem']
    }
  },
  {
    id: 'yml-tls-verification-disabled-env', title: 'Environment variable disables TLS certificate verification', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-295', severity: 'high', confidence: 'high', spansLines: true, windowSize: 2,
    pattern: R`(?<![\w.-])["']?(?:${TLS_OFF_KEYS})["']?(?::[ \t]*|=)["']?0${VAL_END}|(?<![\w.-])["']?GIT_SSL_NO_VERIFY["']?(?::[ \t]*|=)["']?(?:true|True|TRUE|1|yes)${VAL_END}|(?<![\w.-])name:[ \t]*["']?(?:${TLS_OFF_KEYS})["']?[ \t]*\n[ \t]*value:[ \t]*["']?0${VAL_END}|(?<![\w.-])name:[ \t]*["']?GIT_SSL_NO_VERIFY["']?[ \t]*\n[ \t]*value:[ \t]*["']?(?:true|1)${VAL_END}`,
    description: 'NODE_TLS_REJECT_UNAUTHORIZED=0, PYTHONHTTPSVERIFY=0 and GIT_SSL_NO_VERIFY=true turn off certificate checks for every connection the process makes, exposing tokens and downloads to interception.',
    remediation: 'Remove the variable and add the internal CA instead (NODE_EXTRA_CA_CERTS, REQUESTS_CA_BUNDLE, GIT_SSL_CAINFO).',
    tests: {
      bad: ['env:\n  NODE_TLS_REJECT_UNAUTHORIZED: "0"', 'variables:\n  GIT_SSL_NO_VERIFY: "true"', 'env:\n  - name: PYTHONHTTPSVERIFY\n    value: "0"', 'environment:\n  - NODE_TLS_REJECT_UNAUTHORIZED=0'],
      good: ['env:\n  NODE_TLS_REJECT_UNAUTHORIZED: "1"', 'env:\n  NODE_EXTRA_CA_CERTS: /etc/ssl/certs/internal-ca.pem']
    }
  },
  {
    id: 'yml-insecure-skip-verify', title: 'TLS verification skipped (insecure_skip_verify)', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-295', severity: 'medium', confidence: 'high',
    pattern: R`${K('(?:insecure_skip_verify|insecureSkipVerify|tls_skip_verify|tlsSkipVerify|skip_tls_verify|skipTLSVerify|tls-skip-verify)')}${T}|--(?:skip-tls-verify(?:-pull|-registry)?|insecure-skip-tls-verify|tls-verify=false)(?:=true)?(?=[\s"',\]]|$)`,
    description: 'Skipping certificate verification for scrape targets, proxies, registries or builds lets a man in the middle read credentials and tamper with the data or images exchanged.',
    remediation: 'Set insecure_skip_verify to false and configure ca_file (or the tool CA option) with the internal CA.',
    tests: {
      bad: ['tls_config:\n  insecure_skip_verify: true', 'serversTransport:\n  insecureSkipVerify: true', 'script:\n  - /kaniko/executor --context . --skip-tls-verify'],
      good: ['tls_config:\n  ca_file: /etc/prometheus/ca.pem\n  insecure_skip_verify: false', 'script:\n  - helm upgrade --install app ./chart --ca-file /etc/ssl/ca.pem']
    }
  },
  {
    id: 'yml-docker-insecure-registry', title: 'Docker daemon allows an insecure (plain HTTP) registry', owasp: A02, category: 'Insecure Transport',
    cwe: 'CWE-319', severity: 'medium', confidence: 'high',
    pattern: R`--insecure-registr(?:y|ies)[= ]["']?[\w.:/-]`,
    description: '--insecure-registry lets the daemon pull and push over HTTP or with unverified certificates, so images and registry credentials can be intercepted or replaced.',
    remediation: 'Serve the registry over HTTPS and install its CA under /etc/docker/certs.d/<registry>/ca.crt instead.',
    tests: {
      bad: ['services:\n  - name: docker:27-dind\n    command: ["--insecure-registry=registry.internal:5000"]', 'command: dockerd --insecure-registry registry.internal:5000'],
      good: ['services:\n  - name: docker:27-dind\n    command: ["--registry-mirror=https://mirror.internal"]', 'command: dockerd --tlsverify']
    }
  },
  {
    id: 'yml-ssh-host-key-checking-disabled', title: 'SSH host key checking disabled', owasp: A02, category: 'Insecure Transport',
    cwe: 'CWE-295', severity: 'medium', confidence: 'high',
    pattern: R`StrictHostKeyChecking[ \t]*[= ][ \t]*["']?(?:no|No|NO|off|false)(?![\w-])|UserKnownHostsFile[ \t]*[= ][ \t]*["']?/dev/null(?![\w-])|${K('(?:ansible_)?host_key_checking')}${F}`,
    description: 'Without host key checking SSH connects to whatever answers, so a man in the middle receives the deploy credentials and commands meant for the real server.',
    remediation: 'Pin the server keys in known_hosts (ssh-keyscan once, commit or store them) and keep StrictHostKeyChecking=yes (accept-new at most).',
    tests: {
      bad: ['ansible_ssh_common_args: "-o StrictHostKeyChecking=no"', 'script:\n  - ssh -o StrictHostKeyChecking=no deploy@prod.example.com ./deploy.sh', 'all:\n  vars:\n    ansible_host_key_checking: false'],
      good: ['ansible_ssh_common_args: "-o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/ssh/ssh_known_hosts"', 'script:\n  - ssh -o StrictHostKeyChecking=accept-new deploy@prod.example.com ./deploy.sh']
    }
  },
  {
    id: 'yml-sshd-insecure-setting', title: 'SSH server allows root or password login', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-287', severity: 'medium', confidence: 'high',
    pattern: R`\b(?:PermitRootLogin|PasswordAuthentication|PermitEmptyPasswords)[ \t]+["']?yes(?![\w-])|${K('ssh_pwauth')}${T}|${K('disable_root')}${F}`,
    description: 'PermitRootLogin yes, password authentication or cloud-init ssh_pwauth/disable_root: false expose the server to password guessing and direct root logins.',
    remediation: 'Set PermitRootLogin no and PasswordAuthentication no (ssh_pwauth: false, disable_root: true) and use SSH keys with a sudo user.',
    tests: {
      bad: ["- lineinfile:\n    path: /etc/ssh/sshd_config\n    regexp: '^PermitRootLogin'\n    line: 'PermitRootLogin yes'", 'ssh_pwauth: true\ndisable_root: false'],
      good: ["- lineinfile:\n    path: /etc/ssh/sshd_config\n    regexp: '^PermitRootLogin'\n    line: 'PermitRootLogin no'", 'ssh_pwauth: false\ndisable_root: true']
    }
  },
  {
    id: 'yml-selinux-disabled', title: 'SELinux disabled or set to permissive', owasp: A05, category: 'Security Misconfiguration',
    cwe: 'CWE-693', severity: 'medium', confidence: 'high', spansLines: true, windowSize: 5,
    pattern: R`(?<![\w.-])(?:ansible\.posix\.)?selinux:(?:[ \t]*\n(?:[ \t]+\S[^\n]{0,150}\n){0,3}?[ \t]+state:[ \t]*|[^\n]{0,100}?(?<![\w])state=)["']?(?:disabled|permissive)(?![\w-])|\bsetenforce[ \t]+0\b|\bSELINUX=(?:disabled|permissive)\b`,
    description: 'Disabling SELinux removes mandatory access control on the host, so a compromised service is no longer confined to its own files and ports.',
    remediation: 'Keep SELinux enforcing and fix denials with proper contexts or booleans (semanage, setsebool) or a targeted policy module.',
    tests: {
      bad: ['- selinux:\n    state: disabled', '- command: setenforce 0', '- selinux: policy=targeted state=permissive'],
      good: ['- selinux:\n    policy: targeted\n    state: enforcing', '- command: setenforce 1']
    }
  },
  {
    id: 'yml-package-signature-check-disabled', title: 'Package installation skips signature verification', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-494', severity: 'high', confidence: 'high',
    pattern: R`${K('(?:disable_gpg_check|allow_unauthenticated|skip_pgp_check)')}${T}|${K('gpgcheck')}${F}|\bdeb[ \t]+\[[^\]\n]{0,100}?(?<![\w-])trusted=yes(?![\w-])|--(?:allow-unauthenticated|nogpgcheck|no-gpg-checks|allow-insecure-repositories|force-yes)(?![\w-])`,
    description: 'Installing packages without checking their signatures (disable_gpg_check, allow_unauthenticated, gpgcheck: no, [trusted=yes], --nogpgcheck) lets a compromised mirror or a man in the middle install arbitrary code as root.',
    remediation: 'Keep signature checks on and import the repository signing key over HTTPS with a pinned fingerprint.',
    tests: {
      bad: ['- yum:\n    name: agent\n    disable_gpg_check: yes', '- apt:\n    name: tool\n    allow_unauthenticated: true', 'script:\n  - apt-get install -y --allow-unauthenticated tool', '- apt_repository:\n    repo: "deb [trusted=yes] http://repo.internal/debian stable main"'],
      good: ['- yum:\n    name: agent\n    disable_gpg_check: no', '- yum_repository:\n    name: internal\n    baseurl: https://repo.internal/el9\n    gpgcheck: yes']
    }
  },
  {
    id: 'yml-azure-pipelines-macro-injection', title: 'Azure Pipelines script expands commit or branch text with $(...) macro', owasp: A03, category: 'Command Injection',
    cwe: 'CWE-78', severity: 'high', confidence: 'medium',
    pattern: R`^(?![ \t]*(?:-[ \t]+)?(?:displayName|name|condition)[ \t]*:)(?![ \t]*(?:-[ \t]+)?[\w.-]{1,60}:[ \t]*["']?\$\([\w.]{1,80}\)["']?[ \t]*$)[^\n]{0,400}?\$\((?:Build\.(?:SourceVersionMessage|SourceBranchName|SourceBranch|RequestedFor|RequestedForEmail)|System\.PullRequest\.(?:SourceBranch|SourceBranchName))\)`,
    description: 'Macro syntax $(Build.SourceVersionMessage) or $(System.PullRequest.SourceBranch) is replaced in the script text before it runs, so a commit message or branch name containing quotes and $(...) executes commands on the agent.',
    remediation: 'Map the value to an environment variable (env: MSG: $(Build.SourceVersionMessage)) and use "$MSG" (or $env:MSG) in the script.',
    tests: {
      bad: ['- script: echo "Building $(Build.SourceVersionMessage)"', 'steps:\n  - bash: |\n      git log -1\n      ./notify.sh "$(System.PullRequest.SourceBranch)"'],
      good: ['- script: echo "Building $COMMIT_MESSAGE"\n  env:\n    COMMIT_MESSAGE: $(Build.SourceVersionMessage)', '- script: echo "Build $(Build.BuildId)"']
    }
  },
]));

module.exports = rules;
