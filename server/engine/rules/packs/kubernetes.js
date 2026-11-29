'use strict';
const { makeRuleSet } = require('../_builder');

// Kubernetes manifests, Helm values, kubeadm / kubelet / etcd configuration and
// container settings shared with Docker Compose. Every rule runs on every YAML
// file, so patterns anchor on keys that only exist on these platforms.

const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A05 = 'A05:2021 – Security Misconfiguration';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';

const R = (s, ...v) => new RegExp(String.raw(s, ...v));
// End of a scalar value: end of line, next flow item or end of flow collection.
const END = String.raw`(?=[ \t]*(?:[,}\]\n]|$))`;
const T = String.raw`["']?(?:true|True|TRUE|yes|Yes|YES|on|On|ON)["']?` + END;
const F = String.raw`["']?(?:false|False|FALSE|no|No|NO|off|Off|OFF)["']?` + END;
// YAML key (maybe quoted) that isn't the tail of a longer key
const K = (k) => String.raw`(?<![\w.-])["']?` + k + String.raw`["']?:[ \t]*`;
// A component flag: "--name=value" in command/args, or "name: value" in kubeadm extraArgs.
const FLAG = (n) => String.raw`(?:--` + n + String.raw`=|(?<![\w.-])["']?` + n + String.raw`["']?:[ \t]*)["']?`;
// A YAML sequence (flow or block) under key k whose items look like itemRe, ending at an item matching val.
const LIST = (k, itemRe, val) => K(k) + String.raw`(?:\[[^\]\n]{0,200}?|\n(?:[ \t]*-[ \t]*["']?` + itemRe +
  String.raw`["']?[ \t]*\n){0,12}[ \t]*-[ \t]*)` + val;
const HOSTPATH = String.raw`(?<![\w.-])hostPath:[ \t]*(?:\{[^}\n]{0,80}?|\n(?:[ \t]*(?:type:[^\n]{0,60})?\n){0,2}[ \t]+)(?<![\w.-])path:[ \t]*["']?`;
const ESCAPE_CAPS = 'ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO|DAC_READ_SEARCH|BPF|MAC_ADMIN|MAC_OVERRIDE';
const CAP = (caps) => LIST('add', '[A-Z_]{2,32}', String.raw`["']?(?<![\w])(?:CAP_)?(?:` + caps + String.raw`)(?![\w])`);

const rules = [];

rules.push(...makeRuleSet({ languages: ['yaml'] }, [
  {
    id: 'k8s-privileged-container', title: 'Container runs in privileged mode', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'high', confidence: 'high',
    pattern: R`${K('privileged')}${T}`,
    description: 'A privileged container gets every Linux capability and access to all host devices. Code execution inside it is a full host compromise: an attacker can mount the node disk, load kernel modules and read other workloads.',
    remediation: 'Remove privileged: true (or set it to false) and grant only the specific capability the workload needs under capabilities.add.',
    tests: {
      bad: ['securityContext:\n  privileged: true', 'services:\n  agent:\n    image: agent:1.4\n    privileged: true', 'securityContext: {privileged: true, runAsNonRoot: true}'],
      good: ['securityContext:\n  privileged: false\n  allowPrivilegeEscalation: false', 'services:\n  agent:\n    image: agent:1.4\n    read_only: true']
    }
  },
  {
    id: 'k8s-allow-privilege-escalation', title: 'Container allows privilege escalation', owasp: A05, category: 'Container Security',
    cwe: 'CWE-269', severity: 'medium', confidence: 'high',
    pattern: R`${K('allowPrivilegeEscalation')}${T}`,
    description: 'allowPrivilegeEscalation: true leaves no_new_privs off, so a process in the container can gain more privileges than its parent through setuid binaries or file capabilities and turn a foothold into root.',
    remediation: 'Set allowPrivilegeEscalation: false in every container securityContext (required by the restricted Pod Security Standard).',
    tests: {
      bad: ['securityContext:\n  allowPrivilegeEscalation: true', 'securityContext: {allowPrivilegeEscalation: true, readOnlyRootFilesystem: true}'],
      good: ['securityContext:\n  allowPrivilegeEscalation: false', 'securityContext: {allowPrivilegeEscalation: false, readOnlyRootFilesystem: true}']
    }
  },
  {
    id: 'k8s-run-as-root-user', title: 'Container is configured to run as root (runAsUser: 0)', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'medium', confidence: 'high',
    pattern: R`${K('runAsUser')}["']?0["']?${END}`,
    description: 'runAsUser: 0 runs the container process as root. Any code execution in the container then runs as UID 0, which makes kernel and runtime escapes and writes to mounted host paths far easier.',
    remediation: 'Run as a dedicated non-root UID (runAsUser: 10001) and add runAsNonRoot: true so the kubelet refuses root images.',
    tests: {
      bad: ['securityContext:\n  runAsUser: 0', 'securityContext: {runAsUser: 0, fsGroup: 2000}'],
      good: ['securityContext:\n  runAsUser: 10001\n  runAsNonRoot: true', 'securityContext: {runAsUser: 1000, runAsGroup: 0}']
    }
  },
  {
    id: 'k8s-run-as-non-root-false', title: 'runAsNonRoot explicitly disabled', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'low', confidence: 'medium',
    pattern: R`${K('runAsNonRoot')}${F}`,
    description: 'runAsNonRoot: false lets the pod start with an image that runs as root, so a compromised process gets UID 0 inside the container.',
    remediation: 'Set runAsNonRoot: true and give the container a non-root runAsUser so root images are rejected at admission.',
    tests: {
      bad: ['securityContext:\n  runAsNonRoot: false', 'securityContext: {runAsNonRoot: false}'],
      good: ['securityContext:\n  runAsNonRoot: true', 'securityContext: {runAsNonRoot: true, runAsUser: 10001}']
    }
  },
  {
    id: 'k8s-host-network', title: 'Pod shares the host network namespace (hostNetwork: true)', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'high',
    pattern: R`${K('hostNetwork')}${T}`,
    description: 'With hostNetwork the pod uses the node network stack: it can sniff node traffic, reach services bound to the node loopback (kubelet, metadata endpoints) and bypasses NetworkPolicy isolation.',
    remediation: 'Remove hostNetwork: true and expose the workload through a Service; keep host networking only for audited node agents.',
    tests: {
      bad: ['spec:\n  hostNetwork: true\n  containers: []', 'spec: {hostNetwork: true}'],
      good: ['spec:\n  hostNetwork: false\n  containers: []', 'spec:\n  dnsPolicy: ClusterFirst']
    }
  },
  {
    id: 'k8s-host-pid', title: 'Pod shares the host PID namespace (hostPID: true)', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'high',
    pattern: R`${K('hostPID')}${T}`,
    description: 'hostPID exposes every process on the node to the pod: an attacker can read their environment and command lines (secrets), signal them and, with ptrace rights, inject code into host processes.',
    remediation: 'Remove hostPID: true; use a sidecar with shareProcessNamespace if containers of the same pod must see each other.',
    tests: {
      bad: ['spec:\n  hostPID: true', 'spec: {hostPID: true, hostNetwork: false}'],
      good: ['spec:\n  hostPID: false', 'spec:\n  shareProcessNamespace: true']
    }
  },
  {
    id: 'k8s-host-ipc', title: 'Pod shares the host IPC namespace (hostIPC: true)', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'medium', confidence: 'high',
    pattern: R`${K('hostIPC')}${T}`,
    description: 'hostIPC gives the pod access to the node shared memory segments and message queues, letting an attacker read or tamper with data exchanged by host processes.',
    remediation: 'Remove hostIPC: true; pods that need shared memory can use an emptyDir with medium: Memory.',
    tests: {
      bad: ['spec:\n  hostIPC: true', 'spec: {hostIPC: true}'],
      good: ['spec:\n  hostIPC: false', 'volumes:\n  - name: shm\n    emptyDir:\n      medium: Memory']
    }
  },
  {
    id: 'k8s-hostpath-runtime-socket', title: 'Container runtime socket mounted from the host', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'critical', confidence: 'high', spansLines: true, windowSize: 5,
    pattern: R`${HOSTPATH}(?:(?:/var)?/run/(?:[\w-]{1,30}/){0,2}(?:docker|containerd|crio|cri-dockerd|podman)\.sock|(?:/var)?/run(?:/(?:docker|containerd|crio))?/?)["']?${END}`,
    description: 'Mounting docker.sock, containerd.sock or crio.sock gives the pod full control of the node container runtime: anyone who reaches the container can start a privileged container that mounts the host root filesystem.',
    remediation: 'Do not mount runtime sockets. Build images with rootless tools (BuildKit rootless, kaniko) and read container metadata through the Kubernetes API.',
    tests: {
      bad: ['volumes:\n  - name: docker\n    hostPath:\n      path: /var/run/docker.sock', 'hostPath:\n  type: Socket\n  path: /run/containerd/containerd.sock', 'hostPath: {path: /var/run/docker.sock, type: Socket}'],
      good: ['volumes:\n  - name: logs\n    hostPath:\n      path: /var/log/app', 'volumeMounts:\n  - name: cache\n    mountPath: /var/run/docker.sock']
    }
  },
  {
    id: 'k8s-hostpath-host-root', title: 'Host root filesystem mounted into a pod', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'critical', confidence: 'high', spansLines: true, windowSize: 5,
    pattern: R`${HOSTPATH}/["']?${END}`,
    description: 'A hostPath volume with path / exposes the whole node filesystem: kubelet credentials, other pods secrets, SSH keys and system binaries an attacker can overwrite to take over the node.',
    remediation: 'Mount only the specific directory the workload needs, read-only, or replace hostPath with a PersistentVolumeClaim.',
    tests: {
      bad: ['volumes:\n  - name: host\n    hostPath:\n      path: /', 'hostPath:\n  path: "/"\n  type: Directory'],
      good: ['hostPath:\n  path: /data/app\n  type: DirectoryOrCreate', 'livenessProbe:\n  httpGet:\n    path: /\n    port: 8080']
    }
  },
  {
    id: 'k8s-hostpath-sensitive-dir', title: 'Sensitive host directory mounted with hostPath', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'medium', spansLines: true, windowSize: 5,
    pattern: R`${HOSTPATH}(?:/etc(?!/(?:localtime|timezone|ssl|pki|ca-certificates|machine-id|os-release)(?![\w-]))|/proc|/sys|/root|/boot|/dev|/var/lib/(?:kubelet|docker|containerd|etcd))(?:/[^\s"',}]{0,200})?["']?${END}`,
    description: 'hostPath mounts of /etc, /proc, /sys, /dev, /root or the kubelet, docker and etcd data directories expose node credentials and kernel interfaces; write access lets an attacker escape to the node.',
    remediation: 'Avoid hostPath for system directories. If a node agent truly needs one, mount the narrowest path with readOnly: true and run it in a dedicated namespace.',
    tests: {
      bad: ['hostPath:\n  path: /etc', 'hostPath:\n  path: /var/lib/kubelet\n  type: Directory', 'hostPath: {path: /proc}'],
      good: ['hostPath:\n  path: /etc/localtime', 'hostPath:\n  path: /mnt/data\n  type: Directory']
    }
  },
  {
    id: 'k8s-capability-add-escape', title: 'Container adds a capability that enables escape (SYS_ADMIN, ALL...)', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'high', confidence: 'high', spansLines: true, windowSize: 14,
    pattern: R`${CAP(ESCAPE_CAPS)}`,
    description: 'SYS_ADMIN, SYS_MODULE, SYS_PTRACE, SYS_RAWIO, DAC_READ_SEARCH, BPF or ALL give the container near-root power over the kernel: mounting filesystems, loading modules or tracing host processes are known container escape paths.',
    remediation: 'Drop ALL capabilities and add back only narrow ones such as NET_BIND_SERVICE; redesign the workload if it needs kernel administration.',
    tests: {
      bad: ['capabilities:\n  add: ["SYS_ADMIN"]', 'capabilities:\n  drop:\n    - ALL\n  add:\n    - NET_BIND_SERVICE\n    - SYS_PTRACE', 'capabilities: {add: [ALL]}'],
      good: ['capabilities:\n  drop: ["ALL"]\n  add: ["NET_BIND_SERVICE"]', 'capabilities:\n  drop:\n    - ALL']
    }
  },
  {
    id: 'k8s-capability-add-network', title: 'Container adds NET_ADMIN or NET_RAW', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'medium', confidence: 'medium', spansLines: true, windowSize: 14,
    pattern: R`${CAP('NET_ADMIN|NET_RAW')}`,
    description: 'NET_ADMIN lets the container rewrite routes and firewall rules; NET_RAW allows crafting raw packets for ARP and DNS spoofing against other pods on the node.',
    remediation: 'Drop ALL capabilities and do not add NET_ADMIN or NET_RAW unless the workload is an audited network agent (CNI, VPN).',
    tests: {
      bad: ['capabilities:\n  add: ["NET_ADMIN"]', 'capabilities:\n  add:\n    - NET_RAW'],
      good: ['capabilities:\n  add: ["NET_BIND_SERVICE"]', 'capabilities:\n  drop: ["NET_RAW"]']
    }
  },
  {
    id: 'k8s-seccomp-unconfined', title: 'Seccomp profile set to Unconfined', owasp: A05, category: 'Container Security',
    cwe: 'CWE-693', severity: 'medium', confidence: 'high', spansLines: true, windowSize: 3,
    pattern: R`seccomp\.security\.alpha\.kubernetes\.io/[\w./-]{1,100}["']?:[ \t]*["']?unconfined(?![\w-])|${K('seccompProfile')}(?:\{[^}\n]{0,60}?|\n[ \t]+)(?<![\w.-])type:[ \t]*["']?Unconfined(?![\w-])`,
    description: 'An Unconfined seccomp profile exposes every system call to the container, including the rarely used ones behind most kernel privilege escalation exploits.',
    remediation: 'Use seccompProfile: {type: RuntimeDefault} (or a Localhost profile) at pod level.',
    tests: {
      bad: ['seccompProfile:\n  type: Unconfined', 'annotations:\n  seccomp.security.alpha.kubernetes.io/pod: unconfined', 'securityContext: {seccompProfile: {type: Unconfined}}'],
      good: ['seccompProfile:\n  type: RuntimeDefault', 'annotations:\n  seccomp.security.alpha.kubernetes.io/pod: runtime/default']
    }
  },
  {
    id: 'k8s-apparmor-unconfined', title: 'AppArmor profile set to unconfined', owasp: A05, category: 'Container Security',
    cwe: 'CWE-693', severity: 'medium', confidence: 'high', spansLines: true, windowSize: 3,
    pattern: R`container\.apparmor\.security\.beta\.kubernetes\.io/[\w.-]{1,100}["']?:[ \t]*["']?unconfined(?![\w-])|${K('appArmorProfile')}(?:\{[^}\n]{0,60}?|\n[ \t]+)(?<![\w.-])type:[ \t]*["']?Unconfined(?![\w-])`,
    description: 'Running a container unconfined disables the AppArmor mandatory access control that blocks writes to /proc and /sys and mount operations commonly used in container escapes.',
    remediation: 'Use appArmorProfile: {type: RuntimeDefault} or a Localhost profile, or the runtime/default annotation on older clusters.',
    tests: {
      bad: ['appArmorProfile:\n  type: Unconfined', 'annotations:\n  container.apparmor.security.beta.kubernetes.io/app: unconfined'],
      good: ['appArmorProfile:\n  type: RuntimeDefault', 'annotations:\n  container.apparmor.security.beta.kubernetes.io/app: runtime/default']
    }
  },
  {
    id: 'k8s-proc-mount-unmasked', title: 'Container uses an unmasked /proc (procMount: Unmasked)', owasp: A05, category: 'Container Security',
    cwe: 'CWE-668', severity: 'high', confidence: 'high',
    pattern: R`${K('procMount')}["']?Unmasked(?![\w-])`,
    description: 'procMount: Unmasked removes the masking of sensitive /proc paths (kcore, sysrq-trigger, keys), exposing host kernel information and controls to the container.',
    remediation: 'Remove procMount or set it to Default.',
    tests: {
      bad: ['securityContext:\n  procMount: Unmasked', 'securityContext: {procMount: Unmasked}'],
      good: ['securityContext:\n  procMount: Default', 'securityContext: {readOnlyRootFilesystem: true}']
    }
  },
  {
    id: 'k8s-writable-root-filesystem', title: 'Container root filesystem explicitly writable', owasp: A05, category: 'Container Security',
    cwe: 'CWE-732', severity: 'low', confidence: 'medium',
    pattern: R`${K('readOnlyRootFilesystem')}${F}`,
    description: 'readOnlyRootFilesystem: false lets an attacker who gets code execution modify binaries and drop tools or persistence inside the container image layer.',
    remediation: 'Set readOnlyRootFilesystem: true and mount an emptyDir for the directories the application writes to (/tmp, caches).',
    tests: {
      bad: ['securityContext:\n  readOnlyRootFilesystem: false', 'securityContext: {readOnlyRootFilesystem: false}'],
      good: ['securityContext:\n  readOnlyRootFilesystem: true', 'securityContext: {readOnlyRootFilesystem: true, runAsNonRoot: true}']
    }
  },
  {
    id: 'k8s-automount-sa-token', title: 'Service account token automatically mounted', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'low', confidence: 'low',
    pattern: R`${K('automountServiceAccountToken')}${T}`,
    description: 'automountServiceAccountToken: true places an API token in every container. If the workload does not call the Kubernetes API, the token only helps an attacker who compromises the pod to move laterally; check whether the pod needs it.',
    remediation: 'Set automountServiceAccountToken: false on pods and service accounts that do not talk to the Kubernetes API, and use a projected token for those that do.',
    tests: {
      bad: ['spec:\n  automountServiceAccountToken: true', 'kind: ServiceAccount\nautomountServiceAccountToken: true'],
      good: ['spec:\n  automountServiceAccountToken: false', 'kind: ServiceAccount\nautomountServiceAccountToken: false']
    }
  },
  {
    id: 'k8s-windows-host-process', title: 'Windows HostProcess container enabled', owasp: A05, category: 'Container Security',
    cwe: 'CWE-250', severity: 'high', confidence: 'high',
    pattern: R`${K('hostProcess')}${T}`,
    description: 'A Windows HostProcess container runs directly on the node with host network and filesystem access, which is equivalent to a privileged Linux container.',
    remediation: 'Remove hostProcess: true; keep HostProcess containers to audited node agents in a dedicated namespace.',
    tests: {
      bad: ['windowsOptions:\n  hostProcess: true', 'securityContext: {windowsOptions: {hostProcess: true}}'],
      good: ['windowsOptions:\n  hostProcess: false', 'windowsOptions:\n  runAsUserName: ContainerUser']
    }
  },
  {
    id: 'k8s-image-latest-tag', title: 'Container image uses the mutable latest tag', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-494', severity: 'low', confidence: 'high', spansLines: true, windowSize: 4,
    pattern: R`(?<![\w.-])image:[ \t]*["']?[\w.-]{1,100}(?::\d{2,5})?(?:/[\w.-]{1,100}){0,5}:latest["']?${END}|(?<![\w.-])repository:[ \t]*["']?[\w./:-]{1,200}["']?[ \t]*\n(?:[ \t]+\S[^\n]{0,100}\n)?[ \t]+tag:[ \t]*["']?latest["']?${END}`,
    description: 'The latest tag points to whatever was pushed last: deployments are not reproducible and a compromised or broken upstream image is pulled silently on the next restart.',
    remediation: 'Pin an explicit version tag and, for production, the image digest (image: nginx:1.27.2@sha256:...).',
    tests: {
      bad: ['containers:\n  - name: web\n    image: nginx:latest', 'image: "registry.example.com:5000/team/api:latest"', 'image:\n  repository: bitnami/redis\n  tag: latest'],
      good: ['containers:\n  - name: web\n    image: nginx:1.27.2', 'image:\n  repository: bitnami/redis\n  tag: 7.2.5']
    }
  },
  {
    id: 'k8s-image-untagged', title: 'Container image has no tag or digest', owasp: A08, category: 'Software Supply Chain',
    cwe: 'CWE-494', severity: 'low', confidence: 'medium',
    // In a GitHub workflow, `image:` is usually a matrix value (ubuntu-latest).
    excludePaths: /(?:^|\/)\.github\/workflows\//,
    pattern: R`(?<![\w.-])image:[ \t]*["']?(?!(?:default|none|null|true|false)["']?[ \t]*$)(?:[a-z0-9][a-z0-9.-]{0,100}(?::\d{2,5})?/)?[a-z0-9][a-z0-9._-]{0,100}(?:/[a-z0-9][a-z0-9._-]{0,100}){0,4}(?<!\.(?:png|jpe?g|gif|svg|webp|ico|bmp|tiff?|ya?ml|json))["']?${END}`,
    description: 'An image without a tag or digest resolves to latest, so the code that runs changes whenever the upstream repository is updated or tampered with.',
    remediation: 'Reference images with an explicit version tag and preferably a digest (image: postgres:16.4@sha256:...).',
    tests: {
      bad: ['containers:\n  - name: web\n    image: nginx', 'services:\n  db:\n    image: registry.example.com/team/postgres'],
      good: ['containers:\n  - name: web\n    image: nginx:1.27.2', 'og:\n  image: assets/cover.png']
    }
  },
  {
    id: 'k8s-host-port', title: 'Container binds a port on the node (hostPort)', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-668', severity: 'low', confidence: 'low',
    pattern: R`${K('hostPort')}["']?[1-9]\d{0,4}["']?${END}`,
    description: 'hostPort publishes the container port on the node IP, outside Service and NetworkPolicy controls, and pins the pod to nodes where the port is free. Check that exposing the port on every node is intended.',
    remediation: 'Remove hostPort and expose the workload through a ClusterIP, NodePort or LoadBalancer Service with NetworkPolicies.',
    tests: {
      bad: ['ports:\n  - containerPort: 8080\n    hostPort: 8080', 'ports: [{containerPort: 53, hostPort: 53}]'],
      good: ['ports:\n  - containerPort: 8080\n    protocol: TCP', 'ports: [{containerPort: 53, name: dns}]']
    }
  },
  {
    id: 'k8s-service-external-ips', title: 'Service declares externalIPs', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-923', severity: 'medium', confidence: 'medium', spansLines: true, windowSize: 3,
    pattern: R`${K('externalIPs')}(?:\[[ \t]*["']?\d|\n[ \t]*-[ \t]*["']?\d)`,
    description: 'Service externalIPs let whoever can create a Service capture cluster traffic sent to any IP address (CVE-2020-8554), a man in the middle path for other tenants.',
    remediation: 'Use a LoadBalancer or Ingress instead of externalIPs and block the field cluster wide with the DenyServiceExternalIPs admission plugin or a policy.',
    tests: {
      bad: ['spec:\n  externalIPs:\n    - 10.0.0.15', 'spec:\n  externalIPs: ["203.0.113.10"]'],
      good: ['spec:\n  externalIPs: []', 'spec:\n  type: LoadBalancer\n  loadBalancerSourceRanges:\n    - 10.0.0.0/8']
    }
  },
  {
    id: 'k8s-rbac-wildcard-verbs', title: 'RBAC rule grants every verb ("*")', owasp: A01, category: 'Excessive Privileges',
    cwe: 'CWE-269', severity: 'high', confidence: 'high', spansLines: true, windowSize: 14,
    pattern: R`${LIST('verbs', '[a-z*]{1,20}', String.raw`["']\*["']`)}`,
    description: 'verbs: ["*"] grants every current and future action on the listed resources, including delete, escalate, bind and impersonate, far beyond what the subject needs.',
    remediation: 'List only the verbs the subject needs, for example ["get", "list", "watch"].',
    tests: {
      bad: ['- apiGroups: [""]\n  resources: ["pods"]\n  verbs: ["*"]', 'verbs:\n- get\n- "*"'],
      good: ['- apiGroups: [""]\n  resources: ["pods"]\n  verbs: ["get", "list", "watch"]', 'verbs:\n- get\n- list']
    }
  },
  {
    id: 'k8s-rbac-wildcard-resources', title: 'RBAC rule applies to every resource ("*")', owasp: A01, category: 'Excessive Privileges',
    cwe: 'CWE-269', severity: 'high', confidence: 'high', spansLines: true, windowSize: 14,
    pattern: R`${LIST('resources', String.raw`[\w./*-]{1,60}`, String.raw`["']\*["']`)}[^\n]{0,60}(?:\n[^\n]{0,150}){0,6}?\n[ \t]*(?:-[ \t]*)?verbs:|(?<![\w.-])verbs:[^\n]{0,150}(?:\n[^\n]{0,150}){0,6}?\n[ \t]*(?:-[ \t]*)?${LIST('resources', String.raw`[\w./*-]{1,60}`, String.raw`["']\*["']`)}`,
    description: 'resources: ["*"] applies the rule to every resource type, including secrets, roles and future CRDs, so even read verbs expose every credential in scope.',
    remediation: 'Name the exact resources the subject needs (["deployments", "pods"]) and keep secrets access in a separate, narrow Role.',
    tests: {
      bad: ['- apiGroups: [""]\n  resources: ["*"]\n  verbs: ["get", "list"]', 'rules:\n- apiGroups:\n  - ""\n  resources:\n  - "*"\n  verbs:\n  - get'],
      good: ['- apiGroups: [""]\n  resources: ["pods", "services"]\n  verbs: ["get"]', 'rules:\n  - apiGroups: ["*"]\n    apiVersions: ["*"]\n    operations: ["CREATE"]\n    resources: ["*"]\n    scope: "Namespaced"']
    }
  },
  {
    id: 'k8s-rbac-escalation-verbs', title: 'RBAC rule grants escalate, bind or impersonate', owasp: A01, category: 'Excessive Privileges',
    cwe: 'CWE-269', severity: 'high', confidence: 'medium', spansLines: true, windowSize: 14,
    pattern: R`${LIST('verbs', '[a-z]{1,20}', String.raw`["']?(?<![\w])(?:escalate|bind|impersonate)(?![\w])`)}`,
    description: 'escalate and bind let the subject grant itself permissions it does not hold, and impersonate lets it act as any user, group or service account: each is a direct path to cluster-admin.',
    remediation: 'Remove escalate, bind and impersonate; if a controller needs them, restrict them with resourceNames to the exact roles or identities involved.',
    tests: {
      bad: ['verbs: ["escalate", "bind"]', 'verbs:\n  - get\n  - impersonate'],
      good: ['verbs: ["get", "list"]', 'verbs:\n  - create\n  - delete']
    }
  },
]));

const ROLEREF = String.raw`roleRef:(?:[^\n]{0,80}?|[ \t]*\n(?:[ \t]+\S[^\n]{0,100}\n){0,3}?[ \t]+)(?<![\w.-])name:[ \t]*["']?(?:cluster-admin|admin|edit)["']?` + END;
const BROAD = String.raw`(?<![\w.-])name:[ \t]*["']?system:(?:authenticated|serviceaccounts)(?![\w-])`;
const DOC_GAP = (n) => String.raw`(?:(?!\n---)[\s\S]){0,` + n + '}?';
const SECRET_KIND = String.raw`(?<![^\n])kind:[ \t]*["']?Secret["']?[ \t]*(?=\n|$)`;
const SECRET_DATA = String.raw`(?<![^\n])(?:stringData|data):[ \t]*\n[ \t]+["']?[\w.-]{1,100}["']?:[ \t]*(?:[|>][-+]?[ \t]*\n[ \t]+)?["']?[A-Za-z0-9+/=_.@:-]{3}`;

rules.push(...makeRuleSet({ languages: ['yaml'] }, [
  {
    id: 'k8s-rbac-nodes-proxy', title: 'RBAC rule grants access to nodes/proxy', owasp: A01, category: 'Excessive Privileges',
    cwe: 'CWE-269', severity: 'high', confidence: 'medium', spansLines: true, windowSize: 14,
    pattern: R`${LIST('resources', String.raw`[\w./*-]{1,60}`, String.raw`["']?(?<![\w/])nodes/proxy(?![\w/-])`)}`,
    description: 'nodes/proxy forwards requests to the kubelet API of any node, which can run commands in every pod on that node while bypassing pod level RBAC and audit logging.',
    remediation: 'Grant nodes/metrics or nodes/stats for monitoring instead of nodes/proxy, and never combine nodes/proxy with create.',
    tests: {
      bad: ['resources: ["nodes", "nodes/proxy"]\nverbs: ["get"]', 'resources:\n  - nodes\n  - nodes/proxy'],
      good: ['resources: ["nodes", "nodes/metrics"]\nverbs: ["get"]', 'resources:\n  - nodes\n  - nodes/stats']
    }
  },
  {
    id: 'k8s-rbac-pods-exec', title: 'RBAC rule grants exec or attach into pods', owasp: A01, category: 'Excessive Privileges',
    cwe: 'CWE-269', severity: 'medium', confidence: 'medium', spansLines: true, windowSize: 14,
    pattern: R`${LIST('resources', String.raw`[\w./*-]{1,60}`, String.raw`["']?(?<![\w/])pods/(?:exec|attach)(?![\w/-])`)}`,
    description: 'pods/exec and pods/attach let the subject run commands inside every pod in scope, reading their mounted secrets and service account tokens.',
    remediation: 'Restrict exec access to break-glass roles bound to named humans, scoped to one namespace, and audit its use.',
    tests: {
      bad: ['resources: ["pods", "pods/exec"]\nverbs: ["create"]', 'resources:\n- pods\n- pods/attach'],
      good: ['resources: ["pods", "pods/log"]\nverbs: ["get"]', 'resources:\n- pods\n- pods/status']
    }
  },
  {
    id: 'k8s-rbac-anonymous-subject', title: 'Role bound to anonymous or unauthenticated users', owasp: A01, category: 'Broken Access Control',
    cwe: 'CWE-306', severity: 'critical', confidence: 'high',
    pattern: R`${K('name')}["']?system:(?:anonymous|unauthenticated)["']?${END}`,
    description: 'A binding whose subject is system:anonymous or system:unauthenticated gives its permissions to anyone who can reach the API server, with no credentials at all.',
    remediation: 'Remove anonymous and unauthenticated subjects from RoleBindings and ClusterRoleBindings and bind named groups or service accounts instead.',
    tests: {
      bad: ['subjects:\n- kind: User\n  name: system:anonymous\n  apiGroup: rbac.authorization.k8s.io', 'subjects: [{kind: Group, name: "system:unauthenticated", apiGroup: rbac.authorization.k8s.io}]'],
      good: ['subjects:\n- kind: Group\n  name: platform-admins\n  apiGroup: rbac.authorization.k8s.io', 'subjects:\n- kind: ServiceAccount\n  name: system-monitor']
    }
  },
  {
    id: 'k8s-rbac-admin-to-broad-group', title: 'Admin role bound to all authenticated users or service accounts', owasp: A01, category: 'Broken Access Control',
    cwe: 'CWE-269', severity: 'critical', confidence: 'high', spansLines: true, windowSize: 20,
    pattern: R`${ROLEREF}${DOC_GAP(600)}${BROAD}|${BROAD}${DOC_GAP(600)}${ROLEREF}`,
    description: 'Binding cluster-admin, admin or edit to system:authenticated or system:serviceaccounts hands those rights to every authenticated identity or every pod token, so any compromised workload controls the cluster.',
    remediation: 'Bind powerful roles only to named groups or service accounts, and give broad groups read only roles such as view if anything.',
    tests: {
      bad: ['kind: ClusterRoleBinding\nroleRef:\n  apiGroup: rbac.authorization.k8s.io\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n- kind: Group\n  name: system:authenticated\n  apiGroup: rbac.authorization.k8s.io', 'subjects:\n- kind: Group\n  name: system:serviceaccounts\nroleRef:\n  kind: ClusterRole\n  name: edit'],
      good: ['roleRef:\n  kind: ClusterRole\n  name: cluster-admin\nsubjects:\n- kind: Group\n  name: platform-admins', 'roleRef:\n  kind: ClusterRole\n  name: view\nsubjects:\n- kind: Group\n  name: system:authenticated']
    }
  },
  {
    id: 'k8s-secret-manifest-data', title: 'Kubernetes Secret committed with literal data', owasp: A07, category: 'Hardcoded Secrets',
    cwe: 'CWE-798', severity: 'high', confidence: 'medium', spansLines: true, windowSize: 16,
    pattern: R`${SECRET_KIND}${DOC_GAP(400)}${SECRET_DATA}|${SECRET_DATA}${DOC_GAP(400)}${SECRET_KIND}`,
    description: 'A Secret manifest with literal stringData or data values stores the credential in the repository; base64 is an encoding, not encryption, so anyone with read access to the code or its history can use it.',
    remediation: 'Keep Secret values out of git: use Sealed Secrets, SOPS, the External Secrets Operator or Helm values injected at deploy time.',
    tests: {
      bad: ['apiVersion: v1\nkind: Secret\nmetadata:\n  name: db-credentials\ntype: Opaque\nstringData:\n  username: app\n  password: s3cr3t-' + 'Passw0rd', 'apiVersion: v1\ndata:\n  password: ' + 'c2VjcmV0' + 'LXZhbHVl\nkind: Secret\nmetadata:\n  name: db'],
      good: ['apiVersion: v1\nkind: Secret\nmetadata:\n  name: db\nstringData:\n  password: {{ .Values.db.password | quote }}', 'apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: app\ndata:\n  LOG_LEVEL: info', 'apiVersion: bitnami.com/v1alpha1\nkind: SealedSecret\nspec:\n  encryptedData:\n    password: AgBy8hCi']
    }
  },
  {
    id: 'k8s-nginx-snippet-annotation', title: 'Ingress uses an NGINX snippet annotation', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-94', severity: 'medium', confidence: 'low',
    pattern: R`nginx\.ingress\.kubernetes\.io/(?:configuration|server|auth|stream|modsecurity)-snippet["']?:`,
    description: 'Snippet annotations inject raw NGINX configuration into the shared ingress controller, which can read the controller service account token and every TLS secret (CVE-2021-25742). Check who can create Ingress objects.',
    remediation: 'Replace snippets with dedicated annotations or a ConfigMap owned by the platform team, and keep allow-snippet-annotations disabled.',
    tests: {
      bad: ['annotations:\n  nginx.ingress.kubernetes.io/configuration-snippet: |\n    more_set_headers "X-Frame-Options: DENY";', 'nginx.ingress.kubernetes.io/server-snippet: "location /admin { deny all; }"'],
      good: ['annotations:\n  nginx.ingress.kubernetes.io/ssl-redirect: "true"', 'nginx.ingress.kubernetes.io/proxy-body-size: 8m']
    }
  },
  {
    id: 'k8s-nginx-allow-snippet-annotations', title: 'NGINX ingress controller allows snippet annotations', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-94', severity: 'high', confidence: 'high',
    pattern: R`${K('(?:allow-snippet-annotations|allowSnippetAnnotations)')}${T}`,
    description: 'With snippet annotations allowed, anyone who can create an Ingress can inject NGINX directives into the controller and read its service account token and all TLS secrets (CVE-2021-25742).',
    remediation: 'Set allow-snippet-annotations to "false" (controller.allowSnippetAnnotations: false in Helm values).',
    tests: {
      bad: ['data:\n  allow-snippet-annotations: "true"', 'controller:\n  allowSnippetAnnotations: true'],
      good: ['data:\n  allow-snippet-annotations: "false"', 'controller:\n  allowSnippetAnnotations: false']
    }
  },
  {
    id: 'k8s-anonymous-auth-enabled', title: 'Anonymous authentication enabled on the API server or kubelet', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-306', severity: 'high', confidence: 'high', spansLines: true, windowSize: 10,
    pattern: R`${FLAG('anonymous-auth')}true(?![\w-])|(?<![\w.-])authentication:[ \t]*\n(?:[ \t]+\S[^\n]{0,120}\n){0,6}?[ \t]+anonymous:[ \t]*\n[ \t]+enabled:[ \t]*${T}`,
    description: 'Anonymous authentication lets unauthenticated requests reach the API server or kubelet as system:anonymous; on the kubelet this exposes exec and log endpoints of every pod on the node.',
    remediation: 'Set --anonymous-auth=false (authentication.anonymous.enabled: false in KubeletConfiguration) and use webhook authentication.',
    tests: {
      bad: ['command:\n  - kube-apiserver\n  - --anonymous-auth=true', 'authentication:\n  anonymous:\n    enabled: true\n  webhook:\n    enabled: true', 'apiServer:\n  extraArgs:\n    anonymous-auth: "true"'],
      good: ['command:\n  - kube-apiserver\n  - --anonymous-auth=false', 'authentication:\n  anonymous:\n    enabled: false\n  webhook:\n    enabled: true']
    }
  },
  {
    id: 'k8s-apiserver-insecure-port', title: 'API server insecure (unauthenticated HTTP) port enabled', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-306', severity: 'critical', confidence: 'high',
    pattern: R`${FLAG('insecure-port')}(?!0(?!\d))\d{1,5}(?![\w-])|--insecure-bind-address=["']?(?!127\.0\.0\.1(?![\d.])|localhost(?![\w.-]))[\w.:]`,
    description: 'The insecure port serves the Kubernetes API over plain HTTP with no authentication or authorization, so anyone who reaches it is cluster-admin.',
    remediation: 'Set --insecure-port=0, remove --insecure-bind-address and serve the API only on the authenticated secure port.',
    tests: {
      bad: ['- --insecure-port=8080', '- --insecure-bind-address=0.0.0.0'],
      good: ['- --insecure-port=0', '- --secure-port=6443']
    }
  },
  {
    id: 'k8s-authorization-always-allow', title: 'Authorization mode AlwaysAllow', owasp: A01, category: 'Broken Access Control',
    cwe: 'CWE-862', severity: 'critical', confidence: 'high',
    pattern: R`(?:--authorization-mode=|(?<![\w.-])["']?(?:authorization-mode|mode)["']?:[ \t]*)["']?(?:[A-Za-z]{1,20},){0,5}AlwaysAllow(?![\w])`,
    description: 'AlwaysAllow disables authorization on the API server or kubelet: every authenticated (or anonymous) request is permitted, including exec into pods and reading secrets.',
    remediation: 'Use --authorization-mode=Node,RBAC on the API server and mode: Webhook in the KubeletConfiguration.',
    tests: {
      bad: ['- --authorization-mode=AlwaysAllow', 'authorization:\n  mode: AlwaysAllow'],
      good: ['- --authorization-mode=Node,RBAC', 'authorization:\n  mode: Webhook']
    }
  },
  {
    id: 'k8s-admission-control-weakened', title: 'Admission control weakened (AlwaysAdmit or a security plugin disabled)', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-693', severity: 'medium', confidence: 'high',
    pattern: R`${FLAG('(?:enable-admission-plugins|admission-control)')}(?:[A-Za-z]{1,40},){0,30}AlwaysAdmit(?![\w])|${FLAG('disable-admission-plugins')}(?:[A-Za-z]{1,40},){0,30}(?:NodeRestriction|PodSecurity|ServiceAccount)(?![\w])`,
    description: 'AlwaysAdmit, or disabling NodeRestriction, PodSecurity or ServiceAccount, removes the admission checks that stop kubelets from editing other nodes and pods from running privileged.',
    remediation: 'Remove AlwaysAdmit and keep NodeRestriction, PodSecurity and ServiceAccount in the enabled admission plugins.',
    tests: {
      bad: ['- --enable-admission-plugins=NodeRestriction,AlwaysAdmit', '- --disable-admission-plugins=PodSecurity'],
      good: ['- --enable-admission-plugins=NodeRestriction,PodSecurity', '- --disable-admission-plugins=DefaultStorageClass']
    }
  },
  {
    id: 'k8s-kubelet-https-disabled', title: 'API server talks to kubelets over plain HTTP', owasp: A02, category: 'Insecure Transport',
    cwe: 'CWE-319', severity: 'high', confidence: 'high',
    pattern: R`${FLAG('kubelet-https')}false(?![\w-])`,
    description: '--kubelet-https=false sends API server to kubelet traffic (exec sessions, logs, credentials) unencrypted over the node network.',
    remediation: 'Remove --kubelet-https=false and configure --kubelet-client-certificate and --kubelet-certificate-authority.',
    tests: {
      bad: ['- --kubelet-https=false', 'extraArgs:\n  kubelet-https: "false"'],
      good: ['- --kubelet-https=true', '- --kubelet-certificate-authority=/etc/kubernetes/pki/ca.crt']
    }
  },
  {
    id: 'k8s-kubelet-read-only-port', title: 'Kubelet read-only port enabled', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-306', severity: 'medium', confidence: 'high',
    pattern: R`(?:--read-only-port=|(?<![\w.-])["']?(?:read-only-port|readOnlyPort)["']?:[ \t]*)["']?[1-9]\d{0,4}(?![\w.-])`,
    description: 'The kubelet read-only port (10255) serves pod specs, environment variables and metrics without authentication to anyone on the node network.',
    remediation: 'Set readOnlyPort: 0 (--read-only-port=0) and scrape metrics through the authenticated port 10250.',
    tests: {
      bad: ['readOnlyPort: 10255', '- --read-only-port=10255'],
      good: ['readOnlyPort: 0', '- --read-only-port=0']
    }
  },
  {
    id: 'k8s-tls-min-version-weak', title: 'Control plane accepts TLS 1.0 or 1.1', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-326', severity: 'medium', confidence: 'high',
    pattern: R`(?:--tls-min-version=|(?<![\w.-])["']?(?:tls-min-version|tlsMinVersion)["']?:[ \t]*)["']?(?:VersionTLS1[01]|TLS1\.[01])(?![\w.])`,
    description: 'TLS 1.0 and 1.1 are deprecated and allow downgrade and legacy cipher attacks against API server, kubelet or etcd traffic.',
    remediation: 'Set the minimum TLS version to VersionTLS12 or VersionTLS13 (TLS1.2 or TLS1.3 for etcd).',
    tests: {
      bad: ['- --tls-min-version=VersionTLS10', 'tlsMinVersion: VersionTLS11'],
      good: ['- --tls-min-version=VersionTLS12', 'tlsMinVersion: VersionTLS13']
    }
  },
  {
    id: 'k8s-static-credential-file', title: 'API server uses a static password or token file', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-522', severity: 'high', confidence: 'high',
    pattern: R`${FLAG('(?:basic-auth-file|token-auth-file)')}[\w./-]{1,200}`,
    description: 'Static password and token files keep long lived cluster credentials in clear text on the control plane; they cannot expire or be rotated without restarting the API server.',
    remediation: 'Remove --basic-auth-file and --token-auth-file and authenticate users with OIDC or client certificates and workloads with service account tokens.',
    tests: {
      bad: ['- --basic-auth-file=/etc/kubernetes/users.csv', '- --token-auth-file=/etc/kubernetes/tokens.csv'],
      good: ['- --oidc-issuer-url=https://login.example.com', '- --client-ca-file=/etc/kubernetes/pki/ca.crt']
    }
  },
  {
    id: 'k8s-service-account-lookup-disabled', title: 'Service account token lookup disabled', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-613', severity: 'medium', confidence: 'high',
    pattern: R`${FLAG('service-account-lookup')}false(?![\w-])`,
    description: 'With --service-account-lookup=false the API server keeps accepting tokens of deleted service accounts, so a leaked token stays valid after the account is removed.',
    remediation: 'Set --service-account-lookup=true (the default) so tokens are checked against etcd.',
    tests: {
      bad: ['- --service-account-lookup=false', 'extraArgs:\n  service-account-lookup: "false"'],
      good: ['- --service-account-lookup=true', '- --service-account-issuer=https://kubernetes.default.svc']
    }
  },
  {
    id: 'k8s-etcd-client-cert-auth-disabled', title: 'etcd client certificate authentication disabled', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-306', severity: 'high', confidence: 'high',
    pattern: R`${FLAG('(?:peer-)?client-cert-auth')}false(?![\w-])`,
    description: 'Without client certificate authentication anyone who reaches etcd can read and write the whole cluster state, including every Secret.',
    remediation: 'Set --client-cert-auth=true and --peer-client-cert-auth=true with --trusted-ca-file pointing to the etcd CA.',
    tests: {
      bad: ['- --client-cert-auth=false', 'client-transport-security:\n  client-cert-auth: false'],
      good: ['- --client-cert-auth=true', 'peer-transport-security:\n  client-cert-auth: true']
    }
  },
  {
    id: 'k8s-etcd-auto-tls', title: 'etcd uses self-signed auto TLS certificates', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-295', severity: 'medium', confidence: 'high',
    pattern: R`${FLAG('(?:peer-)?auto-tls')}true(?![\w-])`,
    description: 'auto-tls generates self-signed certificates that clients and peers cannot verify, so etcd traffic can be intercepted by a man in the middle.',
    remediation: 'Set --auto-tls=false and --peer-auto-tls=false and configure --cert-file, --key-file and --trusted-ca-file from a real CA.',
    tests: {
      bad: ['- --auto-tls=true', 'client-transport-security:\n  auto-tls: true'],
      good: ['- --auto-tls=false', '- --cert-file=/etc/kubernetes/pki/etcd/server.crt']
    }
  },
  {
    id: 'k8s-profiling-enabled', title: 'Control plane profiling endpoint enabled', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-489', severity: 'low', confidence: 'medium',
    pattern: R`--profiling=["']?true(?![\w-])`,
    description: '--profiling=true exposes pprof debug endpoints that reveal internal state and can be used to slow the component down.',
    remediation: 'Set --profiling=false on kube-apiserver, kube-controller-manager and kube-scheduler.',
    tests: {
      bad: ['- --profiling=true', 'command: ["kube-scheduler", "--profiling=true"]'],
      good: ['- --profiling=false', 'command: ["kube-scheduler", "--profiling=false"]']
    }
  },
  {
    id: 'k8s-dashboard-skip-login', title: 'Kubernetes Dashboard login can be skipped', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-306', severity: 'high', confidence: 'high',
    pattern: R`--enable-(?:skip|insecure)-login(?:=["']?true["']?)?(?=["'\s,\]]|$)`,
    description: '--enable-skip-login and --enable-insecure-login let visitors use the Dashboard without credentials (with the Dashboard service account rights), the setup behind well known cluster takeovers.',
    remediation: 'Remove both flags, expose the Dashboard only through kubectl proxy or an authenticating proxy, and bind its service account to minimal rights.',
    tests: {
      bad: ['args:\n  - --enable-skip-login', 'args: ["--auto-generate-certificates", "--enable-insecure-login=true"]'],
      good: ['args:\n  - --enable-skip-login=false', 'args: ["--auto-generate-certificates", "--namespace=kubernetes-dashboard"]']
    }
  },
  {
    id: 'k8s-kubeconfig-insecure-skip-tls-verify', title: 'Kubeconfig or repository skips TLS verification', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
    cwe: 'CWE-295', severity: 'high', confidence: 'high',
    pattern: R`${K('insecure[-_]skip[-_]tls[-_]verify')}${T}`,
    description: 'insecure-skip-tls-verify disables certificate checks, so a man in the middle can impersonate the API server or chart repository and capture the credentials sent to it.',
    remediation: 'Remove insecure-skip-tls-verify and set certificate-authority (or certificate-authority-data) to the cluster CA.',
    tests: {
      bad: ['clusters:\n- cluster:\n    server: https://10.0.0.1:6443\n    insecure-skip-tls-verify: true', 'repositories:\n- name: internal\n  insecure_skip_tls_verify: true'],
      good: ['clusters:\n- cluster:\n    certificate-authority: /etc/kubernetes/pki/ca.crt\n    server: https://10.0.0.1:6443', 'insecure-skip-tls-verify: false']
    }
  },
  {
    id: 'k8s-psa-privileged-namespace', title: 'Namespace enforces the privileged Pod Security level', owasp: A05, category: 'Kubernetes Security',
    cwe: 'CWE-693', severity: 'medium', confidence: 'medium',
    pattern: R`pod-security\.kubernetes\.io/enforce["']?:[ \t]*["']?privileged(?![\w-])`,
    description: 'pod-security.kubernetes.io/enforce: privileged turns off Pod Security admission for the namespace, so privileged pods, hostPath and host namespaces are all accepted.',
    remediation: 'Enforce restricted (or at least baseline) and keep privileged only for audited system namespaces.',
    tests: {
      bad: ['labels:\n  pod-security.kubernetes.io/enforce: privileged', 'pod-security.kubernetes.io/enforce: "privileged"'],
      good: ['labels:\n  pod-security.kubernetes.io/enforce: restricted', 'pod-security.kubernetes.io/enforce: baseline']
    }
  },
  {
    id: 'k8s-istio-mtls-disabled', title: 'Istio mutual TLS disabled or permissive', owasp: A02, category: 'Insecure Transport',
    cwe: 'CWE-319', severity: 'medium', confidence: 'medium', spansLines: true, windowSize: 3,
    pattern: R`${K('mtls')}(?:\{[^}\n]{0,40}?|\n[ \t]+)(?<![\w.-])mode:[ \t]*["']?(?:DISABLE|PERMISSIVE)(?![\w])`,
    description: 'A PeerAuthentication with mTLS mode DISABLE or PERMISSIVE accepts plain text traffic, so workloads can be reached without a mesh identity and traffic can be sniffed.',
    remediation: 'Set mtls.mode: STRICT once all clients are in the mesh, and scope any PERMISSIVE exception to a single workload or port.',
    tests: {
      bad: ['spec:\n  mtls:\n    mode: DISABLE', 'spec: {mtls: {mode: PERMISSIVE}}'],
      good: ['spec:\n  mtls:\n    mode: STRICT', 'trafficPolicy:\n  tls:\n    mode: ISTIO_MUTUAL']
    }
  },
  {
    id: 'k8s-policy-allow-all', title: 'Network or authorization policy allows all traffic ({} rule)', owasp: A01, category: 'Broken Access Control',
    cwe: 'CWE-284', severity: 'medium', confidence: 'medium', spansLines: true, windowSize: 3,
    pattern: R`${K('(?:ingress|rules)')}(?:\[[ \t]*\{[ \t]*\}[ \t]*\]|\n[ \t]*-[ \t]*\{[ \t]*\})${END}`,
    description: 'An empty rule ({}) in a NetworkPolicy ingress list or an Istio AuthorizationPolicy matches every source, which silently cancels default deny isolation for the selected pods.',
    remediation: 'List the allowed sources explicitly (podSelector, namespaceSelector, principals) instead of an empty rule.',
    tests: {
      bad: ['spec:\n  podSelector: {}\n  ingress:\n  - {}', 'spec:\n  action: ALLOW\n  rules:\n  - {}'],
      good: ['spec:\n  podSelector: {}\n  ingress:\n  - from:\n    - podSelector: {}', 'spec:\n  podSelector: {}\n  policyTypes: ["Ingress"]']
    }
  },
  {
    id: 'k8s-argocd-anonymous-access', title: 'Argo CD anonymous access enabled', owasp: A07, category: 'Broken Authentication',
    cwe: 'CWE-306', severity: 'high', confidence: 'high',
    pattern: R`${K(String.raw`users\.anonymous\.enabled`)}${T}`,
    description: 'users.anonymous.enabled lets anyone who reaches Argo CD use it without logging in, with the default role, exposing application manifests and possibly sync actions.',
    remediation: 'Set users.anonymous.enabled to "false" in argocd-cm and require SSO or local accounts.',
    tests: {
      bad: ['data:\n  users.anonymous.enabled: "true"', 'configs:\n  cm:\n    users.anonymous.enabled: true'],
      good: ['data:\n  users.anonymous.enabled: "false"', 'data:\n  admin.enabled: "false"']
    }
  },
]));

module.exports = rules;
