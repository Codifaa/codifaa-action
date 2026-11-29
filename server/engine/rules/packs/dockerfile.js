'use strict';
const { makeRuleSet } = require('../_builder');

// Dockerfile rules. Comments (lines starting with #) are blanked before matching.
// RUN commands often continue over several physical lines, so command-level
// rules match the flag itself rather than anchoring on the RUN keyword.

const A01 = 'A01:2021 – Broken Access Control';
const A02 = 'A02:2021 – Cryptographic Failures';
const A04 = 'A04:2021 – Insecure Design';
const A05 = 'A05:2021 – Security Misconfiguration';
const A06 = 'A06:2021 – Vulnerable and Outdated Components';
const A07 = 'A07:2021 – Identification and Authentication Failures';
const A08 = 'A08:2021 – Software and Data Integrity Failures';

const SECRET_NAME = '(?:\\w{0,40}_)?(?:PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY|ACCESS_KEY|PRIVATE_KEY|CREDENTIALS?)(?:_(?!(?:FILE|PATH|URL|URI|NAME|ID|ENDPOINT|TYPE|LENGTH|HEADER|DIR|HOST|PORT|USER|USERNAME|EXPIRY|TTL)\\b)\\w{1,40})?';

// PHP2Shell (CVE-2026-109618, CVE-2026-109619) was fixed on October 21, 2026
// in 8.2.35, 8.3.36, 8.4.27 and 8.5.12. We only report a tag pinned to an
// older patch release, or to an end-of-life branch (8.1 and older get no
// release at all). A floating tag like php:8.3-fpm picks up the fix on the
// next pull, so it stays quiet.
const PHP2SHELL_VULNERABLE = '(?:8\\.2\\.(?:\\d|[12]\\d|3[0-4])|8\\.3\\.(?:\\d|[12]\\d|3[0-5])|8\\.4\\.(?:\\d|1\\d|2[0-6])|8\\.5\\.(?:\\d|1[01]))(?!\\d)';
const PHP_END_OF_LIFE = '(?:5|7|8\\.[01])(?:\\.\\d{1,3}){0,2}(?![\\d.])';

module.exports = [
  ...makeRuleSet({ languages: ['dockerfile'], owasp: A05, category: 'Container Security' }, [
    {
      id: 'docker-from-latest-tag',
      title: 'Base image uses the mutable latest tag',
      cwe: 'CWE-1104', severity: 'medium', confidence: 'high', owasp: A06,
      pattern: /^\s*FROM\s+(?:--platform=\S{1,100}\s+)?(?:[\w.-]{1,200}(?::\d{1,5})?\/)?[\w.\/-]{1,200}:latest(?=\s|$)/i,
      description: 'The latest tag points to whatever image was pushed last, so every build can silently pull a different, possibly vulnerable or compromised base image, and builds cannot be reproduced or audited.',
      remediation: 'Pin the base image to an explicit version tag and ideally a digest, for example FROM node:20.11-alpine3.19@sha256:<digest>, and update it deliberately.',
      tests: {
        bad: ['FROM node:latest', 'FROM registry.example.com:5000/team/api:latest AS build'],
        good: ['FROM node:20.11-alpine3.19', 'FROM python:latest@sha256:4f2e7a1c9b8d6e5f4a3b2c1d0e9f8a7b6c5d4e3f2a1b0c9d8e7f6a5b4c3d2e1f']
      }
    },
    {
      id: 'docker-from-untagged',
      title: 'Base image has no tag or digest',
      cwe: 'CWE-1104', severity: 'medium', confidence: 'high', owasp: A06,
      pattern: /^\s*FROM\s+(?:--platform=\S{1,100}\s+)?(?:[\w.-]{1,200}(?::\d{1,5})?\/[\w.\/-]{1,200}|(?:ubuntu|debian|alpine|node|python|golang|nginx|httpd|centos|fedora|redis|postgres|mysql|mariadb|mongo|openjdk|eclipse-temurin|amazoncorretto|ruby|php|busybox|rust|maven|gradle|tomcat|amazonlinux|rockylinux|almalinux|oraclelinux|archlinux|perl|elixir|erlang|dotnet|docker|composer|wordpress|jenkins|traefik|caddy|haproxy|rabbitmq|memcached|elasticsearch|bash))(?:\s+AS\s+[\w.-]{1,100})?\s*$/i,
      description: 'An image referenced without a tag resolves to latest, so the build pulls whatever was published most recently. A compromised or breaking upstream push lands in your image without any change on your side.',
      remediation: 'Reference an explicit version tag and digest (FROM ubuntu:24.04@sha256:<digest>). Stage aliases from earlier FROM ... AS lines are not affected.',
      tests: {
        bad: ['FROM ubuntu', 'FROM --platform=$BUILDPLATFORM golang AS build', 'FROM ghcr.io/acme/base-image'],
        good: ['FROM ubuntu:24.04', 'FROM build AS runtime', 'FROM gcr.io/distroless/static-debian12@sha256:9be3fcc6abeaf985b5ecce59451acbcbb15e7be39472320c538d0d55a0834edc']
      }
    },
    {
      id: 'docker-user-root',
      title: 'Container keeps running as root after USER root',
      cwe: 'CWE-250', severity: 'medium', confidence: 'medium', category: 'Excessive Privileges',
      spansLines: true, windowSize: 30,
      pattern: /^[ \t]*USER[ \t]+(?:root|0)(?::[\w-]{1,32})?[ \t]*(?=\n|$)(?![\s\S]{0,6000}?\n[ \t]*(?:USER|FROM)[ \t])/i,
      description: 'USER root (or UID 0) is not followed by a switch back to an unprivileged user, so the application runs as root inside the container. Any code execution bug then gets root, which makes container escapes and host compromise much easier.',
      remediation: 'Create a dedicated user (RUN useradd -r -u 10001 app) and end the final stage with USER app. Only switch to root temporarily for installation steps.',
      tests: {
        bad: ['FROM debian:12-slim\nRUN useradd -r app\nUSER root\nCMD ["/app/server"]', 'USER 0\nENTRYPOINT ["/docker-entrypoint.sh"]'],
        good: ['USER root\nRUN apt-get update && apt-get install -y curl\nUSER app', 'USER root\nRUN make install\nFROM gcr.io/distroless/base-debian12:nonroot\nCOPY --from=0 /app /app']
      }
    },
    {
      id: 'docker-add-remote-url',
      title: 'ADD downloads a remote file without a checksum',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /^\s*ADD\s+(?:--(?!checksum)[\w-]{1,30}(?:=\S{1,200})?\s+){0,4}(?:\[\s*)?["']?(?:https?|ftp):\/\//i,
      description: 'ADD fetches the URL at build time and copies whatever the server returns into the image without verifying its integrity. A compromised server, DNS or proxy can substitute a malicious archive or binary.',
      remediation: 'Use ADD --checksum=sha256:<hash> <url>, or download with curl and verify the file with sha256sum -c before using it.',
      tests: {
        bad: ['ADD https://releases.example.com/tool/v1.4.2/tool-linux-amd64.tar.gz /opt/tool/', 'ADD --chown=app:app ["https://downloads.example.org/agent.jar", "/opt/agent.jar"]'],
        good: ['ADD --checksum=sha256:24454f830cdb571e2c4ad15481119c43b3cafd48dd869a9b2945d1036d1dc68d https://releases.example.com/tool/v1.4.2/tool.tar.gz /opt/tool/', 'ADD ./vendor/tool.tar.gz /opt/tool/']
      }
    },
    {
      id: 'docker-curl-pipe-shell',
      title: 'Downloaded script piped straight into a shell',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      // one command: no ; or && between the download and the pipe, so `apt-get
      // install curl && ...` doesn't start the match
      pattern: /\b(?:curl|wget)\b(?:[^|\n;&]|&(?!&)){0,400}\|\s*(?:sudo\s+(?:-\S{1,10}\s+)?)?(?:(?:ba|z|da|k|a)?sh|python[23]?|perl|ruby|node|php)\b|\b(?:ba|z)?sh\s+-c\s+["']?\$\(\s*(?:curl|wget)\b/,
      description: 'The build executes code fetched from the network without checking it. Whoever controls the remote server, a mirror or the network path can run arbitrary commands in the build and plant a backdoor in the image.',
      remediation: 'Download the script to a file, verify it against a pinned SHA-256 (sha256sum -c), then run it, or install the tool from a signed package repository.',
      tests: {
        bad: ['RUN curl -fsSL https://deb.nodesource.com/setup_20.x | bash -', 'RUN wget -qO- https://get.example.sh | sudo sh', 'RUN sh -c "$(curl -fsSL https://raw.githubusercontent.com/ohmyzsh/ohmyzsh/master/tools/install.sh)"', 'RUN curl -fsSL "https://get.example.sh/install?os=linux&arch=x64" | sh', { lang: 'dockerfile', code: 'RUN apt-get update \\\n    && apt-get -y install curl \\\n    # node.js\n    && curl -sL https://deb.nodesource.com/setup_18.x | bash - \\\n    && apt-get -y install nodejs', line: 4 }, { lang: 'dockerfile', code: 'RUN wget -qO- \\\n    "https://github.com/example/tools/raw/main/install.sh" | \\\n    sh -s - --admin', line: 1 }],
        good: ['RUN curl -fsSLo /tmp/install.sh https://get.example.sh && echo "8d5f0c43b0a0bd2a4ff61ee8f3b8e2cd0f1f13c2a07a3d5d3c94f6c34b6f3b4e  /tmp/install.sh" | sha256sum -c - && sh /tmp/install.sh', 'RUN curl -fsSL https://example.com/key.asc | gpg --dearmor -o /usr/share/keyrings/example.gpg']
      }
    },
    {
      id: 'docker-curl-wget-insecure',
      title: 'curl or wget run with TLS certificate checks disabled',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /\bcurl\b[^\n;&|]{0,300}?\s(?:-[a-zA-Z]{0,10}k[a-zA-Z]{0,10}|--insecure)(?=\s|$|["'])|\bwget\b[^\n;&|]{0,300}?\s--no-check-certificate\b/,
      description: 'curl -k / --insecure and wget --no-check-certificate accept any certificate, so anyone on the network path can impersonate the server and feed tampered files into the image build.',
      remediation: 'Remove the flag and trust the internal CA instead: copy it into /usr/local/share/ca-certificates and run update-ca-certificates, or pass curl --cacert / wget --ca-certificate.',
      tests: {
        bad: ['RUN curl -fsSLk https://artifacts.internal.example/tool.tar.gz -o /tmp/tool.tar.gz', 'RUN wget --no-check-certificate -O /tmp/jdk.tar.gz https://downloads.example.com/jdk.tar.gz', 'RUN curl --insecure -o /usr/local/bin/kubectl https://dl.example.com/kubectl'],
        good: ['RUN curl -fsSL --cacert /etc/ssl/certs/corp-ca.pem https://artifacts.internal.example/tool.tar.gz -o /tmp/tool.tar.gz', 'RUN wget -q -O /tmp/jdk.tar.gz https://downloads.example.com/jdk.tar.gz']
      }
    },
    {
      id: 'docker-apt-unauthenticated',
      title: 'APT packages installed without signature verification',
      cwe: 'CWE-347', severity: 'high', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /(?:^|\s)--(?:allow-unauthenticated|allow-insecure-repositories|force-yes)\b|\bAllow(?:Insecure|DowngradeToInsecure)Repositories["'=\s]{1,6}(?:true|1|yes)\b|\bAllowUnauthenticated["'=\s]{1,6}(?:true|1|yes)\b|\[[^\]\n]{0,100}\btrusted=yes\b/i,
      description: 'The flag or [trusted=yes] source tells apt to install packages whose repository signature is missing or invalid. A mirror or network attacker can then serve trojaned packages that run as root during the build.',
      remediation: 'Remove the option and import the repository key instead: store it in /usr/share/keyrings and reference it with [signed-by=/usr/share/keyrings/<repo>.gpg] in the source entry.',
      tests: {
        bad: ['RUN apt-get update && apt-get install -y --allow-unauthenticated libssl-dev', 'RUN echo "deb [trusted=yes] http://apt.internal.example/debian stable main" > /etc/apt/sources.list.d/internal.list', 'RUN apt-get -o Acquire::AllowInsecureRepositories=true update'],
        good: ['RUN apt-get update && apt-get install -y --no-install-recommends libssl-dev', 'RUN echo "deb [signed-by=/usr/share/keyrings/internal.gpg] https://apt.internal.example/debian stable main" > /etc/apt/sources.list.d/internal.list']
      }
    },
    {
      id: 'docker-apk-allow-untrusted',
      title: 'apk installs packages with --allow-untrusted',
      cwe: 'CWE-347', severity: 'high', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /(?:^|\s)--allow-untrusted\b/,
      description: 'apk --allow-untrusted installs packages whose signature cannot be verified, so a tampered package from a mirror, proxy or local file is installed and its scripts run as root.',
      remediation: 'Copy the packager public key into /etc/apk/keys/ and install without --allow-untrusted, or build the package into a signed internal repository.',
      tests: {
        bad: ['RUN apk add --no-cache --allow-untrusted /tmp/custom-1.0-r0.apk', 'RUN apk add --allow-untrusted --repository http://dl.internal.example/alpine/edge/main openssl'],
        good: ['RUN apk add --no-cache openssl=3.1.4-r5', 'RUN cp /tmp/keys/packager.rsa.pub /etc/apk/keys/ && apk add --no-cache /tmp/custom-1.0-r0.apk']
      }
    },
    {
      id: 'docker-rpm-signature-check-disabled',
      title: 'RPM package signature checks disabled',
      cwe: 'CWE-347', severity: 'high', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /(?:^|\s)--(?:nogpgcheck|nosignature|nodigest|no-gpg-checks?)\b|(?:\b|(?<=\\n))gpgcheck\s*=\s*["']?(?:0|false|no)\b/i,
      description: 'yum/dnf --nogpgcheck, rpm --nosignature, zypper --no-gpg-checks or gpgcheck=0 install RPMs without verifying their signature, so a tampered package is installed and its scriptlets run as root.',
      remediation: 'Import the vendor key (rpm --import <key-url>) and keep gpgcheck=1 so every package signature is verified before installation.',
      tests: {
        bad: ['RUN dnf install -y --nogpgcheck https://rpm.example.com/agent-2.1.0.x86_64.rpm', 'RUN rpm -ivh --nosignature /tmp/agent.rpm', 'RUN printf "[internal]\\nbaseurl=https://repo.example.com/el9\\ngpgcheck=0\\n" > /etc/yum.repos.d/internal.repo'],
        good: ['RUN rpm --import https://repo.example.com/RPM-GPG-KEY-example && dnf install -y agent-2.1.0', 'RUN printf "[internal]\\nbaseurl=https://repo.example.com/el9\\ngpgcheck=1\\nrepo_gpgcheck=1\\n" > /etc/yum.repos.d/internal.repo']
      }
    },
    {
      id: 'docker-package-manager-tls-disabled',
      title: 'Package manager TLS certificate verification disabled',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /(?:\b|_)strict[-_]ssl(?:\s*=\s*|\s+)["']?false\b|(?:^|\s)--no-strict-ssl\b|(?:^|\s)--trusted-host(?:\s*=\s*|\s+)\S|\bPIP_TRUSTED_HOST(?:\s*=\s*|\s+)["']?\w|\bssl_verify\s+["']?(?:false|no)\b|\bVerify-(?:Peer|Host)["'=\s]{1,6}(?:false|0|no)\b|(?:\b|(?<=\\n))sslverify\s*=\s*["']?(?:0|false|no)\b|\bBUNDLE_SSL_VERIFY_MODE(?:\s*=\s*|\s+)["']?0\b|\bdisable-tls\s+["']?true\b/i,
      description: 'npm/yarn strict-ssl false, pip --trusted-host, conda ssl_verify false, apt Verify-Peer false, yum sslverify=0 or composer disable-tls make the package manager accept any certificate, so a network attacker can serve malicious packages to the build.',
      remediation: 'Keep verification on and trust the internal CA instead: npm config set cafile, pip --cert or PIP_CERT, conda ssl_verify <ca-bundle>, or install the CA with update-ca-certificates.',
      tests: {
        bad: ['RUN npm config set strict-ssl false && npm ci', 'RUN pip install --trusted-host pypi.internal.example -r requirements.txt', 'ENV NPM_CONFIG_STRICT_SSL=false', 'RUN conda config --set ssl_verify false'],
        good: ['RUN npm config set cafile /usr/local/share/ca-certificates/corp-ca.crt && npm ci', 'RUN pip install --no-cache-dir --index-url https://pypi.internal.example/simple --cert /etc/ssl/certs/corp-ca.pem -r requirements.txt', 'ENV NPM_CONFIG_STRICT_SSL=true']
      }
    },
    {
      id: 'docker-git-ssl-verify-disabled',
      title: 'Git TLS certificate verification disabled',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /\bhttp\.(?:\S{1,200}\.)?sslVerify(?:\s*=\s*|\s+)["']?(?:false|0|no|off)\b|\bGIT_SSL_NO_VERIFY(?:\s*=\s*|\s+)["']?\w/i,
      description: 'http.sslVerify false or GIT_SSL_NO_VERIFY makes git accept any certificate, so source code and submodules cloned during the build can be swapped by anyone on the network path.',
      remediation: 'Remove the setting and point git at the internal CA: git config --global http.sslCAInfo /etc/ssl/certs/corp-ca.pem.',
      tests: {
        bad: ['RUN git config --global http.sslVerify false && git clone https://git.internal.example/platform/tools.git', 'RUN git -c http.sslVerify=false clone https://git.internal.example/platform/tools.git /src/tools', 'ENV GIT_SSL_NO_VERIFY=1'],
        good: ['RUN git config --global http.sslCAInfo /etc/ssl/certs/corp-ca.pem && git clone https://git.internal.example/platform/tools.git', 'RUN git -c http.sslVerify=true clone https://git.internal.example/platform/tools.git /src/tools']
      }
    },
    {
      id: 'docker-tls-env-disabled',
      title: 'Environment variable disables TLS verification for the runtime',
      cwe: 'CWE-295', severity: 'high', confidence: 'high', owasp: A02, category: 'Insecure TLS / Crypto Configuration',
      pattern: /\bNODE_TLS_REJECT_UNAUTHORIZED(?:\s*=\s*|\s+)["']?0\b|\bPYTHONHTTPSVERIFY(?:\s*=\s*|\s+)["']?0\b/,
      description: 'NODE_TLS_REJECT_UNAUTHORIZED=0 or PYTHONHTTPSVERIFY=0 turns off certificate validation for every HTTPS connection the process makes, so API calls, database connections and downloads can be intercepted and modified.',
      remediation: 'Remove the variable and trust the internal CA instead, for example ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/corp-ca.crt or SSL_CERT_FILE for Python.',
      tests: {
        bad: ['ENV NODE_TLS_REJECT_UNAUTHORIZED=0', 'ENV PYTHONHTTPSVERIFY 0', 'RUN NODE_TLS_REJECT_UNAUTHORIZED=0 npm ci'],
        good: ['ENV NODE_EXTRA_CA_CERTS=/usr/local/share/ca-certificates/corp-ca.crt', 'ENV NODE_TLS_REJECT_UNAUTHORIZED=1']
      }
    },
    {
      id: 'docker-registry-plain-http',
      title: 'Package registry or index used over plain HTTP',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /(?:(?:^|\s)--(?:extra-)?index-url(?:\s*=\s*|\s+)|\bpip[\d.]*\b[^\n|;&]{0,200}\s-i\s+|(?:^|\s)--(?:registry|source)(?:\s*=\s*|\s+)|\b(?:PIP_(?:EXTRA_)?INDEX_URL|NPM_CONFIG_REGISTRY|YARN_REGISTRY|GOPROXY)(?:\s*=\s*|\s+)["']?(?:[^\s"',|]{1,200}[,|])?|\bconfig\s+set\s+(?:@[\w.-]{1,100}:)?registry\s+|\bgem\s+sources\s+(?:--add|-a)\s+)["']?http:\/\/(?!(?:localhost|127\.0\.0\.1|\[::1\])(?![\w.-]))/i,
      description: 'Packages are fetched over unencrypted HTTP, so anyone on the network path can replace them with malicious versions that are then installed into the image and executed.',
      remediation: 'Use the https:// URL of the registry or index (pip --index-url https://..., npm config set registry https://..., GOPROXY=https://...).',
      tests: {
        bad: ['RUN pip install --index-url http://pypi.internal.example/simple -r requirements.txt', 'RUN npm config set registry http://npm.internal.example/', 'ENV GOPROXY=http://goproxy.internal.example,direct'],
        good: ['RUN pip install --index-url https://pypi.internal.example/simple -r requirements.txt', 'RUN npm config set registry https://npm.internal.example/', 'ENV GOPROXY=https://proxy.golang.org,direct']
      }
    },
    {
      id: 'docker-chmod-world-writable',
      title: 'World-writable permissions set in the image',
      cwe: 'CWE-732', severity: 'medium', confidence: 'high', owasp: A01, category: 'Insecure File Permissions',
      pattern: /\bchmod\s+(?:-{1,2}[\w-]{1,20}\s+){0,3}(?:(?:0?[02-7])?[0-7]{2}[2367]|[ugoa]{0,3}[oa][ugoa]{0,3}[+=][rxXst]{0,4}w)(?!\w)|(?:^|\s)--chmod=(?:0?[02-7])?[0-7]{2}[2367](?!\w)/,
      description: 'Modes such as 777, 666 or o+w let any user or process in the container modify the files, so a compromised low-privileged process can overwrite application code, scripts or configuration that a more privileged process later runs.',
      remediation: 'Grant the minimum: chown the files to the runtime user and use 755 for directories and executables, 644 (or 640) for data files. Use 1777 only for shared temporary directories.',
      tests: {
        bad: ['RUN chmod -R 777 /var/www/html', 'RUN chmod o+w /app/uploads', 'COPY --chmod=0777 entrypoint.sh /usr/local/bin/'],
        good: ['RUN chmod -R 755 /var/www/html', 'RUN chmod 1777 /tmp/cache', 'COPY --chmod=0755 entrypoint.sh /usr/local/bin/']
      }
    },
    {
      id: 'docker-chmod-setuid',
      title: 'Setuid bit added to a file in the image',
      cwe: 'CWE-250', severity: 'medium', confidence: 'medium', category: 'Excessive Privileges',
      pattern: /\bchmod\s+(?:-{1,2}[\w-]{1,20}\s+){0,3}(?:[ua]{0,2}\+[rwxX]{0,4}s|0?[4-7][0-7]{3}(?!\w))/,
      description: 'A setuid binary runs with the privileges of its owner (usually root) whatever user starts it, so a bug or argument injection in it gives a non-root process root inside the container.',
      remediation: 'Remove the setuid bit (chmod 0755) and grant only the specific capability the program needs (setcap cap_net_bind_service=+ep) or run the task at build time.',
      tests: {
        bad: ['RUN chmod u+s /usr/local/bin/backup-helper', 'RUN chmod 4755 /usr/bin/netdiag'],
        good: ['RUN chmod 0755 /usr/local/bin/backup-helper', 'RUN chmod g+s /srv/shared']
      }
    },
    {
      id: 'docker-copy-secret-file',
      title: 'Private key or credential file copied into the image',
      cwe: 'CWE-538', severity: 'high', confidence: 'medium', owasp: A01, category: 'Sensitive Data Exposure',
      pattern: /^\s*(?:COPY|ADD)\s(?![^\n]{0,400}\.env\.(?:example|sample|template|dist|defaults?)\b)[^\n]{0,400}?(?:\bid_(?:rsa|dsa|ecdsa|ed25519)(?![\w.])|(?:^|[\s"'\/=])\.(?:env|npmrc|pypirc|netrc|git-credentials|pgpass)(?=[\s"',]|$)|\.aws(?:\/credentials\b|\/?(?=[\s"',]))|\.docker\/config\.json\b|\.kube\/config\b|(?:^|[\s"'\/])\.ssh\/?(?=[\s"',])|\b[\w.-]{0,60}(?:priv|private|server|tls|ssl|client)[\w.-]{0,40}\.key(?=[\s"',]|$)|\b(?:privkey|private[-_]?key|key)\.pem(?=[\s"',]|$)|\.(?:p12|pfx)(?=[\s"',]|$))/i,
      description: 'SSH or TLS private keys, .env files, .npmrc/.pypirc/.netrc tokens or cloud credentials copied into a layer stay in the image forever, even if a later step deletes them. Anyone who can pull the image can extract them with docker save or docker history.',
      remediation: 'Keep secrets out of the build context (.dockerignore) and use BuildKit secrets (RUN --mount=type=secret,id=npmrc,target=/root/.npmrc) or SSH forwarding (RUN --mount=type=ssh); inject runtime secrets through the orchestrator.',
      tests: {
        bad: ['COPY id_rsa /root/.ssh/id_rsa', 'COPY .env /app/.env', 'ADD certs/server.key /etc/nginx/ssl/', 'COPY package.json package-lock.json .npmrc ./'],
        good: ['COPY id_rsa.pub /home/app/.ssh/authorized_keys', 'COPY .env.example /app/.env.example', 'COPY certs/server.crt /etc/nginx/ssl/', 'COPY known_hosts /root/.ssh/known_hosts']
      }
    },
    {
      id: 'docker-copy-whole-context',
      title: 'Entire build context copied into the image',
      cwe: 'CWE-538', severity: 'low', confidence: 'low',
      pattern: /^\s*(?:COPY|ADD)\s+(?![^\n]{0,300}--from=)(?:--[\w-]{1,20}(?:=\S{1,100})?\s+){0,3}\.\/?\s+\S/i,
      description: 'COPY . copies everything in the build context, including .env files, .git history, credentials and local configuration, unless .dockerignore excludes them. Review that .dockerignore covers secrets before shipping the image.',
      remediation: 'Copy only what the image needs (COPY package*.json ./ then COPY src/ ./src/) or maintain a strict .dockerignore that excludes .git, .env*, keys and credentials.',
      tests: {
        bad: ['COPY . .', 'COPY --chown=node:node . /usr/src/app'],
        good: ['COPY package.json package-lock.json ./', 'COPY --from=build /app/dist ./dist', 'COPY src/ ./src/']
      }
    },
    {
      id: 'docker-sudoers-nopasswd',
      title: 'Passwordless sudo for all commands granted in the image',
      cwe: 'CWE-269', severity: 'high', confidence: 'high', category: 'Excessive Privileges',
      pattern: /\bNOPASSWD\s*:\s*ALL\b/,
      description: 'A sudoers entry with NOPASSWD: ALL lets the application user become root without any credential, so the non-root USER gives no protection once the process is compromised.',
      remediation: 'Do not install sudo in runtime images. If a command really needs elevation, allow only that exact command (NOPASSWD: /usr/sbin/service nginx reload) or do the work at build time as root.',
      tests: {
        bad: ['RUN echo "app ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/app', "RUN echo 'deploy ALL=(ALL:ALL) NOPASSWD: ALL' >> /etc/sudoers"],
        good: ['RUN echo "app ALL=(root) NOPASSWD: /usr/sbin/service nginx reload" > /etc/sudoers.d/app', 'RUN useradd --create-home --shell /usr/sbin/nologin app']
      }
    },
    {
      id: 'docker-expose-remote-shell-port',
      title: 'SSH or Telnet port exposed by the image',
      cwe: 'CWE-668', severity: 'low', confidence: 'medium',
      pattern: /^\s*EXPOSE\s+(?:[^\n]{0,200}\s)?(?:22|23)(?:\/tcp)?(?=\s|$)/i,
      description: 'Exposing port 22 or 23 means the container runs a remote login daemon, which adds credentials to manage and a network-reachable attack surface (Telnet is also unencrypted). Containers are normally accessed with docker exec or kubectl exec instead.',
      remediation: 'Remove the SSH or Telnet server and the EXPOSE line; use docker exec / kubectl exec for debugging. Keep it only for images whose purpose is an SSH service (for example a Git server).',
      tests: {
        bad: ['EXPOSE 22', 'EXPOSE 8080 23/tcp'],
        good: ['EXPOSE 8080', 'EXPOSE 2222 8022']
      }
    },
    {
      id: 'docker-useradd-uid0',
      title: 'Additional user created with UID 0',
      cwe: 'CWE-250', severity: 'high', confidence: 'high', category: 'Excessive Privileges',
      pattern: /\b(?:useradd|usermod|adduser)\b[^\n;&|]{0,200}?\s(?:-u|--uid)(?:\s+|=)0(?!\w)/,
      description: 'A user with UID 0 is root regardless of its name, so running the application as this "non-root" user gives it full root privileges inside the container and hides that fact from reviewers.',
      remediation: 'Create the runtime user with a dedicated non-zero UID (useradd -r -u 10001 app) and never reuse UID 0 with -o.',
      tests: {
        bad: ['RUN useradd -o -u 0 -g 0 -M ops', 'RUN usermod -u 0 -o app'],
        good: ['RUN useradd -u 10001 -r -s /usr/sbin/nologin app', 'RUN adduser -D -u 1000 app']
      }
    },
    {
      id: 'docker-chpasswd-literal',
      title: 'Account password set from a literal in the Dockerfile',
      cwe: 'CWE-259', severity: 'high', confidence: 'high', owasp: A07, category: 'Hardcoded Secrets',
      pattern: /\becho\s+(?:-[a-z]{1,3}\s+)?["']?[\w.-]{1,32}:(?![$"'\s])[^\s"'|]{1,128}["']?\s*\|\s*(?:sudo\s+)?chpasswd\b(?!\s+-e)/,
      description: 'The password is written in the Dockerfile and recorded in the image history, so everyone with access to the repository or the image knows the credential of that account.',
      remediation: 'Do not set passwords in images: lock the account (passwd -l) and use key-based or orchestrator-managed access. If a password is required, read it from a BuildKit secret (RUN --mount=type=secret).',
      tests: {
        bad: ['RUN echo "root:changeme" | chpasswd', "RUN echo 'app:Winter2024!' | chpasswd"],
        good: ['RUN --mount=type=secret,id=app_pw sh -c \'echo "app:$(cat /run/secrets/app_pw)" | chpasswd\'', 'RUN passwd -l root']
      }
    },
    {
      id: 'docker-docker-socket-volume',
      title: 'Docker socket declared as a volume',
      cwe: 'CWE-250', severity: 'medium', confidence: 'medium', category: 'Excessive Privileges',
      pattern: /^\s*VOLUME\s+[^\n]{0,200}\/(?:var\/)?run\/docker\.sock\b/i,
      description: 'Declaring /var/run/docker.sock as a volume means the image expects the host Docker socket to be mounted. Access to that socket is equivalent to root on the host: any compromise of the container controls every container and the host filesystem.',
      remediation: 'Do not mount the Docker socket into application containers. Use a rootless builder (BuildKit, kaniko) or a socket proxy that exposes only the API calls you need.',
      tests: {
        bad: ['VOLUME /var/run/docker.sock', 'VOLUME ["/data", "/var/run/docker.sock"]'],
        good: ['VOLUME ["/data"]', 'VOLUME /var/lib/app']
      }
    },
    {
      id: 'docker-setcap-dangerous',
      title: 'Dangerous Linux capability granted to a binary',
      cwe: 'CWE-250', severity: 'medium', confidence: 'high', category: 'Excessive Privileges',
      pattern: /\bsetcap\s[^\n;&|]{0,200}\bcap_(?:sys_admin|sys_ptrace|sys_module|sys_rawio|dac_override|dac_read_search|setuid|setgid|setfcap|chown|fowner|net_admin|bpf)\b/i,
      description: 'File capabilities such as cap_sys_admin, cap_dac_override or cap_setuid give the binary near-root power for every user that runs it, so a bug in it becomes a privilege escalation inside the container.',
      remediation: 'Grant only narrow capabilities that the program needs (for example cap_net_bind_service to bind low ports) or perform the privileged work at build time.',
      tests: {
        bad: ['RUN setcap cap_sys_admin+ep /usr/local/bin/agent', 'RUN setcap "cap_dac_override,cap_setuid=+ep" /opt/tool/bin/tool'],
        good: ['RUN setcap cap_net_bind_service=+ep /usr/local/bin/app', 'RUN setcap -r /usr/local/bin/agent']
      }
    },
    {
      id: 'docker-keyserver-hkp',
      title: 'Signing key fetched from a keyserver over plaintext HKP',
      cwe: 'CWE-494', severity: 'low', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /--keyserver(?:\s+|=)["']?hkp:\/\//i,
      description: 'hkp:// talks to the keyserver without TLS, so a network attacker can tamper with the response. With short key IDs or a missing fingerprint check a forged key is trusted and later used to accept malicious packages.',
      remediation: 'Download the vendor key over HTTPS (or use hkps://keys.openpgp.org), verify its full fingerprint, and store it in /usr/share/keyrings for signed-by.',
      tests: {
        bad: ['RUN apt-key adv --keyserver hkp://keyserver.ubuntu.com:80 --recv-keys 0xB1998361219BD9C9', 'RUN gpg --batch --keyserver hkp://pgp.mit.edu --recv-keys 9DC858229FC7DD38854AE2D88D81803C0EBFCD88'],
        good: ['RUN gpg --batch --keyserver hkps://keys.openpgp.org --recv-keys 9DC858229FC7DD38854AE2D88D81803C0EBFCD88', 'RUN curl -fsSL https://download.docker.com/linux/debian/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg']
      }
    },
    {
      id: 'docker-arg-secret',
      title: 'Secret passed as a build argument',
      cwe: 'CWE-522', severity: 'medium', confidence: 'medium', owasp: A04, category: 'Sensitive Data Exposure',
      pattern: new RegExp('^\\s*ARG\\s+' + SECRET_NAME + '(?==|\\s|$)', 'i'),
      description: 'Build arguments are recorded in the image metadata and history whenever a RUN step uses them, so a token or password passed with --build-arg can be read by anyone who can pull the image (docker history).',
      remediation: 'Pass secrets with BuildKit secret mounts: RUN --mount=type=secret,id=npm_token NPM_TOKEN="$(cat /run/secrets/npm_token)" npm ci, and build with --secret id=npm_token,env=NPM_TOKEN.',
      tests: {
        bad: ['ARG NPM_TOKEN', 'ARG GITHUB_TOKEN', 'ARG DB_PASSWORD=""'],
        good: ['ARG NODE_VERSION=20.11.1', 'ARG TOKEN_URL=https://auth.example.com/oauth/token', 'RUN --mount=type=secret,id=npm_token NPM_TOKEN="$(cat /run/secrets/npm_token)" npm ci']
      }
    },
    {
      id: 'docker-env-secret-from-arg',
      title: 'Secret copied into a persistent ENV variable',
      cwe: 'CWE-522', severity: 'high', confidence: 'high', owasp: A04, category: 'Sensitive Data Exposure',
      pattern: new RegExp('^\\s*ENV\\s+(?:[^\\n]{0,200}\\s)?' + SECRET_NAME + '(?:=|\\s+)["\']?\\$\\{?\\w', 'i'),
      description: 'ENV stores the value in the image configuration, so a token copied from a build argument ships with every container and can be read with docker inspect by anyone who can pull the image.',
      remediation: 'Do not persist secrets with ENV. Use a BuildKit secret mount for build-time needs and inject runtime secrets from the orchestrator (Kubernetes Secret, Docker secret, vault agent).',
      tests: {
        bad: ['ENV NPM_TOKEN=${NPM_TOKEN}', 'ENV NODE_ENV=production GITHUB_TOKEN=$GITHUB_TOKEN'],
        good: ['ENV API_KEY_FILE=/run/secrets/api_key', 'ENV NODE_ENV=production PORT=8080']
      }
    },
    {
      id: 'docker-download-plain-http',
      title: 'Build downloads files over plain HTTP',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /^(?!\s*HEALTHCHECK\b)[^\n]{0,400}?\b(?:curl|wget)\b[^\n;&|]{0,300}?\s["']?http:\/\/(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])(?![\w.-]))/i,
      description: 'Files fetched over unencrypted HTTP can be replaced by anyone on the network path, so the archive, binary or script that ends up in the image may be attacker-controlled.',
      remediation: 'Download over https:// and verify a pinned checksum (sha256sum -c) or signature before using the file.',
      tests: {
        bad: ['RUN curl -fsSLo /tmp/app.tar.gz http://downloads.example.com/app-1.2.3.tar.gz', 'RUN wget -q http://mirror.example.org/tools/installer.bin -O /tmp/installer.bin'],
        good: ['RUN curl -fsSLo /tmp/app.tar.gz https://downloads.example.com/app-1.2.3.tar.gz', 'HEALTHCHECK --interval=30s CMD wget -qO- http://127.0.0.1:3000/health || exit 1']
      }
    },
    {
      id: 'docker-go-checksum-disabled',
      title: 'Go module checksum or TLS verification disabled',
      cwe: 'CWE-494', severity: 'medium', confidence: 'high', owasp: A08, category: 'Software Supply Chain',
      pattern: /\bGOSUMDB(?:\s*=\s*|\s+)["']?off\b|\bGOINSECURE(?:\s*=\s*|\s+)["']?[\w*.]|\bGOFLAGS(?:\s*=\s*|\s+)["']?[^\n"']{0,200}\s?-insecure\b|\bGONOSUMDB(?:\s*=\s*|\s+)["']?\*|\bgo\s+(?:get|install|mod\s+download)\b[^\n;&|]{0,200}\s-insecure\b/,
      description: 'GOSUMDB=off, GOINSECURE or -insecure stop Go from checking module hashes against the checksum database or allow plain HTTP and invalid certificates, so a tampered dependency is built into the binary.',
      remediation: 'Keep the default GOSUMDB and HTTPS. For private modules set GOPRIVATE=git.example.com/* (which skips only those paths) and serve them over HTTPS.',
      tests: {
        bad: ['ENV GOSUMDB=off', 'RUN go env -w GOINSECURE=git.internal.example/*', 'ENV GOFLAGS="-mod=mod -insecure"'],
        good: ['ENV GOPRIVATE=git.internal.example/*', 'ENV GOSUMDB=sum.golang.org']
      }
    },
    {
      id: 'docker-run-security-insecure',
      title: 'RUN step executed with --security=insecure',
      cwe: 'CWE-250', severity: 'medium', confidence: 'high', category: 'Excessive Privileges',
      pattern: /^\s*RUN\s+(?:--[\w-]{1,20}(?:=\S{1,200})?\s+){0,4}--security=insecure\b/i,
      description: 'RUN --security=insecure runs the build step like a privileged container with full capabilities and device access, so a malicious dependency or script in that step can break out to the build host.',
      remediation: 'Remove --security=insecure (the default is sandbox). Move steps that need privileges to a dedicated, isolated build job.',
      tests: {
        bad: ['RUN --security=insecure apt-get install -y fuse', 'RUN --mount=type=cache,target=/root/.cache --security=insecure make test'],
        good: ['RUN --security=sandbox make test', 'RUN --mount=type=cache,target=/root/.cache make test']
      }
    },
    {
      id: 'docker-docker-api-plaintext',
      title: 'Docker API used over unauthenticated TCP port 2375',
      cwe: 'CWE-306', severity: 'high', confidence: 'high',
      pattern: /\bDOCKER_HOST(?:\s*=\s*|\s+)["']?tcp:\/\/[^\s"':\/]{1,200}:2375\b|\bdockerd\b[^\n]{0,200}(?:-H|--host)["',\s=]{1,6}tcp:\/\/[^\s"']{0,200}:2375\b/,
      description: 'Port 2375 is the Docker API without TLS or authentication. Anyone who can reach it can start privileged containers, which means root on the Docker host, and traffic to it can be read and modified.',
      remediation: 'Use the TLS port 2376 with client certificates (DOCKER_TLS_VERIFY=1, DOCKER_CERT_PATH) or a unix socket, and never bind dockerd to tcp://0.0.0.0:2375.',
      tests: {
        bad: ['ENV DOCKER_HOST=tcp://docker:2375', 'CMD ["dockerd", "-H", "tcp://0.0.0.0:2375", "-H", "unix:///var/run/docker.sock"]'],
        good: ['ENV DOCKER_HOST=tcp://docker:2376 DOCKER_TLS_VERIFY=1 DOCKER_CERT_PATH=/certs/client', 'CMD ["dockerd", "-H", "unix:///var/run/docker.sock"]']
      }
    },
    {
      id: 'docker-sshd-insecure-auth',
      title: 'SSH server configured for root login or empty passwords',
      cwe: 'CWE-287', severity: 'high', confidence: 'high', owasp: A07, category: 'Broken Authentication',
      pattern: /\bPermitRootLogin\s+yes\b|\bPermitEmptyPasswords\s+yes\b/,
      description: 'The image configures sshd with PermitRootLogin yes or PermitEmptyPasswords yes, so attackers can brute force the root account or log in to accounts that have no password at all.',
      remediation: 'Set PermitRootLogin no and PermitEmptyPasswords no (and PasswordAuthentication no), or better, do not run sshd in the container.',
      tests: {
        bad: ["RUN sed -i 's/#PermitRootLogin prohibit-password/PermitRootLogin yes/' /etc/ssh/sshd_config", 'RUN echo "PermitEmptyPasswords yes" >> /etc/ssh/sshd_config'],
        good: ['RUN echo "PermitRootLogin no" >> /etc/ssh/sshd_config', 'RUN echo "PasswordAuthentication no" >> /etc/ssh/sshd_config']
      }
    },
    {
      id: 'docker-ssh-host-key-checking-disabled',
      title: 'SSH host key verification disabled during the build',
      cwe: 'CWE-295', severity: 'medium', confidence: 'high', owasp: A07, category: 'Insecure TLS / Crypto Configuration',
      pattern: /\bStrictHostKeyChecking(?:\s*=\s*|\s+)["']?no\b|\bUserKnownHostsFile(?:\s*=\s*|\s+)["']?\/dev\/null\b/i,
      description: 'StrictHostKeyChecking no (or a /dev/null known_hosts file) accepts any server key, so a network attacker can impersonate the Git or SSH server and serve modified code or capture forwarded credentials.',
      remediation: 'Pin the server keys instead: add the known host keys to ~/.ssh/known_hosts (ssh-keyscan output checked against the published fingerprints) and keep StrictHostKeyChecking yes.',
      tests: {
        bad: ['RUN echo "StrictHostKeyChecking no" >> /etc/ssh/ssh_config', 'RUN --mount=type=ssh GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=no" git clone git@github.com:acme/private-lib.git'],
        good: ['RUN mkdir -p -m 0700 ~/.ssh && ssh-keyscan github.com >> ~/.ssh/known_hosts', 'RUN --mount=type=ssh GIT_SSH_COMMAND="ssh -o StrictHostKeyChecking=yes" git clone git@github.com:acme/private-lib.git']
      }
    },
    {
      id: 'docker-php-php2shell',
      title: 'PHP image vulnerable to PHP2Shell (CVE-2026-109618, CVE-2026-109619)',
      cwe: 'CWE-1395', severity: 'critical', confidence: 'high', owasp: A06,
      languages: ['dockerfile', 'yaml'], added: '2026-11-04',
      // FROM in a Dockerfile, image: in Compose or Kubernetes. The CLI isn't
      // affected, so the official php image needs its fpm or apache variant.
      // WordPress, Drupal and Joomla tags only name the PHP branch, so there
      // we can only tell an end-of-life one.
      pattern: new RegExp('^\\s*(?:FROM\\s+(?:--platform=\\S{1,100}\\s+)?|(?:-\\s+)?image:\\s*["\']?)(?:[\\w.-]{1,200}(?::\\d{1,5})?\\/){0,4}' +
        `(?:php:(?:${PHP2SHELL_VULNERABLE}|${PHP_END_OF_LIFE})(?:RC\\d{1,2})?-(?:fpm|apache)\\b|php-fpm:(?:${PHP2SHELL_VULNERABLE}|${PHP_END_OF_LIFE})` +
        `|frankenphp:(?:[\\w.-]{0,40}-)?php${PHP2SHELL_VULNERABLE}|(?:wordpress|drupal|joomla):(?:[\\w.-]{0,40}-)?php(?:5\\.6|7\\.[0-4]|8\\.[01])-(?:apache|fpm)\\b)`, 'i'),
      description: 'This image serves PHP to the web (PHP-FPM, Apache mod_php or FrankenPHP) on a release older than the October 21, 2026 fixes, or on an end-of-life branch (8.1 and older) that gets no upstream fix. PHP2Shell (CVE-2026-109618, CVE-2026-109619) lets an unauthenticated visitor run code on the server with crafted requests, with mod_php before your application code even runs, and CISA lists it as exploited in the wild. Floating tags such as php:8.3-fpm are not reported, but an image built from one before that date keeps the vulnerable release until it is rebuilt.',
      remediation: 'Move to PHP 8.2.35, 8.3.36, 8.4.27, 8.5.12 or later (FROM php:8.3.36-fpm, ideally pinned by digest), rebuild with --pull and redeploy; on 8.1 or older, move to a supported branch. Until then, set session.upload_progress.enabled = 0 (and fatal_error_backtraces = 0 on 8.5) in php.ini or the FPM pool rather than with ini_set(), and cap the request body size at the web server or proxy.',
      tests: {
        bad: [
          'FROM php:8.3.12-fpm-alpine3.20',
          'FROM --platform=linux/amd64 docker.io/library/php:8.2.20-apache AS web',
          'FROM php:7.4-fpm',
          'FROM dunglas/frankenphp:1.3.6-php8.4.4-alpine',
          { lang: 'yaml', code: 'services:\n  app:\n    image: "php:8.4.26-fpm"\n    restart: unless-stopped', line: 3 },
          { lang: 'yaml', code: 'spec:\n  containers:\n    - name: web\n      image: wordpress:6.4-php8.1-apache', line: 4 }
        ],
        good: [
          'FROM php:8.3.36-fpm-alpine3.20',
          'FROM php:8.2.35-apache AS web',
          'FROM php:8.3.12-cli',
          'FROM php:8.4-fpm',
          { lang: 'yaml', code: 'services:\n  app:\n    image: php:8.5.12-fpm' },
          { lang: 'yaml', code: 'services:\n  app:\n    image: wordpress:6.6-php8.3-apache' }
        ]
      }
    },
  ]),
];
