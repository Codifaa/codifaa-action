'use strict';

// Package names in code (npm and PyPI).
//
// Finds the npm and PyPI packages code depends on, for the package check
// (package-check.js), which asks each registry if the name exists. AI
// assistants sometimes make up package names and attackers register them with
// malware inside ("slopsquatting"), so a name that doesn't exist, got removed,
// or was created very recently is worth a look before anyone runs npm install
// or pip install.
//
// Three kinds of references, each with its file and line:
//   manifest  package.json, requirements*.txt, constraints.txt, pyproject.toml,
//             Pipfile, setup.cfg, setup.py
//   install   install commands in code, comments, strings, scripts,
//             Dockerfiles, CI files or Markdown (pip install x, npm i y,
//             uv add z, npx w...)
//   import    import and require statements (Python, JavaScript, TypeScript)
//
// Only package names ever leave the machine, never code. Names that can't be
// published packages are dropped here: relative and absolute paths, URLs, Node
// built-ins and the Python stdlib, the project's own modules, placeholders
// (your-package, <name>, PACKAGE) and invalid names.
//
// When a multi-file scan includes a manifest, that ecosystem's imports aren't
// checked: the manifest says what gets installed, and an import of a name it
// doesn't list is usually a workspace package or a dependency of a dependency.

const { stripComments } = require('./sanitizer');

// max distinct names per call (projects rarely list more)
const MAX_REFS = 1000;
// longer files aren't read for package names (generated code)
const MAX_FILE_CHARS = 2 * 1024 * 1024;
const KIND_RANK = { manifest: 0, install: 1, import: 2 };

// ---------------------------------------------------------------------------
// Names
// ---------------------------------------------------------------------------

/** PEP 503: the name PyPI files a project under (lowercase, runs of - _ . become -). */
function normalizePypi(name) {
  return String(name).toLowerCase().replace(/[-_.]+/g, '-');
}

// a name PyPI accepts (PEP 508 / core metadata), 100 chars max
function validPypiName(name) {
  return typeof name === 'string' && name.length <= 100 && /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/.test(name);
}

// a name npm accepts for a new package (lowercase, URL-safe, 214 chars max)
function validNpmName(name) {
  if (typeof name !== 'string' || !name || name.length > 214) return false;
  const m = /^(?:@([a-z0-9][a-z0-9._~-]*)\/)?([a-z0-9][a-z0-9._~-]*)$/.exec(name);
  if (!m) return false;
  return !/^(?:node_modules|favicon\.ico)$/.test(m[2]);
}

// words that mean an install command is prose ("pip install the latest
// version"), not a package list
const STOP_WORDS = new Set(`a an the and or but if then than so to of in on at by for from with without into onto via using use used run runs running it its this that these those them they their there here all any some every each both either
your my our his her you we i me us package packages module modules library libraries lib libs dependency dependencies deps requirement requirements
version versions latest newest stable current globally global locally local first next later now again also just simply only manually instead too
following below above command commands script scripts tool tools step steps etc please yourself separately optional optionally needed required
install installed installing installs add added adding update upgrade uninstall remove not no yes is are was be been has have had will would should can could may might must do does did done
like such same other others more most new old one two three name names x y z foo bar baz qux
when where which who whom whose why how while until unless because since after before during within through across against among between upon over under about around
suggestion suggestions instruction instructions hint hints message messages error errors warning warnings output support guide guides docs documentation tutorial tutorials
process time issue issues problem problems fail fails failed failure failures fix fixes option options flag flags extra extras argument arguments arg args parameter parameters
section import imports everything something nothing anything whatever stuff things thing
automatically directly quickly easily already always never usually typically normally actually really basically generally probably currently recently finally eventually immediately properly correctly successfully internally explicitly implicitly`.split(/\s+/).filter(Boolean));

// placeholders tutorials and AI answers use instead of a real name
const PLACEHOLDER = /^(?:<[^>]*>?|\[[^\]]*\]?|\{[^}]*\}?|\$\{?[\w-]+\}?|%[\w-]+%|\.\.\.|…|_+|-+|[\w-]*(?:package|pkg|module|library|lib|dependency|dep)[-_]?name[\w-]*|(?:name|names)[-_]of[-_][\w-]+|xxx+|yyy+|zzz+|todo|tbd|placeholder)$/i;
const UPPER_PLACEHOLDER = /^(?:[A-Z][A-Z0-9_]{2,}|(?:my|your|example|sample|some|the|another)[-_][\w.-]+|.)$/;

function isPlaceholder(word) {
  return PLACEHOLDER.test(word) || UPPER_PLACEHOLDER.test(word);
}

// ---------------------------------------------------------------------------
// Python: the standard library, and import names that differ from the
// name of the project that provides them
// ---------------------------------------------------------------------------

const PY_STDLIB = new Set(`abc aifc antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb binascii binhex bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections colorsys compileall concurrent configparser contextlib contextvars copy copyreg crypt csv ctypes curses dataclasses datetime dbm decimal difflib dis distutils doctest email encodings ensurepip enum errno faulthandler fcntl filecmp fileinput fnmatch formatter fractions ftplib functools gc genericpath getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma mailbox mailcap marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path numbers opcode operator optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes pkgutil platform plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat statistics string stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile telnetlib tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uu uuid venv warnings wave weakref webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
__builtin__ __future__ __main__ _thread _io _collections_abc _abc _ast _socket _ssl _string _weakref
Queue ConfigParser StringIO cStringIO cPickle HTMLParser httplib urllib2 urlparse commands cookielib Cookie SocketServer Tkinter tkMessageBox ttk xmlrpclib thread dummy_thread repr UserDict UserList UserString exceptions copy_reg anydbm whichdb dbhash gdbm dumbdbm robotparser htmlentitydefs BaseHTTPServer SimpleHTTPServer CGIHTTPServer DocXMLRPCServer SimpleXMLRPCServer md5 sha sets popen2 mimetools rfc822 new`.split(/\s+/));

// Top-level import name -> PyPI project (when they differ).
const PY_IMPORT_TO_PROJECT = {
  yaml: 'PyYAML', cv2: 'opencv-python', sklearn: 'scikit-learn', skimage: 'scikit-image', PIL: 'Pillow',
  bs4: 'beautifulsoup4', dateutil: 'python-dateutil', dotenv: 'python-dotenv', jwt: 'PyJWT', Crypto: 'pycryptodome',
  Cryptodome: 'pycryptodomex', OpenSSL: 'pyOpenSSL', googleapiclient: 'google-api-python-client', magic: 'python-magic',
  serial: 'pyserial', usb: 'pyusb', docx: 'python-docx', pptx: 'python-pptx', jose: 'python-jose',
  multipart: 'python-multipart', socketio: 'python-socketio', engineio: 'python-engineio', telegram: 'python-telegram-bot',
  discord: 'discord.py', attr: 'attrs', MySQLdb: 'mysqlclient', pkg_resources: 'setuptools', win32api: 'pywin32',
  win32con: 'pywin32', win32com: 'pywin32', win32gui: 'pywin32', pywintypes: 'pywin32', pythoncom: 'pywin32',
  fitz: 'PyMuPDF', faiss: 'faiss-cpu', zmq: 'pyzmq', gi: 'PyGObject', nacl: 'PyNaCl', ldap: 'python-ldap',
  Bio: 'biopython', osgeo: 'GDAL', kafka: 'kafka-python', slugify: 'python-slugify', git: 'GitPython',
  github: 'PyGithub', gitlab: 'python-gitlab', jenkins: 'python-jenkins', websocket: 'websocket-client',
  grpc: 'grpcio', rest_framework: 'djangorestframework', corsheaders: 'django-cors-headers',
  debug_toolbar: 'django-debug-toolbar', allauth: 'django-allauth', dns: 'dnspython', nmap: 'python-nmap',
  speech_recognition: 'SpeechRecognition', wx: 'wxPython', mpl_toolkits: 'matplotlib', _pytest: 'pytest',
  opensearchpy: 'opensearch-py', weaviate: 'weaviate-client', Levenshtein: 'Levenshtein', sentencepiece: 'sentencepiece',
  pydantic_core: 'pydantic-core', typing_extensions: 'typing-extensions', ruamel: 'ruamel.yaml', yaml_include: 'pyyaml-include',
  jsonpath_ng: 'jsonpath-ng', markdown_it: 'markdown-it-py', mdurl: 'mdurl', psycopg2: 'psycopg2-binary',
  pymupdf: 'PyMuPDF', docx2pdf: 'docx2pdf', ffmpeg: 'ffmpeg-python', moviepy: 'moviepy', pydub: 'pydub',
  tls_client: 'tls-client', undetected_chromedriver: 'undetected-chromedriver', playwright_stealth: 'playwright-stealth',
  sentence_transformers: 'sentence-transformers', huggingface_hub: 'huggingface-hub', llama_cpp: 'llama-cpp-python',
  whisper: 'openai-whisper', tiktoken: 'tiktoken', google_auth_oauthlib: 'google-auth-oauthlib',
  azureml: 'azureml-core', bson: 'pymongo', gridfs: 'pymongo', scapy: 'scapy', paho: 'paho-mqtt',
  OpenGL: 'PyOpenGL', pygame: 'pygame', Xlib: 'python-xlib', Quartz: 'pyobjc-framework-Quartz', AppKit: 'pyobjc-framework-Cocoa',
  Foundation: 'pyobjc-framework-Cocoa', objc: 'pyobjc-core', snappy: 'python-snappy', lz4: 'lz4', jieba: 'jieba',
  memcache: 'python-memcached', pylibmc: 'pylibmc', ujson: 'ujson', simplejson: 'simplejson', dash: 'dash',
  plotly: 'plotly', streamlit: 'streamlit', gradio: 'gradio', jupyter: 'jupyter', IPython: 'ipython', ipywidgets: 'ipywidgets'
};

// Namespace packages: the project is named after more than the first part
// of the import (google.cloud.storage -> google-cloud-storage).
function namespaceProject(parts, names) {
  const [first, second, third] = parts;
  if (first === 'google') {
    if (!second) {
      // from google import genai
      const n = names && names[0];
      if (n === 'genai') return 'google-genai';
      if (n === 'generativeai') return 'google-generativeai';
      if (n === 'protobuf') return 'protobuf';
      if (n === 'auth') return 'google-auth';
      if (n === 'adk') return 'google-adk';
      return n ? `google-${n}` : null;
    }
    if (second === 'cloud') {
      const n = third || (names && names[0]);
      return n ? `google-cloud-${n}` : null;
    }
    if (second === 'protobuf') return 'protobuf';
    if (second === 'oauth2' || second === 'auth') return second === 'auth' && third === 'transport' ? 'google-auth' : 'google-auth';
    if (second === 'genai') return 'google-genai';
    if (second === 'generativeai') return 'google-generativeai';
    if (second === 'adk') return 'google-adk';
    if (second === 'api_core') return 'google-api-core';
    if (second === 'colab') return null; // provided by Google Colab itself
    return `google-${second}`;
  }
  if (first === 'azure') {
    if (!second) return null;
    if (second === 'functions') return 'azure-functions';
    const tail = third && !/^[A-Z]/.test(third) ? [second, third] : [second];
    return `azure-${tail.join('-')}`;
  }
  if (first === 'opentelemetry') {
    if (!second) return 'opentelemetry-api';
    if (second === 'trace' || second === 'context' || second === 'metrics' || second === 'propagate' || second === 'baggage') return 'opentelemetry-api';
    if (second === 'exporter' || second === 'instrumentation') return third ? `opentelemetry-${second}-${third}` : null;
    return `opentelemetry-${second}`;
  }
  if (first === 'llama_index') {
    if (!second || second === 'core') return 'llama-index-core';
    const rest = parts.slice(1, 4).filter((p) => !/^[A-Z]/.test(p));
    return rest.length >= 2 ? `llama-index-${rest.join('-')}` : 'llama-index';
  }
  if (first === 'jaraco' || first === 'zope' || first === 'backports' || first === 'ruamel' || first === 'sphinxcontrib') {
    return second ? `${first}.${second}` : null;
  }
  if (first === 'paho' && second === 'mqtt') return 'paho-mqtt';
  return undefined;
}

// PyPI projects an import may come from. module is the dotted module (import
// a.b, from a.b import c), names is what a from import takes. Stdlib and local
// modules give nothing.
function pythonProjects(module, names, locals) {
  if (!module || module.startsWith('.')) return [];
  const parts = module.split('.');
  const top = parts[0];
  if (PY_STDLIB.has(top) || (top.startsWith('__') && top.endsWith('__'))) return [];
  if (locals && (locals.has(top) || locals.has(top.toLowerCase()))) return [];
  const ns = namespaceProject(parts, names);
  if (ns === null) return [];
  if (ns !== undefined) return [ns];
  if (Object.prototype.hasOwnProperty.call(PY_IMPORT_TO_PROJECT, top)) return [PY_IMPORT_TO_PROJECT[top]];
  // an uppercase name is usually one of the project's modules (from Models
  // import User) or a framework's. Projects map to lowercase anyway, so keep
  // the name as is.
  return [top];
}

// ---------------------------------------------------------------------------
// npm
// ---------------------------------------------------------------------------

const NODE_BUILTINS = new Set(`assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib test sqlite sea`.split(/\s+/));

// Package an import specifier names: @scope/name/sub -> @scope/name, name/sub
// -> name. null for paths, URLs, built-ins, aliases (#internal, ~/, @/),
// protocol imports (node:, bun:, virtual:) and invalid names.
function npmPackageOf(spec) {
  const s = String(spec || '').trim();
  if (!s || s.length > 214 + 100) return null;
  if (/^(?:\.{1,2}(?:\/|$)|\/|~|#|@\/|[a-z][\w+.-]*:|\$|%|\{|\\)/i.test(s)) return null;
  const parts = s.split('/');
  const name = s.startsWith('@') ? (parts.length >= 2 ? `${parts[0]}/${parts[1]}` : null) : parts[0];
  if (!name) return null;
  if (NODE_BUILTINS.has(name) || NODE_BUILTINS.has(name.replace(/\/.*$/, ''))) return null;
  if (!validNpmName(name)) return null;
  return name;
}

// ---------------------------------------------------------------------------
// Manifests
// ---------------------------------------------------------------------------

const MANIFEST_BASENAME = /^(?:package\.json|(?:[\w.-]*[-_.])?requirements(?:[-_.][\w.-]*)?\.(?:txt|in)|constraints(?:[-_.][\w.-]*)?\.txt|pyproject\.toml|Pipfile|setup\.cfg|setup\.py)$/i;

// true for a manifest the package check reads
function isManifestName(file) {
  const p = String(file || '').replace(/\\/g, '/');
  const base = p.slice(p.lastIndexOf('/') + 1);
  if (MANIFEST_BASENAME.test(base)) return true;
  // requirements/base.txt, requirements/dev.txt
  return /(?:^|\/)requirements\/[^/]+\.(?:txt|in)$/i.test(p);
}

/** offset -> 1-based line number, for one text. */
function lineIndex(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === 10) starts.push(i + 1);
  return (offset) => {
    let lo = 0;
    let hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= offset) lo = mid;
      else hi = mid - 1;
    }
    return lo + 1;
  };
}

const NPM_DEP_SECTIONS = ['dependencies', 'devDependencies', 'peerDependencies', 'optionalDependencies'];

// package.json: registry packages named in its dependency sections
function packageJson(text, emit, locals) {
  let pkg;
  try {
    pkg = JSON.parse(text);
  } catch {
    return;
  }
  if (!pkg || typeof pkg !== 'object') return;
  if (typeof pkg.name === 'string') locals.npmOwn.add(pkg.name);
  for (const section of NPM_DEP_SECTIONS) {
    const deps = pkg[section];
    if (!deps || typeof deps !== 'object' || Array.isArray(deps)) continue;
    const sectionAt = text.search(new RegExp(`"${section}"\\s*:`));
    for (const [name, value] of Object.entries(deps)) {
      const spec = typeof value === 'string' ? value.trim() : '';
      let real = name;
      // "alias": "npm:real-name@^1"
      const alias = /^npm:((?:@[^/@\s]+\/)?[^@\s]+)(?:@.*)?$/.exec(spec);
      if (alias) {
        real = alias[1];
        locals.npmAliases.set(name, real);
      } else if (/^(?:workspace|file|link|portal|patch|git|git\+[\w]+|github|gitlab|bitbucket|gist|https?):|^[\w.-]+\/[\w.-]+(?:#.*)?$|^\.{0,2}\//.test(spec)) {
        // local path, workspace, git repo or tarball URL: not from the registry
        locals.npm.add(name);
        continue;
      }
      const at = text.indexOf(`"${name}"`, Math.max(0, sectionAt));
      emit('npm', real, 'manifest', at >= 0 ? at : 0);
    }
  }
}

// one PEP 508 requirement -> its project name, or null (URL, path, option).
// The part after the name is read by hand: a regex with two runs of spaces
// side by side took minutes on a long string of spaces.
function pypiRequirementName(spec) {
  const s = String(spec || '').trim();
  if (!s || /^[-.\/~]|^[a-z][\w+.-]*:\/\//i.test(s)) return null;
  const m = /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?/.exec(s);
  if (!m) return null;
  let rest = s.slice(m[0].length).trimStart();
  // extras: name[security,socks]
  if (rest.startsWith('[')) {
    const close = rest.indexOf(']');
    if (close < 0) return null;
    rest = rest.slice(close + 1).trimStart();
  }
  // name @ https://... (a direct reference, not PyPI)
  if (rest.startsWith('@')) return null;
  // what follows the name must look like a version, markers or nothing
  if (rest && !'(<>=!~;,'.includes(rest[0])) return null;
  return m[0];
}

/** requirements.txt and constraints.txt. */
function requirementsTxt(text, emit) {
  const lines = text.split('\n');
  let offset = 0;
  let joined = '';
  let joinedAt = 0;
  for (const raw of lines) {
    const line = raw.replace(/\r$/, '');
    if (!joined) joinedAt = offset;
    offset += raw.length + 1;
    if (/\\\s*$/.test(line)) {
      joined += line.replace(/\\\s*$/, ' ');
      continue;
    }
    const full = (joined + line).replace(/(?:^|\s)#[\s\S]*$/, '').trim();
    joined = '';
    if (!full || full.startsWith('-')) continue; // -r, -c, -e, --index-url, --hash...
    const name = pypiRequirementName(full.replace(/\s--hash=\S+/g, ''));
    if (name) emit('pypi', name, 'manifest', joinedAt);
  }
}

// String literals of the TOML or Python array starting at from, up to its
// closing bracket. The list's end is where the scan stopped, so callers can skip
// arrays that start inside one already read: each part of the file is scanned
// once, whatever the input (a crafted setup.py used to take minutes).
function arrayStrings(text, from) {
  const out = [];
  let depth = 0;
  let i = from;
  for (; i < text.length; i++) {
    const c = text[i];
    // strings are skipped whole below, so a # reached here is a comment
    if (c === '#') {
      const nl = text.indexOf('\n', i);
      if (nl < 0) { i = text.length; break; }
      i = nl;
      continue;
    }
    if (c === '[' || c === '(') depth++;
    else if (c === ']' || c === ')') {
      depth--;
      if (depth <= 0) break;
    } else if (c === '"' || c === "'") {
      const triple = text.startsWith(c.repeat(3), i);
      const q = triple ? c.repeat(3) : c;
      const end = text.indexOf(q, i + q.length);
      if (end < 0) { i = text.length; break; }
      out.push({ value: text.slice(i + q.length, end), at: i });
      i = end + q.length - 1;
    } else if (c === '{' && depth === 1) {
      // an inline table ({ include-group = "x" }): skip it
      const close = text.indexOf('}', i);
      if (close < 0) { i = text.length; break; }
      i = close;
    }
  }
  out.end = i + 1;
  return out;
}

/** pyproject.toml (PEP 621, PEP 735, Poetry, uv, PDM, build-system), Pipfile. */
function tomlManifest(text, emit, locals, pipfile) {
  const lines = text.split('\n');
  let table = '';
  let offset = 0;
  let readTo = 0; // end of the last array read
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    const at = offset;
    offset += lines[i].length + 1;
    // [table] or [[array.of.tables]], a comment after it. On the trimmed line, and
    // only one run of characters that can be spaces (a header pattern with
    // three took hours on a line of spaces).
    const header = /^\[\[?([^\]]*)\]\]?(?:[ \t]*#[\s\S]*)?$/.exec(line.trim());
    if (header) {
      table = header[1].replace(/\s+/g, '').replace(/"/g, '');
      continue;
    }
    const kv = /^\s*("?)([A-Za-z0-9_.-]+)\1\s*=\s*([\s\S]*)$/.exec(line);
    if (!kv) continue;
    const key = kv[2];
    const value = kv[3];
    if (table === 'project' && key === 'name') {
      const n = /^["']([^"']+)["']/.exec(value);
      if (n) locals.python.add(normalizePypi(n[1]).replace(/-/g, '_'));
      continue;
    }
    const arrayTables = (table === 'project' && key === 'dependencies') ||
      table === 'project.optional-dependencies' || table === 'dependency-groups' ||
      (table === 'build-system' && key === 'requires') ||
      (table === 'tool.uv' && (key === 'dev-dependencies' || key === 'constraint-dependencies' || key === 'override-dependencies')) ||
      table === 'tool.pdm.dev-dependencies';
    if (arrayTables && /^\[/.test(value.trim())) {
      const from = at + line.indexOf('[', line.indexOf('='));
      if (from < readTo) continue; // inside an array already read
      const strings = arrayStrings(text, from);
      readTo = strings.end;
      for (const s of strings) {
        const name = pypiRequirementName(s.value);
        if (name) emit('pypi', name, 'manifest', s.at);
      }
      continue;
    }
    const keyTables = pipfile
      ? table === 'packages' || table === 'dev-packages'
      : /^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[\w.-]+\.dependencies)$/.test(table);
    if (keyTables) {
      if (/^python$/i.test(key)) continue;
      // { path = "..." }, { git = "..." }, { url = "..." }, { file = "..." }: not
      // the registry. Every inline table of the line counts (a list of them,
      // one per Python version), each one read once.
      let local = false;
      for (let open = value.indexOf('{'); open >= 0 && !local;) {
        const close = value.indexOf('}', open);
        local = /\b(?:path|git|url|file|editable)\s*=/.test(value.slice(open, close < 0 ? value.length : close));
        open = close < 0 ? -1 : value.indexOf('{', close);
      }
      if (local) continue;
      if (validPypiName(key)) emit('pypi', key, 'manifest', at);
    }
  }
}

/** setup.cfg: [options] install_requires and [options.extras_require]. */
function setupCfg(text, emit) {
  const lines = text.split('\n');
  let section = '';
  let inList = false;
  let offset = 0;
  for (const raw of lines) {
    const line = raw.replace(/\r$/, '');
    const at = offset;
    offset += raw.length + 1;
    const header = /^\s*\[([^\]]+)\]/.exec(line);
    if (header) {
      section = header[1].trim();
      inList = false;
      continue;
    }
    if (/^\S/.test(line)) {
      const kv = /^([\w.-]+)\s*[=:]\s*([\s\S]*)$/.exec(line);
      inList = !!kv && ((section === 'options' && /^(?:install_requires|setup_requires|tests_require)$/.test(kv[1])) || section === 'options.extras_require');
      if (inList && kv[2].trim()) {
        const name = pypiRequirementName(kv[2].replace(/[;#][\s\S]*$/, ''));
        if (name) emit('pypi', name, 'manifest', at);
      }
      continue;
    }
    if (inList && line.trim() && !/^\s*#/.test(line)) {
      const name = pypiRequirementName(line.trim());
      if (name) emit('pypi', name, 'manifest', at);
    }
  }
}

/** setup.py: the string lists of install_requires, setup_requires, tests_require and extras_require. */
function setupPy(text, emit) {
  // a list that starts inside one already read is skipped, so no part of the
  // file is read twice
  let readTo = 0;
  const read = (from) => {
    if (from < readTo) return;
    const strings = arrayStrings(text, from);
    readTo = strings.end;
    for (const s of strings) {
      const name = pypiRequirementName(s.value);
      if (name) emit('pypi', name, 'manifest', s.at);
    }
  };
  for (const m of text.matchAll(/\b(?:install_requires|setup_requires|tests_require)\s*=\s*\[/g)) read(m.index + m[0].length - 1);
  readTo = 0;
  let bodyEnd = 0;
  for (const m of text.matchAll(/\bextras_require\s*=\s*\{/g)) {
    if (m.index < bodyEnd) continue; // inside the last extras_require
    const close = text.indexOf('}', m.index);
    bodyEnd = close < 0 ? text.length : close;
    // the lists of this body only: looking past it from every extras_require
    // made a file of many short ones quadratic
    for (const list of text.slice(m.index, bodyEnd).matchAll(/:\s*\[/g)) read(m.index + list.index + list[0].length - 1);
  }
}

// does a .txt file read like a requirements file (every line a requirement, an
// option or a comment)?
function looksLikeRequirements(text) {
  let reqs = 0;
  for (const raw of text.split('\n').slice(0, 400)) {
    const line = raw.replace(/(?:^|\s)#[\s\S]*$/, '').trim();
    if (!line) continue;
    if (/^-[-\w]/.test(line)) continue;
    if (!pypiRequirementName(line)) return false;
    reqs++;
  }
  return reqs > 0;
}

function manifestRefs(file, text, emit, locals) {
  const p = String(file || '').replace(/\\/g, '/');
  const base = p.slice(p.lastIndexOf('/') + 1).toLowerCase();
  if (base === 'package.json') packageJson(text, emit, locals);
  else if (base === 'pyproject.toml') tomlManifest(text, emit, locals, false);
  else if (base === 'pipfile') tomlManifest(text, emit, locals, true);
  else if (base === 'setup.cfg') setupCfg(text, emit);
  else if (base === 'setup.py') setupPy(text, emit);
  else requirementsTxt(text, emit);
}

// ---------------------------------------------------------------------------
// Install commands
// ---------------------------------------------------------------------------

// the commands by package manager. values = options that take a value.
const PIP_VALUE_OPTIONS = new Set(['-r', '--requirement', '-c', '--constraint', '-e', '--editable', '-i', '--index-url', '--extra-index-url', '-f', '--find-links', '-t', '--target', '--prefix', '--root', '--src', '--upgrade-strategy', '--platform', '--python-version', '--implementation', '--abi', '--only-binary', '--no-binary', '--progress-bar', '--trusted-host', '--cert', '--client-cert', '--cache-dir', '--log', '--proxy', '--retries', '--timeout', '--exists-action', '--global-option', '--install-option', '-C', '--config-settings', '--group', '--extra', '--index', '--python', '-p', '--source', '-G', '--optional', '--with', '--package', '--from', '--directory', '--project', '--script', '--branch', '--tag', '--rev', '--path', '--git', '--url', '--marker', '-m', '--dev-group']);
const NPM_VALUE_OPTIONS = new Set(['--registry', '--prefix', '--tag', '--workspace', '-w', '--cache', '--userconfig', '--loglevel', '--filter', '-F', '--dir', '-C', '--cwd', '--network-timeout', '--save-prefix', '--omit', '--include', '--package', '-p', '--call', '-c']);

// pip install, python -m pip install, uv pip install, uv add, poetry add,
// pipenv install, pdm add, rye add, pipx install, uvx ...
const PY_INSTALL = /(?:^|[\s;&|(`'"$])(?:(?:python(?:\d(?:\.\d+)?)?|py|python3?\.exe)\s+-m\s+pip\s+install|(?:uv\s+)?pip(?:\d(?:\.\d+)?)?(?:\.exe)?\s+install|uv\s+(?:add|tool\s+install)|poetry\s+add|pipenv\s+install|pdm\s+add|rye\s+add|pipx\s+(?:install|run)|uvx)(?=\s)/g;
// npm install, npm i, yarn add, pnpm add, bun add, npx ...
const NPM_INSTALL = /(?:^|[\s;&|(`'"$])(?:npm\s+(?:install|i|add|isntall)|yarn\s+(?:global\s+)?add|pnpm\s+(?:add|install|i)|bun\s+(?:add|install|i)|npx(?:\s+--yes|\s+-y)?|pnpm\s+dlx|bunx|yarn\s+dlx)(?=\s)/g;

// words of a command line after from (shell quoting), up to a separator, a
// comment or stop
function shellWords(line, from, stop) {
  const words = [];
  let i = from;
  const n = line.length;
  while (i < n && words.length < 40) {
    while (i < n && (line[i] === ' ' || line[i] === '\t')) i++;
    if (i >= n) break;
    const c = line[i];
    if (stop && c === stop) break;
    if (c === '#' || c === ';' || c === '|' || c === '&' || c === '>' || c === '<' || c === ')' || c === '`' || (c === '\\' && i === n - 1)) break;
    let word = '';
    const start = i;
    while (i < n) {
      const d = line[i];
      if (d === ' ' || d === '\t') break;
      if (stop && d === stop) break;
      if ((d === '"' || d === "'") && d !== stop) {
        const end = line.indexOf(d, i + 1);
        if (end < 0) {
          i = n;
          break;
        }
        word += line.slice(i + 1, end);
        i = end + 1;
        continue;
      }
      if (d === ';' || d === '|' || d === '&' || d === '>' || d === '<' || d === ')' || d === '`' || d === ',') break;
      word += d;
      i++;
    }
    if (word) words.push({ text: word, at: start });
    if (i < n && line[i] === ',') i++;
  }
  return words;
}

// words that can introduce a command in a sentence ("run pip install x",
// "install it with npm i y"). Any other word right before the command makes it
// prose ("helpful pip install suggestions", "the npx tool").
const LEAD_WORDS = new Set(['run', 'try', 'with', 'via', 'using', 'use', 'sudo', 'exec', 'execute', 'type', 'then', 'do', 'cmd', 'command', 'script', 'please', 'just', 'or', 'and', 'entrypoint', 'call', 'invoke', 'doas']);

// can the text before a command on its line make it a command, and not a word
// in a sentence?
function commandContext(before) {
  // read from the end by hand: a pattern anchored at the end is tried from
  // every position, slow on a long run of spaces or letters
  const t = before.trimEnd();
  if (!t) return true;
  // shell prompts, comment and list markers, separators, quotes and backticks, `key:` and `=`
  if ('$>%!#*+=:;,|&({[`\'"/-'.includes(t[t.length - 1])) return true;
  let start = t.length;
  while (start > 0 && /[A-Za-z]/.test(t[start - 1])) start--;
  return start < t.length && LEAD_WORDS.has(t.slice(start).toLowerCase());
}

// package names an install command line gives (ecosystem: 'pypi' or 'npm')
function commandPackages(words, ecosystem, single) {
  const out = [];
  const valueOptions = ecosystem === 'pypi' ? PIP_VALUE_OPTIONS : NPM_VALUE_OPTIONS;
  for (let k = 0; k < words.length; k++) {
    // end of a sentence: "pip install foo."
    let end = words[k].text.length;
    while (end > 0 && '.,:;!?'.includes(words[k].text[end - 1])) end--;
    const w = words[k].text.slice(0, end);
    if (!w) continue;
    if (w.startsWith('-')) {
      if (valueOptions.has(w)) k++;
      continue;
    }
    // prose: "pip install the package", "npm install and run"
    if (STOP_WORDS.has(w.toLowerCase())) {
      if (!out.length) return [];
      break;
    }
    if (isPlaceholder(w)) {
      if (single) break;
      continue;
    }
    const name = ecosystem === 'pypi' ? pipSpecName(w) : npmSpecName(w);
    // npx / uvx run one package and what follows are its own args, unless it's
    // a sentence going on ("npx fetches it", "npx dies with exit 249")
    if (single) {
      const following = words[k + 1] && words[k + 1].text.toLowerCase();
      if (name && !(following && STOP_WORDS.has(following))) out.push({ name, at: words[k].at });
      break;
    }
    if (name) out.push({ name, at: words[k].at });
  }
  return out;
}

// pip requirement on a command line -> project name, or null
function pipSpecName(word) {
  if (/^[.~\/\\]|\.(?:whl|tar\.gz|zip|tgz)$|:\/\/|^git\+|^[A-Za-z]:[\\/]/.test(word)) return null;
  // uvx tool@1.2, pipx install name==1.0
  const name = pypiRequirementName(word.replace(/@[\w.+-]*$/, ''));
  if (!name || !validPypiName(name) || /^\d+(?:\.\d+)*$/.test(name)) return null;
  return name;
}

// npm spec on a command line -> package name, or null
function npmSpecName(word) {
  let w = word;
  // alias@npm:real@1
  const alias = /^(?:@[^/@\s]+\/)?[^@\s]+@npm:((?:@[^/@\s]+\/)?[^@\s]+)/.exec(w);
  if (alias) w = alias[1];
  if (/^(?:\.{0,2}\/|~|[a-z][\w+.-]*:)|\.(?:tgz|tar\.gz)$|^[\w.-]+\/[\w.-]+$/i.test(w)) return null;
  // name@version, @scope/name@version
  const m = /^((?:@[^/@\s]+\/)?[^@\s]+)(?:@[^\s]*)?$/.exec(w);
  if (!m) return null;
  const name = m[1];
  if (!validNpmName(name) || /^\d/.test(name) && /^\d+(?:\.\d+)*$/.test(name)) return null;
  return name;
}

// install commands anywhere in text (code, comments, strings, scripts,
// Markdown), reported with emitAt(ecosystem, name, offset)
function installCommands(text, emitAt) {
  if (!/\b(?:pip|uv|uvx|poetry|pipenv|pdm|rye|pipx|npm|npx|yarn|pnpm|bun|bunx)\b/.test(text)) return;
  // a command continued with a trailing backslash is read as one line, the
  // replacement keeps every offset
  const flat = text.replace(/\\\r?\n/g, (m) => ' '.repeat(m.length));
  let offset = 0;
  for (const raw of flat.split('\n')) {
    const line = raw.length > 4000 ? raw.slice(0, 4000) : raw;
    const lineAtOffset = offset;
    offset += raw.length + 1;
    if (!/\b(?:pip|uv|uvx|poetry|pipenv|pdm|rye|pipx|npm|npx|yarn|pnpm|bun|bunx)\b/.test(line)) continue;
    for (const [re, ecosystem] of [[PY_INSTALL, 'pypi'], [NPM_INSTALL, 'npm']]) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(line)) !== null) {
        const lead = m[0][0];
        const commandAt = m.index + (/[\s;&|(`'"$]/.test(lead) ? 1 : 0);
        if (!commandContext(line.slice(0, commandAt))) continue;
        // a command inside a string literal ends with the string
        const stop = lead === '"' || lead === "'" || lead === '`' ? lead : null;
        const single = /\b(?:npx|uvx|bunx|dlx|run)\b/.test(m[0]) && !/\btool\s+install\b/.test(m[0]);
        const words = shellWords(line, m.index + m[0].length, stop);
        for (const p of commandPackages(words, ecosystem, single)) emitAt(ecosystem, p.name, lineAtOffset + p.at);
      }
    }
  }
}

// Lists of words given to a process: subprocess.run(["pip", "install", "x"]),
// spawn("npm", ["install", "x"]), [sys.executable, "-m", "pip", "install", x].
const LIST_COMMAND = /\b(?:subprocess\.\w+|check_call|check_output|call|run|Popen|spawn(?:Sync)?|execFile(?:Sync)?|execa(?:Sync)?|execaCommand|fork|exec)\s*\(\s*(?:["'](?:npm|pnpm|yarn|bun)["']\s*,\s*)?\[\s*(?:(?:sys\.executable|["']python[\d.]*["'])\s*,\s*["']-m["']\s*,\s*)?(?:["'](pip\d?|npm|pnpm|yarn|bun|uv)["']\s*,\s*)?["'](install|add|i)["']\s*,/g;

// install commands written as an argument list in a process call
function listCommands(code, emitAt) {
  if (!/\b(?:pip|npm|pnpm|yarn|bun|uv)\b/.test(code)) return;
  LIST_COMMAND.lastIndex = 0;
  let m;
  while ((m = LIST_COMMAND.exec(code)) !== null) {
    const head = code.slice(m.index, m.index + m[0].length);
    const tool = m[1] || (/["'](npm|pnpm|yarn|bun)["']/.exec(head) || [])[1];
    if (!tool) continue;
    const ecosystem = /^(?:pip\d?|uv)$/.test(tool) ? 'pypi' : 'npm';
    const close = code.indexOf(']', m.index + m[0].length);
    const body = code.slice(m.index + m[0].length, close < 0 ? Math.min(code.length, m.index + m[0].length + 400) : close);
    const words = [];
    for (const s of body.matchAll(/(["'])((?:(?!\1)[^\\\n]){1,214})\1/g)) words.push({ text: s[2], at: m.index + m[0].length + s.index });
    for (const p of commandPackages(words, ecosystem, false)) emitAt(ecosystem, p.name, p.at);
  }
}

// ---------------------------------------------------------------------------
// Imports
// ---------------------------------------------------------------------------

// import a, b.c as d   (alone on its statement: `import x from "y"` is JavaScript)
const PY_IMPORT = /(?:^|[;:])[ \t]*import[ \t]+((?:[A-Za-z_]\w*(?:[ \t]*\.[ \t]*[A-Za-z_]\w*)*)(?:[ \t]+as[ \t]+\w+)?(?:[ \t]*,[ \t]*[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*(?:[ \t]+as[ \t]+\w+)?)*)[ \t]*(?=$|[;\r\n])/gm;
// from a.b import c, d   /  from a import (c, d). No two runs of spaces side
// by side in these patterns: on a line of spaces, every way of splitting them
// between the two gets tried, and the scan takes hours on a 2 MB file.
const PY_FROM = /(?:^|[;:])[ \t]*from[ \t]+(\.*[A-Za-z_][\w.]*|\.+)[ \t]+import(?=[ \t(])[ \t]*(?:\([ \t]*)?([A-Za-z_*][\w \t,*]*)/gm;
// __import__("x"), importlib.import_module("x")
const PY_DYNAMIC = /\b(?:__import__|import_module)\s*\(\s*(["'])([A-Za-z_][\w.]*)\1/g;

function pythonImports(structure, code, emit) {
  if (!/\bimport\b/.test(structure) && !/\b(?:__import__|import_module)\b/.test(code)) return;
  PY_IMPORT.lastIndex = 0;
  let m;
  while ((m = PY_IMPORT.exec(structure)) !== null) {
    const listAt = m.index + m[0].indexOf(m[1]);
    for (const part of m[1].split(',')) {
      const words = part.trim().split(/\s+/);
      const as = words.indexOf('as');
      const module = (as < 0 ? words : words.slice(0, as)).join('');
      if (module) emit(module, null, listAt);
    }
  }
  PY_FROM.lastIndex = 0;
  while ((m = PY_FROM.exec(structure)) !== null) {
    if (m[1].startsWith('.')) continue;
    const names = m[2].split(',').map((n) => n.trim().split(/\s+/)[0]).filter(Boolean);
    emit(m[1], names, m.index + m[0].indexOf(m[1]));
  }
  // use the original code since the module is a string, blanked in the structure
  PY_DYNAMIC.lastIndex = 0;
  while ((m = PY_DYNAMIC.exec(code)) !== null) {
    if (structure.slice(m.index, m.index + 10).trim() === '') continue; // inside a comment or a string
    emit(m[2], null, m.index);
  }
}

// import x from "a"; import "a"; import type { T } from "a"; export * from "a";
// require("a"); import("a"); require.resolve("a"); import x = require("a")
const JS_IMPORT = /(?:\bimport\b|\bexport\b)(?:[ \t]+type\b)?(?:[ \t\r\n]*[\w$*{},][\w$*{}, \t\r\n]{0,400}?[ \t\r\n]from)?[ \t\r\n]*(["'])|\b(?:require(?:\.resolve)?|import)[ \t]*\([ \t\r\n]*(["'`])/g;

function jsImports(code, structure, emit) {
  if (!/\b(?:import|require|export)\b/.test(structure)) return;
  JS_IMPORT.lastIndex = 0;
  let m;
  while ((m = JS_IMPORT.exec(structure)) !== null) {
    const quote = m[1] || m[2];
    const open = m.index + m[0].length - 1;
    // export const x = "y" isn't a re-export, a bare export needs from
    if (m[1] && /^export\b/.test(m[0]) && !/\bfrom[ \t\r\n]*["']$/.test(m[0])) continue;
    if (m[1] && /^import\b/.test(m[0]) && !/\bfrom[ \t\r\n]*["']$/.test(m[0]) && !/^import[ \t\r\n]*["']$/.test(m[0]) && !/^import[ \t]+type[ \t\r\n]*["']$/.test(m[0])) continue;
    const close = code.indexOf(quote, open + 1);
    if (close < 0 || close - open > 400) continue;
    const spec = code.slice(open + 1, close);
    if (quote === '`' && spec.includes('${')) continue;
    emit(spec, open + 1);
  }
}

// ---------------------------------------------------------------------------
// Markdown: the code blocks of a README or an AI answer
// ---------------------------------------------------------------------------

/** The fenced code blocks of a Markdown text: [{ lang, text, at }]. */
// Fenced code blocks of a Markdown file: { lang, text, at }. One pass over the
// lines. A block closes on a line with the same indent and a fence of the same
// character at least as long as the opening one. A fence that never closes
// would run to the end of the file, so it isn't read and the search stops
// there (a regex here used to take seconds on a file of unclosed fences).
function fencedBlocks(text) {
  const out = [];
  const lines = text.split('\n');
  let offset = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i].replace(/\r$/, '');
    offset += lines[i].length + 1;
    const open = /^([ \t]*)(`{3,}|~{3,})[ \t]*([\w+#.-]*)/.exec(line);
    if (!open || i === lines.length - 1) continue;
    const [, indent, fence, lang] = open;
    const contentStart = offset;
    let end = offset;
    let closed = -1;
    for (let j = i + 1; j < lines.length; j++) {
      const next = lines[j].replace(/\r$/, '');
      if (next.startsWith(indent)) {
        const close = /^(`{3,}|~{3,})[ \t]*$/.exec(next.slice(indent.length));
        if (close && close[1][0] === fence[0] && close[1].length >= fence.length) { closed = j; break; }
      }
      end += lines[j].length + 1;
    }
    if (closed < 0) break;
    out.push({ lang: lang.toLowerCase(), text: text.slice(contentStart, end), at: contentStart });
    offset = end + lines[closed].length + 1;
    i = closed;
  }
  return out;
}

const FENCE_LANG = { py: 'python', python: 'python', python3: 'python', js: 'javascript', javascript: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript', ts: 'typescript', typescript: 'typescript', tsx: 'typescript' };

// ---------------------------------------------------------------------------
// The walk over the files
// ---------------------------------------------------------------------------

function languageOf(name, language) {
  if (language) return language;
  const lower = String(name || '').toLowerCase();
  if (/\.(?:py|pyw|pyi)$/.test(lower)) return 'python';
  if (/\.(?:js|jsx|mjs|cjs)$/.test(lower)) return 'javascript';
  if (/\.(?:ts|tsx|mts|cts)$/.test(lower)) return 'typescript';
  if (/\.(?:md|markdown|mdx|ipynb)$/.test(lower)) return 'markdown';
  return null;
}

// the project's own modules and packages, from file names
function localNames(files) {
  // npm: workspace and local-path deps (never from the registry). npmOwn: the
  // project's own package names (importing them is local).
  const locals = { python: new Set(), npm: new Set(), npmOwn: new Set(), npmAliases: new Map(), dirs: new Set() };
  for (const f of files) {
    const p = String(f.name || '').replace(/\\/g, '/').replace(/^\.\//, '');
    const parts = p.split('/').filter(Boolean);
    for (let i = 0; i < parts.length; i++) {
      const part = parts[i];
      if (i < parts.length - 1) {
        locals.dirs.add(part);
        if (/^[A-Za-z_]\w*$/.test(part)) locals.python.add(part);
      } else {
        const stem = part.replace(/\.(?:py|pyi|pyw|pyx|so|pyd)$/i, '');
        if (stem !== part && /^[A-Za-z_]\w*$/.test(stem)) locals.python.add(stem);
      }
    }
  }
  return locals;
}

/**
 * npm and PyPI packages files depend on.
 *   files        [{ name, content, language?, structure? }], structure being
 *                the comment-and-string-blanked code if the caller has it
 *   options.max  max distinct names (MAX_REFS)
 * Returns { refs: [{ ecosystem, name, kind, file, line }], truncated },
 * manifests and install commands first, then imports, one entry per name.
 */
function findPackageRefs(files, options = {}) {
  const max = Math.max(1, Math.min(MAX_REFS, Number(options.max) || MAX_REFS));
  // a lone CR ends a line, as in the scan (same length, offsets unchanged)
  const list = (Array.isArray(files) ? files : [files])
    .filter((f) => f && typeof f.content === 'string' && f.content.length <= MAX_FILE_CHARS)
    .map((f) => (f.content.indexOf('\r') < 0 ? f : Object.assign({}, f, { content: f.content.replace(/\r(?!\n)/g, '\n') })));
  const locals = localNames(list);
  const all = [];

  // manifests first, they name the project itself and its aliases
  list.forEach((f, order) => {
    if (!isManifestName(f.name)) return;
    const lineOf = lineIndex(f.content);
    manifestRefs(f.name, f.content, (ecosystem, name, kind, at) => all.push({ ecosystem, name, kind, file: f.name, line: lineOf(at), order }), locals);
  });

  list.forEach((f, order) => {
    const isManifest = isManifestName(f.name);
    const text = f.content;
    const lineOf = lineIndex(text);
    const emitAt = (kind) => (ecosystem, name, at) => all.push({ ecosystem, name, kind, file: f.name, line: lineOf(at), order });
    // install commands in any file (comments and strings too)
    if (!isManifest || /\.py$/i.test(f.name)) installCommands(text, emitAt('install'));
    const language = languageOf(f.name, f.language);
    if (language === 'markdown') {
      for (const block of fencedBlocks(text)) {
        const lang = FENCE_LANG[block.lang];
        if (lang) scanCode(block.text, lang, block.at, emitAt('import'), locals, null);
      }
      return;
    }
    if (isManifest && !/\.py$/i.test(f.name)) return;
    // A .txt file that reads like a requirements file (requirements-gpu.txt, deps.txt).
    if (!language && /\.txt$/i.test(f.name) && looksLikeRequirements(text)) {
      requirementsTxt(text, (ecosystem, name, kind, at) => all.push({ ecosystem, name, kind: 'manifest', file: f.name, line: lineOf(at), order }));
      return;
    }
    if (language === 'python' || language === 'javascript' || language === 'typescript') {
      listCommands(text, emitAt('install'));
      scanCode(text, language, 0, emitAt('import'), locals, f.structure);
    }
  });

  // multi-file scan with a manifest: skip that ecosystem's imports (see
  // the header)
  let refs = all;
  if (list.length > 1) {
    const listed = new Set(all.filter((r) => r.kind === 'manifest').map((r) => r.ecosystem));
    refs = all.filter((r) => r.kind !== 'import' || !listed.has(r.ecosystem));
  }

  // One entry per name, the strongest kind first (manifest, install, import).
  const byKey = new Map();
  for (const r of refs) {
    const name = r.name;
    const valid = r.ecosystem === 'pypi' ? validPypiName(name) : validNpmName(name);
    if (!valid) continue;
    // workspace and local-path deps never come from the registry
    if (r.ecosystem === 'npm' && locals.npm.has(name)) continue;
    const key = keyOfName(r.ecosystem, name);
    const prev = byKey.get(key);
    if (!prev || KIND_RANK[r.kind] < KIND_RANK[prev.kind] || (r.kind === prev.kind && (r.order < prev.order || (r.order === prev.order && r.line < prev.line)))) byKey.set(key, r);
  }
  const sorted = [...byKey.values()].sort((a, b) => KIND_RANK[a.kind] - KIND_RANK[b.kind] || a.order - b.order || a.line - b.line);
  return { refs: sorted.slice(0, max).map((r) => ({ ecosystem: r.ecosystem, name: r.name, kind: r.kind, file: r.file, line: r.line })), truncated: sorted.length > max };
}

// key shared by two references to the same package (PyPI names normalized)
function keyOfName(ecosystem, name) {
  return `${ecosystem}:${ecosystem === 'pypi' ? normalizePypi(name) : name}`;
}

// imports in one piece of code, base = its offset in the file
function scanCode(code, language, base, emitAt, locals, structure) {
  if (language !== 'python' && language !== 'javascript' && language !== 'typescript') return;
  // read both syntaxes: a snippet's language can be guessed wrong, and each
  // pattern only matches its own syntax
  const given = typeof structure === 'function' ? structure() : structure;
  const struct = typeof given === 'string' && given.length === code.length ? given : stripComments(code, language, { strings: true });
  pythonImports(struct, code, (module, names, at) => {
    for (const project of pythonProjects(module, names, locals.python)) emitAt('pypi', project, base + at);
  });
  jsImports(code, struct, (spec, at) => {
    let name = npmPackageOf(spec);
    if (!name) return;
    if (locals.npmAliases.has(name)) name = locals.npmAliases.get(name);
    if (locals.npm.has(name) || locals.npmOwn.has(name) || locals.dirs.has(name)) return;
    emitAt('npm', name, base + at);
  });
}

module.exports = {
  findPackageRefs,
  isManifestName,
  normalizePypi,
  validNpmName,
  validPypiName,
  keyOfName,
  MAX_REFS,
  _internals: { npmPackageOf, pypiRequirementName, pythonProjects, installCommands, listCommands, shellWords, looksLikeRequirements, fencedBlocks, manifestRefs, isPlaceholder }
};
