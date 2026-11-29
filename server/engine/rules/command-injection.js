'use strict';

module.exports = [
  {
    id: 'cmdi-js-child-process-exec',
    title: 'child_process.exec with a dynamic string',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['javascript', 'typescript'],
    // bare exec() (destructured import) or exec on child_process / shelljs.
    // RegExp#exec and db.exec are other APIs.
    pattern: /(?:(?<![\w$.])|\b(?:child_process|childProcess|cp|shell|shelljs)\.|require\s*\(\s*['"](?:node:)?child_process['"]\s*\)\.)exec\s*\(\s*(?:`[^`\n]*\$\{(?!\s*(?:shellEscape|shellescape|escapeShellArg|quote)\s*\()|[^,)\n]{0,200}\+)/,
    description: '`child_process.exec` passes the whole string to a shell. If it contains an unvalidated variable, an attacker can chain commands (`; rm -rf`, `&&`, `$(...)`) and run anything with the server\'s privileges.',
    remediation: 'Use `execFile`/`spawn` with an argument array (no shell), and validate or allowlist the values.'
  },
  {
    id: 'cmdi-python-os-system',
    title: 'os.system with a formatted or concatenated command',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['python'],
    pattern: /\bos\.system\s*\(\s*(?:\b(?:[rR][fF]|[fF][rR]?)["']|(?:"[^"\n]*"|'[^'\n]*')\s*(?:%|\+|\.format\s*\()|[\w.]+\s*\+)/,
    description: '`os.system` executes the string through the shell. Any variable interpolated, formatted or concatenated into the command enables command injection.',
    remediation: 'Use `subprocess.run([...])` with an argument list (no shell), or quote each value with `shlex.quote` if a shell is unavoidable.'
  },
  {
    id: 'cmdi-python-subprocess-shell-true',
    title: 'subprocess with shell=True and a dynamic command',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'high',
    languages: ['python'],
    spansLines: true,
    windowSize: 8,
    // anchored on the call line, the scan stays inside the call's parens (two
    // nesting levels) so shell=True has to belong to this call. A static
    // command string isn't reported.
    pattern: /\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\((?!\s*(?:"[^"\n]*"|'[^'\n]*')\s*,)(?:[^()]|\((?:[^()]|\([^()]{0,200}\)){0,200}\)){0,600}?\bshell\s*=\s*True\b/,
    description: '`shell=True` routes the command through a shell interpreter, and the command here is not a constant string: any user input in it can inject shell metacharacters (`;`, `|`, `$(...)`).',
    remediation: 'Pass the command as a list (`["cmd", "arg1"]`) with `shell=False` (the default); if a shell is truly required, quote every value with `shlex.quote`.'
  },
  {
    id: 'cmdi-java-runtime-exec',
    title: 'Runtime.exec or a shell ProcessBuilder with a dynamic command',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['java'],
    pattern: /(?:\bRuntime\.getRuntime\s*\(\s*\)|\b(?:rt|runtime))\.exec\s*\(\s*(?:"[^"\n]*"\s*\+\s*(?=[\w(])|[a-z_]\w*\s*\)|String\.format\s*\()|\b(?:new\s+ProcessBuilder\s*\(|new\s+String\s*\[\s*\]\s*\{|Arrays\.asList\s*\(|List\.of\s*\()\s*"(?:\/(?:usr\/)?bin\/)?(?:ba|z)?sh"\s*,\s*"-c"\s*,(?!\s*"[^"\n]*"\s*[)}])/,
    description: '`Runtime.exec` with a dynamically built command string, or a `sh -c` invocation (ProcessBuilder or `String[]`) whose script is not constant, lets an attacker inject arguments or chain additional commands.',
    remediation: 'Use `ProcessBuilder` with an explicit argument list (`new ProcessBuilder("ping", "-c", "1", host)`), never a shell with a built command string, and validate the values.'
  },
  {
    id: 'cmdi-php-shell-exec',
    title: 'shell_exec/system/passthru with a superglobal',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['php'],
    pattern: /(?:(?<![>:$\w])(?:shell_exec|system|passthru|exec|proc_open|popen|pcntl_exec)\s*\([^;\n]{0,300}?|`[^`\n]{0,300}?)(?<!\bescapeshellarg\s*\(\s*|\b(?:intval|floatval|abs)\s*\(\s*|\((?:int|float)\)\s*)\$_(?:GET|POST|REQUEST|COOKIE)\b/,
    description: 'An HTTP request value reaches a shell command (`system`, `exec`, `shell_exec`, `passthru`, `popen`, `proc_open` or the backtick operator) without `escapeshellarg`, allowing arbitrary command execution.',
    remediation: 'Avoid shell commands with user input; if unavoidable, wrap each value in `escapeshellarg()` and validate it against a strict allowlist.'
  },
  {
    id: 'cmdi-csharp-process-start',
    title: 'Process.Start with a concatenated or interpolated command line',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'high',
    languages: ['csharp'],
    pattern: /\b(?:Process\.Start|new\s+ProcessStartInfo)\s*\(\s*(?:@?"(?:[^"\\\n]|\\.){0,300}"\s*,\s*)?(?:(?:\$@?|@\$|@)?"(?:[^"\\\n]|\\.){0,300}"\s*\+\s*(?=[\w(])|(?:\$@?|@\$)"(?:[^"\\\n]|\\.){0,300}?(?<!\{)\{(?!\{))|\bArguments\s*=\s*(?:(?:\$@?|@\$|@)?"(?:[^"\\\n]|\\.){0,300}"\s*\+\s*(?=[\w(])|(?:\$@?|@\$)"(?:[^"\\\n]|\\.){0,300}?(?<!\{)\{(?!\{))/,
    description: 'The command line given to `Process.Start` / `ProcessStartInfo` (file name, arguments string or `Arguments` property) is built by concatenation or interpolation. A value containing quotes or spaces injects extra arguments, and with `cmd.exe /c` or `bash -c` it chains arbitrary commands.',
    remediation: 'Use `ProcessStartInfo.ArgumentList` (one entry per argument) instead of a combined string, avoid `cmd.exe /c` and shells, and validate or allowlist the values.'
  },
  {
    id: 'cmdi-csharp-process-start-args',
    title: 'Process.Start with request data as the arguments string',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'high',
    languages: ['csharp'],
    pattern: /\b(?:Process\.Start|new\s+ProcessStartInfo)\s*\(\s*@?"[^"\n]*"\s*,\s*(?:HttpContext\.)?Request\.(?:QueryString|Form|Params|Query|Headers|Cookies)\b|\bArguments\s*=\s*(?:HttpContext\.)?Request\.(?:QueryString|Form|Params|Query|Headers|Cookies)\b/,
    description: 'A request value is used directly as the process\'s whole arguments string, so an attacker controls every command-line argument (and more with `cmd.exe /c`), even without any string concatenation.',
    remediation: 'Use `ProcessStartInfo.ArgumentList` (a true array of separate arguments) instead of a single arguments string, and validate or allowlist the value.'
  },
  {
    id: 'cmdi-go-exec-command-shell',
    title: 'exec.Command via sh -c with a dynamic script',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['go'],
    pattern: /\bexec\.Command(?:Context)?\s*\(\s*(?:\w+\s*,\s*)?"(?:\/(?:usr\/)?bin\/)?(?:ba|z)?sh"\s*,\s*"-c"\s*,(?!\s*"[^"\n]*"\s*\))|\bexec\.Command(?:Context)?\s*\(\s*(?:\w+\s*,\s*)?"cmd(?:\.exe)?"\s*,\s*"\/[cC]"\s*,(?!\s*"[^"\n]*"\s*\))/,
    description: 'Invoking a shell (`sh -c`, `cmd /c`) with a dynamically built script reintroduces the injection risks that `exec.Command` normally avoids by passing arguments directly.',
    remediation: 'Call the binary directly with separate arguments (`exec.Command("tar", "czf", archive, dir)`) without going through a shell.'
  },
  {
    id: 'cmdi-ruby-backticks-interp',
    title: 'Backticks/%x with interpolation',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['ruby'],
    // the backtick has to start an expression, not sit inside a string literal
    // (an even number of double quotes before it means it's not inside "...")
    pattern: /(?:^|[=(,;{|&!]|\b(?:return|puts|print|p|if|unless|then|do|and|or|not|when|else)\b)\s*(?=`)(?<=^(?:[^"\n]{0,300}"[^"\n]{0,300}"){0,8}[^"\n]{0,300})`[^`\n]{0,300}#\{|%x(?:\{[^}\n]{0,300}|\([^)\n]{0,300}|\[[^\]\n]{0,300}|\|[^|\n]{0,300}|![^!\n]{0,300})#\{/,
    description: 'Ruby backticks and `%x()` execute the string in a shell. Unfiltered `#{...}` interpolation allows injection of arbitrary commands.',
    remediation: 'Use `Open3.capture2`/`system`/`Process.spawn` with separate arguments (`system("ping", "-c", "1", host)`) instead of shell interpolation, or `Shellwords.escape` each value.'
  },
  {
    id: 'cmdi-c-system-call',
    title: 'system()/popen() with a variable command buffer',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    confidence: 'medium',
    languages: ['c_cpp'],
    pattern: /\b(?:std::)?system\s*\(\s*(?!NULL\b|nullptr\b|0\s*\))[A-Za-z_][\w.>-]*(?:\s*\(\s*\))?\s*\)|\bpopen\s*\(\s*[A-Za-z_][\w.>-]*(?:\s*\(\s*\))?\s*,/,
    description: '`system()` and `popen()` pass their string to `/bin/sh`. Here the command is a variable (often filled with `sprintf`/`strcat` or a `std::string`): if any part of it comes from user input, this is command injection. Check how the buffer is built.',
    remediation: 'Use `execve`/`execvp` (or `posix_spawn`) with a fixed argument array, without going through a shell interpreter.'
  },
  {
    id: 'cmdi-kotlin-runtime-exec',
    title: 'Runtime.exec or ProcessBuilder with a dynamic shell command (Kotlin)',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'high',
    languages: ['kotlin'],
    pattern: /\bRuntime\.getRuntime\s*\(\s*\)\.exec\s*\(\s*(?:"[^"\n]*"\s*\+\s*(?=[\w(])|"(?:[^"\\\n]|\\.){0,400}\$(?:\{|[a-zA-Z_])|[a-z_]\w*\s*\)|arrayOf\s*\(\s*"(?:\/system)?(?:\/(?:usr\/)?bin\/)?(?:ba|z)?sh"\s*,\s*"-c"\s*,(?!\s*"[^"$\n]*"\s*\)))|\bProcessBuilder\s*\(\s*(?:listOf\s*\(\s*)?"(?:\/system)?(?:\/(?:usr\/)?bin\/)?(?:ba|z)?sh"\s*,\s*"-c"\s*,(?!\s*"[^"$\n]*"\s*\))/,
    description: 'The command given to `Runtime.exec` is built with concatenation or a `$` string template (or is a `sh -c` script that is not constant): an unvalidated value inserted into it enables command injection.',
    remediation: 'Prefer `ProcessBuilder` with an explicit argument list (`ProcessBuilder("ping", "-c", "1", host)`) rather than a command string or a shell.'
  },
  {
    id: 'cmdi-rust-command-shell',
    title: 'Command::new invoking a shell with a dynamic script',
    category: 'Command Injection',
    owasp: 'A03:2021 – Injection',
    cwe: 'CWE-78',
    severity: 'critical',
    languages: ['rust'],
    spansLines: true,
    windowSize: 5,
    pattern: /\bCommand::new\s*\(\s*"(?:\/(?:usr\/)?bin\/)?(?:ba|z)?sh"\s*\)\s*\.arg\s*\(\s*"-c"\s*\)\s*\.arg\s*\(\s*(?=[&\w])|\bCommand::new\s*\(\s*"(?:\/(?:usr\/)?bin\/)?(?:ba|z)?sh"\s*\)\s*\.args\s*\(\s*&?\[\s*"-c"\s*,\s*(?=[&\w])/,
    description: 'Invoking a shell (`sh -c`) via `Command::new` with a script that is not a string literal reintroduces the injection risk that Rust\'s argument-array `Command` API otherwise avoids.',
    remediation: 'Call the target binary directly with `Command::new("binary").arg(a).arg(b)`, without going through a shell.'
  }
];
