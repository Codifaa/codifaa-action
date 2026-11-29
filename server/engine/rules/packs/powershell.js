'use strict';

/**
 * PowerShell: code execution, download cradles, TLS, remoting, Windows
 * hardening, credentials and obfuscation (PSScriptAnalyzer security rules
 * and common attack tooling patterns).
 */
const { makeRuleSet, r } = require('../_builder');

const INJ = 'A03:2021 – Injection';
const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const AUTH = 'A07:2021 – Identification and Authentication Failures';
const INTEG = 'A08:2021 – Software and Data Integrity Failures';

const PS = { languages: ['powershell'] };

module.exports = [
  ...makeRuleSet({ ...PS, category: 'Code Injection', owasp: INJ, cwe: 'CWE-95' }, [
    r('ps-invoke-expression-dynamic', 'Invoke-Expression on a dynamic string', 'CWE-95', 'high', 'medium',
      /\b(?:Invoke-Expression|iex)\b\s*(?:-Command\s+)?(?:\$|\(|"[^"\n]*\$)/i,
      'The string is executed as PowerShell code; any part coming from input, files or the network can run arbitrary commands.',
      'Call cmdlets directly with parameters (splatting) instead of building and evaluating command strings.',
      ['Invoke-Expression $command', 'iex "Get-Process $name"'],
      ['Get-Process -Name $name']),
    r('ps-scriptblock-create-dynamic', 'ScriptBlock created from a variable', 'CWE-95', 'high', 'medium',
      /\[scriptblock\]::Create\s*\(\s*(?:\$|"[^"\n]*\$)|\bNewScriptBlock\s*\(\s*\$/i,
      'The text becomes executable code; if it includes input, it can run any command.',
      'Use predefined script blocks and pass data as arguments.',
      ['$sb = [scriptblock]::Create($userScript)'],
      ['$sb = { param($n) Get-Item -Path $n }']),
    r('ps-download-cradle', 'Downloaded content executed directly (download cradle)', 'CWE-494', 'high', 'high',
      /\b(?:Invoke-Expression|iex)\b[^\n]*\b(?:DownloadString|DownloadData|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|wget|curl)\b|\b(?:DownloadString|Invoke-WebRequest|iwr|Invoke-RestMethod|irm)\b[^\n|]*\|\s*(?:Invoke-Expression|iex)\b/i,
      'Code fetched from the network runs immediately without any integrity check; this is also the most common malware launcher.',
      'Download to a file, verify its Authenticode signature or hash (Get-FileHash), then run it.',
      ['iex (New-Object Net.WebClient).DownloadString("https://example.com/setup.ps1")', 'irm https://get.example.com/install.ps1 | iex'],
      ['Invoke-WebRequest -Uri https://example.com/setup.ps1 -OutFile setup.ps1; if ((Get-FileHash setup.ps1).Hash -eq $expected) { .\\setup.ps1 }'],
      { category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-494' }),
    r('ps-encoded-command', 'Base64-encoded PowerShell command', 'CWE-506', 'medium', 'medium',
      /\s-(?:EncodedCommand|enc|ec|e)\s+[A-Za-z0-9+\/]{40,}={0,2}/i,
      'Encoded commands hide what is executed from reviewers and logs; legitimate scripts rarely need them.',
      'Run readable script files or commands; decode and review any encoded payload.',
      ['powershell.exe -NoProfile -EncodedCommand SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAIABOAGUAdAAuAFcAZQBiAEMAbABpAGUAbgB0ACkA'],
      ['powershell.exe -NoProfile -File .\\maintenance.ps1'],
      { category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-506' }),
    r('ps-amsi-bypass', 'AMSI bypass technique', 'CWE-506', 'high', 'high',
      /\bAmsiUtils\b|\bamsiInitFailed\b|\bAmsiScanBuffer\b|\bamsi\.dll\b/i,
      'The script tampers with the Antimalware Scan Interface, a technique used to run malicious code undetected.',
      'Remove the code and investigate where it came from.',
      ['[Ref].Assembly.GetType("System.Management.Automation.AmsiUtils").GetField("amsiInitFailed","NonPublic,Static").SetValue($null,$true)'],
      ['Get-MpComputerStatus | Select-Object AMServiceEnabled'],
      { category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-506' })
  ]),
  ...makeRuleSet({ ...PS, category: 'Command Injection', owasp: INJ, cwe: 'CWE-78' }, [
    r('ps-cmd-interpolated', 'cmd.exe or Start-Process command built from variables', 'CWE-78', 'high', 'medium',
      /\bcmd(?:\.exe)?\s+\/c\s+"[^"\n]*\$\w+|\bStart-Process\b[^\n]*-ArgumentList\s+"[^"\n]*(?:\/c|-Command)\s[^"\n]*\$\w+/i,
      'The command line is parsed by cmd.exe or a new PowerShell, so characters such as & | ; in the values run extra commands.',
      'Call executables directly with an argument array and validate the values.',
      ['cmd /c "ping $hostName"', 'Start-Process powershell -ArgumentList "-Command Remove-Item $path"'],
      ['& ping.exe -n 1 $hostName']),
    r('ps-sqlcmd-interpolated', 'Invoke-Sqlcmd query built from variables', 'CWE-89', 'high', 'medium',
      /\bInvoke-Sqlcmd\b[^\n]*-Query\s+"[^"\n]*\$\w+/i,
      'Values interpolated into the query text can change the SQL statement.',
      'Use -Variable with $(var) scripting variables carefully, or a parameterized SqlCommand with SqlParameter.',
      ['Invoke-Sqlcmd -ServerInstance db -Query "SELECT * FROM users WHERE name = \'$name\'"'],
      ['$cmd.Parameters.AddWithValue("@name", $name) | Out-Null'],
      { category: 'SQL Injection', cwe: 'CWE-89' })
  ]),
  ...makeRuleSet({ ...PS, category: 'Insecure TLS / Crypto Configuration', owasp: CRYPTO }, [
    r('ps-certificate-validation-disabled', 'TLS certificate validation disabled', 'CWE-295', 'high', 'high',
      /\bServerCertificateValidationCallback\s*=\s*\{\s*\$true\s*\}|\bSkipCertificateCheck\b|\bTrustAllCertsPolicy\b|\bCheckValidationResult\b[^\n]*\{\s*return\s+true\s*;?\s*\}/i,
      'Any certificate is accepted, so traffic to the server can be intercepted and modified.',
      'Keep validation enabled and install the right CA certificate in the trust store.',
      ['[System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }', 'Invoke-RestMethod -Uri $api -SkipCertificateCheck'],
      ['Invoke-RestMethod -Uri $api -Certificate $clientCert'],
      { cwe: 'CWE-295' }),
    r('ps-old-tls-protocol', 'SSL 3.0 or TLS 1.0/1.1 selected', 'CWE-327', 'medium', 'high',
      /\bSecurityProtocolType\]::(?:Ssl3|Tls|Tls11)\b|\bSecurityProtocol\s*=\s*["']?(?:Ssl3|Tls|Tls11)["']?\s*$|-SslProtocol\s+(?:Ssl3|Tls|Tls11)\b/i,
      'These protocol versions have known attacks and are disabled by modern servers.',
      'Use Tls12 or Tls13 (or leave the system default).',
      ['[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls', 'Invoke-WebRequest $url -SslProtocol Tls11'],
      ['[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12'],
      { cwe: 'CWE-327' }),
    r('ps-winrm-insecure', 'WinRM allows unencrypted traffic, Basic auth or any trusted host', 'CWE-319', 'high', 'high',
      /\bAllowUnencrypted\b[^\n]*(?:\$true|\btrue\b)|\\Service\\Auth\\Basic\b[^\n]*(?:\$true|\btrue\b)|\bTrustedHosts\b[^\n]*-Value\s+["']?\*["']?/i,
      'Credentials and commands can be read on the network, and TrustedHosts * sends credentials to any machine.',
      'Use HTTPS listeners with Kerberos or certificate authentication and list specific trusted hosts.',
      ['Set-Item WSMan:\\localhost\\Service\\AllowUnencrypted -Value $true', 'Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value "*"'],
      ['Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value "srv01.corp.example.com"'],
      { category: 'Insecure Transport', cwe: 'CWE-319' })
  ]),
  ...makeRuleSet({ ...PS, category: 'Security Misconfiguration', owasp: MISCONF }, [
    r('ps-execution-policy-bypass', 'Execution policy set to Bypass or Unrestricted', 'CWE-693', 'medium', 'high',
      /\bSet-ExecutionPolicy\s+(?:-ExecutionPolicy\s+)?(?:Bypass|Unrestricted)\b|\s-(?:ExecutionPolicy|ep|exec)\s+(?:Bypass|Unrestricted)\b/i,
      'Any script, signed or not, can run; this removes a guard against running downloaded or tampered scripts.',
      'Use RemoteSigned or AllSigned and sign your scripts.',
      ['Set-ExecutionPolicy Unrestricted -Force', 'powershell.exe -ExecutionPolicy Bypass -File deploy.ps1'],
      ['Set-ExecutionPolicy RemoteSigned -Scope CurrentUser'],
      { cwe: 'CWE-693' }),
    r('ps-security-feature-disabled', 'Windows Defender, firewall or UAC disabled', 'CWE-693', 'high', 'high',
      /\bSet-MpPreference\b[^\n]*-Disable\w+\s+(?:\$true|1)\b|\bAdd-MpPreference\b[^\n]*-Exclusion(?:Path|Process|Extension)\b|\bSet-NetFirewallProfile\b[^\n]*-Enabled\s+(?:False|\$false|0)\b|\bnetsh\s+advfirewall\s+set\s+\w+\s+state\s+off\b|\bEnableLUA\b[^\n]*-Value\s+0\b|\bConsentPromptBehaviorAdmin\b[^\n]*-Value\s+0\b/i,
      'A core protection is switched off, which is what malware does first and what makes compromise easier.',
      'Keep Defender, the firewall and UAC enabled; scope exclusions narrowly and document them.',
      ['Set-MpPreference -DisableRealtimeMonitoring $true', 'Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled False', 'Set-ItemProperty -Path HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System -Name EnableLUA -Value 0'],
      ['Set-MpPreference -DisableRealtimeMonitoring $false'],
      { cwe: 'CWE-693' }),
    r('ps-smb1-enabled', 'SMBv1 protocol enabled', 'CWE-327', 'high', 'high',
      /\bEnable-WindowsOptionalFeature\b[^\n]*\bSMB1Protocol\b|\bSet-SmbServerConfiguration\b[^\n]*-EnableSMB1Protocol\s+(?:\$true|1)\b/i,
      'SMBv1 is obsolete and was the vector of WannaCry and NotPetya.',
      'Keep SMBv1 disabled and use SMB 3.x with signing and encryption.',
      ['Enable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol'],
      ['Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force'],
      { category: 'Insecure Transport', owasp: CRYPTO, cwe: 'CWE-327' }),
    r('ps-credssp-enabled', 'CredSSP credential delegation enabled', 'CWE-522', 'medium', 'medium',
      /\bEnable-WSManCredSSP\b|\bAllowFreshCredentials\b[^\n]*\*/i,
      'CredSSP sends reusable credentials to the remote host; a compromised server can capture them.',
      'Use Kerberos constrained delegation or JEA endpoints instead of CredSSP.',
      ['Enable-WSManCredSSP -Role Client -DelegateComputer "*.corp.example.com"'],
      ['Invoke-Command -ComputerName srv01 -ConfigurationName JEA-Maintenance -ScriptBlock { Restart-Service app }'],
      { category: 'Broken Authentication', owasp: AUTH, cwe: 'CWE-522' }),
    r('ps-everyone-full-control', 'File permissions grant Everyone full control', 'CWE-732', 'medium', 'high',
      /\bFileSystemAccessRule\s*\(\s*["'](?:Everyone|Users|Authenticated Users|BUILTIN\\Users)["']\s*,\s*["']?(?:FullControl|Modify|Write)\b|\bicacls\b[^\n]*\b(?:Everyone|Users):\(?(?:OI\)\(CI\)\()?(?:F|M|W)\)?/i,
      'Any local user can change or replace the file, which often leads to privilege escalation.',
      'Grant write access only to the service account and administrators.',
      ['$rule = New-Object System.Security.AccessControl.FileSystemAccessRule("Everyone", "FullControl", "Allow")', 'icacls C:\\App /grant Everyone:F'],
      ['icacls C:\\App /grant "svc-app:(OI)(CI)RX"'],
      { category: 'Insecure File Permissions', owasp: BAC, cwe: 'CWE-732' })
  ]),
  ...makeRuleSet({ ...PS, category: 'Sensitive Data Exposure', owasp: MISCONF }, [
    r('ps-plaintext-password-parameter', 'Password parameter typed as plain string', 'CWE-312', 'medium', 'medium',
      /\[string\]\s*\$\w*(?:Password|Passwd|Pwd|Secret|Token|ApiKey)\b/i,
      'Plain strings stay in memory, logs and transcripts; PowerShell provides SecureString and PSCredential for secrets.',
      'Declare the parameter as [SecureString] or [PSCredential].',
      ['param([string]$Password)'],
      ['param([PSCredential]$Credential)'],
      { cwe: 'CWE-312' }),
    r('ps-credential-from-plaintext', 'PSCredential built from a literal password', 'CWE-798', 'high', 'high',
      /\bNew-Object\s+(?:System\.Management\.Automation\.)?PSCredential\b[^\n]*\(\s*ConvertTo-SecureString\s+["'][^"'\n]+["']\s+-AsPlainText/i,
      'The password is written in the script, visible to everyone who can read it.',
      'Use Get-Credential, a secret vault (Microsoft.PowerShell.SecretManagement) or a managed identity.',
      ['$cred = New-Object PSCredential("svc", (ConvertTo-SecureString "Winter2026!" -AsPlainText -Force))'],
      ['$cred = Get-Secret -Name svc-credential'],
      { category: 'Hardcoded Secrets', owasp: AUTH, cwe: 'CWE-798' }),
    r('ps-http-download', 'File downloaded over plain HTTP', 'CWE-494', 'medium', 'high',
      /\b(?:DownloadFile|DownloadString|Invoke-WebRequest|iwr|Invoke-RestMethod|irm|Start-BitsTransfer)\b[^\n]*["'\s(]http:\/\/(?!localhost\b|127\.0\.0\.1\b)/i,
      'Content fetched over HTTP can be replaced in transit before it is saved or executed.',
      'Use https:// URLs and verify the file hash or signature.',
      ['(New-Object Net.WebClient).DownloadFile("http://downloads.example.com/agent.msi", "C:\\temp\\agent.msi")'],
      ['Invoke-WebRequest -Uri "https://downloads.example.com/agent.msi" -OutFile "C:\\temp\\agent.msi"'],
      { category: 'Software Supply Chain', owasp: INTEG, cwe: 'CWE-494' })
  ])
];
