'use strict';

/**
 * Cloud templates and policies in JSON or YAML: AWS CloudFormation / SAM,
 * IAM policy documents, Azure ARM / Bicep JSON output, Google IAM policies.
 * Patterns accept both "Key": value and Key: value syntaxes.
 */
const { makeRuleSet, r } = require('../_builder');

const CRYPTO = 'A02:2021 – Cryptographic Failures';
const MISCONF = 'A05:2021 – Security Misconfiguration';
const BAC = 'A01:2021 – Broken Access Control';
const LOGGING = 'A09:2021 – Security Logging and Monitoring Failures';

const BOTH = { languages: ['json', 'yaml'] };
const CLOUD = { ...BOTH, category: 'Cloud Misconfiguration', owasp: MISCONF };
// "Key": or Key: (JSON or YAML), case-sensitive key.
const K = (key) => String.raw`["']?\b${key}["']?\s*:\s*`;
const TRUE = String.raw`(?:(?:true|True)\b|"true"|'true')`;
const FALSE = String.raw`(?:(?:false|False)\b|"false"|'false')`;

module.exports = [
  // ---------------------------------------------------------------- IAM policy documents
  ...makeRuleSet({ ...CLOUD, owasp: BAC, cwe: 'CWE-732' }, [
    r('cfn-iam-wildcard-action', 'Policy statement allows every action', 'CWE-732', 'high', 'medium',
      new RegExp(String.raw`${K('Action')}(?:"\*"|'\*'|\*\s*$|\[\s*"\*"\s*\]|\[\s*'\*'\s*\])|${K('NotAction')}`, 'm'),
      'Action "*" (or NotAction) grants every permission of every service in scope, far beyond least privilege.',
      'List the specific actions the principal needs.',
      [{ lang: 'json', code: '{ "Effect": "Allow", "Action": "*", "Resource": "*" }' }, { lang: 'yaml', code: 'Statement:\n  - Effect: Allow\n    Action: "*"\n    Resource: "*"' }],
      [{ lang: 'json', code: '{ "Effect": "Allow", "Action": ["s3:GetObject"], "Resource": "arn:aws:s3:::reports/*" }' }, { lang: 'yaml', code: 'Statement:\n  - Effect: Allow\n    Action: s3:GetObject\n    Resource: arn:aws:s3:::reports/*' }]),
    r('cfn-iam-service-wildcard-action', 'Policy allows every action of a sensitive service', 'CWE-732', 'medium', 'medium',
      /["'\s\[,-](?:iam|sts|s3|ec2|lambda|secretsmanager|ssm|organizations|dynamodb|rds|cloudtrail):\*(?:["'\s\],]|$)/,
      'service:* includes administrative and destructive operations of that service, now and in the future.',
      'Replace the wildcard with the specific actions required.',
      [{ lang: 'json', code: '{ "Effect": "Allow", "Action": ["s3:*"], "Resource": "*" }' }, { lang: 'yaml', code: 'Action:\n  - iam:*' }],
      [{ lang: 'json', code: '{ "Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"], "Resource": "arn:aws:s3:::uploads/*" }' }]),
    r('cfn-policy-any-principal', 'Policy allows any principal', 'CWE-732', 'high', 'medium',
      new RegExp(String.raw`${K('Principal')}(?:"\*"|'\*'|\*\s*$|\{\s*"AWS"\s*:\s*(?:\[\s*)?"\*")|^\s*AWS:\s*["']?\*["']?\s*$|${K('NotPrincipal')}`, 'm'),
      'Any AWS account (or anonymous users for some services) can use the permissions unless a strict Condition limits it.',
      'Name the allowed principals or add conditions such as aws:PrincipalOrgID / aws:SourceArn.',
      [{ lang: 'json', code: '{ "Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "arn:aws:sqs:us-east-1:111122223333:jobs" }' }, { lang: 'yaml', code: 'Principal:\n  AWS: "*"' }],
      [{ lang: 'json', code: '{ "Effect": "Allow", "Principal": { "AWS": "arn:aws:iam::111122223333:role/worker" } }' }, { lang: 'yaml', code: 'Principal:\n  Service: lambda.amazonaws.com' }]),
    r('cfn-managed-admin-policy', 'Administrator managed policy attached', 'CWE-250', 'high', 'high',
      /arn:aws:iam::aws:policy\/(?:AdministratorAccess|IAMFullAccess|PowerUserAccess)\b/,
      'The role or user receives full administrative rights; a compromise of that identity compromises the account.',
      'Attach narrowly scoped policies; keep administrator access for break-glass roles.',
      [{ lang: 'yaml', code: 'ManagedPolicyArns:\n  - arn:aws:iam::aws:policy/AdministratorAccess' }],
      [{ lang: 'yaml', code: 'ManagedPolicyArns:\n  - arn:aws:iam::aws:policy/ReadOnlyAccess' }],
      { cwe: 'CWE-250' }),
    r('gcp-iam-all-users-member', 'Google IAM binding includes allUsers', 'CWE-732', 'high', 'high',
      /(?:^|[\s\[,:-])["']?(?:allUsers|allAuthenticatedUsers)["']?\s*(?:[,\]]|$)/,
      'Anyone on the internet (or any Google account) receives the role.',
      'Bind roles to specific users, groups or service accounts.',
      [{ lang: 'json', code: '{ "bindings": [{ "role": "roles/storage.objectViewer", "members": ["allUsers"] }] }' }, { lang: 'yaml', code: 'members:\n  - allAuthenticatedUsers\n' }],
      [{ lang: 'json', code: '{ "bindings": [{ "role": "roles/storage.objectViewer", "members": ["group:readers@example.com"] }] }' }])
  ]),

  // ---------------------------------------------------------------- exposure
  ...makeRuleSet({ ...CLOUD, owasp: BAC }, [
    r('cfn-s3-public-acl', 'S3 bucket with a public canned ACL', 'CWE-732', 'high', 'high',
      new RegExp(String.raw`${K('AccessControl')}["']?(?:PublicRead|PublicReadWrite|AuthenticatedRead)\b|${K('(?:BlockPublicAcls|BlockPublicPolicy|IgnorePublicAcls|RestrictPublicBuckets)')}${FALSE}`),
      'Objects in the bucket can be listed or downloaded by anyone.',
      'Remove public ACLs and enable all four PublicAccessBlockConfiguration settings.',
      [{ lang: 'yaml', code: 'Bucket:\n  Type: AWS::S3::Bucket\n  Properties:\n    AccessControl: PublicRead' }, { lang: 'json', code: '{ "PublicAccessBlockConfiguration": { "BlockPublicAcls": false } }' }],
      [{ lang: 'yaml', code: 'PublicAccessBlockConfiguration:\n  BlockPublicAcls: true\n  BlockPublicPolicy: true' }],
      { cwe: 'CWE-732' }),
    r('cfn-publicly-accessible', 'Database or broker publicly accessible', 'CWE-668', 'high', 'high',
      new RegExp(String.raw`${K('PubliclyAccessible')}${TRUE}|${K('MapPublicIpOnLaunch')}${TRUE}`),
      'The endpoint receives a public address and can be reached from the internet.',
      'Keep databases in private subnets (PubliclyAccessible: false).',
      [{ lang: 'yaml', code: 'Database:\n  Type: AWS::RDS::DBInstance\n  Properties:\n    PubliclyAccessible: true' }, { lang: 'json', code: '{ "PubliclyAccessible": "true" }' }],
      [{ lang: 'yaml', code: 'PubliclyAccessible: false' }],
      { cwe: 'CWE-668' }),
    r('cfn-sg-admin-port-open', 'Security group opens an administrative port to the internet', 'CWE-284', 'high', 'high',
      /["']?\bCidrIp(?:v6)?["']?\s*:\s*["']?(?:0\.0\.0\.0\/0|::\/0)["']?(?=(?:(?!\n\s*-\s)[^{}]){0,300}?["']?\b(?:FromPort|ToPort)["']?\s*:\s*["']?(?:22|3389|23|445|1433|3306|5432|6379|27017|9200|0|-1)["']?\b)|["']?\b(?:FromPort|ToPort)["']?\s*:\s*["']?(?:22|3389|23|445|1433|3306|5432|6379|27017|9200)["']?\b(?=(?:(?!\n\s*-\s)[^{}]){0,300}?["']?\bCidrIp(?:v6)?["']?\s*:\s*["']?(?:0\.0\.0\.0\/0|::\/0))/,
      'SSH, RDP and database ports open to 0.0.0.0/0 are constantly scanned and brute-forced.',
      'Restrict CidrIp to known ranges or use SSM Session Manager.',
      [{ lang: 'json', code: '{ "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "CidrIp": "0.0.0.0/0" }' }, { lang: 'yaml', code: 'SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 3389\n    ToPort: 3389\n    CidrIp: 0.0.0.0/0' }],
      [{ lang: 'json', code: '{ "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "CidrIp": "0.0.0.0/0" }' }, { lang: 'yaml', code: 'SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 22\n    ToPort: 22\n    CidrIp: 10.0.0.0/8' }, { lang: 'yaml', code: 'SecurityGroupIngress:\n  - IpProtocol: tcp\n    FromPort: 443\n    ToPort: 443\n    CidrIp: 0.0.0.0/0\n  - IpProtocol: tcp\n    FromPort: 22\n    ToPort: 22\n    CidrIp: 10.20.0.0/16' }],
      { cwe: 'CWE-284', spansLines: true, windowSize: 8 }),
    r('arm-firewall-or-nsg-open', 'Azure firewall rule or NSG open to the internet', 'CWE-284', 'high', 'high',
      /"endIpAddress"\s*:\s*"255\.255\.255\.255"|"sourceAddressPrefix"\s*:\s*"(?:\*|Internet|0\.0\.0\.0\/0)"(?=[^{}]{0,400}?"destinationPortRange"\s*:\s*"(?:22|3389|1433|3306|5432|\*)")|"destinationPortRange"\s*:\s*"(?:22|3389|1433|3306|5432|\*)"(?=[^{}]{0,400}?"sourceAddressPrefix"\s*:\s*"(?:\*|Internet|0\.0\.0\.0\/0)")/,
      'Every internet address can reach the database or management port.',
      'Restrict source prefixes to known networks or use private endpoints and Azure Bastion.',
      [{ lang: 'json', code: '{ "properties": { "startIpAddress": "0.0.0.0", "endIpAddress": "255.255.255.255" } }' }, { lang: 'json', code: '{ "properties": { "access": "Allow", "direction": "Inbound", "sourceAddressPrefix": "*", "destinationPortRange": "3389" } }' }],
      [{ lang: 'json', code: '{ "properties": { "access": "Allow", "sourceAddressPrefix": "10.0.0.0/8", "destinationPortRange": "3389" } }' }],
      { languages: ['json'], cwe: 'CWE-284' }),
    r('arm-storage-public-access', 'Azure storage allows public blob access', 'CWE-732', 'high', 'high',
      /"(?:allowBlobPublicAccess|allowNestedItemsToBePublic)"\s*:\s*true\b|"publicAccess"\s*:\s*"(?:Blob|Container)"/,
      'Blobs can be read anonymously by anyone who knows or guesses the URL.',
      'Set allowBlobPublicAccess to false and publicAccess to "None"; share with SAS tokens.',
      [{ lang: 'json', code: '{ "properties": { "allowBlobPublicAccess": true } }' }, { lang: 'json', code: '{ "properties": { "publicAccess": "Container" } }' }],
      [{ lang: 'json', code: '{ "properties": { "allowBlobPublicAccess": false, "publicAccess": "None" } }' }],
      { languages: ['json'], cwe: 'CWE-732' })
  ]),

  // ---------------------------------------------------------------- encryption and transport
  ...makeRuleSet({ ...CLOUD, owasp: CRYPTO }, [
    r('cfn-encryption-disabled', 'Encryption explicitly disabled in a template', 'CWE-311', 'high', 'high',
      new RegExp(String.raw`${K('(?:Encrypted|StorageEncrypted|KmsEncryption|EncryptionEnabled|TransitEncryptionEnabled|AtRestEncryptionEnabled|SqsManagedSseEnabled|NodeToNodeEncryptionOptions\.Enabled)')}${FALSE}`),
      'Data is stored or transmitted without encryption, exposing snapshots, backups and network traffic.',
      'Enable encryption with a customer-managed KMS key for sensitive data.',
      [{ lang: 'yaml', code: 'Volume:\n  Type: AWS::EC2::Volume\n  Properties:\n    Encrypted: false' }, { lang: 'json', code: '{ "StorageEncrypted": false }' }],
      [{ lang: 'yaml', code: 'Encrypted: true' }],
      { cwe: 'CWE-311' }),
    r('cfn-plaintext-transport', 'Plain HTTP or weak TLS allowed', 'CWE-319', 'high', 'high',
      new RegExp(String.raw`${K('ViewerProtocolPolicy')}["']?allow-all\b|${K('(?:supportsHttpsTrafficOnly|httpsOnly|EnforceHTTPS)')}${FALSE}|${K('(?:minimumTlsVersion|minTlsVersion|MinimumProtocolVersion)')}["']?(?:TLS1_[01]|1\.[01]|TLSv1(?:\.1)?(?:_2016)?|SSLv3)["']?(?=\s*[,}\n])|${K('SslPolicy')}["']?ELBSecurityPolicy-(?:2015-05|2016-08|TLS-1-0-2015-04|TLS-1-1-2017-01)\b`),
      'Clients can connect over HTTP or old TLS versions, so traffic can be read or modified.',
      'Require HTTPS and TLS 1.2+ (redirect-to-https, supportsHttpsTrafficOnly: true, minimumTlsVersion TLS1_2).',
      [{ lang: 'yaml', code: 'DefaultCacheBehavior:\n  ViewerProtocolPolicy: allow-all' }, { lang: 'json', code: '{ "properties": { "supportsHttpsTrafficOnly": false, "minimumTlsVersion": "TLS1_0" } }' }],
      [{ lang: 'yaml', code: 'ViewerProtocolPolicy: redirect-to-https' }, { lang: 'json', code: '{ "properties": { "supportsHttpsTrafficOnly": true, "minimumTlsVersion": "TLS1_2" } }' }],
      { category: 'Insecure Transport', cwe: 'CWE-319' }),
    r('cfn-kms-rotation-disabled', 'KMS key rotation disabled', 'CWE-324', 'medium', 'high',
      new RegExp(String.raw`${K('EnableKeyRotation')}${FALSE}`),
      'The same key material protects data indefinitely, increasing the impact of a key compromise.',
      'Set EnableKeyRotation: true.',
      [{ lang: 'yaml', code: 'Key:\n  Type: AWS::KMS::Key\n  Properties:\n    EnableKeyRotation: false' }],
      [{ lang: 'yaml', code: 'EnableKeyRotation: true' }],
      { cwe: 'CWE-324' })
  ]),

  // ---------------------------------------------------------------- compute, logging, resilience
  ...makeRuleSet({ ...CLOUD }, [
    r('cfn-imdsv1-allowed', 'Instance metadata v1 allowed', 'CWE-1188', 'medium', 'high',
      new RegExp(String.raw`${K('HttpTokens')}["']?optional\b`),
      'IMDSv1 answers simple GET requests, so an SSRF in the instance can steal its role credentials.',
      'Set HttpTokens: required in MetadataOptions.',
      [{ lang: 'yaml', code: 'MetadataOptions:\n  HttpTokens: optional' }, { lang: 'json', code: '{ "MetadataOptions": { "HttpTokens": "optional" } }' }],
      [{ lang: 'yaml', code: 'MetadataOptions:\n  HttpTokens: required' }],
      { cwe: 'CWE-1188' }),
    r('cfn-audit-logging-disabled', 'CloudTrail logging or validation disabled', 'CWE-778', 'medium', 'high',
      new RegExp(String.raw`${K('(?:EnableLogFileValidation|IsLogging|IsMultiRegionTrail|IncludeGlobalServiceEvents)')}${FALSE}`),
      'Account activity is not fully recorded or log files can be altered undetected.',
      'Enable logging in all regions with log file validation.',
      [{ lang: 'yaml', code: 'Trail:\n  Type: AWS::CloudTrail::Trail\n  Properties:\n    IsLogging: true\n    EnableLogFileValidation: false' }],
      [{ lang: 'yaml', code: 'EnableLogFileValidation: true' }],
      { owasp: LOGGING, cwe: 'CWE-778' }),
    r('cfn-deletion-protection-disabled', 'Deletion protection or backups disabled', 'CWE-693', 'low', 'high',
      new RegExp(String.raw`${K('DeletionProtection')}${FALSE}|${K('BackupRetentionPeriod')}["']?0["']?\s*(?:[,}\n]|$)|${K('enablePurgeProtection')}${FALSE}`),
      'A mistaken or malicious delete destroys the resource and its data with no way back.',
      'Enable deletion protection and automated backups.',
      [{ lang: 'yaml', code: 'DeletionProtection: false' }, { lang: 'json', code: '{ "BackupRetentionPeriod": 0 }' }],
      [{ lang: 'yaml', code: 'DeletionProtection: true\nBackupRetentionPeriod: 14' }],
      { cwe: 'CWE-693' }),
    r('cfn-lambda-function-url-public', 'Lambda function URL without authentication', 'CWE-306', 'medium', 'low',
      new RegExp(String.raw`${K('AuthType')}["']?NONE\b`),
      'Anyone on the internet can invoke the function; check that it is meant to be public.',
      'Use AuthType: AWS_IAM or put the function behind API Gateway with an authorizer.',
      [{ lang: 'yaml', code: 'FunctionUrl:\n  Type: AWS::Lambda::Url\n  Properties:\n    AuthType: NONE' }],
      [{ lang: 'yaml', code: 'AuthType: AWS_IAM' }],
      { category: 'Broken Authentication', owasp: 'A07:2021 – Identification and Authentication Failures', cwe: 'CWE-306' })
  ])
];
