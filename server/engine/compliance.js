'use strict';

// Compliance mapping (Pro)
//
// Links a scan's findings to the security framework controls they're evidence
// about, and writes a report that can go in an audit file:
//
//   ISO/IEC 27001:2022 (Annex A) and ISO/IEC 27002:2022 (same numbers)
//   NIST SSDF, SP 800-218 v1.1 (secure software development, the SDLC)
//   NIST SP 800-53 Rev. 5
//   CWE Top 25, 2025 edition (MITRE)
//   SOC 2 and SOC 3 (AICPA Trust Services Criteria, security category)
//   PCI DSS v4.0.1
//
// The mapping is ours, indicative, built from each finding's category and CWE.
// It helps prepare an audit and shows the work done, it never says a system
// complies with anything. ISO/IEC 27001, SOC 2, SOC 3 and PCI DSS are assessed
// by qualified auditors and a code scan only covers part of what they ask
// (secure development). Control titles are short paraphrases, the frameworks'
// own texts belong to their authors.
//
// The report never has code in it: findings are listed by rule, file and line
// with no snippets (a hardcoded secret would otherwise end up in a document
// meant to be shared).
//
// Same file runs in Node (the CLI) and in the browser (the Pro report on the
// site), no dependencies.
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.CodifaaCompliance = factory();
}(typeof self !== 'undefined' ? self : this, function () {
  // ---- What each finding is about --------------------------------------------
  // The engine's 61 categories grouped into the families the frameworks
  // talk about.
  const FAMILY_BY_CATEGORY = {
    'SQL Injection': 'injection', 'NoSQL Injection': 'injection', 'Command Injection': 'injection',
    'Code Injection': 'injection', 'LDAP Injection': 'injection', 'XPath Injection': 'injection',
    'Server-Side Template Injection': 'injection', 'Expression Language Injection': 'injection',
    'CRLF / Header Injection': 'injection', 'Email Header Injection': 'injection', 'CSV Injection': 'injection',
    'JSONP Injection': 'injection', 'XXE': 'injection', 'Server-Side Request Forgery': 'injection',
    'Insecure Deserialization': 'injection', 'Unsafe Reflection': 'injection', 'Mass Assignment': 'injection',
    'Prototype Pollution': 'injection', 'Prompt Injection': 'injection',
    'Log Injection': 'logging',
    'XSS': 'web', 'CSRF': 'web', 'Open Redirect': 'web', 'Clickjacking': 'web', 'CORS Misconfiguration': 'web',
    'Reverse Tabnabbing': 'web', 'Insecure postMessage': 'web',
    'Hardcoded Secrets': 'secrets',
    'Weak Cryptography': 'crypto', 'Insecure Randomness': 'crypto',
    'Insecure TLS / Crypto Configuration': 'transport', 'Insecure Transport': 'transport',
    'Broken Authentication': 'auth', 'Insecure Cookie / Session': 'auth', 'JWT Misconfiguration': 'auth',
    'Broken Access Control': 'access', 'Excessive Privileges': 'access', 'Insecure File Permissions': 'access',
    'Path Traversal': 'access', 'Zip Slip / Archive Path Traversal': 'access', 'Unrestricted File Upload': 'access',
    'Trust Boundary Violation': 'input',
    'Sensitive Data Exposure': 'exposure', 'Improper Error Handling': 'exposure', 'Insecure Storage': 'exposure',
    'Insecure Client Storage': 'exposure',
    'Security Misconfiguration': 'config', 'Cloud Misconfiguration': 'config', 'Container Security': 'config',
    'Kubernetes Security': 'config', 'Mobile Security': 'config',
    'CI/CD Security': 'pipeline',
    'Software Supply Chain': 'supply',
    'Vulnerable Dependency': 'dependency',
    'Memory Safety': 'memory', 'Integer Overflow': 'memory',
    'Race Condition': 'concurrency', 'Insecure Temporary File': 'concurrency',
    'Denial of Service': 'resource', 'ReDoS': 'resource', 'Regular Expression Injection (ReDoS)': 'resource',
    'Smart Contract Security': 'logic'
  };
  // A few CWEs say more than their category.
  const CWE_TAGS = [
    ['password-storage', ['CWE-916', 'CWE-759', 'CWE-760', 'CWE-261', 'CWE-256', 'CWE-257']],
    ['at-rest', ['CWE-311', 'CWE-312', 'CWE-313', 'CWE-315', 'CWE-921', 'CWE-922']],
    ['errors', ['CWE-209', 'CWE-210', 'CWE-211', 'CWE-215', 'CWE-489', 'CWE-497', 'CWE-548']],
    ['logs', ['CWE-117', 'CWE-223', 'CWE-532', 'CWE-778', 'CWE-779']],
    ['integrity', ['CWE-345', 'CWE-347', 'CWE-353', 'CWE-494', 'CWE-829', 'CWE-830']]
  ];

  // a finding's tags: its family, '*code' unless it's about a dependency,
  // and CWE refinements
  function tagsOf(finding) {
    const family = FAMILY_BY_CATEGORY[finding.category] || 'other';
    const tags = new Set([family]);
    if (family !== 'dependency') tags.add('*code');
    const cwe = String(finding.cwe || '');
    for (const [tag, list] of CWE_TAGS) if (list.indexOf(cwe) !== -1) tags.add(tag);
    return tags;
  }

  // ---- CWE Top 25, 2025 edition (cwe.mitre.org/top25) ---------------------------
  const CWE_TOP25_2025 = [
    ['CWE-79', 'Cross-site Scripting'], ['CWE-89', 'SQL Injection'], ['CWE-352', 'Cross-Site Request Forgery (CSRF)'],
    ['CWE-862', 'Missing Authorization'], ['CWE-787', 'Out-of-bounds Write'], ['CWE-22', 'Path Traversal'],
    ['CWE-416', 'Use After Free'], ['CWE-125', 'Out-of-bounds Read'], ['CWE-78', 'OS Command Injection'],
    ['CWE-94', 'Code Injection'], ['CWE-120', 'Classic Buffer Overflow'], ['CWE-434', 'Unrestricted Upload of File with Dangerous Type'],
    ['CWE-476', 'NULL Pointer Dereference'], ['CWE-121', 'Stack-based Buffer Overflow'], ['CWE-502', 'Deserialization of Untrusted Data'],
    ['CWE-122', 'Heap-based Buffer Overflow'], ['CWE-863', 'Incorrect Authorization'], ['CWE-20', 'Improper Input Validation'],
    ['CWE-284', 'Improper Access Control'], ['CWE-200', 'Exposure of Sensitive Information to an Unauthorized Actor'],
    ['CWE-306', 'Missing Authentication for Critical Function'], ['CWE-918', 'Server-Side Request Forgery (SSRF)'],
    ['CWE-77', 'Command Injection'], ['CWE-639', 'Authorization Bypass Through User-Controlled Key'],
    ['CWE-770', 'Allocation of Resources Without Limits or Throttling']
  ];
  // Direct children in the CWE hierarchy, counted under their parent's rank.
  const CWE_PARENT = {
    'CWE-80': 'CWE-79', 'CWE-83': 'CWE-79', 'CWE-87': 'CWE-79', 'CWE-564': 'CWE-89', 'CWE-23': 'CWE-22',
    'CWE-36': 'CWE-22', 'CWE-95': 'CWE-94', 'CWE-1336': 'CWE-94', 'CWE-88': 'CWE-77', 'CWE-126': 'CWE-125',
    'CWE-127': 'CWE-125', 'CWE-789': 'CWE-770'
  };

  // ---- The frameworks ----------------------------------------------------
  // when: tags a finding needs to be listed under the control.
  // evidence: true when running the scan is evidence for the control by itself
  // ('sbom': only if an SBOM was made in the same run).
  const t = (en, fr) => ({ en, fr });
  const FRAMEWORKS = [
    {
      id: 'iso27001',
      name: t('ISO/IEC 27001:2022 (Annex A) and ISO/IEC 27002:2022', 'ISO/IEC 27001:2022 (annexe A) et ISO/IEC 27002:2022'),
      about: t('Information security controls. ISO/IEC 27002:2022 gives the guidance for the same controls, under the same numbers. Certification covers a whole management system and is granted by an accredited body after an audit.',
        'Mesures de sécurité de l’information. ISO/IEC 27002:2022 donne les lignes directrices des mêmes mesures, sous les mêmes numéros. La certification porte sur tout un système de management et est accordée par un organisme accrédité après un audit.'),
      controls: [
        { id: '5.14', title: t('Protecting information when it is transferred', 'Protection des informations lors de leur transfert'), when: ['transport'] },
        { id: '5.17', title: t('Handling of passwords, keys and other secrets', 'Gestion des mots de passe, clés et autres secrets'), when: ['secrets', 'password-storage'] },
        { id: '5.21', title: t('Security of the technology supply chain', 'Sécurité de la chaîne d’approvisionnement technologique'), when: ['supply', 'dependency'] },
        { id: '8.3', title: t('Limiting access to information', 'Limitation de l’accès à l’information'), when: ['access'] },
        { id: '8.5', title: t('Robust authentication of users and systems', 'Authentification robuste des utilisateurs et des systèmes'), when: ['auth'] },
        { id: '8.8', title: t('Handling of known technical vulnerabilities', 'Traitement des vulnérabilités techniques connues'), evidence: true, when: ['dependency'] },
        { id: '8.9', title: t('Secure, controlled configurations', 'Configurations sécurisées et maîtrisées'), when: ['config', 'pipeline'] },
        { id: '8.12', title: t('Preventing data from leaking', 'Prévention des fuites de données'), when: ['exposure'] },
        { id: '8.15', title: t('Recording and protecting event logs', 'Enregistrement et protection des journaux d’événements'), when: ['logging', 'logs'] },
        { id: '8.24', title: t('Sound use of cryptography', 'Bon usage de la cryptographie'), when: ['crypto', 'transport', 'password-storage', 'at-rest'] },
        { id: '8.25', title: t('Security throughout the development life cycle', 'Sécurité tout au long du cycle de développement'), evidence: true },
        { id: '8.26', title: t('Security requirements defined for applications', 'Exigences de sécurité définies pour les applications'), when: ['injection', 'web', 'input', 'logic'] },
        { id: '8.27', title: t('Security built into system design', 'Sécurité intégrée à la conception des systèmes'), when: ['config'] },
        { id: '8.28', title: t('Code written to secure coding principles', 'Code écrit selon des principes de codage sécurisé'), when: ['*code'] },
        { id: '8.29', title: t('Security testing before acceptance', 'Tests de sécurité avant l’acceptation'), evidence: true }
      ]
    },
    {
      id: 'ssdf',
      name: t('NIST SSDF, SP 800-218 v1.1 (secure software development)', 'NIST SSDF, SP 800-218 v1.1 (développement logiciel sécurisé, SDLC)'),
      about: t('The practices of a secure software development life cycle (SDLC) set out by NIST.',
        'Les pratiques d’un cycle de développement logiciel sécurisé (SDLC) définies par le NIST.'),
      controls: [
        { id: 'PO.5', title: t('Implement and maintain secure environments for software development', 'Mettre en place et maintenir des environnements de développement sécurisés'), when: ['pipeline'] },
        { id: 'PS.3', title: t('Archive and protect each release (PS.3.2: provenance data such as an SBOM)', 'Archiver et protéger chaque version (PS.3.2 : données de provenance comme un SBOM)'), evidence: 'sbom' },
        { id: 'PW.4', title: t('Reuse existing, well-secured software', 'Réutiliser des logiciels existants et bien sécurisés'), when: ['supply', 'dependency'] },
        { id: 'PW.5', title: t('Create source code by adhering to secure coding practices', 'Écrire le code source selon des pratiques de codage sécurisé'), when: ['*code'] },
        { id: 'PW.7', title: t('Review and/or analyze human-readable code to identify vulnerabilities', 'Revoir ou analyser le code lisible pour trouver les vulnérabilités'), evidence: true },
        { id: 'PW.9', title: t('Configure software to have secure settings by default', 'Configurer le logiciel avec des réglages sécurisés par défaut'), when: ['config'] },
        { id: 'RV.1', title: t('Identify and confirm vulnerabilities on an ongoing basis', 'Repérer et confirmer les vulnérabilités en continu'), evidence: true, when: ['dependency'] },
        { id: 'RV.2', title: t('Assess, prioritize, and remediate vulnerabilities', 'Évaluer, prioriser et corriger les vulnérabilités'), evidence: true }
      ]
    },
    {
      id: 'nist80053',
      name: t('NIST SP 800-53 Rev. 5', 'NIST SP 800-53 rév. 5'),
      about: t('Security and privacy controls for information systems and organizations.',
        'Mesures de sécurité et de protection de la vie privée pour les systèmes d’information et les organisations.'),
      controls: [
        { id: 'AC-3', title: t('Access enforcement', 'Application des contrôles d’accès'), when: ['access'] },
        { id: 'AC-6', title: t('Least privilege', 'Moindre privilège'), when: ['access'] },
        { id: 'AU-9', title: t('Protection of audit information', 'Protection des journaux d’audit'), when: ['logging', 'logs'] },
        { id: 'CM-6', title: t('Configuration settings', 'Paramètres de configuration'), when: ['config', 'pipeline'] },
        { id: 'CM-7', title: t('Least functionality', 'Fonctionnalité minimale'), when: ['config'] },
        { id: 'IA-5', title: t('Authenticator management, including IA-5(7): no unencrypted static authenticators in code', 'Gestion des authentifiants, dont IA-5(7) : aucun authentifiant statique non chiffré dans le code'), when: ['secrets', 'password-storage'] },
        { id: 'RA-5', title: t('Vulnerability monitoring and scanning', 'Surveillance et analyse des vulnérabilités'), evidence: true, when: ['dependency'] },
        { id: 'SA-11', title: t('Developer testing and evaluation, including SA-11(1): static code analysis', 'Tests et évaluation par le développeur, dont SA-11(1) : analyse statique du code'), evidence: true },
        { id: 'SC-5', title: t('Denial-of-service protection', 'Protection contre le déni de service'), when: ['resource'] },
        { id: 'SC-8', title: t('Transmission confidentiality and integrity', 'Confidentialité et intégrité des transmissions'), when: ['transport'] },
        { id: 'SC-13', title: t('Cryptographic protection', 'Protection cryptographique'), when: ['crypto', 'transport', 'password-storage'] },
        { id: 'SC-23', title: t('Session authenticity', 'Authenticité des sessions'), when: ['auth'] },
        { id: 'SC-28', title: t('Protection of information at rest', 'Protection des informations au repos'), when: ['at-rest'] },
        { id: 'SI-2', title: t('Flaw remediation', 'Correction des failles'), when: ['dependency'] },
        { id: 'SI-7', title: t('Software, firmware, and information integrity', 'Intégrité des logiciels, des micrologiciels et des informations'), when: ['integrity'] },
        { id: 'SI-10', title: t('Information input validation', 'Validation des données en entrée'), when: ['injection', 'input', 'web'] },
        { id: 'SI-11', title: t('Error handling', 'Gestion des erreurs'), when: ['errors'] },
        { id: 'SI-16', title: t('Memory protection', 'Protection de la mémoire'), when: ['memory'] },
        { id: 'SR-3', title: t('Supply chain controls and processes', 'Contrôles et processus de la chaîne d’approvisionnement'), when: ['supply', 'dependency'] }
      ]
    },
    {
      id: 'cwetop25',
      name: t('CWE Top 25 Most Dangerous Software Weaknesses, 2025', 'CWE Top 25 des faiblesses logicielles les plus dangereuses, 2025'),
      about: t('MITRE’s ranking of the weaknesses behind the most severe published vulnerabilities. A finding counts under its CWE, or under the parent of a direct child (for example CWE-95 under CWE-94).',
        'Le classement par MITRE des faiblesses à l’origine des vulnérabilités publiées les plus graves. Une constatation compte sous sa CWE, ou sous le parent d’une sous-catégorie directe (par exemple CWE-95 sous CWE-94).'),
      controls: CWE_TOP25_2025.map(([id, name], index) => ({ id, label: `#${index + 1} ${id}`, title: t(name, name), top25: id }))
    },
    {
      id: 'soc',
      name: t('SOC 2 and SOC 3 (AICPA Trust Services Criteria, security)', 'SOC 2 et SOC 3 (critères des services de confiance de l’AICPA, sécurité)'),
      about: t('The common criteria examined in SOC 2 and SOC 3 reports (a SOC 3 is the general-use version of the same examination). The report is issued by a CPA firm.',
        'Les critères communs examinés dans les rapports SOC 2 et SOC 3 (un SOC 3 est la version à usage général du même examen). Le rapport est émis par un cabinet de CPA.'),
      controls: [
        { id: 'CC6.1', title: t('Logical access security over protected information assets', 'Sécurité des accès logiques aux actifs informationnels'), when: ['auth', 'access', 'secrets', 'crypto', 'at-rest', 'password-storage'] },
        { id: 'CC6.6', title: t('Protection against threats from outside the system boundaries', 'Protection contre les menaces venant de l’extérieur du système'), when: ['injection', 'web', 'input'] },
        { id: 'CC6.7', title: t('Protection of information during transmission', 'Protection des informations pendant leur transmission'), when: ['transport'] },
        { id: 'CC6.8', title: t('Prevention and detection of unauthorized or malicious software', 'Prévention et détection des logiciels non autorisés ou malveillants'), when: ['supply', 'dependency', 'integrity'] },
        { id: 'CC7.1', title: t('Detection of configuration changes and new vulnerabilities', 'Détection des changements de configuration et des nouvelles vulnérabilités'), evidence: true, when: ['config', 'pipeline', 'dependency'] },
        { id: 'CC8.1', title: t('Change management, including testing before production', 'Gestion des changements, dont les tests avant la mise en production'), evidence: true }
      ]
    },
    {
      id: 'pcidss',
      name: t('PCI DSS v4.0.1', 'PCI DSS v4.0.1'),
      about: t('The payment card industry’s security standard, mainly requirement 6 (secure systems and software). It applies to systems that store, process or transmit cardholder data.',
        'La norme de sécurité de l’industrie des cartes de paiement, surtout l’exigence 6 (systèmes et logiciels sécurisés). Elle s’applique aux systèmes qui conservent, traitent ou transmettent des données de titulaires de cartes.'),
      controls: [
        { id: '2.2.6', title: t('Security settings configured to prevent misuse', 'Paramètres de sécurité configurés pour empêcher les abus'), when: ['config', 'pipeline'] },
        { id: '4.2.1', title: t('Strong cryptography for transmission over open, public networks', 'Cryptographie robuste pour les transmissions sur les réseaux publics'), when: ['transport'] },
        { id: '6.2.3', title: t('Custom software is reviewed before release to find coding vulnerabilities', 'Revue du logiciel sur mesure avant sa mise en production'), evidence: true },
        { id: '6.2.4-a', label: '6.2.4', title: t('Common attacks prevented: injection', 'Attaques courantes évitées : injection'), when: ['injection', 'logging'] },
        { id: '6.2.4-b', label: '6.2.4', title: t('Common attacks prevented: data and data structures', 'Attaques courantes évitées : données et structures de données'), when: ['memory', 'concurrency', 'resource', 'input'] },
        { id: '6.2.4-c', label: '6.2.4', title: t('Common attacks prevented: cryptography usage', 'Attaques courantes évitées : usage de la cryptographie'), when: ['crypto', 'transport', 'password-storage'] },
        { id: '6.2.4-d', label: '6.2.4', title: t('Common attacks prevented: business logic, including XSS and CSRF', 'Attaques courantes évitées : logique d’affaires, dont XSS et CSRF'), when: ['web', 'logic'] },
        { id: '6.2.4-e', label: '6.2.4', title: t('Common attacks prevented: access control mechanisms', 'Attaques courantes évitées : mécanismes de contrôle d’accès'), when: ['auth', 'access', 'secrets'] },
        { id: '6.2.4-f', label: '6.2.4', title: t('Common attacks prevented: other high-risk vulnerabilities', 'Attaques courantes évitées : autres vulnérabilités à risque élevé'), when: ['exposure', 'supply', 'other'] },
        { id: '6.3.1', title: t('Security vulnerabilities are identified and ranked by risk', 'Vulnérabilités repérées et classées selon le risque'), evidence: true },
        { id: '6.3.2', title: t('Inventory of custom and third-party software components', 'Inventaire des composants logiciels, sur mesure et de tiers'), evidence: 'sbom' },
        { id: '6.3.3', title: t('Known vulnerabilities fixed by installing patches', 'Vulnérabilités connues corrigées par l’installation des correctifs'), when: ['dependency'] },
        { id: '8.3.2', title: t('Strong cryptography makes authentication factors unreadable', 'Facteurs d’authentification rendus illisibles par une cryptographie robuste'), when: ['password-storage'] },
        { id: '8.6.2', title: t('No hard-coded passwords for application and system accounts', 'Aucun mot de passe de compte d’application ou de système codé en dur'), when: ['secrets'] }
      ]
    }
  ];

  const SEVERITIES = ['critical', 'high', 'medium', 'low'];

  /**
   * The mapping for one scan.
   * report: { findings: [{ ruleId, title, category, cwe, severity, file, line }], ... }
   * meta: { generatedAt, version, ruleCount, target, files, lines, sbom, sca }
   * Returns { meta, totals, frameworks: [{ id, name, about, controls: [{ id, label, title,
   *   evidence, findings: [index], bySeverity }] }] }. Nothing from the code itself.
   */
  function buildCompliance(report, meta) {
    const findings = (report && Array.isArray(report.findings)) ? report.findings : [];
    const info = Object.assign({ generatedAt: new Date().toISOString() }, meta || {});
    const tags = findings.map(tagsOf);
    const totals = { findings: findings.length };
    SEVERITIES.forEach((s) => { totals[s] = findings.filter((f) => f.severity === s).length; });

    const frameworks = FRAMEWORKS.map((framework) => ({
      id: framework.id,
      name: framework.name,
      about: framework.about,
      controls: framework.controls
        .filter((control) => control.evidence !== 'sbom' || info.sbom)
        .map((control) => {
          const matched = [];
          findings.forEach((finding, index) => {
            if (control.top25) {
              const cwe = String(finding.cwe || '');
              if (cwe === control.top25 || CWE_PARENT[cwe] === control.top25) matched.push(index);
            } else if (control.when && control.when.some((tag) => tags[index].has(tag))) {
              matched.push(index);
            }
          });
          const bySeverity = {};
          SEVERITIES.forEach((s) => { bySeverity[s] = matched.filter((i) => findings[i].severity === s).length; });
          return { id: control.id, label: control.label || control.id, title: control.title, evidence: Boolean(control.evidence), findings: matched, bySeverity };
        })
    }));
    return { meta: info, totals, frameworks };
  }

  // ---- The HTML report ---------------------------------------------------
  const TEXT = {
    en: {
      title: 'Compliance mapping report',
      subtitle: 'Static application security testing (SAST) findings mapped to security frameworks',
      project: 'Project', date: 'Date', tool: 'Tool', scope: 'Scope', rules: 'rules', line: 'line',
      files: (count, shown) => `${shown} file${count === 1 ? '' : 's'}`, lines: (count, shown) => `${shown} line${count === 1 ? '' : 's'}`,
      noticeTitle: 'What this report is, and what it is not',
      notice: 'It links each finding of this scan to the controls of the frameworks below, as an indicative mapping made by Technologies Codifaa from the finding’s category and CWE. It is evidence of the review done and a work list; it is not a certification, an audit opinion or legal advice. ISO/IEC 27001, SOC 2, SOC 3 and PCI DSS are assessed by qualified auditors, and a code scan covers only part of what they require (secure development). Like any scanner, this one can miss vulnerabilities. The ISO/IEC, AICPA and PCI control titles are short descriptions in our own words, and the NIST and CWE titles are the official ones; refer to each framework’s official text.',
      noCode: 'This report contains no source code: findings are identified by rule, file and line only.',
      summary: 'Summary', findingsTotal: 'Findings', severity: { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low' },
      framework: 'Framework', controlsWithFindings: 'Controls with findings', evidenceControls: 'Controls supported by this scan',
      control: 'Control', status: 'In this scan', evidence: 'Supported: the scan itself is evidence (static analysis performed, findings ranked by severity).',
      none: 'No finding.', more: (n) => `and ${n} more`,
      appendix: 'Findings', id: 'ID', rule: 'Rule', location: 'Location', cwe: 'CWE', category: 'Category', appendixNote: '',
      footer: 'Generated by Codifaa. Indicative mapping; not a certification.',
      cweNotice: 'CWE names: Copyright © 2006-2026, The MITRE Corporation, used under this license from MITRE:'
    },
    fr: {
      title: 'Rapport de correspondance de conformité',
      subtitle: 'Résultats d’une analyse statique de sécurité (SAST) mis en correspondance avec des référentiels de sécurité',
      project: 'Projet', date: 'Date', tool: 'Outil', scope: 'Portée', rules: 'règles', line: 'ligne',
      files: (count, shown) => `${shown} fichier${count > 1 ? 's' : ''}`, lines: (count, shown) => `${shown} ligne${count > 1 ? 's' : ''}`,
      noticeTitle: 'Ce qu’est ce rapport, et ce qu’il n’est pas',
      notice: 'Il relie chaque constatation de cette analyse aux mesures des référentiels ci-dessous, selon une correspondance indicative établie par Technologies Codifaa à partir de la catégorie et de la CWE de la constatation. C’est une preuve de la revue effectuée et une liste de travail ; ce n’est ni une certification, ni une opinion d’audit, ni un avis juridique. ISO/IEC 27001, SOC 2, SOC 3 et PCI DSS sont évalués par des auditeurs qualifiés, et une analyse du code ne couvre qu’une partie de ce qu’ils exigent (le développement sécurisé). Comme tout analyseur, celui-ci peut manquer des vulnérabilités. Les titres des mesures ISO/IEC, AICPA et PCI sont de courtes descriptions rédigées par nous, et ceux du NIST et de la CWE reprennent les titres officiels (traduits pour le NIST) ; consultez le texte officiel de chaque référentiel.',
      noCode: 'Ce rapport ne contient aucun code source : les constatations sont désignées seulement par la règle, le fichier et la ligne.',
      summary: 'Sommaire', findingsTotal: 'Constatations', severity: { critical: 'Critique', high: 'Élevée', medium: 'Moyenne', low: 'Faible' },
      framework: 'Référentiel', controlsWithFindings: 'Mesures avec constatations', evidenceControls: 'Mesures appuyées par cette analyse',
      control: 'Mesure', status: 'Dans cette analyse', evidence: 'Appuyée : l’analyse elle-même en est une preuve (analyse statique effectuée, constatations classées par gravité).',
      none: 'Aucune constatation.', more: (n) => `et ${n} de plus`,
      appendix: 'Constatations', id: 'No', rule: 'Règle', location: 'Emplacement', cwe: 'CWE', category: 'Catégorie',
      appendixNote: 'Les titres et les catégories des règles sont en anglais, tels que le moteur les produit.',
      footer: 'Produit par Codifaa. Correspondance indicative ; pas une certification.',
      cweNotice: 'Noms CWE : Copyright © 2006-2026, The MITRE Corporation, utilisés selon cette licence de MITRE :'
    }
  };

  // escapes text from the scanned project (file names, titles) for HTML
  function escapeHtml(value) {
    return String(value === undefined || value === null ? '' : value)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
  }

  function formatNumber(n, lang) {
    try {
      return new Intl.NumberFormat(lang === 'fr' ? 'fr-CA' : 'en-US').format(n);
    } catch (e) {
      return String(n);
    }
  }

  function formatDate(iso, lang) {
    const date = new Date(iso);
    if (Number.isNaN(date.getTime())) return escapeHtml(iso);
    try {
      return date.toLocaleString(lang === 'fr' ? 'fr-CA' : 'en-US', { dateStyle: 'long', timeStyle: 'short', timeZone: 'UTC' }) + ' UTC';
    } catch (e) {
      return date.toISOString();
    }
  }

  const MAX_IDS = 30; // finding IDs listed under one control, the rest just counted

  // the CWE Terms of Use want MITRE's copyright line and this license in every
  // copy of CWE content, like the names in this report
  const CWE_LICENSE = '“The MITRE Corporation hereby grants you a non-exclusive, royalty-free license to use CWE for research, development, and commercial purposes. Any copy you make for such purposes is authorized on the condition that you reproduce MITRE’s copyright designation and this license in any such copy.” (https://cwe.mitre.org/about/termsofuse.html)';
  // same notice on one line, first in every JSON output with CWE names (CLI
  // JSON report, JSON compliance report, the site's JSON download). Bump the
  // year each January, here and in the footer texts.
  const CWE_NOTICE = `CWE names: Copyright © 2006-2026, The MITRE Corporation, used under this license from MITRE: ${CWE_LICENSE}`;

  // invisible characters in a file name (bidi controls, zero width, control
  // codes) written out as [U+XXXX], so the report never shows a name in an
  // order other than the real one
  const HIDDEN = /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2028\u2029\u2060-\u2064\u2066-\u2069\ufeff\ufff9-\ufffb]/g;
  const showHidden = (text) => String(text).replace(HIDDEN, (c) => `[U+${c.charCodeAt(0).toString(16).toUpperCase().padStart(4, '0')}]`);

  // file path that can wrap after each slash, escaped part by part
  function breakablePath(file) {
    return showHidden(file).split(/([\\/])/).map((part) => (part === '/' || part === '\\' ? `${part}<wbr>` : escapeHtml(part))).join('');
  }

  // standalone HTML document (inline styles, no script, no external file) to
  // open in a browser, print to PDF or attach to an audit file
  function renderComplianceHtml(compliance, report, lang) {
    const L = lang === 'fr' ? 'fr' : 'en';
    const T = TEXT[L];
    const findings = (report && Array.isArray(report.findings)) ? report.findings : [];
    const meta = compliance.meta || {};
    const n = (value) => formatNumber(value, L);
    // our own French text gets its no-break spaces (« … », « : »), text from
    // the scanned project is never changed, only escaped
    const own = (s) => escapeHtml(L === 'fr' ? String(s).replace(/ ([:;!?»])/g, ' $1').replace(/« /g, '« ') : s);
    const colon = L === 'fr' ? ' : ' : ': ';
    const sev = (counts) => SEVERITIES.filter((s) => counts[s]).map((s) => `<span class="sev sev-${s}">${own(T.severity[s])} ${n(counts[s])}</span>`).join(' ');

    const scope = [];
    if (Number.isFinite(meta.files)) scope.push(T.files(meta.files, n(meta.files)));
    if (Number.isFinite(meta.lines)) scope.push(T.lines(meta.lines, n(meta.lines)));
    if (Number.isFinite(meta.ruleCount)) scope.push(`${n(meta.ruleCount)} ${T.rules}`);

    const rows = compliance.frameworks.map((framework) => {
      const withFindings = framework.controls.filter((c) => c.findings.length).length;
      const evidence = framework.controls.filter((c) => c.evidence).length;
      return `<tr><td><a href="#fw-${escapeHtml(framework.id)}">${own(framework.name[L])}</a></td><td class="num">${n(withFindings)} / ${n(framework.controls.length)}</td><td class="num">${n(evidence)}</td></tr>`;
    }).join('');

    const sections = compliance.frameworks.map((framework) => {
      const controlRows = framework.controls.map((control) => {
        let status;
        if (control.findings.length) {
          const ids = control.findings.slice(0, MAX_IDS).map((i) => `<a href="#f${i + 1}">F${i + 1}</a>`).join(', ');
          const extra = control.findings.length > MAX_IDS ? ` ${own(T.more(n(control.findings.length - MAX_IDS)))}` : '';
          status = `<strong>${n(control.findings.length)}</strong> ${sev(control.bySeverity)}<div class="ids">${ids}${extra}</div>`;
          if (control.evidence) status += `<div class="ev">${own(T.evidence)}</div>`;
        } else if (control.evidence) {
          status = `<div class="ev">${own(T.evidence)}</div>`;
        } else {
          status = `<span class="muted">${own(T.none)}</span>`;
        }
        return `<tr><td class="cid">${escapeHtml(control.label)}</td><td>${own(control.title[L])}</td><td>${status}</td></tr>`;
      }).join('');
      return `<section id="fw-${escapeHtml(framework.id)}"><h2>${own(framework.name[L])}</h2><p class="about">${own(framework.about[L])}</p>` +
        `<table><thead><tr><th>${own(T.control)}</th><th></th><th>${own(T.status)}</th></tr></thead><tbody>${controlRows}</tbody></table></section>`;
    }).join('');

    const findingRows = findings.map((f, i) => {
      const line = Number.isFinite(Number(f.line)) && f.line ? Number(f.line) : null;
      // line number goes under the path so it never gets split across lines
      const where = (f.file ? breakablePath(f.file) : '') + (line ? `<div class="muted">${own(T.line)} ${n(line)}</div>` : '');
      return `<tr id="f${i + 1}"><td class="cid">F${i + 1}</td><td><span class="sev sev-${escapeHtml(f.severity)}">${own(T.severity[f.severity] || f.severity)}</span></td>` +
        `<td>${escapeHtml(f.title)}<div class="muted">${escapeHtml(f.ruleId || '')}</div></td><td class="loc">${where}</td><td class="nw">${escapeHtml(f.cwe || '')}</td><td>${escapeHtml(f.category || '')}</td></tr>`;
    }).join('');

    const totals = compliance.totals || { findings: findings.length };
    return `<!DOCTYPE html>
<html lang="${L}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>${own(T.title)}${meta.target ? ` | ${escapeHtml(meta.target)}` : ''}</title>
<style>
  body { font: 14px/1.5 system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #1b1b18; background: #fff; margin: 0 auto; max-width: 1040px; padding: 32px 24px 48px; }
  h1 { font-size: 26px; margin: 0 0 4px; } h2 { font-size: 19px; margin: 36px 0 6px; padding-top: 12px; border-top: 2px solid #1b1b18; }
  .sub { color: #555; margin: 0 0 20px; } .muted { color: #6b6b66; } .about { color: #444; margin: 0 0 10px; }
  dl.meta { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; margin: 0 0 20px; } dl.meta dt { font-weight: 600; } dl.meta dd { margin: 0; }
  .notice { border: 1px solid #c9a227; background: #fff8e1; padding: 12px 16px; border-radius: 6px; margin: 0 0 24px; } .notice h3 { margin: 0 0 6px; font-size: 15px; }
  table { width: 100%; border-collapse: collapse; margin: 8px 0 0; } th, td { text-align: left; vertical-align: top; padding: 7px 8px; border-bottom: 1px solid #e3e3df; }
  th { font-size: 12px; text-transform: uppercase; letter-spacing: .04em; color: #555; } td.num { text-align: right; white-space: nowrap; } td.cid { font-weight: 600; white-space: nowrap; }
  td.loc { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; overflow-wrap: anywhere; word-break: break-word; } td.loc .muted { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; } .nw { white-space: nowrap; }
  .sev { display: inline-block; font-size: 12px; font-weight: 600; padding: 1px 7px; border-radius: 10px; margin: 0 3px 3px 0; }
  .sev-critical { background: #fde2e1; color: #8a1c17; } .sev-high { background: #fdebd8; color: #8a4310; } .sev-medium { background: #fdf5cf; color: #6b5a07; } .sev-low { background: #e4eefb; color: #1d4d86; }
  .ids { font-size: 12.5px; margin-top: 3px; } .ev { font-size: 12.5px; color: #2f5d34; margin-top: 3px; }
  a { color: #1d4d86; } footer { margin-top: 40px; font-size: 12px; color: #6b6b66; }
  @media print { body { padding: 0; } h2 { break-after: avoid; } tr { break-inside: avoid; } a { color: inherit; text-decoration: none; } }
</style>
</head>
<body>
<h1>${own(T.title)}</h1>
<p class="sub">${own(T.subtitle)}</p>
<dl class="meta">
${meta.target ? `<dt>${own(T.project)}</dt><dd>${escapeHtml(meta.target)}</dd>` : ''}
<dt>${own(T.date)}</dt><dd>${formatDate(meta.generatedAt, L)}</dd>
<dt>${own(T.tool)}</dt><dd>Codifaa${meta.version ? ` ${escapeHtml(meta.version)}` : ''}</dd>
${scope.length ? `<dt>${own(T.scope)}</dt><dd>${escapeHtml(scope.join(', '))}</dd>` : ''}
</dl>
<div class="notice"><h3>${own(T.noticeTitle)}</h3><p>${own(T.notice)}</p><p class="muted">${own(T.noCode)}</p></div>
<h2 id="summary">${own(T.summary)}</h2>
<p><strong>${own(T.findingsTotal)}${colon}${n(totals.findings || 0)}</strong> ${sev(totals)}</p>
<table><thead><tr><th>${own(T.framework)}</th><th class="num">${own(T.controlsWithFindings)}</th><th class="num">${own(T.evidenceControls)}</th></tr></thead><tbody>${rows}</tbody></table>
${sections}
<h2 id="findings">${own(T.appendix)}</h2>
${findings.length && T.appendixNote ? `<p class="muted">${own(T.appendixNote)}</p>` : ''}
${findings.length ? `<table><thead><tr><th>${own(T.id)}</th><th></th><th>${own(T.rule)}</th><th>${own(T.location)}</th><th>${own(T.cwe)}</th><th>${own(T.category)}</th></tr></thead><tbody>${findingRows}</tbody></table>` : `<p class="muted">${own(T.none)}</p>`}
<footer><p>${own(T.footer)}</p><p>${own(T.cweNotice)} <span lang="en">${escapeHtml(CWE_LICENSE)}</span></p></footer>
</body>
</html>
`;
  }

  return { FRAMEWORKS, CWE_TOP25_2025, FAMILY_BY_CATEGORY, CWE_NOTICE, tagsOf, buildCompliance, renderComplianceHtml, escapeHtml };
}));
