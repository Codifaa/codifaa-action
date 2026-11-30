# Codifaa GitHub Action

## English

Static application security testing (SAST) in your CI: 2,509 rules,
42 languages and file formats. Your code is scanned on your own GitHub
Actions runner and is never sent to Codifaa: only your license
key is sent to codifaa.com, which has Stripe check it and counts the scan in
the key's scans for the day (if codifaa.com does not answer, or says too
many checks come from the network, the action waits and asks again, then
stops without scanning). Findings appear in the
repository's **Security > Code scanning** tab. Requires a Pro subscription
(CA$24.99 a month, 50 scans a day per key) or Max (CA$29.99 a month, 100 scans
a day), for one person, with the scans of the site, the CLI and the action
together, or Enterprise for a team: https://codifaa.com/#pricing

1. Add your license key as a repository secret: **Settings > Secrets and
   variables > Actions > New repository secret**, named
   `CODIFAA_LICENSE_KEY`.
2. Save this file as `.github/workflows/codifaa.yml`:

```yaml
name: Codifaa
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions:
  contents: read
  security-events: write   # to put the results in the Security tab
  actions: read            # needed in private repositories only
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: codifaa/codifaa-action@v1
        with:
          path: '.'
          fail-on: high
          license-key: ${{ secrets.CODIFAA_LICENSE_KEY }}
```

`fail-on` (critical, high, medium or low) sets the severity that fails the
check.

**Private repositories.** In a private repository, the Security tab needs
GitHub Code Security turned on for the repository. Without it the upload
fails: add `upload-sarif: 'false'` under `with:`. The scan still fails
the check according to `fail-on`, and the job log shows how many issues
were found at each severity. To keep the full report, add this step after
the scan step:

```yaml
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: codifaa-results
          path: codifaa-results.sarif
          if-no-files-found: ignore
```

**Pinning.** `@v1` receives the fixes of version 1. To run exactly code
you have reviewed, replace `v1` with the full 40-character commit ID of a
published version, for example `@<commit> # v1.0.0`.

**Compliance report.** Add `compliance-report: compliance.html` under
`with:` (a file inside the repository: the action refuses a path that
leads out of it; and `compliance-lang: fr` for French), then keep the file with
the `actions/upload-artifact` step above (with
`compliance.html` in `path`). It maps your findings to ISO/IEC 27001 and
27002, NIST SSDF and SP 800-53, the CWE Top 25, SOC 2, SOC 3 and PCI DSS, to
help you prepare your audits. It contains no code.

**Invented packages.** Add `check-packages: 'true'` under `with:`: the
runner then asks registry.npmjs.org and pypi.org whether the npm and PyPI
packages the code imports, installs or lists in its manifests exist. It
reports names an AI assistant may have invented, packages removed for
malware, and packages created in the last 90 days. Only package names are
sent, never code.

**Dynamic scan (DAST, Max and Enterprise).** Add `dast-url: https://your-site.example`
and `dast-authorized: 'true'` under `with:`, which confirms that you own the
site or have its owner's written permission to test it. Before the first scan,
publish on the site the line that `codifaa dast https://your-site.example --print-token`
prints, at `/.well-known/codifaa-dast.txt`. The runner sends at most 10
ordinary requests to the site, no attack, and the report shows in the job
summary; each run counts as one scan. The site's address and the results are
never sent to Codifaa. The build fails when a finding is at or above
`fail-on`. In a public repository, anyone can read the job summary: the
findings only show what any visitor of the site can already see.

**AI applications.** Nothing to add: the scan also follows request values
into a model's instructions (prompt injection), and model answers into eval,
a shell, SQL, HTML and file paths; it flags agents given a shell or the whole
disk without approval (OWASP Top 10 for LLM Applications, 2025).

**The CLI.** The same engine on the command line, on your machine or in any
other CI (Node.js 18 or later, and Git):
`npm install -g github:codifaa/codifaa-action#v1`, then, with your key in
the `CODIFAA_LICENSE_KEY` variable, `codifaa .` (`codifaa --help` lists
the options: `--sca`, `--check-packages`, `--sbom`, `--compliance`, `--format=sarif`…).

**What the scan doesn't see.** No analysis tool finds every problem. Not
scanned: the `node_modules`, `vendor`, `dist`, `build`, `target` and
`.next` folders, test code (folders like `test`, `tests`, `spec`,
`fixtures`, `mocks`… and files like `*.test.js`; with the CLI,
`--include-tests` adds them), files over 2 MB, `.min.js` and `.min.css` files, symbolic
links, and anything past the first 4,000 characters of a line.

**Pull requests from forks.** GitHub doesn't give a repository's secrets to
a workflow run from a fork: the key is missing, nothing is scanned and the
check fails (exit code 3).

**Measure it again.** The detection rate quoted on the site comes from our
test on the OWASP Benchmark v1.2 for Java; expect lower figures on real
projects. `LICENSE.md` lets anyone run this script without a subscription,
solely to reproduce the measurement:
`git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git`,
then `node benchmark/owasp-benchmark.js BenchmarkJava`.

## Français

Analyse de sécurité du code (SAST) dans votre intégration continue :
2 509 règles, 42 langages et formats de fichiers. Le code est analysé
sur votre propre exécuteur GitHub Actions et n’est jamais envoyé à
Codifaa : seule votre clé de licence est envoyée à codifaa.com,
qui la fait vérifier par Stripe et compte l’analyse dans les analyses du
jour de la clé (si codifaa.com ne répond pas, ou répond que trop de
vérifications viennent du réseau, l’action attend et redemande, puis
s’arrête sans analyser). Les résultats
apparaissent dans l’onglet **Security > Code scanning** du dépôt. Exige un
abonnement Pro (24,99 $ CA par mois, 50 analyses par jour par clé) ou Max
(29,99 $ CA par mois, 100 analyses par jour), pour une seule personne, avec
les analyses du site, du CLI et de l’action ensemble, ou Entreprise pour une
équipe : https://codifaa.com/#pricing

1. Ajoutez votre clé de licence comme secret du dépôt : **Settings >
   Secrets and variables > Actions > New repository secret**, nom
   `CODIFAA_LICENSE_KEY`.
2. Enregistrez ce fichier sous `.github/workflows/codifaa.yml` :

```yaml
name: Codifaa
on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
permissions:
  contents: read
  security-events: write   # to put the results in the Security tab
  actions: read            # needed in private repositories only
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
      - uses: codifaa/codifaa-action@v1
        with:
          path: '.'
          fail-on: high
          license-key: ${{ secrets.CODIFAA_LICENSE_KEY }}
```

`fail-on` (critical, high, medium ou low) fixe la gravité qui fait échouer
la vérification.

**Dépôt privé.** Dans un dépôt privé, l’onglet Security demande que GitHub
Code Security soit activé sur le dépôt. Sinon, l’envoi des résultats
échoue : ajoutez `upload-sarif: 'false'` sous `with:`. L’analyse fait
toujours échouer la vérification selon `fail-on` et le journal du job
affiche le nombre de problèmes par gravité. Pour garder le rapport
complet, ajoutez cette étape après celle de l’analyse :

```yaml
      - uses: actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9 # v7.0.2
        if: always()
        with:
          name: codifaa-results
          path: codifaa-results.sarif
          if-no-files-found: ignore
```

**Version figée.** `@v1` reçoit les corrections de la version 1. Pour
exécuter exactement un code que vous avez vérifié, remplacez `v1` par
l’identifiant complet (40 caractères) du commit d’une version publiée,
par exemple `@<commit> # v1.0.0`.

**Rapport de conformité.** Ajoutez sous `with:`
`compliance-report: conformite.html` (un fichier dans le dépôt : l’action
refuse un chemin qui en sort) et `compliance-lang: fr`, puis gardez
le fichier avec l’étape `actions/upload-artifact` ci-dessus (en mettant
`conformite.html` dans `path`). Vos constatations y sont reliées à ISO/IEC
27001 et 27002, au NIST SSDF et SP 800-53, au CWE Top 25, à SOC 2, SOC 3
et PCI DSS, pour vous aider à préparer vos audits ; le rapport ne contient
aucun code.

**Paquets inventés.** Ajoutez `check-packages: 'true'` sous `with:` :
l’exécuteur demande alors à registry.npmjs.org et à pypi.org si les paquets
npm et PyPI que le code importe, installe ou liste dans ses manifestes
existent. Il signale les noms qu’un assistant d’IA a pu inventer, les paquets
retirés pour un logiciel malveillant et ceux créés il y a moins de 90 jours.
Seuls les noms des paquets sont envoyés, jamais le code.

**Analyse dynamique (DAST, Max et Entreprise).** Ajoutez sous `with:`
`dast-url: https://votre-site.example` et `dast-authorized: 'true'`, qui
confirme que vous êtes propriétaire du site ou que son propriétaire vous a
autorisé par écrit à le tester. Avant la première analyse, publiez sur le
site la ligne que donne `codifaa dast https://votre-site.example --print-token`,
au chemin `/.well-known/codifaa-dast.txt`. L’exécuteur envoie au plus 10
requêtes ordinaires au site, sans attaque, et le rapport s’affiche dans le
résumé du travail ; chaque exécution compte comme une analyse. L’adresse du
site et les résultats ne sont jamais envoyés à Codifaa. Le build échoue si une
constatation atteint `fail-on`. Dans un dépôt public, tout le monde peut lire
le résumé du travail : les constatations ne montrent que ce que n’importe quel
visiteur du site voit déjà.

**Applications d’IA.** Rien à ajouter : l’analyse suit aussi les valeurs de
la requête jusqu’aux instructions d’un modèle (injection d’invite), et les
réponses d’un modèle jusqu’à eval, au shell, au SQL, au HTML et aux chemins
de fichiers ; elle signale les agents qui ont un shell ou tout le disque sans
approbation (OWASP Top 10 pour les applications de LLM, 2025).

**Le CLI.** Le même moteur, en ligne de commande, sur votre machine ou dans
toute autre intégration continue (Node.js 18 ou plus récent, et Git) :
`npm install -g github:codifaa/codifaa-action#v1`, puis, avec votre clé
dans la variable `CODIFAA_LICENSE_KEY`, `codifaa .` (`codifaa --help`
liste les options : `--sca`, `--check-packages`, `--sbom`, `--compliance`, `--format=sarif`…).

**Ce que l’analyse ne voit pas.** Aucun outil d’analyse ne trouve tous les
problèmes. Ne sont pas analysés : les dossiers `node_modules`, `vendor`,
`dist`, `build`, `target` et `.next`, le code de test (dossiers
`test`, `tests`, `spec`, `fixtures`, `mocks`… et fichiers comme
`*.test.js` ; avec le CLI, `--include-tests` les ajoute), les fichiers de plus de 2 Mo,
les fichiers `.min.js` et `.min.css`, les liens symboliques, et ce qui
dépasse les 4 000 premiers caractères d’une ligne.

**Demandes de fusion venant d’un fork.** GitHub ne donne pas les secrets du
dépôt à un workflow lancé depuis un fork : la clé manque, l’analyse ne se
fait pas et la vérification échoue (code 3).

**Refaire la mesure.** Le taux de détection annoncé sur le site vient de
notre test sur l’OWASP Benchmark v1.2 pour Java ; attendez-vous à des
chiffres plus bas sur des projets réels. `LICENSE.md` permet à tous
d’exécuter ce script sans abonnement, uniquement pour refaire la mesure :
`git clone --depth 1 https://github.com/OWASP-Benchmark/BenchmarkJava.git`,
puis `node benchmark/owasp-benchmark.js BenchmarkJava`.

## License / Licence

Proprietary software, not open source: see `LICENSE.md`. Third-party
notices (MITRE’s CWE names, OSV.dev…): `THIRD-PARTY-NOTICES.md`.
Terms: https://codifaa.com/terms.html. Privacy: https://codifaa.com/privacy.html.

Logiciel propriétaire, pas un logiciel libre : voir `LICENSE.md`. Avis de
tiers (noms CWE de MITRE, OSV.dev…) : `THIRD-PARTY-NOTICES.md`.
Conditions : https://codifaa.com/terms.html. Confidentialité : https://codifaa.com/privacy.html.
