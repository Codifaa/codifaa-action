'use strict';

// SBOM (software bill of materials)
//
// Writes a CycloneDX 1.5 JSON document. CycloneDX is one of the two standard
// SBOM formats (the other is SPDX) and has the simpler schema for a
// components-only inventory like this one. More and more contracts ask for one
// (US federal supply-chain requirements, the EU Cyber Resilience Act).
//
// Cheap once dependency-scan.js exists: it's just every dependency in a
// standard format, no vulnerability lookup and no network call, unlike sca.js.
//
// Package URLs (purl) follow the standard scheme per ecosystem
// (https://github.com/package-url/purl-spec) so other tools that read purls can
// use the output.

const ECOSYSTEM_TO_PURL_TYPE = {
  npm: 'npm',
  PyPI: 'pypi',
  RubyGems: 'gem',
  Packagist: 'composer',
  Go: 'golang'
};

function toPurl(dep) {
  const type = ECOSYSTEM_TO_PURL_TYPE[dep.ecosystem];
  if (!type) return undefined;
  // Scoped/namespaced names (npm "@scope/name", Go "github.com/org/repo")
  // use '/' as the purl namespace separator, encoded per the purl spec.
  const encodedName = dep.name.split('/').map(encodeURIComponent).join('/');
  return `pkg:${type}/${encodedName}@${encodeURIComponent(dep.version)}`;
}

/**
 * @param {Array<{name, version, ecosystem, manifestFile}>} dependencies
 * @param {{ name?: string, version?: string }} project  metadata about the scanned project itself
 * @returns {object} a CycloneDX 1.5 BOM, ready for JSON.stringify()
 */
function buildSbom(dependencies, project = {}) {
  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: `urn:uuid:${cryptoRandomUuid()}`,
    version: 1,
    metadata: {
      timestamp: new Date().toISOString(),
      tools: [{ vendor: 'Technologies Codifaa', name: 'Codifaa', version: '2.0.0' }],
      component: {
        type: 'application',
        name: project.name || 'scanned-project',
        version: project.version || '0.0.0'
      }
    },
    components: dependencies.map((dep) => ({
      type: 'library',
      name: dep.name,
      version: dep.version,
      purl: toPurl(dep),
      // not a formal CycloneDX field, just a pointer back to the file this
      // entry came from
      properties: [{ name: 'codifaa:manifestFile', value: dep.manifestFile }]
    }))
  };
}

// small RFC 4122 v4 UUID generator, not worth a dependency for one field.
// crypto.randomUUID() (stable since Node 16.7) is used when it's there, this is
// just a fallback for older runtimes.
function cryptoRandomUuid() {
  try {
    return require('crypto').randomUUID();
  } catch (err) {
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
      const r = (Math.random() * 16) | 0;
      return (c === 'x' ? r : (r & 0x3) | 0x8).toString(16);
    });
  }
}

module.exports = { buildSbom };
