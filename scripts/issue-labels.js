// Copyright (C) 2026 PQCA
// SPDX-License-Identifier: Apache-2.0

const areas = new Map([
  ['Scan targets and file selection', 'area:scan'],
  ['Detection of cryptographic material', 'area:detection'],
  ['CBOM output and CycloneDX', 'area:cbom'],
  ['Policy evaluation and compliance', 'area:eval'],
  ['CLI commands and installation', 'area:cli'],
  ['Builds and CI', 'area:ci'],
]);
const assets = new Map([
  ['Certificates and trust stores', 'asset:certificates'],
  ['Keys and key stores', 'asset:keys'],
  ['Credentials and secrets', 'asset:credentials'],
  ['Configuration files and settings', 'asset:config'],
  ['Digital signatures', 'asset:signatures'],
  ['TLS and other protocols', 'asset:protocols'],
]);

// Read only the leading dropdowns. Examples and logs can contain the same headings.
// Detection and policy forms set the area directly and start with the asset dropdown.
module.exports = function issueLabels(body) {
  const lines = (body ?? '').split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  const labels = new Set();
  if (lines[0] === '### Area') {
    const area = areas.get(lines[1]);
    if (area) labels.add(area);
    lines.splice(0, 2);
  }
  if (lines[0] === '### Cryptographic assets') {
    for (const answer of (lines[1] ?? '').split(',')) {
      const asset = assets.get(answer.trim());
      if (asset) labels.add(asset);
    }
  }
  return [...labels];
};
