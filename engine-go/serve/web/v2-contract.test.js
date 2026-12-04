'use strict';

const assert = require('assert');
const fs = require('fs');
const path = require('path');

const webDir = __dirname;
const html = fs.readFileSync(path.join(webDir, 'index.html'), 'utf8');
const app = fs.readFileSync(path.join(webDir, 'app.js'), 'utf8');

function sectionById(id) {
  const pattern = new RegExp(`<section\\b[^>]*\\bid=["']${id}["'][\\s\\S]*?<\\/section>`);
  const match = html.match(pattern);
  assert(match, `missing section #${id}`);
  return match[0];
}

const layers = ['confirmed', 'reachable', 'passive'];
for (const layer of layers) {
  assert(
    new RegExp(`class=["'][^"']*exposure-layer[^"']*["'][^>]*data-layer=["']${layer}["']`).test(html),
    `missing three-layer container: ${layer}`,
  );
}

const answer = sectionById('answer-card');
assert(!/<(?:input|textarea)\\b/i.test(answer), 'Answer area must not contain input or textarea');
assert(/重新生成/.test(answer), 'Answer area must expose regenerate-only action');

assert(/data-sighting/.test(app), 'asset rows must expose data-sighting trace entry');
assert(/setAttribute\(['"]data-sighting['"]/.test(app), 'asset rows must set data-sighting explicitly');
assert(/sighting/.test(app), 'asset renderer must carry sighting evidence');
assert(/answer\.layers/.test(app), 'answer metrics must read persisted answer layers');
assert(/regenerate-answer/.test(app), 'answer card must wire its regenerate action');
assert(/method:\s*['"]POST['"]/.test(app), 'regenerate action must use an explicit POST');

const proof = sectionById('answer-card');
for (const hook of ['answer-proof', 'proof-window', 'proof-sightings', 'proof-drifts', 'proof-artifact']) {
  assert(proof.includes(`id="${hook}"`), `answer card missing ledger proof hook: ${hook}`);
}
assert(/function renderLedgerProof\(job\)/.test(app), 'answer card must render ledger proof metadata');
assert(/artifact_sha256/.test(app), 'ledger proof must expose artifact digest metadata');
assert(/firstHeard/.test(app) && /lastHeard/.test(app), 'asset rows must carry first/last heard metadata');

console.log('v2 frontend contract: PASS (three layers, read-only Answer, sighting trace rows, ledger proof)');
