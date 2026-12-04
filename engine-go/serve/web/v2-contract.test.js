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

// 事故回归：WIP 曾把 index.html 的 id="drift-copy" 删掉，app.js 仍无保护地写它，
// 运行时抛 "Cannot set properties of null"，整页被 boot 的 catch 打成 error。
// 这里对账 app.js 所有 $('id') 引用，必须能在 index.html 或 app.js 动态模板里找到。
const htmlIds = new Set([...html.matchAll(/id="([^"]+)"/g)].map((match) => match[1]));
const appIds = new Set([...app.matchAll(/\$\('([^']+)'\)/g)].map((match) => match[1]));
const dynamicIds = new Set([...app.matchAll(/id="([^"]+)"/g)].map((match) => match[1]));
const orphans = [...appIds].filter((id) => !htmlIds.has(id) && !dynamicIds.has(id));
assert.equal(orphans.length, 0, `app.js 引用了不存在的元素 id: ${orphans.join(', ')}`);
assert(
  /const node = \$'?\(?'drift-copy'\)?;/.test(app) || /if \(!node\) return;/.test(app),
  'renderDrift must guard a missing #drift-copy',
);

console.log('v2 frontend contract: PASS (three layers, read-only Answer, sighting trace rows, ledger proof, id reconciliation)');
