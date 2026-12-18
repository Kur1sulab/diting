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

// Apple Glass timeline: real section, real endpoint call, three render states.
const timeline = sectionById('timeline');
for (const hook of ['timeline-wrap', 'timeline-meta']) {
  assert(timeline.includes(`id="${hook}"`), `timeline section missing hook: ${hook}`);
}
assert(/\/api\/timeline/.test(app), 'timeline UI must read GET /api/timeline');
assert(/function renderTimeline\s*\(/.test(app), 'timeline renderer must exist');
assert(/timeline-error/.test(app) && /timeline-empty/.test(app) && /timeline-loading/.test(app), 'timeline must render loading/empty/error states');
assert(/change_kind/.test(app) && /evidence_ids/.test(app) && /first_seen/.test(app), 'timeline renderer must show API fields');
assert(!/未命名资产-/.test(app), 'adaptTimeline must not invent an asset name for a missing asset_key');
assert(/asset_key_missing/.test(app) && /change_kind_missing/.test(app), 'adaptTimeline must preserve missing asset_key/change_kind semantics');
assert(/change_kind:\s*rawChangeKind \|\| 'unknown'/.test(app), 'missing change_kind must render as unknown, not observed');
assert(/TIMELINE_KIND[\s\S]*unknown:\s*'待确认变化'/.test(app), 'unknown change_kind needs an explicit pending label');
assert(/missing_reason/.test(app) && /TIMELINE_MISSING/.test(app), 'no-sighting entries must expose an explicit missing reason');
assert(/缺失目击原因：\$\{TIMELINE_MISSING/.test(app), 'missing sighting reason must come from entry missing_reason');
assert(!/缺失目击原因：\$\{state\.timelineError\}/.test(app), 'transport/HTTP errors must not be labelled as missing sightings');
assert(/读取 \/api\/timeline 失败/.test(app) && /接口\/网络错误/.test(app), 'transport errors need a distinct error message');
assert(/账本尚无资产与目击记录/.test(app), 'empty timeline state must explain how to import/produce a ledger');

console.log('v2 frontend contract: PASS (three layers, read-only Answer, sighting trace rows, ledger proof, id reconciliation, Apple Glass timeline)');
