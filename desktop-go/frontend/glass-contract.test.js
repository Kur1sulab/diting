'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const dir = __dirname;
const html = fs.readFileSync(path.join(dir, 'index.html'), 'utf8');
const tokens = fs.readFileSync(path.join(dir, 'css/tokens.css'), 'utf8');
const styles = fs.readFileSync(path.join(dir, 'css/app.css'), 'utf8');
const themeJS = fs.readFileSync(path.join(dir, 'js/theme.js'), 'utf8');
const bootJS = fs.readFileSync(path.join(dir, 'js/theme-boot.js'), 'utf8');
const design = fs.readFileSync(path.join(dir, 'DESIGN.md'), 'utf8');

function block(css, selector) {
  const match = css.match(new RegExp(`(?:^|\\n)${selector.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\s*\\{([^{}]*)\\}`));
  assert.ok(match, `missing ${selector} block`);
  return match[1];
}

function walkFiles(root, out = []) {
  for (const entry of fs.readdirSync(root, { withFileTypes: true })) {
    if (entry.name === 'node_modules' || entry.name.startsWith('.')) continue;
    const full = path.join(root, entry.name);
    if (entry.isDirectory()) walkFiles(full, out);
    else if (/\.(html|css|js|md)$/.test(entry.name) && !entry.name.endsWith('.test.js')) out.push(full);
  }
  return out;
}

test('brands the desktop shell as Jianwei/见微 and removes the old Diting title', () => {
  assert.match(html, /<html lang="zh-CN" data-theme="dark">/);
  assert.match(html, /<meta name="color-scheme" content="dark light">/);
  assert.match(html, /<title>见微 Jianwei · 信息收集工具<\/title>/);
  assert.match(html, /<span class="brand-word">JIANWEI<\/span>/);
  assert.match(html, /<span class="brand-cn">见微<\/span>/);
  assert.ok(!html.includes('谛听'), 'index.html still carries the old 谛听 brand');
  assert.ok(!html.includes('Diting'), 'index.html still carries the old Diting wordmark');
  assert.ok(!html.includes('brand-mark'), 'the old sonar brand mark must be removed');
  assert.ok(!html.includes('data-artex'), 'index.html still binds the artex visual bridge');
});

test('deletes the artex bridge assets and does not reference them', () => {
  for (const removed of ['css/artex.css', 'css/artex-diting.css']) {
    assert.ok(!fs.existsSync(path.join(dir, removed)), `${removed} must be deleted`);
    const name = path.basename(removed);
    assert.ok(!html.includes(name), `index.html still links ${name}`);
    assert.ok(!styles.includes(name), `app.css still imports ${name}`);
    assert.ok(!tokens.includes(name), `tokens.css still references ${name}`);
  }
});

test('has no old visual-language residue in shipped frontend files', () => {
  const legacyTokens = {
    artex: 'art' + 'ex',
    artexToken: '--a-' + 'bg',
    diting: '谛' + '听',
    slate: 'Slate ' + 'Sonar',
    sonar: '声' + '呐',
    cyan: '青' + '鹤',
    dotGrid: '--dot-' + 'grid',
    zebra: 'zeb' + 'ra',
    gradient: 'grad' + 'ient(',
    clipPath: 'clip-' + 'path',
    brandMark: 'brand-' + 'mark',
    engrave: 'engra' + 've',
  };
  for (const file of walkFiles(dir)) {
    const text = fs.readFileSync(file, 'utf8');
    for (const [label, token] of Object.entries(legacyTokens)) {
      assert.ok(!text.includes(token), `${path.relative(dir, file)} still carries old visual residue (${label})`);
    }
  }
});

test('bridges the fixed Apple Glass token contract in both themes', () => {
  const root = tokens.match(/:root\s*\{([\s\S]*?)\n\}/)?.[1];
  assert.ok(root, 'missing :root token block');
  const light = tokens.match(/\[data-theme="light"\]\s*\{([^}]+)\}/)?.[1];
  assert.ok(light, 'missing [data-theme="light"] token overrides');
  assert.match(root, /color-scheme:\s*dark/);
  assert.match(light, /color-scheme:\s*light/);

  for (const [role, darkValue, lightValue] of [
    ['--glass-bg', '#0F1217', '#F6F7F9'],
    ['--glass-panel', 'rgba(26,30,38,.86)', 'rgba(255,255,255,.86)'],
    ['--glass-panel-strong', 'rgba(30,34,43,.94)', 'rgba(255,255,255,.96)'],
    ['--glass-panel-solid', '#1C2029', '#FFFFFF'],
    ['--glass-line', 'rgba(242,244,248,.16)', 'rgba(17,24,39,.16)'],
    ['--glass-line-strong', 'rgba(242,244,248,.32)', 'rgba(17,24,39,.30)'],
    ['--glass-text', '#F4F6FA', '#111827'],
    ['--glass-muted', '#BAC2CF', '#4B5563'],
    ['--glass-faint', '#8E97A6', '#5B6472'],
    ['--glass-accent', '#5AA9FF', '#0B5CCC'],
    ['--glass-accent-hover', '#8BC4FF', '#08479D'],
    ['--glass-inverse-text', '#FFFFFF', '#FFFFFF'],
    ['--glass-ok', '#3DD68C', '#0F7B4A'],
    ['--glass-warn', '#F0B54A', '#8A5A00'],
    ['--glass-danger', '#FF6B6B', '#B42318'],
  ]) {
    assert.ok(root.includes(`${role}: ${darkValue};`), `dark token ${role}: ${darkValue}`);
    assert.ok(light.includes(`${role}: ${lightValue};`), `light token ${role}: ${lightValue}`);
  }
  assert.match(root, /--glass-blur:\s*blur\(20px\)/);
  assert.match(root, /--glass-radius-panel:\s*16px/);
  assert.match(root, /--glass-radius-control:\s*10px/);
  assert.match(root, /--glass-radius-tag:\s*8px/);
  assert.match(root, /--density:\s*16px/);
  assert.match(root, /--pad:\s*16px/);
  assert.match(root, /--gutter:\s*16px/);
});

test('uses pure backgrounds, translucent glass panels, blur(20px) and 16px desktop density', () => {
  const body = block(styles, 'body');
  assert.match(body, /background:\s*var\(--glass-bg\)/);
  const content = block(styles, '.content');
  assert.match(content, /background:\s*var\(--glass-bg\)/);
  assert.ok(!/background-image/.test(content), 'desktop content must sit on a pure background');

  const panel = block(styles, '.panel');
  assert.match(panel, /background:\s*var\(--glass-panel\)/);
  assert.match(panel, /border-radius:\s*var\(--glass-radius-panel\)/);
  assert.match(panel, /padding:\s*var\(--pad\)/);
  assert.match(panel, /-webkit-backdrop-filter:\s*blur\(20px\)/);
  assert.match(panel, /backdrop-filter:\s*blur\(20px\)/);

  for (const selector of ['.sidebar', '.topbar', '.stat-card']) {
    const css = block(styles, selector);
    assert.match(css, /backdrop-filter:\s*blur\(20px\)/, `${selector} must share the glass blur`);
  }
  assert.match(block(styles, '.theme-toggle'), /border-radius:\s*var\(--glass-radius-control\)/);
});

test('forbids gradients, glow shadows and external resources', () => {
  assert.doesNotMatch(tokens, /gradient\(/);
  assert.doesNotMatch(styles, /gradient\(/);
  const shadows = [...(tokens + styles).matchAll(/box-shadow\s*:\s*([^;]+);/g)].map((m) => m[1].trim());
  assert.ok(
    shadows.every((value) => /^none(?:\s*!important)?$/.test(value) || /^inset\s/.test(value)),
    `unexpected shadow declarations: ${shadows.join(', ')}`,
  );
  assert.doesNotMatch(tokens + styles + html, /url\(\s*['"]?https?:/);
  assert.doesNotMatch(tokens + styles, /@import\s+url\(\s*['"]?https?:/);
});

test('keeps the strict CSP and loads the theme bootstrap before stylesheets', () => {
  assert.match(html, /http-equiv="Content-Security-Policy"/);
  assert.match(html, /script-src 'self'/);
  assert.match(html, /style-src 'self'/);
  assert.ok(!html.includes('style="'), 'CSP style-src self forbids inline styles');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'CSP script-src self forbids inline scripts');

  const bootAt = html.indexOf('<script src="js/theme-boot.js"></script>');
  const tokensAt = html.indexOf('<link rel="stylesheet" href="css/tokens.css">');
  const appAt = html.indexOf('<link rel="stylesheet" href="css/app.css">');
  assert.ok(bootAt >= 0, 'external first-frame bootstrap script is required');
  assert.ok(tokensAt > bootAt && appAt > tokensAt, 'bootstrap must precede tokens.css and app.css');
});

test('wires the topbar theme toggle to dark/light persistence and migration', () => {
  const toggle = html.match(/<button[^>]*id="theme-toggle"[^>]*>/)?.[0] || '';
  assert.ok(toggle, 'missing #theme-toggle');
  assert.match(toggle, /aria-pressed="false"/);
  assert.ok(!/\bhidden\b/.test(toggle), 'theme toggle must be visible');
  assert.match(html, /<span[^>]*data-theme-label="dark">深色<\/span>/);
  assert.match(html, /<span[^>]*data-theme-label="light">浅色<\/span>/);

  for (const text of [bootJS, themeJS]) {
    assert.match(text, /jianwei:theme/);
    assert.match(text, /jianwei:theme\.v2/);
  }
  assert.match(bootJS, /document\.documentElement\.dataset\.theme/);
  assert.match(bootJS, /diting:theme/);
  assert.match(bootJS, /recon\.theme/);
  assert.match(themeJS, /diting:theme/);
  assert.match(themeJS, /theme-toggle/);
  assert.match(themeJS, /aria-pressed/);
  assert.match(themeJS, /localStorage/);
});

test('keeps API wiring, view scripts and every referenced element id', () => {
  for (const script of [
    'js/api.js',
    'js/theme.js',
    'js/app.js',
    'js/views/tasks.js',
    'js/views/new.js',
    'js/views/detail.js',
    'js/views/evidence.js',
    'js/views/settings.js',
  ]) {
    assert.ok(html.includes(`<script src="${script}"></script>`), `index.html missing ${script}`);
  }
  const api = fs.readFileSync(path.join(dir, 'js/api.js'), 'utf8');
  for (const endpoint of ['/api/env', '/api/scans', '/stop', '/evidence']) {
    assert.ok(api.includes(endpoint), `api.js lost endpoint ${endpoint}`);
  }

  const htmlIds = new Set([...html.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
  const jsFiles = ['js/app.js', 'js/api.js', ...fs.readdirSync(path.join(dir, 'js/views')).map((f) => `js/views/${f}`)];
  const allJS = jsFiles.map((f) => fs.readFileSync(path.join(dir, f), 'utf8')).join('\n');
  const refs = new Set([...allJS.matchAll(/getElementById\("([^"]+)"\)/g)].map((m) => m[1]));
  const dynamicIds = new Set([...allJS.matchAll(/id="([^"]+)"/g)].map((m) => m[1]));
  const orphans = [...refs].filter((id) => !htmlIds.has(id) && !dynamicIds.has(id));
  assert.equal(orphans.length, 0, `JS references missing element ids: ${orphans.join(', ')}`);

  for (const id of ['backendStatus', 'backendDot', 'backendText', 'offlineBanner', 'viewTitle', 'taskStats', 'newScanForm', 'detailBody', 'evTaskSelect', 'envCheck']) {
    assert.ok(htmlIds.has(id), `index.html lost technical hook #${id}`);
  }
});

test('documents the Jianwei Apple Glass desktop contract without legacy visuals', () => {
  assert.match(design, /Jianwei|见微/);
  assert.match(design, /Apple Glass/);
  assert.match(design, /jianwei:theme/);
  assert.match(design, /16px/);
  assert.ok(!design.includes(['Slate ', 'Sonar'].join('')), 'DESIGN.md still describes the old visual system');
  assert.ok(!design.includes('谛' + '听'), 'DESIGN.md still carries the old brand');
  assert.ok(!design.includes('art' + 'ex'), 'DESIGN.md still carries the artex bridge');
});