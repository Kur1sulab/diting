'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const tokens = fs.readFileSync(path.join(__dirname, 'tokens.css'), 'utf8');
const styles = fs.readFileSync(path.join(__dirname, 'style.css'), 'utf8');
const storageKey = 'jianwei:theme';
const migrationKey = 'jianwei:theme.v2';
const legacyKey = 'diting:theme';

// Run the real pre-paint script(s) declared in the document. Keep storage and
// lifecycle events controllable without adding a DOM or browser dependency.
function start({
  saved,
  marker,
  legacy,
  storageBlocked = false,
} = {}) {
  const window = new EventTarget();
  const document = new EventTarget();
  document.documentElement = { dataset: { theme: html.match(/<html\b[^>]*data-theme="([^"]+)"/)?.[1] } };
  const buttonMarkup = html.match(/<button\b[^>]*id="theme-toggle"[^>]*>/)?.[0];
  const button = new EventTarget();
  button.dataset = {};
  const attributes = new Map([['aria-pressed', buttonMarkup?.match(/aria-pressed="([^"]+)"/)?.[1]]]);
  button.hidden = /\bhidden\b/.test(buttonMarkup || '');
  button.setAttribute = (name, value) => attributes.set(name, value);
  document.readyState = 'loading';
  document.getElementById = (id) => id === 'theme-toggle' && buttonMarkup && document.readyState !== 'loading' ? button : null;

  const store = new Map();
  if (saved !== undefined) store.set(storageKey, saved);
  if (marker !== undefined) store.set(migrationKey, marker);
  if (legacy !== undefined) store.set(legacyKey, legacy);
  const localStorage = {
    getItem(key) {
      if (storageBlocked) throw new Error('storage is unavailable');
      return store.get(key) ?? null;
    },
    setItem(key, value) {
      if (storageBlocked) throw new Error('storage is unavailable');
      store.set(key, value);
    },
    removeItem(key) {
      if (storageBlocked) throw new Error('storage is unavailable');
      store.delete(key);
    },
  };
  window.localStorage = localStorage;
  window.matchMedia = () => ({ matches: true });
  const context = vm.createContext({ document, window, localStorage, matchMedia: window.matchMedia });
  const beforeCSS = html.split(/<link\b[^>]*rel="stylesheet"/)[0];
  for (const part of [beforeCSS, html.slice(beforeCSS.length)]) {
    for (const [, attrs, inline] of part.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
      if (!attrs || /\bsrc="\/theme\.js"/.test(attrs)) {
        vm.runInContext(attrs ? fs.readFileSync(path.join(__dirname, 'theme.js'), 'utf8') : inline, context);
      }
    }
  }
  return {
    get theme() { return document.documentElement.dataset.theme; },
    get saved() { return store.get(storageKey); },
    get mark() { return store.get(migrationKey); },
    get legacy() { return store.get(legacyKey) ?? null; },
    get pressed() { return attributes.get('aria-pressed'); },
    get label() { return attributes.get('aria-label') ?? buttonMarkup?.match(/aria-label="([^"]+)"/)?.[1]; },
    mount() {
      document.readyState = 'interactive';
      document.dispatchEvent(new Event('DOMContentLoaded'));
    },
    click() {
      assert(buttonMarkup && !button.hidden, 'the native theme button must be available');
      button.dispatchEvent(new Event('click'));
    },
    printEvent(name) { window.dispatchEvent(new Event(name)); },
  };
}

test('ships only dark and light with dark as the static default', () => {
  assert.match(html, /<html[^>]+data-theme="dark"/);
  assert.match(html, /<button[^>]+id="theme-toggle"[^>]+aria-pressed="false"/);
  assert.match(html, /深色/);
  assert.match(html, /浅色/);
  assert.ok(!/(?:data-theme|theme-label|value)=["']system["']/i.test(html + tokens));
  assert.doesNotMatch(html, /<button[^>]+id="theme-toggle"[^>]+\bhidden\b/);
  const scriptAt = html.indexOf(storageKey);
  const styleAt = html.indexOf('rel="stylesheet"');
  assert.ok(scriptAt >= 0 && styleAt > scriptAt, 'first-frame theme script must run before stylesheets');
});

test('bridges the fixed Apple Glass token contract in both themes', () => {
  const root = tokens.match(/:root\s*\{([\s\S]*?)\n\}/)?.[1];
  assert.ok(root, 'missing :root token block');
  const light = tokens.match(/\[data-theme="light"\]\s*\{([^}]+)\}/)?.[1];
  assert.ok(light, 'missing [data-theme="light"] token overrides');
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
  ]) {
    assert.ok(root.includes(`${role}: ${darkValue};`), `dark token ${role}: ${darkValue}`);
    assert.ok(light.includes(`${role}: ${lightValue};`), `light token ${role}: ${lightValue}`);
  }
});

test('real Apple Glass panels use blur(20px), 16px radius, no gradients or glow', () => {
  assert.match(tokens, /\.evidence-panel\s*\{[\s\S]*backdrop-filter: blur\(20px\)/);
  assert.match(tokens, /\.evidence-panel\s*\{[\s\S]*border-radius: 16px/);
  assert.doesNotMatch(tokens, /gradient\(/);
  assert.doesNotMatch(styles, /gradient\(/);
  const shadows = [...(tokens + styles).matchAll(/box-shadow\s*:\s*([^;]+);/g)].map((match) => match[1].trim());
  assert.ok(shadows.every((value) => /^none(?:\s*!important)?$/.test(value) || /^inset\s/.test(value)), `unexpected shadow declarations: ${shadows.join(', ')}`);
});

test('removes the superseded legacy offset layer and presents JIANWEI / 见微 as text', () => {
  const legacyTokens = {
    offset: ['--wi', 'ng-'].join(''),
    rule: ['brand-', 'rule'].join(''),
    texture: ['engra', 've'].join(''),
    attr: ['data-', 'word'].join(''),
  };
  assert.ok(!html.includes(legacyTokens.rule), 'index.html still carries the offset rule');
  assert.ok(!tokens.includes(legacyTokens.offset) && !styles.includes(legacyTokens.offset), 'legacy mask tokens remain');
  assert.ok(!tokens.includes(legacyTokens.rule) && !styles.includes(legacyTokens.rule), 'offset rule remains');
  assert.ok(!tokens.includes(legacyTokens.texture) && !styles.includes(legacyTokens.texture), 'texture layer remains');
  assert.ok(!html.includes(legacyTokens.attr), 'brand pseudo-element offset remains');
  assert.match(html, /<span class="brand-word">JIANWEI<\/span>/);
  assert.match(html, /见微/);
  assert.match(tokens, /\.brand-word\s*\{/);
  assert.ok(!tokens.includes(`attr(${legacyTokens.attr})`), 'brand wordmark must be plain text');
});

test('defaults to dark and migrates legacy diting:theme without clearing preferences', () => {
  const page = start();
  assert.equal(page.theme, 'dark');
  assert.equal(page.mark, '1');
  assert.equal(page.saved, 'dark');
  assert.equal(start({ saved: 'light' }).theme, 'light', 'existing new-key preference is preserved during migration');

  const legacyLight = start({ legacy: 'light' });
  assert.equal(legacyLight.theme, 'light', 'legacy diting:theme=light migrates to jianwei:theme');
  assert.equal(legacyLight.saved, 'light');
  assert.equal(legacyLight.legacy, null, 'old diting theme key is removed after migration');
  assert.equal(legacyLight.mark, '1');

  const legacyDark = start({ legacy: 'dark' });
  assert.equal(legacyDark.theme, 'dark');
  assert.equal(legacyDark.saved, 'dark');
  assert.equal(legacyDark.mark, '1');

  const legacyInvalid = start({ legacy: 'paper' });
  assert.equal(legacyInvalid.theme, 'dark');
  assert.equal(legacyInvalid.saved, 'dark');
  assert.equal(legacyInvalid.mark, '1');

  const legacyWins = start({ saved: 'dark', legacy: 'light' });
  assert.equal(legacyWins.theme, 'light', 'first migration reads legacy key before the marker exists');
  assert.equal(legacyWins.saved, 'light');
});

test('restores stored light before CSS once the migration marker exists', () => {
  const page = start({ saved: 'light', marker: '1' });
  assert.equal(page.theme, 'light');
  page.mount();
  assert.equal(page.theme, 'light');
  assert.equal(page.pressed, 'true');
});

test('invalid stored values fall back to dark even with the marker set', () => {
  assert.equal(start({ saved: 'system', marker: '1' }).theme, 'dark');
  assert.equal(start({ saved: '', marker: '1' }).theme, 'dark');
});

test('switches both ways and persists each choice under jianwei:theme', () => {
  const page = start({ marker: '1' });
  page.mount();
  assert.equal(page.pressed, 'false');
  page.click();
  assert.equal(page.theme, 'light');
  assert.equal(page.pressed, 'true');
  assert.equal(page.saved, 'light');
  page.click();
  assert.equal(page.theme, 'dark');
  assert.equal(page.pressed, 'false');
  assert.equal(page.saved, 'dark');
});

test('has a stable accessible name while pressed state changes', () => {
  const page = start({ marker: '1' });
  page.mount();
  assert.equal(page.label, '浅色主题');
  page.click();
  assert.equal(page.label, '浅色主题');
  assert.equal(page.pressed, 'true');
});

test('still switches for the current page when storage is blocked', () => {
  const page = start({ saved: 'light', marker: '1', storageBlocked: true });
  page.mount();
  assert.equal(page.theme, 'dark');
  page.click();
  assert.equal(page.theme, 'light');
  assert.equal(page.pressed, 'true');
});

test('prints on the light surface without persisting or losing the screen preference', () => {
  const page = start({ marker: '1' });
  page.mount();
  assert.equal(page.theme, 'dark');
  assert.equal(page.saved, 'dark');
  page.printEvent('beforeprint');
  assert.equal(page.theme, 'light', 'default dark prints light so text stays dark on white paper');
  assert.equal(page.saved, 'dark', 'print must not persist the temporary light theme');
  assert.equal(page.pressed, 'true');
  page.printEvent('afterprint');
  assert.equal(page.theme, 'dark');
  assert.equal(page.saved, 'dark');
  assert.equal(page.pressed, 'false');

  const lightPage = start({ saved: 'light', marker: '1' });
  lightPage.mount();
  lightPage.printEvent('beforeprint');
  assert.equal(lightPage.theme, 'light');
  assert.equal(lightPage.saved, 'light');
  lightPage.printEvent('afterprint');
  assert.equal(lightPage.theme, 'light');
  assert.equal(lightPage.saved, 'light');
  assert.equal(lightPage.pressed, 'true');
});