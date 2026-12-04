'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const tokens = fs.readFileSync(path.join(__dirname, 'tokens.css'), 'utf8');
const styles = fs.readFileSync(path.join(__dirname, 'style.css'), 'utf8');
const storageKey = 'diting:theme';

// Run the real pre-paint script(s) declared in the document. Keep storage and
// lifecycle events controllable without adding a DOM or browser dependency.
function start(saved, { storageBlocked = false } = {}) {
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

  const store = new Map(saved === undefined ? [] : [[storageKey, saved]]);
  const localStorage = {
    getItem(key) {
      if (storageBlocked) throw new Error('storage is unavailable');
      return store.get(key) ?? null;
    },
    setItem(key, value) {
      if (storageBlocked) throw new Error('storage is unavailable');
      store.set(key, value);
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

test('has a two-state, border-only switch and no third theme', () => {
  assert.match(html, /<button[^>]+id="theme-toggle"[^>]+aria-pressed="false"/);
  assert.match(html, /深色/);
  assert.match(html, /浅色/);
  assert.ok(!/(?:data-theme|theme-label|value)=["']system["']/i.test(html + tokens));
  assert.match(styles, /\.theme-toggle[^{]*\{[\s\S]*border:\s*1px solid var\(--line-strong\)/);
  assert.match(styles, /\.theme-toggle[^{]*\{[\s\S]*background:\s*transparent/);
  assert.doesNotMatch(html, /<button[^>]+id="theme-toggle"[^>]+\bhidden\b/);
  assert.match(html, /<link rel="stylesheet" href="\/tokens\.css">[\s\S]*<script src="\/theme\.js"><\/script>/);
});

test('keeps the paper palette in the light theme token layer', () => {
  const paper = tokens.match(/\[data-theme="light"\]\s*\{([^}]+)\}/)?.[1];
  assert.ok(paper, 'missing paper token overrides');
  for (const [role, value] of Object.entries({
    '--paper': '#f6f4ef', '--surface-2': '#fbfaf7', '--ink': '#12141a',
    '--ink-2': '#4a4f58', '--ink-3': '#6d737c', '--ink-blue': '#1e05e6',
    '--line': 'rgba(18, 20, 26, .16)', '--line-strong': 'rgba(18, 20, 26, .32)',
    '--brand-blend': 'multiply', '--brand-green-opacity': '.22', '--brand-red-opacity': '.22',
    '--brand-rule-shadow': 'none',
  })) {
    assert.ok(paper.includes(`${role}: ${value};`), `missing paper token ${role}: ${value}`);
  }
});

test('has no screen-only hardcoded overlays or shadows in the light path', () => {
  assert.doesNotMatch(styles, /rgba\(11,\s*13,\s*18,\s*\.82\)/);
  assert.doesNotMatch(styles, /border-color:\s*rgba\(58,\s*109,\s*13/);
  assert.doesNotMatch(styles, /border-color:\s*rgba\(108,\s*8,\s*13/);
  const shadows = [...styles.matchAll(/box-shadow\s*:\s*([^;]+);/g)].map((match) => match[1].trim());
  assert.ok(shadows.every((value) => /^none(?:\s*!important)?$/.test(value)), `unexpected shadow declarations: ${shadows.join(', ')}`);
});

test('keeps paper texture discrete and removes gradient/shadow decoration in light mode', () => {
  const paper = tokens.match(/\[data-theme="light"\]\s*\{([^}]+)\}/)[1];
  for (const role of ['engrave-dot', 'brand-rule-dot', 'mask-fade']) {
    assert.match(paper, new RegExp(`--${role}: url\\("data:image/svg\\+xml`));
  }
  assert.match(paper, /--engrave-dot:[^;]+width='4' height='4'[^;]+width='1' height='1' fill='%2312141a' fill-opacity='\.08'/);
  assert.doesNotMatch(paper, /gradient\(/);
});

test('defaults to dark without a valid preference, even if the OS is light', () => {
  assert.equal(start().theme, 'dark');
  assert.equal(start('system').theme, 'dark');
});

test('restores stored light before CSS and does not reset it on mount', () => {
  const page = start('light');
  assert.equal(page.theme, 'light');
  page.mount();
  assert.equal(page.theme, 'light');
  assert.equal(page.pressed, 'true');
});

test('switches both ways and persists each choice', () => {
  const page = start();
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
  const page = start();
  page.mount();
  assert.equal(page.label, '浅色主题');
  page.click();
  assert.equal(page.label, '浅色主题');
  assert.equal(page.pressed, 'true');
});

test('still switches for the current page when storage is blocked', () => {
  const page = start('light', { storageBlocked: true });
  page.mount();
  assert.equal(page.theme, 'dark');
  page.click();
  assert.equal(page.theme, 'light');
  assert.equal(page.pressed, 'true');
});

test('prints on paper without storing or losing the screen preference', () => {
  const page = start('dark');
  page.mount();
  page.printEvent('beforeprint');
  assert.equal(page.theme, 'light');
  assert.equal(page.saved, 'dark');
  page.printEvent('afterprint');
  assert.equal(page.theme, 'dark');
  assert.equal(page.pressed, 'false');
});
