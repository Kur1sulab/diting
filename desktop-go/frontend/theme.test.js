'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const html = fs.readFileSync(path.join(__dirname, 'index.html'), 'utf8');
const boot = fs.readFileSync(path.join(__dirname, 'js/theme-boot.js'), 'utf8');
const themeJS = fs.readFileSync(path.join(__dirname, 'js/theme.js'), 'utf8');

const STORAGE_KEY = 'jianwei:theme';
const MIGRATION_KEY = 'jianwei:theme.v2';
const LEGACY_DITING = 'diting:theme';
const LEGACY_RECON = 'recon.theme';

// Run the real first-frame bootstrap and theme controller. Storage and the
// document lifecycle stay controllable without adding a browser dependency.
function start({
  saved,
  marker,
  legacyDiting,
  legacyRecon,
  storageBlocked = false,
} = {}) {
  const window = new EventTarget();
  const document = new EventTarget();
  document.documentElement = {
    dataset: { theme: html.match(/<html\b[^>]*data-theme="([^"]+)"/)?.[1] },
  };
  const buttonMarkup = html.match(/<button\b[^>]*id="theme-toggle"[^>]*>/)?.[0];
  const button = new EventTarget();
  button.dataset = {};
  button.title = '';
  const attributes = new Map([
    ['aria-pressed', buttonMarkup?.match(/aria-pressed="([^"]+)"/)?.[1]],
    ['aria-label', buttonMarkup?.match(/aria-label="([^"]+)"/)?.[1]],
  ]);
  button.hidden = /\bhidden\b/.test(buttonMarkup || '');
  button.setAttribute = (name, value) => attributes.set(name, value);
  document.readyState = 'loading';
  document.getElementById = (id) =>
    id === 'theme-toggle' && buttonMarkup && document.readyState !== 'loading'
      ? button
      : null;

  const store = new Map();
  if (saved !== undefined) store.set(STORAGE_KEY, saved);
  if (marker !== undefined) store.set(MIGRATION_KEY, marker);
  if (legacyDiting !== undefined) store.set(LEGACY_DITING, legacyDiting);
  if (legacyRecon !== undefined) store.set(LEGACY_RECON, legacyRecon);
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
  const context = vm.createContext({ document, window, localStorage });

  vm.runInContext(boot, context);
  vm.runInContext(themeJS, context);

  return {
    get theme() { return document.documentElement.dataset.theme; },
    get saved() { return store.get(STORAGE_KEY); },
    get mark() { return store.get(MIGRATION_KEY); },
    get legacyDiting() { return store.get(LEGACY_DITING) ?? null; },
    get legacyRecon() { return store.get(LEGACY_RECON) ?? null; },
    get pressed() { return attributes.get('aria-pressed'); },
    get label() { return attributes.get('aria-label'); },
    mount() {
      document.readyState = 'interactive';
      document.dispatchEvent(new Event('DOMContentLoaded'));
    },
    click() {
      assert.ok(buttonMarkup && !button.hidden, 'the native theme button must be available');
      button.dispatchEvent(new Event('click'));
    },
    printEvent(name) {
      window.dispatchEvent(new Event(name));
    },
  };
}

test('ships only dark and light with dark as the static default', () => {
  assert.match(html, /<html[^>]+data-theme="dark"/);
  assert.match(html, /<meta[^>]+name="color-scheme"[^>]+content="dark light"/);
  assert.match(html, /<button[^>]+id="theme-toggle"[^>]+aria-pressed="false"/);
  assert.match(html, /深色/);
  assert.match(html, /浅色/);
  assert.ok(!/(?:data-theme|theme-label|value)=["']system["']/i.test(html));
  assert.doesNotMatch(html, /<button[^>]+id="theme-toggle"[^>]+\bhidden\b/);

  const bootAt = html.indexOf('<script src="js/theme-boot.js"></script>');
  const styleAt = html.indexOf('rel="stylesheet"');
  assert.ok(bootAt >= 0 && styleAt > bootAt, 'theme bootstrap must run before stylesheets');
  assert.ok(
    html.indexOf('js/theme.js') > styleAt,
    'theme controller loads after the first paint bootstrap',
  );
});

test('defaults to dark and persists a fresh preference under jianwei:theme', () => {
  const page = start();
  assert.equal(page.theme, 'dark');
  assert.equal(page.saved, 'dark');
  assert.equal(page.mark, '1');
  assert.equal(page.legacyDiting, null);
  assert.equal(page.legacyRecon, null);
});

test('migrates legacy diting:theme and recon.theme once without clearing preferences', () => {
  const savedLight = start({ saved: 'light' });
  assert.equal(savedLight.theme, 'light', 'existing new-key preference is preserved during migration');
  assert.equal(savedLight.saved, 'light');
  assert.equal(savedLight.mark, '1');

  const legacyLight = start({ legacyDiting: 'light' });
  assert.equal(legacyLight.theme, 'light', 'legacy diting:theme=light migrates to jianwei:theme');
  assert.equal(legacyLight.saved, 'light');
  assert.equal(legacyLight.legacyDiting, null, 'old diting theme key is removed after migration');
  assert.equal(legacyLight.mark, '1');

  const reconLight = start({ legacyRecon: 'light' });
  assert.equal(reconLight.theme, 'light', 'documented desktop proposal key recon.theme migrates too');
  assert.equal(reconLight.saved, 'light');
  assert.equal(reconLight.legacyRecon, null, 'old recon.theme key is removed after migration');
  assert.equal(reconLight.mark, '1');

  const legacyDark = start({ legacyDiting: 'dark' });
  assert.equal(legacyDark.theme, 'dark');
  assert.equal(legacyDark.saved, 'dark');
  assert.equal(legacyDark.mark, '1');

  const legacyInvalid = start({ legacyDiting: 'paper' });
  assert.equal(legacyInvalid.theme, 'dark');
  assert.equal(legacyInvalid.saved, 'dark');
  assert.equal(legacyInvalid.mark, '1');
  assert.equal(legacyInvalid.legacyDiting, null);

  const legacyWins = start({ saved: 'dark', legacyDiting: 'light' });
  assert.equal(legacyWins.theme, 'light', 'first migration reads legacy key before the marker exists');
  assert.equal(legacyWins.saved, 'light');
});

test('restores stored light before paint once the migration marker exists', () => {
  const page = start({ saved: 'light', marker: '1' });
  assert.equal(page.theme, 'light');
  page.mount();
  assert.equal(page.theme, 'light');
  assert.equal(page.pressed, 'true');
  assert.equal(page.label, '浅色主题');
});

test('invalid stored values fall back to dark even with the marker set', () => {
  assert.equal(start({ saved: 'system', marker: '1' }).theme, 'dark');
  assert.equal(start({ saved: '', marker: '1' }).theme, 'dark');
});

test('ignores legacy keys after the migration marker exists', () => {
  const page = start({ saved: 'dark', marker: '1', legacyDiting: 'light' });
  assert.equal(page.theme, 'dark');
  assert.equal(page.legacyDiting, 'light', 'post-migration legacy key is left untouched');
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