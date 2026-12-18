/* Jianwei theme controller. The inline head script paints the first frame;
 * this module wires the visible switch, migrates the legacy theme key once,
 * and keeps print on the light surface without overwriting the screen pref. */
(() => {
  'use strict';

  const STORAGE_KEY = 'jianwei:theme';
  const MIGRATION_KEY = 'jianwei:theme.v2';
  const LEGACY_KEY = 'diting:theme';
  const THEMES = new Set(['dark', 'light']);
  const root = document.documentElement;
  let screenTheme = null;

  function store() {
    try { return window.localStorage; } catch (_) { return null; }
  }

  function migrate(storage) {
    if (storage.getItem(MIGRATION_KEY) === '1') return;
    const legacy = storage.getItem(LEGACY_KEY);
    if (legacy === 'light' || legacy === 'dark') storage.setItem(STORAGE_KEY, legacy);
    storage.setItem(MIGRATION_KEY, '1');
    if (legacy !== null) storage.removeItem(LEGACY_KEY);
  }

  function storedTheme() {
    const storage = store();
    if (!storage) return 'dark';
    try {
      migrate(storage);
      const value = storage.getItem(STORAGE_KEY);
      return THEMES.has(value) ? value : 'dark';
    } catch (_) {
      return 'dark';
    }
  }

  function saveTheme(theme) {
    const storage = store();
    if (!storage) return;
    try { storage.setItem(STORAGE_KEY, theme); } catch (_) { /* private mode */ }
  }

  function updateToggle(theme) {
    const toggle = document.getElementById('theme-toggle');
    if (!toggle) return;
    toggle.dataset.theme = theme;
    toggle.setAttribute('aria-pressed', String(theme === 'light'));
    toggle.setAttribute('aria-label', '浅色主题');
    toggle.title = theme === 'light' ? '当前为浅色主题，点击切换到深色' : '当前为深色主题，点击切换到浅色';
  }

  function applyTheme(value, { persist = false } = {}) {
    const theme = THEMES.has(value) ? value : 'dark';
    root.dataset.theme = theme;
    updateToggle(theme);
    if (persist) saveTheme(theme);
    return theme;
  }

  function setupToggle() {
    const toggle = document.getElementById('theme-toggle');
    if (!toggle || toggle.dataset.bound === 'true') return;
    toggle.dataset.bound = 'true';
    updateToggle(root.dataset.theme);
    toggle.addEventListener('click', () => {
      applyTheme(root.dataset.theme === 'light' ? 'dark' : 'light', { persist: true });
    });
  }

  applyTheme(storedTheme());
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', setupToggle, { once: true });
  } else {
    setupToggle();
  }

  // Printing always renders the light surface on white paper; the screen
  // preference stays untouched and is restored after the print dialog.
  window.addEventListener('beforeprint', () => {
    screenTheme = root.dataset.theme === 'light' ? 'light' : 'dark';
    applyTheme('light');
  });
  window.addEventListener('afterprint', () => {
    applyTheme(screenTheme || storedTheme());
    screenTheme = null;
  });
})();