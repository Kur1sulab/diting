/* Diting's two-state paper/screen theme. The inline head script handles the
 * first paint; this module wires the control and print temporarily uses paper. */
(() => {
  'use strict';

  const STORAGE_KEY = 'diting:theme';
  const THEMES = new Set(['dark', 'light']);
  const root = document.documentElement;
  let screenTheme = null;

  function storedTheme() {
    try {
      const value = window.localStorage.getItem(STORAGE_KEY);
      return THEMES.has(value) ? value : 'dark';
    } catch (_) {
      return 'dark';
    }
  }

  function saveTheme(theme) {
    try { window.localStorage.setItem(STORAGE_KEY, theme); } catch (_) { /* private mode */ }
  }

  function updateToggle(theme) {
    const toggle = document.getElementById('theme-toggle');
    if (!toggle) return;
    toggle.dataset.theme = theme;
    toggle.setAttribute('aria-pressed', String(theme === 'light'));
    const label = '浅色主题';
    toggle.setAttribute('aria-label', label);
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

  window.addEventListener('beforeprint', () => {
    screenTheme = root.dataset.theme;
    applyTheme('light');
  });
  window.addEventListener('afterprint', () => {
    applyTheme(screenTheme || storedTheme());
    screenTheme = null;
  });
})();
