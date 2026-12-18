/* Jianwei theme controller. theme-boot.js paints the first frame; this module
 * wires the visible switch, migrates legacy theme keys once, and keeps print
 * on the light surface without overwriting the screen preference. */
(function () {
  "use strict";

  var STORAGE_KEY = "jianwei:theme";
  var MIGRATION_KEY = "jianwei:theme.v2";
  var LEGACY_KEYS = ["diting:theme", "recon.theme"];
  var root = document.documentElement;
  var screenTheme = null;

  function isTheme(value) { return value === "dark" || value === "light"; }

  function store() {
    try { return window.localStorage; } catch (_) { return null; }
  }

  function migrate(storage) {
    if (storage.getItem(MIGRATION_KEY) === "1") return;
    for (var i = 0; i < LEGACY_KEYS.length; i++) {
      var legacy = storage.getItem(LEGACY_KEYS[i]);
      if (isTheme(legacy)) { storage.setItem(STORAGE_KEY, legacy); break; }
    }
    storage.setItem(MIGRATION_KEY, "1");
    for (var j = 0; j < LEGACY_KEYS.length; j++) {
      if (storage.getItem(LEGACY_KEYS[j]) !== null) storage.removeItem(LEGACY_KEYS[j]);
    }
  }

  function storedTheme() {
    var storage = store();
    if (!storage) return "dark";
    try {
      migrate(storage);
      var value = storage.getItem(STORAGE_KEY);
      return isTheme(value) ? value : "dark";
    } catch (_) {
      return "dark";
    }
  }

  function saveTheme(theme) {
    var storage = store();
    if (!storage) return;
    try { storage.setItem(STORAGE_KEY, theme); } catch (_) { /* private mode */ }
  }

  function updateToggle(theme) {
    var toggle = document.getElementById("theme-toggle");
    if (!toggle) return;
    toggle.dataset.theme = theme;
    toggle.setAttribute("aria-pressed", String(theme === "light"));
    toggle.setAttribute("aria-label", "浅色主题");
    toggle.title = theme === "light" ? "当前为浅色主题，点击切换到深色" : "当前为深色主题，点击切换到浅色";
  }

  function applyTheme(value, opts) {
    var persist = opts && opts.persist;
    var theme = isTheme(value) ? value : "dark";
    root.dataset.theme = theme;
    updateToggle(theme);
    if (persist) saveTheme(theme);
    return theme;
  }

  function setupToggle() {
    var toggle = document.getElementById("theme-toggle");
    if (!toggle || toggle.dataset.bound === "true") return;
    toggle.dataset.bound = "true";
    updateToggle(root.dataset.theme);
    toggle.addEventListener("click", function () {
      applyTheme(root.dataset.theme === "light" ? "dark" : "light", { persist: true });
    });
  }

  applyTheme(storedTheme());
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", setupToggle, { once: true });
  } else {
    setupToggle();
  }

  // Printing renders on the light surface on white paper; the screen
  // preference stays untouched and is restored after the print dialog.
  window.addEventListener("beforeprint", function () {
    screenTheme = root.dataset.theme === "light" ? "light" : "dark";
    applyTheme("light");
  });
  window.addEventListener("afterprint", function () {
    applyTheme(screenTheme || storedTheme());
    screenTheme = null;
  });
})();