/* Jianwei theme bootstrap. Runs synchronously in <head> before stylesheets
 * (CSP script-src 'self' forbids inline scripts) so the first frame paints
 * dark/light without a flash. Migrates legacy keys once into jianwei:theme. */
(function () {
  "use strict";

  var KEY = "jianwei:theme";
  var MARK = "jianwei:theme.v2";
  var LEGACY_KEYS = ["diting:theme", "recon.theme"];

  function isTheme(value) { return value === "dark" || value === "light"; }

  var theme = "dark";
  try {
    var store = window.localStorage;
    var saved = null;
    if (store.getItem(MARK) !== "1") {
      for (var i = 0; i < LEGACY_KEYS.length; i++) {
        var legacy = store.getItem(LEGACY_KEYS[i]);
        if (isTheme(legacy)) { saved = legacy; break; }
      }
      if (saved === null) saved = store.getItem(KEY);
      if (isTheme(saved)) store.setItem(KEY, saved);
      store.setItem(MARK, "1");
      for (var j = 0; j < LEGACY_KEYS.length; j++) {
        if (store.getItem(LEGACY_KEYS[j]) !== null) store.removeItem(LEGACY_KEYS[j]);
      }
    } else {
      saved = store.getItem(KEY);
    }
    if (isTheme(saved)) theme = saved;
    store.setItem(KEY, theme);
  } catch (_) {
    theme = "dark";
  }
  document.documentElement.dataset.theme = theme;
})();