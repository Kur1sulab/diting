'use strict';

// Restrained readability contract for the shipped Jianwei desktop WebView.
// Computes real WCAG contrast from css/tokens.css (panel composited over bg)
// and pins body-copy size/leading, dense desktop rhythm and error states.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const tokens = fs.readFileSync(path.join(__dirname, 'css/tokens.css'), 'utf8');
const styles = fs.readFileSync(path.join(__dirname, 'css/app.css'), 'utf8');

const rootBlock = tokens.match(/:root\s*\{([\s\S]*?)\n\}/)?.[1];
const lightBlock = tokens.match(/\[data-theme="light"\]\s*\{([^}]+)\}/)?.[1];
assert.ok(rootBlock && lightBlock, 'missing theme token blocks');

function tokenMap(block) {
  const map = {};
  for (const match of block.matchAll(/--([\w-]+):\s*([^;]+);/g)) map[match[1]] = match[2].trim();
  return map;
}

const dark = tokenMap(rootBlock);
const light = tokenMap(lightBlock);
const themes = { dark, light };

function parseColor(value) {
  const hex = /^#([0-9a-f]{6})$/i.exec(value.trim());
  if (hex) {
    const n = parseInt(hex[1], 16);
    return { r: (n >> 16) & 255, g: (n >> 8) & 255, b: n & 255, a: 1 };
  }
  const rgba = /^rgba?\(([^)]+)\)$/i.exec(value.trim());
  if (rgba) {
    const parts = rgba[1].split(',').map((part) => part.trim());
    return {
      r: Number(parts[0]),
      g: Number(parts[1]),
      b: Number(parts[2]),
      a: parts.length > 3 ? Number(parts[3]) : 1,
    };
  }
  throw new Error(`unsupported color value: ${value}`);
}

function composite(fgValue, bgValue) {
  const fg = parseColor(fgValue);
  const bg = parseColor(bgValue);
  return {
    r: fg.a * fg.r + (1 - fg.a) * bg.r,
    g: fg.a * fg.g + (1 - fg.a) * bg.g,
    b: fg.a * fg.b + (1 - fg.a) * bg.b,
    a: 1,
  };
}

function luminance(color) {
  const channel = (c) => {
    const v = c / 255;
    return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4;
  };
  return 0.2126 * channel(color.r) + 0.7152 * channel(color.g) + 0.0722 * channel(color.b);
}

function contrast(fg, bg) {
  const a = luminance(fg);
  const b = luminance(bg);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

function leafRules(css) {
  const out = [];
  let i = 0;
  while (i < css.length) {
    const open = css.indexOf('{', i);
    if (open === -1) break;
    const prelude = css
      .slice(i, open)
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .trim()
      .replace(/\s+/g, ' ');
    let depth = 1;
    let j = open + 1;
    while (j < css.length && depth > 0) {
      if (css[j] === '{') depth += 1;
      else if (css[j] === '}') depth -= 1;
      j += 1;
    }
    const body = css.slice(open + 1, j - 1);
    if (prelude.startsWith('@')) out.push(...leafRules(body));
    else out.push([prelude, body]);
    i = j;
  }
  return out;
}

function cssBlock(css, selector) {
  for (const [prelude, body] of leafRules(css)) {
    if (prelude === selector) return body;
  }
  assert.fail(`missing ${selector} block`);
}

function px(value, map) {
  const raw = String(value).trim();
  const literal = /^([\d.]+)px$/.exec(raw);
  if (literal) return Number(literal[1]);
  const rem = /^([\d.]+)rem$/.exec(raw);
  if (rem) return Number(rem[1]) * 16;
  const ref = /^var\(--([\w-]+)\)$/.exec(raw);
  if (ref) return px(map[ref[1]], map);
  throw new Error(`cannot resolve font size: ${raw}`);
}

function declaration(blockText, name) {
  const match = blockText.match(new RegExp(`(?:^|[\\s;])${name}:\\s*([^;]+);`));
  assert.ok(match, `missing ${name} declaration`);
  return match[1].trim();
}

test('real WCAG contrast holds for composited glass panels in dark and light', () => {
  for (const [theme, tokensFor] of Object.entries(themes)) {
    const panel = composite(tokensFor['glass-panel'], tokensFor['glass-bg']);
    const strong = composite(tokensFor['glass-panel-strong'], tokensFor['glass-bg']);
    const solid = parseColor(tokensFor['glass-panel-solid']);

    for (const [surfaceName, surface] of [['panel', panel], ['solid', solid]]) {
      const text = contrast(parseColor(tokensFor['glass-text']), surface);
      const muted = contrast(parseColor(tokensFor['glass-muted']), surface);
      const faint = contrast(parseColor(tokensFor['glass-faint']), surface);
      const accent = contrast(parseColor(tokensFor['glass-accent']), surface);
      assert.ok(text >= 10, `${theme} ${surfaceName}: text contrast ${text.toFixed(2)} < 10`);
      assert.ok(muted >= 6, `${theme} ${surfaceName}: muted contrast ${muted.toFixed(2)} < 6`);
      assert.ok(faint >= 4.5, `${theme} ${surfaceName}: faint contrast ${faint.toFixed(2)} < 4.5`);
      assert.ok(accent >= 4.5, `${theme} ${surfaceName}: accent contrast ${accent.toFixed(2)} < 4.5`);
    }

    for (const [state, token] of [['ok', 'glass-ok'], ['warn', 'glass-warn'], ['danger', 'glass-danger']]) {
      for (const [surfaceName, surface] of [['panel', panel], ['strong', strong]]) {
        const ratio = contrast(parseColor(tokensFor[token]), surface);
        assert.ok(ratio >= 4.5, `${theme} ${surfaceName}: ${state} contrast ${ratio.toFixed(2)} < 4.5`);
      }
    }
  }
});

test('panels are mostly opaque and fall back to the solid surface', () => {
  for (const [theme, tokensFor] of Object.entries(themes)) {
    const panel = parseColor(tokensFor['glass-panel']);
    const strong = parseColor(tokensFor['glass-panel-strong']);
    assert.ok(panel.a >= 0.8, `${theme} panel alpha ${panel.a} < 0.8`);
    assert.ok(strong.a >= 0.9, `${theme} strong panel alpha ${strong.a} < 0.9`);
    assert.match(tokensFor['glass-panel-solid'], /^#[0-9A-F]{6}$/i, `${theme} solid panel must be opaque`);
  }
  const lightAt = tokens.indexOf('[data-theme="light"]');
  const supportsAt = tokens.indexOf('@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px)))');
  assert.ok(supportsAt > lightAt, 'fallback must come after the light theme block');
  assert.match(
    tokens.slice(supportsAt),
    /@supports not[\s\S]*--glass-panel:\s*var\(--glass-panel-solid\);[\s\S]*--glass-panel-strong:\s*var\(--glass-panel-solid\);/,
  );
  const reducedAt = tokens.indexOf('@media (prefers-reduced-transparency: reduce)');
  assert.ok(reducedAt > supportsAt, 'missing prefers-reduced-transparency fallback');
  assert.match(
    tokens.slice(reducedAt),
    /@media \(prefers-reduced-transparency: reduce\)\s*\{[\s\S]*--glass-panel:\s*var\(--glass-panel-solid\);[\s\S]*--glass-panel-strong:\s*var\(--glass-panel-solid\);/,
  );
});

test('body copy is 15px with relaxed leading while UI text stays at least 12px', () => {
  assert.equal(px(dark['text-sm'], dark), 14);
  assert.equal(px(dark['text-md'], dark), 15);
  assert.ok(px(dark['text-xs'], dark) >= 12, '--text-xs must stay at least 12px');
  assert.ok(Number(dark['leading-body']) >= 1.5, '--leading-body must be at least 1.5');

  const body = cssBlock(styles, 'body');
  const bodySize = px(declaration(body, 'font-size'), dark);
  assert.ok(bodySize >= 14 && bodySize <= 16, `body font-size ${bodySize}px outside 14–16px`);
  assert.equal(declaration(body, 'line-height'), 'var(--leading-body)');

  for (const [selector, minimum] of [
    ['.nav-item', 14],
    ['.btn', 14],
    ['.input', 14],
    ['.form-row label', 14],
    ['.kv-grid', 14],
    ['.chip', 12],
  ]) {
    const size = px(declaration(cssBlock(styles, selector), 'font-size'), dark);
    assert.ok(size >= minimum && size <= 16, `${selector} font-size ${size}px outside ${minimum}–16px`);
  }

  const literalSizes = [...`${tokens}\n${styles}`.matchAll(/font-size:\s*([\d.]+)px/g)].map((match) => Number(match[1]));
  const micro = literalSizes.filter((size) => size < 12);
  assert.deepEqual(micro, [], `no literal font-size below 12px: ${micro.join(', ')}`);
});

test('keeps dense desktop rhythm', () => {
  assert.equal(dark['density'], '16px');
  assert.equal(dark['gutter'], '16px');
  assert.equal(dark['pad'], '16px');
  assert.equal(dark['row'], '34px');
  assert.equal(dark['control-min'], '34px');
  assert.equal(dark['w-side'], '224px');

  assert.match(declaration(cssBlock(styles, '.app'), 'grid-template-columns'), /var\(--w-side\) 1fr/);
  assert.equal(declaration(cssBlock(styles, '.panel'), 'padding'), 'var(--pad)');
  assert.match(declaration(cssBlock(styles, '.content'), 'padding'), /var\(--gutter\)/);

  const cell = cssBlock(styles, 'table.data td');
  assert.equal(declaration(cell, 'line-height'), 'var(--leading-ui)');
  assert.ok(Number(dark['leading-ui']) <= 1.4, 'table line-height must stay compact for 34px rows');
  assert.match(declaration(cell, 'padding'), /^7px 10px$/, 'table rows must keep the dense 34px rhythm');
});

test('error, offline and empty states read as body copy on solid surfaces', () => {
  const hint = cssBlock(styles, '.empty-hint');
  assert.equal(px(declaration(hint, 'font-size'), dark), 14);
  assert.equal(declaration(hint, 'color'), 'var(--glass-muted)', 'empty hint must not use the faint tier');
  assert.equal(declaration(hint, 'line-height'), 'var(--leading-body)');

  const formError = cssBlock(styles, '.form-error');
  assert.equal(px(declaration(formError, 'font-size'), dark), 14);
  assert.equal(declaration(formError, 'line-height'), 'var(--leading-body)');
  assert.equal(declaration(formError, 'color'), 'var(--glass-danger)');
  assert.equal(declaration(formError, 'background'), 'var(--glass-panel-strong)');

  const banner = cssBlock(styles, '.offline-banner');
  assert.equal(px(declaration(banner, 'font-size'), dark), 14);
  assert.equal(declaration(banner, 'line-height'), 'var(--leading-body)');
  assert.equal(declaration(banner, 'color'), 'var(--glass-warn)');

  const toast = cssBlock(styles, '.toast');
  assert.equal(px(declaration(toast, 'font-size'), dark), 14);
  assert.equal(declaration(toast, 'background'), 'var(--glass-panel-strong)');
  assert.equal(declaration(cssBlock(styles, '.toast.err'), 'color'), 'var(--glass-danger)');

  const confirm = cssBlock(styles, '.confirm-box p');
  assert.equal(px(declaration(confirm, 'font-size'), dark), 14);
  assert.equal(declaration(confirm, 'line-height'), 'var(--leading-body)');

  assert.equal(px(declaration(cssBlock(styles, '.field-hint'), 'font-size'), dark), 12);
  assert.equal(px(declaration(cssBlock(styles, '.pipeline-note'), 'font-size'), dark), 12);
  assert.equal(declaration(cssBlock(styles, '.warn'), 'color'), 'var(--glass-warn)');

  for (const [theme, tokensFor] of Object.entries(themes)) {
    const strong = composite(tokensFor['glass-panel-strong'], tokensFor['glass-bg']);
    const panel = composite(tokensFor['glass-panel'], tokensFor['glass-bg']);
    assert.ok(contrast(parseColor(tokensFor['glass-danger']), strong) >= 4.5, `${theme} danger on strong panel`);
    assert.ok(contrast(parseColor(tokensFor['glass-warn']), panel) >= 4.5, `${theme} warn on panel`);
    assert.ok(contrast(parseColor(tokensFor['glass-muted']), panel) >= 6, `${theme} echo empty-hint muted contrast`);
  }
});