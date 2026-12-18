'use strict';

// Restrained readability contract for the shipped Jianwei evidence workspace.
// These assertions compute real WCAG contrast from the token values (panel is
// composited over the page background) and pin body-copy size, line-height,
// dense rhythm and error/empty-state legibility.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');

const tokens = fs.readFileSync(path.join(__dirname, 'tokens.css'), 'utf8');
const styles = fs.readFileSync(path.join(__dirname, 'style.css'), 'utf8');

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
    const background = parseColor(tokensFor['glass-bg']);
    const panel = composite(tokensFor['glass-panel'], tokensFor['glass-bg']);
    const strong = composite(tokensFor['glass-panel-strong'], tokensFor['glass-bg']);
    const solid = parseColor(tokensFor['glass-panel-solid']);
    assert.ok(contrast(background, solid) >= 1, `${theme} background/solid sanity`);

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
  const solidAt = tokens.indexOf('--glass-panel-solid');
  assert.ok(solidAt > 0, 'solid token missing');
  const supportsAt = tokens.indexOf('@supports not ((backdrop-filter: blur(1px)) or (-webkit-backdrop-filter: blur(1px)))');
  assert.ok(supportsAt > 0, 'missing @supports fallback for browsers without backdrop-filter');
  assert.ok(supportsAt > tokens.indexOf('[data-theme="light"]'), 'fallback must come after the light theme block');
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

test('body copy stays in the 14–16px band with relaxed line-height', () => {
  assert.ok(px(dark['text-sm'], dark) >= 14 && px(dark['text-sm'], dark) <= 16, '--text-sm must resolve to 14–16px');
  assert.ok(px(dark['text-md'], dark) >= 14 && px(dark['text-md'], dark) <= 16, '--text-md must resolve to 14–16px');
  assert.ok(px(dark['text-xs'], dark) >= 12, '--text-xs must stay at least 12px');
  assert.ok(Number(dark['leading-body']) >= 1.5, '--leading-body must be at least 1.5');
  assert.ok(Number(dark['leading-ui']) >= 1.3 && Number(dark['leading-ui']) <= 1.5, '--leading-ui must stay compact');

  const body = cssBlock(styles, 'body');
  const bodySize = px(declaration(body, 'font-size'), dark);
  assert.ok(bodySize >= 14 && bodySize <= 16, `body font-size ${bodySize}px outside 14–16px`);
  assert.equal(declaration(body, 'line-height'), 'var(--leading-body)');

  const leadingValue = (value) => {
    const raw = String(value).trim();
    const ref = /^var\(--([\w-]+)\)$/.exec(raw);
    return Number(ref ? dark[ref[1]] : raw);
  };
  for (const selector of ['.lede', '.drift-copy', '.receipt p', '.answer-sentence']) {
    const size = px(declaration(cssBlock(styles, selector), 'font-size'), dark);
    const leading = leadingValue(declaration(cssBlock(styles, selector), 'line-height'));
    assert.ok(size >= 14 && size <= 18, `${selector} font-size ${size}px is not readable body copy`);
    assert.ok(leading >= 1.5, `${selector} line-height ${leading} < 1.5`);
  }
});

test('keeps dense evidence rhythm without micro type', () => {
  assert.equal(dark['row'], '34px');
  assert.equal(dark['control-min'], '34px');
  assert.equal(dark['detail-width'], '460px');
  assert.equal(dark['space-3'], '12px');

  const page = cssBlock(styles, '.page');
  assert.match(declaration(page, 'padding'), /var\(--space-6\) 0 56px/, 'page padding should be tightened to 24px/56px');
  assert.match(styles, /\.drift-section,\n\.receipt \{\s*margin-top: 16px;/, 'panel rhythm should be tightened to 16px');

  const summary = cssBlock(styles, '.asset-summary');
  assert.match(declaration(summary, 'padding'), /^10px 0 4px$/, 'asset rows must stay dense');
  assert.equal(px(declaration(cssBlock(styles, '.empty-state'), 'min-block-size'), dark), 140);

  const literalSizes = [...`${tokens}\n${styles}`.matchAll(/font-size:\s*([\d.]+)px/g)].map((match) => Number(match[1]));
  const micro = literalSizes.filter((size) => size < 12);
  assert.deepEqual(micro, [], `no literal font-size below 12px: ${micro.join(', ')}`);
});

test('error and empty states use readable body copy and a solid error surface', () => {
  const empty = cssBlock(styles, '.empty-state');
  assert.equal(declaration(empty, 'background'), 'transparent');

  const strong = cssBlock(styles, '.empty-state strong');
  assert.equal(px(declaration(strong, 'font-size'), dark), 16, 'empty-state title should be 16px');

  const span = cssBlock(styles, '.empty-state span');
  assert.equal(px(declaration(span, 'font-size'), dark), 14, 'empty-state explanation should be 14px body copy');
  assert.equal(declaration(span, 'color'), 'var(--ink-2)', 'empty-state copy must not use the faint tier');
  assert.ok(Number(declaration(span, 'line-height')) >= 1.5, 'empty-state copy needs relaxed leading');

  const errorState = cssBlock(styles, '.empty-state.timeline-error');
  assert.equal(declaration(errorState, 'border-color'), 'var(--glass-danger-line)');
  assert.equal(declaration(errorState, 'background'), 'var(--glass-panel-solid)');

  const missing = cssBlock(styles, '.timeline-missing');
  assert.equal(px(declaration(missing, 'font-size'), dark), 14, 'missing-sighting reason should be 14px');
  assert.equal(declaration(missing, 'color'), 'var(--glass-text)');
  assert.ok(Number(declaration(missing, 'line-height')) >= 1.5);

  const viewState = cssBlock(styles, '.view-state');
  assert.ok(px(declaration(viewState, 'font-size'), dark) >= 13, 'view state line should be 13px or larger');

  const meta = cssBlock(styles, '.answer-foot');
  assert.equal(px(declaration(meta, 'font-size'), dark), 12);
  assert.ok(px(dark['text-xs'], dark) >= 12);
});