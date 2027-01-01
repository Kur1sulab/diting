'use strict';

// Integration tests for the detail view polling callback. Real js/api.js and
// js/views/detail.js run in a VM with a deterministic clock, fake fetch and a
// minimal DOM/App stub so the actual registered detail view is exercised.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const apiSource = fs.readFileSync(path.join(__dirname, 'js/api.js'), 'utf8');
const detailSource = fs.readFileSync(path.join(__dirname, 'js/views/detail.js'), 'utf8');

function flush() {
  return new Promise(function (resolve) { setImmediate(resolve); });
}

function createFakeClock() {
  let now = 0;
  let nextId = 1;
  const timers = new Map();
  const delays = [];

  function setTimeoutFake(fn, ms) {
    const delay = Number(ms) || 0;
    const id = nextId++;
    delays.push(delay);
    timers.set(id, { at: now + delay, fn: fn });
    return id;
  }

  function clearTimeoutFake(id) {
    timers.delete(id);
  }

  async function runUntil(target) {
    await flush();
    for (;;) {
      let foundId = null;
      let found = null;
      timers.forEach(function (timer, id) {
        if (timer.at <= target && (!found || timer.at < found.at)) {
          found = timer;
          foundId = id;
        }
      });
      if (!found) break;
      timers.delete(foundId);
      now = found.at;
      found.fn();
      await flush();
    }
    now = target;
    await flush();
  }

  return {
    setTimeout: setTimeoutFake,
    clearTimeout: clearTimeoutFake,
    delays: delays,
    get now() { return now; },
    get pending() { return timers.size; },
    pendingAt: function () {
      return Array.from(timers.values()).map(function (timer) { return timer.at; });
    },
    advance: function (ms) { return runUntil(now + ms); },
  };
}

function createElement(tag) {
  const el = {
    tagName: String(tag || '').toUpperCase(),
    children: [],
    attrs: {},
    className: '',
    hidden: false,
    onclick: null,
    scrollTop: 0,
    scrollHeight: 0,
    clientHeight: 0,
    _text: '',
    setAttribute: function (name, value) { el.attrs[name] = String(value); },
    appendChild: function (child) { el.children.push(child); return child; },
    remove: function () {},
    classList: {
      contains: function (cls) { return el.className.split(/\s+/).indexOf(cls) !== -1; },
      toggle: function (cls, force) {
        const has = el.classList.contains(cls);
        const want = force === undefined ? !has : !!force;
        const parts = el.className ? el.className.split(/\s+/).filter(function (c) { return c && c !== cls; }) : [];
        if (want) parts.push(cls);
        el.className = parts.join(' ');
        return want;
      },
    },
  };
  Object.defineProperty(el, 'textContent', {
    get: function () {
      let out = el._text || '';
      el.children.forEach(function (child) {
        out += typeof child === 'string' ? child : child.textContent;
      });
      return out;
    },
    set: function (value) {
      el._text = value === undefined || value === null ? '' : String(value);
      el.children = [];
    },
  });
  return el;
}

function appendChildren(node, children) {
  children.forEach(function (child) {
    if (child === null || child === undefined) return;
    if (Array.isArray(child)) { appendChildren(node, child); return; }
    node.appendChild(typeof child === 'string' ? child : child);
  });
}

function h(tag, attrs) {
  const node = createElement(tag);
  attrs = attrs || {};
  Object.keys(attrs).forEach(function (key) {
    const value = attrs[key];
    if (key === 'text') node.textContent = value;
    else if (key === 'class') node.className = value || '';
    else if (key === 'onclick') node.onclick = value;
    else node.setAttribute(key, value);
  });
  appendChildren(node, Array.prototype.slice.call(arguments, 2));
  return node;
}

function createApp() {
  const views = {};
  return {
    CMD_META: {},
    views: views,
    registerView: function (name, impl) { views[name] = impl; },
    h: h,
    statusLabel: function (s) { return s || '-'; },
    fmtTs: function (v) { return v === undefined || v === null ? '-' : String(v); },
    pick: function (obj, keys) {
      for (let i = 0; i < keys.length; i++) {
        if (obj && obj[keys[i]] !== undefined && obj[keys[i]] !== null && obj[keys[i]] !== '') return obj[keys[i]];
      }
      return undefined;
    },
    pairProgress: function () { return { pipeline: {}, rows: [] }; },
    paginate: function (total, page, pageSize) {
      return { page: 0, offset: 0, limit: pageSize, totalPages: 1, hasPrev: false, hasNext: false };
    },
    fmtDur: function (ms) { return ms + 'ms'; },
    fmtSize: function (b) { return String(b); },
    renderPager: function () {},
    shortId: function (id) { return String(id).slice(0, 8); },
    navigate: function () {},
    toast: function () {},
  };
}

function loadDetail(clock, extra) {
  const elements = new Map();
  const document = {
    getElementById: function (id) {
      if (!elements.has(id)) elements.set(id, createElement('div'));
      return elements.get(id);
    },
  };
  const window = {};
  const sandbox = Object.assign({
    window: window,
    document: document,
    App: createApp(),
    console: console,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  }, extra || {});
  const context = vm.createContext(sandbox);
  vm.runInContext(apiSource, context, { filename: 'api.js' });
  sandbox.API = window.API;
  vm.runInContext(detailSource, context, { filename: 'detail.js' });
  return { API: window.API, App: sandbox.App, elements: elements };
}

function scanPayload(overrides) {
  return Object.assign({
    id: 'task-1',
    target: 'fixture.example.test',
    cmd: 'all',
    args: '',
    status: 'running',
    exit_code: null,
    progress: [],
    artifacts: [],
    log_tail: '',
    created_at: 1766000000,
  }, overrides || {});
}

function okResponse(payload) {
  return function () {
    return Promise.resolve({
      ok: true,
      status: 200,
      text: function () { return Promise.resolve(JSON.stringify(payload)); },
    });
  };
}

function errorResponse(status, body) {
  return function () {
    return Promise.resolve({
      ok: false,
      status: status,
      text: function () { return Promise.resolve(JSON.stringify(body || {})); },
    });
  };
}

function networkFailure() {
  return Promise.reject(new TypeError('connection refused'));
}

test('detail polling rejects non-404 network/HTTP errors, backs off, and recovers to 800ms', async () => {
  const clock = createFakeClock();
  const payload = scanPayload();
  const requests = [];
  const responses = [
    networkFailure,
    networkFailure,
    errorResponse(500, { error: 'boom' }),
    networkFailure,
    okResponse(payload),
    okResponse(payload),
  ];
  const fetch = function (url) {
    const index = requests.length;
    requests.push({ path: url, at: clock.now });
    if (url !== '/api/scans/task-1') return Promise.reject(new TypeError('unexpected path ' + url));
    const respond = responses[index] || okResponse(payload);
    return respond();
  };
  const loaded = loadDetail(clock, { fetch });
  const view = loaded.App.views.detail;

  view.enter('task-1');
  await clock.advance(0);

  assert.equal(requests.length, 2, 'enter runs manual refresh plus poll first tick');
  assert.deepEqual(
    clock.delays,
    [1600],
    'network rejection from the detail poll callback must enter exponential backoff'
  );
  assert.match(loaded.elements.get('detailProgressWrap').textContent,
    /离线：无法获取任务详情，本地服务恢复后将自动刷新。/);

  await clock.advance(1599);
  assert.equal(requests.length, 2, 'must not retry before the backoff delay');
  await clock.advance(1);
  assert.equal(requests.length, 3, 'retry must run after 1600ms');
  assert.deepEqual(
    clock.delays,
    [1600, 3200],
    'HTTP 500 from the detail poll callback must also stay rejected and keep backing off'
  );
  assert.match(loaded.elements.get('detailProgressWrap').textContent,
    /任务详情获取失败：服务端错误 500：boom/);

  await clock.advance(3200);
  assert.equal(requests.length, 4, 'third failure must run after 3200ms');
  assert.deepEqual(clock.delays, [1600, 3200, 6400]);
  assert.equal(loaded.API.getOffline(), true, 'network failure still marks offline state');

  await clock.advance(6400);
  assert.equal(requests.length, 5, 'fourth poll must run after 6400ms');
  assert.deepEqual(
    clock.delays,
    [1600, 3200, 6400, 800],
    'success after failures must restore the configured 800ms interval'
  );
  assert.equal(loaded.API.getOffline(), false, 'recovery clears offline state');
  assert.match(loaded.elements.get('detailMeta').textContent, /task-1/);
  assert.deepEqual(
    requests.map(function (request) { return request.at; }),
    [0, 0, 1600, 4800, 11200],
    'observed request schedule follows 1600/3200/6400ms backoff'
  );

  await clock.advance(799);
  assert.equal(requests.length, 5, 'recovered interval must wait the full 800ms');
  await clock.advance(1);
  assert.equal(requests.length, 6);
  assert.deepEqual(clock.delays, [1600, 3200, 6400, 800, 800]);

  view.leave();
  assert.equal(clock.pending, 0);
});

test('detail polling renders 404 and returns false so polling stops', async () => {
  const clock = createFakeClock();
  const requests = [];
  const fetch = function (url) {
    requests.push({ path: url, at: clock.now });
    return errorResponse(404, { error: 'not found' })();
  };
  const loaded = loadDetail(clock, { fetch });
  const view = loaded.App.views.detail;

  view.enter('missing-id');
  await clock.advance(0);

  assert.equal(requests.length, 2, 'manual refresh and poll first tick both hit 404');
  assert.deepEqual(clock.delays, [], '404 must stop without scheduling a retry');
  assert.equal(clock.pending, 0);
  assert.match(loaded.elements.get('detailProgressWrap').textContent,
    /任务不存在或已被删除（可能刚在列表页删除）。/);

  await clock.advance(10000);
  assert.equal(requests.length, 2, 'no requests after 404 stop');
  view.leave();
});