'use strict';

// Behavioral fake-timer tests for API.poll backoff and lifecycle.
// The frontend script runs in a VM context with a deterministic clock so every
// scheduled delay, invocation count and stop edge can be asserted exactly.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const vm = require('node:vm');

const apiSource = fs.readFileSync(path.join(__dirname, 'js/api.js'), 'utf8');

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

function loadApi(clock, extra) {
  const window = {};
  const context = vm.createContext(Object.assign({
    window: window,
    console: console,
    setTimeout: clock.setTimeout,
    clearTimeout: clock.clearTimeout,
  }, extra || {}));
  vm.runInContext(apiSource, context, { filename: 'api.js' });
  return window.API;
}

test('API.poll keeps the configured interval after successful ticks', async () => {
  const clock = createFakeClock();
  const API = loadApi(clock);
  const times = [];
  const poll = API.poll(function () {
    times.push(clock.now);
    return Promise.resolve(true);
  }, 800);

  await clock.advance(0);
  assert.deepEqual(times, [0], 'first invocation must run immediately');
  assert.deepEqual(clock.delays, [800], 'success must schedule the configured ms');
  assert.equal(clock.pending, 1);

  await clock.advance(799);
  assert.deepEqual(times, [0], 'must not tick before ms elapses');
  await clock.advance(1);
  assert.deepEqual(times, [0, 800]);
  assert.deepEqual(clock.delays, [800, 800]);

  await clock.advance(800);
  assert.deepEqual(times, [0, 800, 1600]);
  poll.stop();
  assert.equal(clock.pending, 0);
});

test('API.poll doubles consecutive rejection delays and caps them at 10000ms', async () => {
  const clock = createFakeClock();
  const API = loadApi(clock);
  let calls = 0;
  const poll = API.poll(function () {
    calls += 1;
    return Promise.reject(new Error('offline'));
  }, 800);

  await clock.advance(0);
  assert.equal(calls, 1);
  assert.deepEqual(clock.delays, [1600], 'first rejection must wait 800 * 2^1');

  // After failures 1..3 the delay must reach 6400ms; failure 4 and beyond cap
  // at 10000ms.
  const expectedSlots = [1600, 3200, 6400, 10000, 10000];
  for (let i = 0; i < expectedSlots.length; i++) {
    const delay = expectedSlots[i];
    assert.equal(clock.delays[i], delay, `scheduled delay #${i + 1}`);
    await clock.advance(delay - 1);
    assert.equal(calls, i + 1, `must not retry before ${delay}ms`);
    await clock.advance(1);
    assert.equal(calls, i + 2, `retry #${i + 1} must fire after ${delay}ms`);
  }
  assert.deepEqual(clock.delays, [1600, 3200, 6400, 10000, 10000, 10000]);
  poll.stop();
  assert.equal(clock.pending, 0);
});

test('API.poll resets the backoff exponent once a request succeeds', async () => {
  const clock = createFakeClock();
  const API = loadApi(clock);
  const outcomes = [
    function () { return Promise.reject(new Error('offline')); },
    function () { return Promise.reject(new Error('offline')); },
    function () { return Promise.reject(new Error('offline')); },
    function () { return Promise.resolve(true); },
    function () { return Promise.resolve(true); },
    function () { return Promise.reject(new Error('offline again')); },
  ];
  let calls = 0;
  const poll = API.poll(function () {
    const outcome = outcomes[calls];
    calls += 1;
    return outcome();
  }, 800);

  await clock.advance(0); // failure #1 -> 1600ms
  assert.deepEqual(clock.delays, [1600]);
  await clock.advance(1600); // failure #2 -> 3200ms
  assert.deepEqual(clock.delays, [1600, 3200]);
  await clock.advance(3200); // failure #3 -> 6400ms
  assert.deepEqual(clock.delays, [1600, 3200, 6400]);

  await clock.advance(6400); // success -> back to the configured 800ms
  assert.equal(calls, 4);
  assert.equal(clock.delays[3], 800);

  await clock.advance(799);
  assert.equal(calls, 4, 'reset interval must wait the full configured ms');
  await clock.advance(1);
  assert.equal(calls, 5, 'next tick must run after the configured ms');

  await clock.advance(800); // failure after success restarts from 2x
  assert.equal(calls, 6);
  assert.equal(clock.delays[5], 1600, 'a failure after success restarts the backoff from 2x');
  poll.stop();
});

test('API.poll never overlaps invocations while a tick is still in flight', async () => {
  const clock = createFakeClock();
  const API = loadApi(clock);
  let calls = 0;
  let active = 0;
  let maxActive = 0;
  let releaseFirst = null;
  const poll = API.poll(function () {
    calls += 1;
    active += 1;
    maxActive = Math.max(maxActive, active);
    let work;
    if (calls === 1) {
      work = new Promise(function (resolve) { releaseFirst = resolve; });
    } else {
      work = Promise.resolve(true);
    }
    return work.then(function (value) {
      active -= 1;
      return value;
    }, function (err) {
      active -= 1;
      throw err;
    });
  }, 800);

  await clock.advance(0);
  assert.equal(calls, 1);
  assert.equal(clock.pending, 0, 'no timer may be armed while the request is in flight');
  await clock.advance(10000);
  assert.equal(calls, 1, 'clock advancing must not trigger an overlapping call');
  assert.equal(active, 1);

  releaseFirst(true);
  await clock.advance(0);
  assert.equal(calls, 1);
  assert.equal(clock.pending, 1);
  assert.deepEqual(clock.pendingAt(), [10800], 'next tick is scheduled after the slow call settles');

  await clock.advance(800);
  assert.equal(calls, 2);
  assert.equal(maxActive, 1, 'only one invocation may be in flight at a time');
  poll.stop();
});

test('API.poll.stop during in-flight work prevents further scheduling and is idempotent', async () => {
  const clock = createFakeClock();
  const API = loadApi(clock);
  let calls = 0;
  let settle = null;
  const pending = new Promise(function (resolve) { settle = resolve; });
  const poll = API.poll(function () {
    calls += 1;
    return pending;
  }, 800);

  await clock.advance(0);
  assert.equal(calls, 1);
  assert.equal(clock.pending, 0);

  assert.doesNotThrow(function () { poll.stop(); });
  assert.doesNotThrow(function () { poll.stop(); });

  settle(true);
  await clock.advance(10000);
  assert.equal(calls, 1, 'settling an in-flight call after stop must not schedule another call');
  assert.equal(clock.pending, 0);
  assert.deepEqual(clock.delays, []);
});

test('API.poll.stop clears an armed timer and prevents the queued first tick', async () => {
  const clock = createFakeClock();
  const API = loadApi(clock);
  let calls = 0;
  const poll = API.poll(function () {
    calls += 1;
    return Promise.resolve(true);
  }, 800);
  poll.stop();
  poll.stop();
  await clock.advance(10000);
  assert.equal(calls, 0, 'stop before the first microtask must prevent the initial invocation');
  assert.equal(clock.pending, 0);
  assert.deepEqual(clock.delays, []);

  let armedCalls = 0;
  const armed = API.poll(function () {
    armedCalls += 1;
    return Promise.resolve(true);
  }, 800);
  await clock.advance(0);
  assert.equal(armedCalls, 1);
  assert.equal(clock.pending, 1);
  armed.stop();
  armed.stop();
  assert.equal(clock.pending, 0, 'stop must clear the armed timeout');
  await clock.advance(10000);
  assert.equal(armedCalls, 1, 'cleared timeout must not fire');
});

test('API.poll preserves offline status transitions while backing off', async () => {
  const clock = createFakeClock();
  let fetchCalls = 0;
  const fetch = function () {
    fetchCalls += 1;
    if (fetchCalls === 1) return Promise.reject(new TypeError('connection refused'));
    return Promise.resolve({
      ok: true,
      status: 200,
      text: function () { return Promise.resolve(JSON.stringify({ scans: [] })); },
    });
  };
  const API = loadApi(clock, { fetch: fetch });
  const statuses = [];
  API.onStatus(function (offline) { statuses.push(offline); });

  let rounds = 0;
  const poll = API.poll(function () {
    rounds += 1;
    return API.listScans().then(function () { return true; });
  }, 800);

  await clock.advance(0);
  assert.equal(rounds, 1);
  assert.equal(API.getOffline(), true, 'network rejection must mark the backend offline');
  assert.deepEqual(statuses, [true]);
  assert.deepEqual(clock.delays, [1600], 'failure must schedule the backed-off delay');

  await clock.advance(1600);
  assert.equal(rounds, 2);
  assert.equal(API.getOffline(), false, 'a successful poll must clear the offline state');
  assert.deepEqual(statuses, [true, false]);
  assert.equal(clock.delays[1], 800, 'recovery restores the configured interval');
  poll.stop();
});
