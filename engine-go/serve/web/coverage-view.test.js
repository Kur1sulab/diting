'use strict';

const assert = require('assert');
const { filterTargets, matchesState } = require('./coverage-view.js');

const targets = [
  {
    target: 'example.com',
    kind: 'domain',
    missing: 2,
    broken: 0,
    cells: {
      subs: { state: 'hits', text: '4', detail: '已跑' },
      ports: { state: 'missing', text: '未跑', detail: '无产物' },
      baseline: { state: 'empty', text: '8/8', detail: '无风险' },
    },
  },
  {
    target: 'broken.test',
    kind: 'domain',
    missing: 0,
    broken: 1,
    cells: {
      subs: { state: 'broken', text: '损坏', detail: '解析失败' },
      ports: { state: 'hits', text: '1', detail: '已跑' },
    },
  },
  {
    target: '10.0.0.8_443',
    kind: 'ip',
    missing: 0,
    broken: 0,
    cells: {
      subs: { state: 'empty', text: '0', detail: '已跑' },
      ports: { state: 'hits', text: '2', detail: '开放' },
    },
  },
];

assert.deepStrictEqual(
  filterTargets(targets, { query: 'broken', state: 'all' }).map((row) => row.target),
  ['broken.test'],
);
assert.deepStrictEqual(
  filterTargets(targets, { query: '', state: 'missing' }).map((row) => row.target),
  ['example.com'],
);
assert.deepStrictEqual(
  filterTargets(targets, { query: '', state: 'broken' }).map((row) => row.target),
  ['broken.test'],
);
assert.deepStrictEqual(
  filterTargets(targets, { query: '', state: 'hits' }).map((row) => row.target),
  ['example.com', 'broken.test', '10.0.0.8_443'],
);
assert.strictEqual(matchesState(targets[2], 'empty'), true);
assert.strictEqual(matchesState(targets[2], 'missing'), false);
console.log('coverage view tests: 5 assertions passed');
