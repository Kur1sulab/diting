'use strict';

(function installCoverageView(root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.DitingCoverageView = api;
}(typeof globalThis !== 'undefined' ? globalThis : this, () => {
  const text = (value) => value === null || value === undefined ? '' : String(value);

  function rowCells(row) {
    if (!row || !row.cells || typeof row.cells !== 'object') return [];
    return Object.values(row.cells).filter((cell) => cell && typeof cell === 'object');
  }

  function matchesState(row, wanted) {
    if (!wanted || wanted === 'all') return true;
    const cells = rowCells(row);
    if (wanted === 'missing') return cells.some((cell) => cell.state === 'missing');
    if (wanted === 'broken') return cells.some((cell) => cell.state === 'broken');
    if (wanted === 'hits') return cells.some((cell) => cell.state === 'hits');
    if (wanted === 'empty') return cells.some((cell) => cell.state === 'empty');
    return false;
  }

  function matchesQuery(row, query) {
    const needle = text(query).trim().toLocaleLowerCase();
    if (!needle) return true;
    const values = [text(row && row.target), text(row && row.kind)];
    for (const cell of rowCells(row)) {
      values.push(text(cell.state), text(cell.text), text(cell.detail));
    }
    return values.join(' ').toLocaleLowerCase().includes(needle);
  }

  function filterTargets(targets, options) {
    const rows = Array.isArray(targets) ? targets : [];
    const opts = options && typeof options === 'object' ? options : {};
    return rows.filter((row) => matchesState(row, opts.state) && matchesQuery(row, opts.query));
  }

  return Object.freeze({ filterTargets, matchesState });
}));
