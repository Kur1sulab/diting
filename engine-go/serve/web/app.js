/* Jianwei browser workspace.
 * Read-only adapter boundary: GET /api/env, /api/jobs, /api/jobs/{id}, SSE,
 * GET /api/coverage, GET /api/timeline, read-only answer regeneration and
 * report download are the only browser actions here.
 * The renderer never invents a three-layer count; absent fields stay unknown.
 */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = {
    env: null,
    jobs: [],
    current: null,
    items: [],
    coverage: null,
    coverageQuery: '',
    coverageState: 'all',
    timeline: null,
    timelineError: '',
    timelineLoading: true,
    error: '',
    tab: 'all',
    query: '',
    evidenceState: 'all',
    eventSource: null,
    lastFocus: null,
    announcement: '',
  };

  const JOB_STATUS = Object.freeze({
    queued: '排队中',
    running: '观察中',
    done: '已完成',
    failed: '失败',
    stopped: '已停止',
  });
  const VIEW_STATE_LABEL = Object.freeze({
    booting: '正在读取进程内记录…',
    ready: '已读取真实记录',
    empty: '还没有本地观察记录',
    degraded: '记录不完整，缺口已标出',
    error: '本地记录读取失败',
  });
  const EVIDENCE_LABEL = Object.freeze({
    confirmed: '已确认',
    reachable: '当前可达',
    passive: '被动线索 · 待确认',
    unknown: '证据不足',
    warning: '待复核',
    broken: '已破坏/不成立',
  });
  const KIND_LABEL = Object.freeze({
    host: '主机',
    port: '端口',
    path: '路径',
    api: 'API',
    finger: '指纹',
    passive: '被动线索',
  });
  const EVIDENCE_STATES = new Set(['confirmed', 'reachable', 'passive', 'unknown', 'warning', 'broken']);
  const TAB_KINDS = new Set(['all', 'host', 'port', 'path', 'api', 'finger']);
  const COVERAGE_STATES = new Set(['all', 'missing', 'broken', 'hits', 'empty']);
  const TIMELINE_KIND = Object.freeze({
    observed: '已观察 · 无差异',
    new: '新增',
    disappeared: '消失',
    changed: '状态变化',
    unknown: '待确认变化',
  });
  const TIMELINE_MISSING = Object.freeze({
    no_valid_sighting: '账本中没有该资产的有效目击（Sighting），无法确认首见/最近时间与变化。',
  });
  const TERMINAL = new Set(['done', 'failed', 'stopped']);

  const text = (value, fallback = '') => {
    if (value === null || value === undefined || value === '') return fallback;
    return String(value);
  };

  const finiteNumber = (value) => {
    const number = Number(value);
    return Number.isFinite(number) ? number : null;
  };

  const jsonText = (value, fallback = '未提供原始记录') => {
    if (value === null || value === undefined) return fallback;
    try {
      return typeof value === 'string' ? value : JSON.stringify(value, null, 2);
    } catch (_) {
      return fallback;
    }
  };

  const formatTime = (value) => {
    if (!value) return '待确认';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '待确认';
    const pad = (number) => String(number).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  };

  const jobTime = (job) => formatTime(job && (job.ended || job.created));
  const jobStatusText = (status) => JOB_STATUS[status] || '未知状态';
  const evidenceStateText = (status) => EVIDENCE_LABEL[status] || EVIDENCE_LABEL.unknown;
  const kindText = (kind) => KIND_LABEL[kind] || text(kind, '记录');

  function announce(message) {
    const value = text(message);
    if (!value || value === state.announcement) return;
    state.announcement = value;
    const region = $('live-region');
    if (region) region.textContent = value;
  }

  function setViewState(next, message) {
    const viewState = VIEW_STATE_LABEL[next] ? next : 'error';
    const box = $('view-state');
    if (box) {
      box.dataset.state = viewState;
      box.className = `view-state state-${viewState}`;
    }
    const label = $('view-state-text');
    if (label) label.textContent = message || VIEW_STATE_LABEL[viewState];
    if (message) announce(message);
  }

  async function getJSON(path) {
    const response = await fetch(path, { headers: { Accept: 'application/json' } });
    const raw = await response.text();
    let body = null;
    try { body = raw ? JSON.parse(raw) : null; } catch (_) { body = null; }
    if (!response.ok) {
      const error = new Error(text(body && body.error, raw || `HTTP ${response.status}`));
      error.status = response.status;
      throw error;
    }
    return body;
  }

  async function postJSON(path) {
    const response = await fetch(path, {
      method: 'POST',
      headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
      body: '{}',
    });
    const raw = await response.text();
    let body = null;
    try { body = raw ? JSON.parse(raw) : null; } catch (_) { body = null; }
    if (!response.ok) {
      const error = new Error(text(body && body.error, raw || `HTTP ${response.status}`));
      error.status = response.status;
      throw error;
    }
    return body;
  }

  function closeEvents() {
    if (state.eventSource) {
      state.eventSource.close();
      state.eventSource = null;
    }
  }

  function updateVersion() {
    const version = $('ver');
    if (!version || !state.env || !state.env.version) return;
    version.textContent = text(state.env.version);
    version.title = `${text(state.env.platform)} · ${text(state.env.go)}`;
    version.hidden = false;
  }

  function applyEnvIdentity() {
    if (!state.env) return;
    const cn = document.querySelector('.brand-cn');
    if (cn && state.env.display_name) cn.textContent = text(state.env.display_name, '见微');
    if (state.env.product) document.documentElement.dataset.product = text(state.env.product, 'jianwei');
  }

  function setRuntime(status, label) {
    const dot = $('aidot');
    if (dot) {
      dot.dataset.state = text(status, 'unknown');
      dot.className = `status-dot status-${text(status, 'unknown')}`;
    }
    const top = $('topmeta');
    if (top) top.textContent = text(label, '等待数据');
    const badge = $('jobstate');
    if (badge) {
      const badgeState = status === 'done' ? 'confirmed'
        : status === 'running' || status === 'queued' ? 'reachable'
          : status === 'failed' ? 'broken'
            : status === 'stopped' ? 'warning' : 'unknown';
      badge.dataset.state = badgeState;
      badge.textContent = text(label, '未开始');
    }
  }

  function rawField(object, keys, fallback = undefined) {
    if (!object || typeof object !== 'object') return fallback;
    for (const key of keys) {
      if (Object.prototype.hasOwnProperty.call(object, key) && object[key] !== null && object[key] !== '') return object[key];
    }
    return fallback;
  }

  function boolField(object, keys) {
    const value = rawField(object, keys, undefined);
    return value === true || value === 1 || value === 'true';
  }

  function explicitState(raw) {
    const value = rawField(raw, ['evidence_state', 'evidenceState', 'state'], '');
    if (EVIDENCE_STATES.has(value)) return value;
    if (raw && raw.confirmed === true) return 'confirmed';
    if (raw && raw.reachable === true) return 'reachable';
    if (raw && raw.passive === true) return 'passive';
    if (raw && raw.warning === true) return 'warning';
    if (raw && raw.broken === true) return 'broken';
    return '';
  }

  function sourcePath(job, file) {
    const output = text(job && job.out);
    return output ? `${output.replace(/[\\/]$/, '')}/${file}` : '';
  }

  function ledgerAssetKey(base, value) {
    const candidate = text(value, '');
    if (!candidate) return text(base, '');
    if (!base) return candidate;
    try { return new URL(candidate, base).toString(); } catch (_) {
      return `${String(base).replace(/\/$/, '')}/${candidate.replace(/^\//, '')}`;
    }
  }

  function ledgerTrace(job, key) {
    const ledger = job && job.ledger;
    if (!ledger || !Array.isArray(ledger.assets) || !key) return null;
    const asset = ledger.assets.find((candidate) => candidate && candidate.key === key);
    if (!asset) return null;
    const ids = Array.isArray(asset.sighting_ids) ? asset.sighting_ids : [];
    const sightings = Array.isArray(ledger.sightings) ? ledger.sightings : [];
    const sighting = [...sightings].reverse().find((candidate) => candidate && ids.includes(candidate.id));
    return {
      state: EVIDENCE_STATES.has(asset.state) ? asset.state : 'unknown',
      source: text(sighting && sighting.source, ''),
      observedAt: text(sighting && sighting.at, text(asset.last_heard, '')),
      rawRef: text(sighting && sighting.evidence_path, ''),
      detail: text(sighting && sighting.excerpt, ''),
      sightingId: text(sighting && sighting.id, ''),
      firstHeard: text(asset.first_heard, ''),
      lastHeard: text(asset.last_heard, ''),
    };
  }

  function makeItem(job, raw, spec) {
    const directState = explicitState(raw);
    const trace = ledgerTrace(job, text(spec.ledgerKey, spec.key));
    const item = {
      id: `${text(job && job.id, 'job')}:${text(spec.kind, 'record')}:${text(spec.key, spec.label)}`,
      label: text(spec.label, '未命名记录'),
      kind: text(spec.kind, 'unknown'),
      state: trace ? trace.state : (directState || spec.state || 'unknown'),
      summary: text(spec.summary, '未提供摘要'),
      source: text(trace && trace.source, text(spec.source, '本地任务快照')),
      observedAt: text(trace && trace.observedAt, text(spec.observedAt, jobTime(job))),
      rawRef: text(trace && trace.rawRef, text(spec.rawRef, '')),
      detail: text(trace && trace.detail, text(spec.detail, jsonText(raw))),
      sightingId: text(trace && trace.sightingId, ''),
      firstHeard: text(trace && trace.firstHeard, ''),
      lastHeard: text(trace && trace.lastHeard, ''),
      raw,
      evidenceKind: spec.evidenceKind || 'measured',
    };
    if (!EVIDENCE_STATES.has(item.state)) item.state = 'unknown';
    return item;
  }

  /*
   * Adapter boundary. These states follow fields emitted by the Go result
   * types. A row is not promoted to “已确认” just because it has a label or
   * a non-empty array; absent layer metadata remains unknown.
   */
  function adaptJob(job) {
    const result = job && job.result;
    if (!result) return [];
    const items = [];
    const observedAt = jobTime(job);
    const target = text(result.target, text(job.target, '当前目标'));

    for (const row of Array.isArray(result.subs) ? result.subs : []) {
      const host = text(row && row.host, '未命名主机');
      const http = row && typeof row.http === 'object' ? row.http : {};
      const status = finiteNumber(rawField(http, ['status'], null));
      const aliveProvided = row && Object.prototype.hasOwnProperty.call(row, 'alive');
      const reachable = aliveProvided && row.alive === true;
      const httpObserved = status !== null && status > 0;
      items.push(makeItem(job, row, {
        key: host,
        ledgerKey: host,
        label: host,
        kind: 'host',
        state: reachable || httpObserved ? 'reachable' : 'unknown',
        source: httpObserved ? '接口实测 · DNS / HTTP' : aliveProvided ? '接口实测 · DNS / 存活字段' : '接口记录',
        observedAt,
        rawRef: sourcePath(job, 'subdomains_live.json'),
        summary: httpObserved
          ? `HTTP ${status}${text(http.title) ? ` · ${text(http.title)}` : ''}`
          : reachable ? '原始记录标记为当前存活。' : '原始记录没有可达证据；不能据此判断不存在。',
        detail: jsonText(row),
      }));
    }

    for (const row of Array.isArray(result.ports) ? result.ports : []) {
      const port = rawField(row, ['port'], '未知端口');
      const openProvided = row && Object.prototype.hasOwnProperty.call(row, 'open');
      const open = openProvided && row.open === true;
      const service = text(rawField(row, ['service', 'banner'], ''), '服务未识别');
      items.push(makeItem(job, row, {
        key: `${target}:${port}`,
        ledgerKey: `${target}:${port}`,
        label: `${target}:${port}`,
        kind: 'port',
        state: open ? 'reachable' : 'unknown',
        source: '接口实测 · 端口记录',
        observedAt,
        rawRef: sourcePath(job, 'ports.json'),
        summary: open ? `原始记录标记为开放；服务：${service}` : openProvided ? '原始记录标记为未开放；可达状态未确认。' : '缺少开放字段；状态未复核。',
        detail: jsonText(row),
      }));
    }

    for (const row of Array.isArray(result.paths) ? result.paths : []) {
      const status = finiteNumber(rawField(row, ['status'], null));
      const verifiedProvided = row && Object.prototype.hasOwnProperty.call(row, 'verified');
      const verified = verifiedProvided ? row.verified === true : null;
      const state = verifiedProvided && row.verified === false
        ? 'warning'
        : status !== null && status > 0 ? 'reachable' : 'unknown';
      items.push(makeItem(job, row, {
        key: text(row && row.path, `路径-${items.length + 1}`),
        ledgerKey: ledgerAssetKey(result.base, row && row.path),
        label: text(row && row.path, '未命名路径'),
        kind: 'path',
        state,
        source: verifiedProvided ? '接口实测 · HTTP / 路径复验字段' : '接口实测 · HTTP 路径记录',
        observedAt,
        rawRef: sourcePath(job, 'paths.json'),
        summary: status !== null
          ? `HTTP ${status}${verified === false ? ' · 复验未通过，待复核' : verified === true ? ' · 原始记录标记已复验' : ''}`
          : '没有取得可用 HTTP 状态；状态未复核。',
        detail: jsonText(row),
      }));
    }

    for (const row of Array.isArray(result.apis) ? result.apis : []) {
      const status = finiteNumber(rawField(row, ['status', 'http_status', 'code'], null));
      const label = text(rawField(row, ['path', 'url', 'endpoint', 'name'], ''), '未命名 API');
      items.push(makeItem(job, row, {
        key: label,
        ledgerKey: ledgerAssetKey(result.base, label),
        label,
        kind: 'api',
        state: status !== null && status > 0 ? 'reachable' : 'unknown',
        source: '接口实测 · API 记录',
        observedAt,
        rawRef: sourcePath(job, 'api_unauth.json'),
        summary: status !== null && status > 0 ? `原始记录包含 HTTP ${status} 响应。` : 'API 记录缺少可达响应；状态未复核。',
        detail: jsonText(row),
      }));
    }

    for (const row of Array.isArray(result.finger) ? result.finger : []) {
      const label = text(rawField(row, ['name', 'type'], ''), '未命名指纹');
      items.push(makeItem(job, row, {
        key: label,
        ledgerKey: text(result.base, text(result.target, label)),
        label,
        kind: 'finger',
        state: 'unknown',
        source: '接口实测 · 指纹规则记录',
        observedAt,
        rawRef: sourcePath(job, 'fingerprint.json'),
        summary: `记录到指纹：${text(row && row.type, '未分类')}；这不是对外暴露状态的确认。`,
        detail: jsonText(row),
      }));
    }

    /* Only consume an explicit passive collection if the backend sends one. */
    const passiveRows = Array.isArray(result.passive) ? result.passive : [];
    for (const row of passiveRows) {
      const object = row && typeof row === 'object' ? row : { value: row };
      const label = text(rawField(object, ['asset', 'host', 'target', 'path', 'name', 'value'], ''), '未命名线索');
      items.push(makeItem(job, row, {
        key: label,
        ledgerKey: text(result.base, text(result.target, label)),
        label,
        kind: 'passive',
        state: 'passive',
        evidenceKind: 'passive',
        source: text(rawField(object, ['source', 'provider', 'type'], ''), '被动来源未说明'),
        observedAt: text(rawField(object, ['time', 'at', 'created'], ''), observedAt),
        rawRef: sourcePath(job, 'passive.json'),
        summary: '只有被动线索，尚未取得当前可达证据。',
        detail: jsonText(row),
      }));
    }
    return items;
  }

  function adaptCoverage(raw) {
    if (!raw || typeof raw !== 'object') return null;
    const checks = Array.isArray(raw.checks) ? raw.checks.map((check) => ({
      key: text(check && check.key, 'unknown'),
      name: text(check && check.name, '未知检查'),
    })) : [];
    const targets = Array.isArray(raw.targets) ? raw.targets.map((target) => ({
      target: text(target && target.target, '未知目标'),
      kind: text(target && target.kind, 'unknown'),
      updated: text(target && target.updated, '待确认'),
      cells: target && target.cells && typeof target.cells === 'object' ? target.cells : {},
      missing: finiteNumber(target && target.missing),
      broken: finiteNumber(target && target.broken),
      jobId: text(target && target.job_id, ''),
      jobStatus: text(target && target.job_status, ''),
    })) : [];
    const rawSummary = raw.summary && typeof raw.summary === 'object' ? raw.summary : {};
    const summary = {};
    ['targets', 'cells', 'missing', 'empty', 'hits', 'broken'].forEach((key) => {
      summary[key] = finiteNumber(rawSummary[key]);
    });
    return {
      checks,
      targets,
      summary,
      root: text(raw.root, ''),
      truncated: Boolean(raw.truncated),
    };
  }

  function adaptTimeline(raw) {
    if (!raw || typeof raw !== 'object') return { product: '', generated_at: '', entries: [] };
    const entries = Array.isArray(raw.entries) ? raw.entries.map((entry) => {
      const rawAssetKey = text(entry && entry.asset_key, '');
      const rawChangeKind = text(entry && entry.change_kind, '');
      return {
        asset_key: rawAssetKey,
        asset_key_missing: rawAssetKey === '',
        first_seen: text(entry && entry.first_seen, ''),
        last_seen: text(entry && entry.last_seen, ''),
        change_kind: rawChangeKind || 'unknown',
        change_kind_missing: rawChangeKind === '',
        evidence_ids: Array.isArray(entry && entry.evidence_ids)
          ? entry.evidence_ids.map((id) => text(id, '')).filter(Boolean)
          : [],
        missing_reason: text(entry && entry.missing_reason, ''),
      };
    }) : [];
    return {
      product: text(raw.product, ''),
      generated_at: text(raw.generated_at, ''),
      entries,
    };
  }

  function timelineStateBox(kind, title, detail) {
    const box = document.createElement('div');
    box.className = `empty-state timeline-state ${kind === 'error' ? 'timeline-error' : kind === 'empty' ? 'timeline-empty' : 'timeline-loading'}`;
    box.dataset.timelineState = kind;
    setText(box, 'strong', title);
    setText(box, 'span', detail);
    return box;
  }

  function renderTimeline() {
    const wrap = $('timeline-wrap');
    const meta = $('timeline-meta');
    if (!wrap) return;
    wrap.textContent = '';
    if (state.timelineError) {
      if (meta) meta.textContent = '时间线读取失败';
      wrap.appendChild(timelineStateBox('error', '时间线读取失败', `${state.timelineError}。这是接口/网络错误，不代表账本缺少目击。`));
      return;
    }
    if (!state.timeline) {
      if (meta) meta.textContent = '读取 /api/timeline 的账本派生结果';
      wrap.appendChild(timelineStateBox('loading', '正在读取时间线…', '时间线只从账本目击与差异派生，不写入每条运行回答。'));
      return;
    }
    const entries = state.timeline.entries;
    if (meta) meta.textContent = `资产 ${entries.length} 个 · 生成时间 ${formatTime(state.timeline.generated_at)} · /api/timeline`;
    if (!entries.length) {
      wrap.appendChild(timelineStateBox('empty', '时间线暂无条目', '账本尚无资产与目击记录。先在产生记录的入口完成一次只读观察并把结果落盘，再回到这里读取时间线。'));
      return;
    }
    const list = document.createElement('div');
    list.className = 'timeline-list';
    for (const entry of entries) {
      const row = document.createElement('article');
      row.className = 'timeline-row';
      row.dataset.changeKind = entry.change_kind;
      if (entry.missing_reason) row.dataset.missingReason = entry.missing_reason;
      const head = document.createElement('div');
      head.className = 'timeline-row-head';
      setText(head, 'strong', entry.asset_key || '待确认资产（缺少 asset_key）', 'timeline-asset');
      const kindLabel = entry.change_kind_missing
        ? '待确认变化（缺少 change_kind）'
        : (TIMELINE_KIND[entry.change_kind] || '待确认变化');
      setText(head, 'span', kindLabel, 'timeline-kind');
      row.appendChild(head);
      setText(row, 'p', `首见 ${formatTime(entry.first_seen)} · 最近 ${formatTime(entry.last_seen)}`, 'timeline-times');
      setText(row, 'p', `证据引用：${entry.evidence_ids.length ? entry.evidence_ids.join(' · ') : '未提供'}`, 'timeline-evidence');
      if (entry.missing_reason) {
        setText(row, 'p', `缺失目击原因：${TIMELINE_MISSING[entry.missing_reason] || entry.missing_reason}`, 'timeline-missing');
      }
      list.appendChild(row);
    }
    wrap.appendChild(list);
  }

  async function loadTimeline(jobId) {
    state.timelineLoading = true;
    try {
      const path = jobId ? `/api/timeline?job=${encodeURIComponent(jobId)}` : '/api/timeline';
      state.timeline = adaptTimeline(await getJSON(path));
      state.timelineError = '';
    } catch (error) {
      state.timeline = null;
      const status = error && error.status ? `HTTP ${error.status}` : '网络错误';
      state.timelineError = `读取 /api/timeline 失败（${status}）：${text(error && error.message, '未知错误')}`;
    } finally {
      state.timelineLoading = false;
    }
    renderTimeline();
    return state.timeline;
  }

  function rawCounters(job) {
    const counters = job && job.counters;
    if (!counters || typeof counters !== 'object') return null;
    const keys = [['subs', '子域'], ['ports', '端口'], ['paths', '路径'], ['apis', 'API'], ['finger', '指纹']];
    const parts = [];
    for (const [key, label] of keys) {
      const value = finiteNumber(counters[key]);
      if (value === null) return null;
      parts.push(`${label} ${value}`);
    }
    return parts.join(' · ');
  }

  function setText(parent, tag, value, className) {
    const element = document.createElement(tag);
    if (className) element.className = className;
    element.textContent = text(value);
    parent.appendChild(element);
    return element;
  }

  function renderJobContext(job) {
    $('answer-target').textContent = text(job && job.target, '未选择目标');
    $('answer-kind').textContent = job
      ? `${job.kind === 'ip' ? 'IP 目标' : '域名目标'} · ${jobStatusText(job.status)}`
      : '等待真实任务快照';
    const status = text(job && job.status, '');
    setRuntime(status, job ? `${text(job.target, '当前目标')} · ${jobStatusText(status)}` : '等待数据');
  }

  function answerLayers(job) {
    const layers = job && job.answer && job.answer.layers;
    if (!layers || typeof layers !== 'object') return null;
    const values = {
      confirmed: finiteNumber(layers.confirmed),
      reachable: finiteNumber(layers.reachable),
      passive: finiteNumber(layers.passive),
    };
    return Object.values(values).every((value) => value !== null) ? values : null;
  }

  function renderAnswer(job) {
    const hasResult = Boolean(job && job.result);
    const counters = rawCounters(job);
    const answer = job && job.answer;
    if (!job) {
      $('answer-sentence').textContent = '等待一次已有观察结果；没有结果时不把线索当成资产。';
      $('answer-scope').textContent = '口径：尚无任务快照';
      $('answer-time').textContent = '观察时间：待确认';
    } else if (answer && answer.sentence) {
      $('answer-sentence').textContent = text(answer.sentence);
      const receipt = answer.receipt || {};
      const writes = finiteNumber(receipt.writes);
      const sources = finiteNumber(receipt.source_count);
      $('answer-scope').textContent = `账本回答 · 只读回执（写入 ${writes === null ? '待确认' : writes}）${sources === null ? '' : ` · ${sources} 条来源`}`;
      $('answer-time').textContent = `回答时间：${formatTime(answer.created_at)} · 观察时间：${jobTime(job)}`;
    } else if (!hasResult) {
      $('answer-sentence').textContent = `${text(job.target, '当前目标')} 的任务快照尚未返回结果；三层暴露面均保持未复核。`;
      $('answer-scope').textContent = '口径：任务尚无账本回答';
      $('answer-time').textContent = `观察时间：${jobTime(job)}`;
    } else {
      const errorText = job.status === 'failed' && job.err
        ? `；任务错误：${text(job.err)}`
        : '';
      $('answer-sentence').textContent = `${text(job.target, '当前目标')} 已载入接口实测记录${errorText}；三层暴露面分层计数未由 /api/jobs 提供，行级状态按原始字段显示，未把推断写成已确认。`;
      $('answer-scope').textContent = counters
        ? `接口分类计数（原始）：${counters}`
        : '口径：/api/jobs 未提供可用于三层分层的计数';
      $('answer-time').textContent = `观察时间：${jobTime(job)} · 用时：${hasResult && job.elapsed_ms !== undefined ? formatDuration(job.elapsed_ms) : '待确认'}`;
    }
    const regenerate = $('regenerate-answer');
    if (regenerate) regenerate.hidden = !(answer && answer.sentence);
    renderLedgerProof(job);
  }

  const formatProofTime = (value) => {
    if (!value) return '待确认';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '待确认';
    return `${date.toISOString().slice(0, 19).replace('T', ' ')} UTC`;
  };

  function ledgerWindow(ledger) {
    const stamps = [];
    const push = (value) => {
      if (!value) return;
      const date = new Date(value);
      if (!Number.isNaN(date.getTime())) stamps.push(date.getTime());
    };
    for (const run of Array.isArray(ledger.runs) ? ledger.runs : []) push(run && run.at);
    for (const sighting of Array.isArray(ledger.sightings) ? ledger.sightings : []) push(sighting && sighting.at);
    if (!stamps.length) return null;
    stamps.sort((left, right) => left - right);
    return [new Date(stamps[0]), new Date(stamps[stamps.length - 1])];
  }

  function renderLedgerProof(job) {
    const wrap = $('answer-proof');
    if (!wrap) return;
    const ledger = job && job.ledger;
    const usable = Boolean(ledger && (Array.isArray(ledger.events) || Array.isArray(ledger.sightings) || Array.isArray(ledger.runs)));
    wrap.hidden = !usable;
    if (!usable) return;

    const events = Array.isArray(ledger.events) ? ledger.events : [];
    const event = events.length ? events[events.length - 1] : null;
    const digest = text(event && event.artifact_sha256, '');
    const status = $('proof-status');
    if (status) {
      status.textContent = digest
        ? `产物摘要 ${digest.slice(0, 12)}…${digest.slice(-8)} · ${text(event && event.status, '状态未提供')}`
        : '未提供本次产物摘要';
    }

    const window = ledgerWindow(ledger);
    const facts = $('proof-facts');
    if (facts) facts.hidden = !window && !digest;
    const windowCell = $('proof-window');
    if (windowCell) windowCell.textContent = window
      ? `${formatProofTime(window[0])} → ${formatProofTime(window[1])}`
      : '未提供账本时间戳';

    const sightings = Array.isArray(ledger.sightings) ? ledger.sightings : [];
    const sources = new Set(sightings.map((row) => text(row && row.source, '')).filter(Boolean));
    const sightingsCell = $('proof-sightings');
    if (sightingsCell) sightingsCell.textContent = sightings.length
      ? `${sightings.length} 条 · ${sources.size} 个来源`
      : '账本尚无目击记录';

    const drifts = Array.isArray(ledger.drifts) ? ledger.drifts : [];
    const latest = drifts.length ? drifts[drifts.length - 1] : null;
    const driftsCell = $('proof-drifts');
    if (driftsCell) driftsCell.textContent = drifts.length
      ? `${drifts.length} 条 · 最近 ${text(latest && latest.asset_key, '未知资产')} ${text(latest && latest.from_state, '?')} → ${text(latest && latest.to_state, '?')}`
      : '未记录状态变化';

    const fields = $('proof-fields');
    if (fields) {
      fields.textContent = '';
      const rows = [
        ['账本根', text(ledger.root, '')],
        ['账本事件', event ? `${text(event.id, '未命名事件')} · ${formatProofTime(event.timestamp)}` : ''],
        ['证据产物', text(event && event.artifact_path, '')],
        ['产物 SHA-256', digest],
        ['账本规模', `运行 ${Array.isArray(ledger.runs) ? ledger.runs.length : 0} 次 · 资产 ${Array.isArray(ledger.assets) ? ledger.assets.length : 0} 个 · 回答 ${Array.isArray(ledger.answers) ? ledger.answers.length : 0} 条`],
      ];
      for (const [label, value] of rows) {
        if (!value) continue;
        const row = document.createElement('div');
        setText(row, 'dt', label);
        setText(row, 'dd', value, label === '产物 SHA-256' ? 'evidence-mono' : '');
        fields.appendChild(row);
      }
      fields.hidden = !fields.children.length;
    }

    const note = $('proof-note');
    if (note) {
      note.textContent = digest
        ? '回执只证明产物可按摘要读回校验；结论仍以账本目击与状态变化为准。'
        : '本次任务未产出可校验的规范化产物；相关结论只能标为未复核。';
    }
  }

  function formatDuration(value) {
    const number = finiteNumber(value);
    if (number === null || number < 0) return '待确认';
    if (number < 1000) return `${Math.round(number)}ms`;
    if (number < 60000) return `${(number / 1000).toFixed(1)}s`;
    return `${Math.floor(number / 60000)}m${String(Math.round((number % 60000) / 1000)).padStart(2, '0')}s`;
  }

  function renderMetrics(job) {
    const layers = answerLayers(job);
    for (const layer of ['confirmed', 'reachable', 'passive']) {
      const value = layers ? layers[layer] : null;
      const metric = $(`c-${layer}`);
      if (metric) {
        metric.textContent = value === null ? '—' : String(value);
        // 数字落位：160–240ms 淡入，tabular-nums 保证不抖宽
        metric.classList.remove('is-updating');
        void metric.offsetWidth;
        metric.classList.add('is-updating');
      }
      const button = document.querySelector(`.answer-metric[data-layer="${layer}"]`);
      if (!button) continue;
      const available = value !== null;
      button.disabled = !available;
      button.setAttribute('aria-disabled', String(!available));
      const note = button.querySelector('.metric-note');
      if (note) note.textContent = available
        ? '来自账本答复 · 点击查看该层证据'
        : job && job.answer ? '账本未提供该层计数' : '任务尚无账本答复';
    }
  }

  function updateRecordSelect() {
    const select = $('record-select');
    if (!select) return;
    const selected = text(state.current && state.current.id, '');
    select.textContent = '';
    if (!state.jobs.length) {
      select.appendChild(new Option('没有已有观察记录', ''));
      return;
    }
    select.appendChild(new Option('选择已有观察记录…', ''));
    for (const job of state.jobs) {
      const label = `#${text(job.id).slice(0, 10)} · ${text(job.target, '未知目标')} · ${jobStatusText(job.status)}`;
      const option = new Option(label, text(job.id));
      option.selected = text(job.id) === selected;
      select.appendChild(option);
    }
  }

  function filteredItems() {
    const query = state.query.toLocaleLowerCase();
    return state.items.filter((item) => {
      if (state.tab !== 'all' && item.kind !== state.tab) return false;
      if (state.evidenceState !== 'all' && item.state !== state.evidenceState) return false;
      if (!query) return true;
      return [item.label, kindText(item.kind), item.summary, item.source, item.rawRef, item.detail]
        .join(' ').toLocaleLowerCase().includes(query);
    });
  }

  function renderAssets() {
    const wrap = $('tablewrap');
    const filtered = filteredItems();
    $('filter-count').textContent = `当前 ${filtered.length} 条 / 共 ${state.items.length} 条`;
    wrap.textContent = '';
    if (!filtered.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      setText(empty, 'strong', state.current && state.current.result ? '当前筛选没有证据条目' : '还没有目击记录');
      setText(empty, 'span', state.current && state.current.result
        ? '可以清除筛选；空列表不代表目标安全。'
        : '选择已有观察记录后，每条资产都会落到接口来源与观察时间。');
      wrap.appendChild(empty);
      return;
    }
    for (const item of filtered) {
      const row = document.createElement('article');
      row.className = 'asset-row';
      row.dataset.state = item.state;
      row.setAttribute('data-sighting', item.sightingId || '');
      const button = document.createElement('button');
      button.className = 'asset-summary';
      button.type = 'button';
      button.setAttribute('aria-label', `打开${kindText(item.kind)}证据：${item.label}`);
      button.addEventListener('click', () => openDetail(item, button));
      const main = document.createElement('span');
      main.className = 'asset-main';
      setText(main, 'strong', item.label, 'asset-name');
      setText(main, 'span', `${kindText(item.kind)} · ${item.source}`, 'asset-kind');
      button.appendChild(main);
      const badge = document.createElement('span');
      badge.className = 'evidence-status asset-status';
      badge.dataset.state = item.state;
      badge.textContent = evidenceStateText(item.state);
      button.appendChild(badge);
      const arrow = document.createElement('span');
      arrow.className = 'row-chevron';
      arrow.setAttribute('aria-hidden', 'true');
      arrow.textContent = '→';
      button.appendChild(arrow);
      row.appendChild(button);
      setText(row, 'p', item.summary, 'asset-summary-line');
      const meta = document.createElement('div');
      meta.className = 'asset-meta';
      setText(meta, 'span', `来源：${item.source}`);
      setText(meta, 'span', `时间：${item.observedAt}`);
      if (item.firstHeard || item.lastHeard) {
        setText(meta, 'span', `首见：${formatTime(item.firstHeard)} · 最近：${formatTime(item.lastHeard)}`);
      }
      setText(meta, 'span', item.rawRef ? '原始记录：可定位产物' : '原始记录：未复核');
      row.appendChild(meta);
      wrap.appendChild(row);
    }
  }

  function renderTabs() {
    document.querySelectorAll('#tabs [data-tab]').forEach((button) => {
      const active = button.dataset.tab === state.tab;
      button.classList.toggle('active', active);
      button.setAttribute('aria-selected', String(active));
    });
  }

  function clearFilter() {
    state.tab = 'all';
    state.query = '';
    state.evidenceState = 'all';
    $('filter').value = '';
    $('state-filter').value = 'all';
    renderTabs();
    renderAssets();
    announce('已清除证据筛选');
  }

  function openDetail(item, trigger) {
    state.lastFocus = trigger || document.activeElement;
    const panel = $('detail-panel');
    const body = $('detail-body');
    body.textContent = '';
    setText(body, 'h3', item.label, 'detail-identity');
    setText(body, 'p', `${kindText(item.kind)} · ${item.source}`, 'detail-subtitle');

    const rawBlock = document.createElement('section');
    rawBlock.className = 'detail-section detail-raw';
    setText(rawBlock, 'h4', '原始记录 / 行', 'detail-section-title');
    const raw = document.createElement('pre');
    raw.className = 'raw-record evidence-scroll';
    raw.textContent = item.detail || '未提供原始记录；该句只能标为未复核。';
    rawBlock.appendChild(raw);
    if (item.rawRef) {
      const ref = setText(rawBlock, 'p', item.rawRef, 'raw-ref evidence-mono');
      ref.title = item.rawRef;
    } else {
      setText(rawBlock, 'p', '未复核：当前接口没有提供可定位的原始记录路径。', 'raw-ref');
    }
    body.appendChild(rawBlock);

    const stateBlock = document.createElement('section');
    stateBlock.className = 'detail-section';
    setText(stateBlock, 'h4', '状态', 'detail-section-title');
    const stateBadge = document.createElement('span');
    stateBadge.className = 'evidence-status';
    stateBadge.dataset.state = item.state;
    stateBadge.textContent = evidenceStateText(item.state);
    stateBlock.appendChild(stateBadge);
    body.appendChild(stateBlock);

    const explanation = document.createElement('section');
    explanation.className = 'detail-section';
    setText(explanation, 'h4', '解释', 'detail-section-title');
    setText(explanation, 'p', item.summary, 'detail-explanation');
    setText(explanation, 'p', `观察时间：${item.observedAt}`, 'detail-explanation');
    body.appendChild(explanation);

    const actions = document.createElement('section');
    actions.className = 'detail-section detail-actions';
    setText(actions, 'h4', '可用动作', 'detail-section-title');
    if (item.rawRef) {
      const copy = document.createElement('button');
      copy.className = 'evidence-button';
      copy.type = 'button';
      copy.textContent = '复制原始记录路径';
      copy.addEventListener('click', () => copyRawRef(item.rawRef));
      actions.appendChild(copy);
    } else {
      setText(actions, 'p', '没有可用的原始记录动作；保留为未复核。', 'detail-explanation');
    }
    body.appendChild(actions);

    panel.hidden = false;
    panel.setAttribute('aria-hidden', 'false');
    document.body.classList.add('detail-open');
    $('detail-close').focus();
    announce(`已打开证据：${item.label}`);
  }

  function closeDetail() {
    const panel = $('detail-panel');
    panel.hidden = true;
    panel.setAttribute('aria-hidden', 'true');
    document.body.classList.remove('detail-open');
    const focus = state.lastFocus;
    state.lastFocus = null;
    if (focus && typeof focus.focus === 'function') focus.focus();
    announce('已关闭证据详情');
  }

  async function copyRawRef(value) {
    let copied = false;
    try {
      if (navigator.clipboard && navigator.clipboard.writeText) {
        await navigator.clipboard.writeText(value);
        copied = true;
      }
    } catch (_) { copied = false; }
    if (!copied) {
      const input = document.createElement('textarea');
      input.value = value;
      input.setAttribute('readonly', '');
      input.style.position = 'fixed';
      input.style.opacity = '0';
      document.body.appendChild(input);
      input.select();
      try { copied = document.execCommand('copy'); } catch (_) { copied = false; }
      input.remove();
    }
    announce(copied ? '已复制原始记录路径' : '无法复制路径；原始路径已在详情中显示');
  }

  function coverageState(stateName) {
    if (stateName === 'broken') return 'broken';
    if (stateName === 'missing') return 'unknown';
    if (stateName === 'empty') return 'warning';
    if (stateName === 'hits') return 'reachable';
    return 'unknown';
  }

  function filteredCoverageTargets(targets) {
    const view = typeof window !== 'undefined' ? window.DitingCoverageView : null;
    if (!view || typeof view.filterTargets !== 'function') return targets;
    return view.filterTargets(targets, {
      query: state.coverageQuery,
      state: state.coverageState,
    });
  }

  function renderCoverage() {
    const wrap = $('coverage-wrap');
    const summary = $('coverage-summary');
    const coverage = state.coverage;
    const count = $('coverage-filter-count');
    wrap.textContent = '';
    summary.textContent = '';
    if (count) count.textContent = `显示 0 / ${coverage ? coverage.targets.length : 0} 个目标`;
    if (!coverage) {
      setText(summary, 'span', '覆盖矩阵：未复核');
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      setText(empty, 'strong', '覆盖矩阵不可用');
      setText(empty, 'span', '本地只读端点没有返回覆盖数据，不能把缺失写成 0。');
      wrap.appendChild(empty);
      return;
    }
    if (coverage.summary) {
      const entries = [['目标', 'targets'], ['格子', 'cells'], ['未跑', 'missing'], ['已跑无命中', 'empty'], ['命中格', 'hits'], ['损坏', 'broken']];
      for (const [label, key] of entries) {
        const stat = document.createElement('span');
        stat.className = 'coverage-stat';
        const value = coverage.summary[key];
        setText(stat, 'b', value === null ? '—' : String(value));
        setText(stat, 'span', label);
        summary.appendChild(stat);
      }
    } else {
      setText(summary, 'span', '覆盖汇总：未复核');
    }
    const targets = filteredCoverageTargets(coverage.targets);
    if (count) count.textContent = `显示 ${targets.length} / ${coverage.targets.length} 个目标`;
    if (!coverage.targets.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      setText(empty, 'strong', '还没有覆盖记录');
      setText(empty, 'span', 'out/ 尚无目标产物；这是空态，不代表目标安全。');
      wrap.appendChild(empty);
      return;
    }
    if (!targets.length) {
      const empty = document.createElement('div');
      empty.className = 'empty-state';
      setText(empty, 'strong', '当前筛选没有覆盖目标');
      setText(empty, 'span', '可以清除覆盖筛选；空列表不代表目标安全。');
      wrap.appendChild(empty);
      return;
    }
    const table = document.createElement('table');
    table.className = 'coverage-table';
    const caption = document.createElement('caption');
    caption.textContent = '目标 × 检查类型覆盖矩阵';
    table.appendChild(caption);
    const head = document.createElement('thead');
    const headRow = document.createElement('tr');
    setText(headRow, 'th', '目标', 'coverage-target-head');
    coverage.checks.forEach((check) => setText(headRow, 'th', check.name, 'coverage-check-head'));
    setText(headRow, 'th', '缺口', 'coverage-check-head');
    head.appendChild(headRow);
    table.appendChild(head);
    const body = document.createElement('tbody');
    for (const target of targets) {
      const row = document.createElement('tr');
      const targetCell = document.createElement('th');
      targetCell.scope = 'row';
      const targetLabel = target.jobId ? document.createElement('button') : document.createElement('span');
      targetLabel.className = target.jobId ? 'coverage-target-button' : 'coverage-target-label';
      if (target.jobId) {
        targetLabel.type = 'button';
        targetLabel.addEventListener('click', () => selectJob(target.jobId));
      }
      targetLabel.textContent = target.target;
      targetLabel.title = `${target.target} · 更新：${target.updated}`;
      targetCell.appendChild(targetLabel);
      setText(targetCell, 'small', `${target.kind === 'ip' ? 'IP' : '域名'} · ${target.updated}`);
      row.appendChild(targetCell);
      for (const check of coverage.checks) {
        const cell = target.cells[check.key] || { state: 'missing', text: '未跑', detail: '没有产物记录' };
        const td = document.createElement('td');
        const status = document.createElement('span');
        status.className = 'coverage-cell';
        status.dataset.state = coverageState(text(cell.state));
        status.textContent = text(cell.text, '未复核');
        status.title = text(cell.detail, '未提供口径');
        td.appendChild(status);
        row.appendChild(td);
      }
      const missing = document.createElement('td');
      missing.className = 'coverage-gap';
      missing.textContent = target.missing === null ? '待确认' : `${target.missing} 项未跑`;
      if (target.broken !== null && target.broken > 0) missing.textContent += ` · ${target.broken} 项损坏`;
      row.appendChild(missing);
      body.appendChild(row);
    }
    table.appendChild(body);
    wrap.appendChild(table);
    if (coverage.truncated) setText(wrap, 'p', '矩阵已达到本地行数上限，仍有目标未展示。', 'coverage-truncated');
  }

  function renderReceipt(job) {
    const counters = rawCounters(job);
    const coverageTarget = state.coverage && job
      ? state.coverage.targets.find((target) => target.jobId === job.id || target.target === job.target)
      : null;
    $('receipt-materials').textContent = counters || '—';
    $('receipt-missing').textContent = coverageTarget && coverageTarget.missing !== null ? String(coverageTarget.missing) : '—';
    const unverified = state.items.length ? state.items.filter((item) => ['unknown', 'warning', 'passive', 'broken'].includes(item.state)).length : null;
    $('receipt-unverified').textContent = unverified === null ? '—' : String(unverified);
    $('receipt-metadata').textContent = job
      ? `进程内 /api/jobs · ${text(state.env && state.env.version, '版本未提供')} · ${jobStatusText(job.status)}`
      : `进程内 /api/jobs · ${text(state.env && state.env.version, '版本未提供')} · 待确认`;
    $('outdir').textContent = text(job && job.out, '—');
    $('outdir').title = text(job && job.out);
    if (!job) $('receipt-next').textContent = '下一步：选择已有观察记录；观察不在此入口发起。';
    else if (!job.result) $('receipt-next').textContent = '下一步：等待已有任务返回结果；结果返回前不生成结论。';
    else if (coverageTarget && coverageTarget.missing !== null && coverageTarget.missing > 0) $('receipt-next').textContent = `下一步：补看覆盖缺口（${coverageTarget.missing} 项未跑），不要把缺口当成没有暴露。`;
    else if (unverified !== null && unverified > 0) $('receipt-next').textContent = `下一步：回到 ${unverified} 条未复核/不可读材料的原始记录。`;
    else $('receipt-next').textContent = '下一步：逐条抽查原始记录，再使用本地报告。';
    $('reportbtn').hidden = !(job && TERMINAL.has(job.status));
  }

  function renderDrift() {
    const node = $('drift-copy');
    if (!node) return;
    node.textContent = state.coverage && state.coverage.targets.length > 1
      ? '已读取多个目标的覆盖快照；结论证据回执只显示账本已记的状态变化，跨运行差异仍标为未复核。'
      : '结论证据回执只显示账本已记的状态变化条数。这里未提供两次观察的完整对比；没有记录不等于没有变化，也不能据此判定资产消失。';
  }

  function renderAll() {
    const job = state.current;
    state.items = adaptJob(job);
    renderJobContext(job);
    renderAnswer(job);
    renderMetrics(job);
    renderTimeline();
    renderAssets();
    renderCoverage();
    renderDrift();
    renderReceipt(job);
    updateRecordSelect();
    if (state.error) {
      setViewState('error', state.error);
    } else if (job && job.result && state.items.length === 0) {
      setViewState('empty', '任务结果已返回，但没有目击记录；这不代表目标安全');
    } else if (job && job.result) {
      const hasUnverified = state.items.some((item) => ['unknown', 'warning', 'passive', 'broken'].includes(item.state));
      setViewState(hasUnverified ? 'degraded' : 'ready', hasUnverified ? '记录已读取，部分证据仍待复核' : '已读取真实记录');
    } else if (job) {
      setViewState('degraded', '任务快照已读取，结果仍待返回');
    } else if (state.jobs.length) {
      setViewState('empty', '已有任务列表，但尚未选择观察记录');
    } else {
      setViewState('empty', '还没有本地观察记录');
    }
  }

  function subscribe(id) {
    closeEvents();
    const source = new EventSource(`/api/jobs/${encodeURIComponent(id)}/events`);
    state.eventSource = source;
    source.onmessage = (event) => {
      let message;
      try { message = JSON.parse(event.data); } catch (_) { return; }
      if (message.type === 'job' && message.job && (!state.current || state.current.id === message.job.id)) {
        state.current = message.job;
        renderAll();
        if (TERMINAL.has(message.job.status)) {
          refreshJobs().catch(() => {});
          loadTimeline(message.job.id).catch(() => {});
          window.setTimeout(() => {
            if (state.eventSource === source) closeEvents();
          }, 600);
        }
      } else if (message.type === 'step' && message.step && state.current) {
        const steps = Array.isArray(state.current.steps) ? state.current.steps.slice() : [];
        const index = steps.findIndex((step) => step.key === message.step.key);
        if (index >= 0) steps[index] = message.step;
        else steps.push(message.step);
        state.current = { ...state.current, steps };
        renderJobContext(state.current);
        renderAnswer(state.current);
      }
    };
    source.onerror = () => {
      if (state.current && !TERMINAL.has(state.current.status)) setViewState('degraded', '实时事件流不可用；已保留当前进程内快照');
    };
  }

  async function regenerateAnswer() {
    const job = state.current;
    if (!job || !job.id) return;
    const button = $('regenerate-answer');
    if (button) button.disabled = true;
    try {
      state.current = await postJSON(`/api/jobs/${encodeURIComponent(job.id)}/answer`);
      state.error = '';
      renderAll();
      announce('已从账本追加只读回答');
    } catch (error) {
      announce(`重新生成失败：${text(error.message, '未知错误')}`);
    } finally {
      if (button) button.disabled = false;
    }
  }

  async function selectJob(id) {
    if (!id) return;
    try {
      const job = await getJSON(`/api/jobs/${encodeURIComponent(id)}`);
      state.current = job;
      state.error = '';
      state.timeline = null;
      state.timelineError = '';
      renderAll();
      await loadTimeline(id);
      subscribe(id);
      announce(`已载入观察记录：${text(job.target, '未知目标')}`);
    } catch (error) {
      state.current = null;
      closeEvents();
      setViewState('error', `观察记录读取失败：${text(error.message, '未知错误')}`);
      renderAll();
    }
  }

  async function refreshJobs() {
    const response = await getJSON('/api/jobs');
    state.jobs = Array.isArray(response) ? response : (Array.isArray(response && response.jobs) ? response.jobs : []);
    updateRecordSelect();
    if (!state.current && state.jobs.length) await selectJob(state.jobs[0].id);
    return state.jobs;
  }

  async function loadCoverage() {
    try {
      state.coverage = adaptCoverage(await getJSON('/api/coverage'));
      renderCoverage();
      renderDrift();
      renderReceipt(state.current);
    } catch (error) {
      state.coverage = null;
      renderCoverage();
      renderDrift();
      setViewState(state.current ? 'degraded' : 'error', `覆盖矩阵读取失败：${text(error.message, '未知错误')}`);
    }
  }

  async function boot() {
    setViewState('booting');
    try {
      state.env = await getJSON('/api/env');
      updateVersion();
      applyEnvIdentity();
      await refreshJobs();
      if (!state.current) await loadTimeline();
      await loadCoverage();
      if (!state.current) renderAll();
      announce(state.jobs.length ? '已读取进程内观察记录' : '还没有本地观察记录');
    } catch (error) {
      setRuntime('failed', '本地服务不可用');
      state.timeline = null;
      state.timelineError = text(error && error.message, '无法连接本地服务');
      setViewState('error', `本地记录读取失败：${text(error.message, '无法连接本地服务')}`);
      renderAll();
    }
  }

  $('record-select').addEventListener('change', (event) => {
    if (event.target.value) selectJob(event.target.value);
  });

  $('tabs').addEventListener('click', (event) => {
    const button = event.target.closest('[data-tab]');
    if (!button || !TAB_KINDS.has(button.dataset.tab)) return;
    state.tab = button.dataset.tab;
    renderTabs();
    renderAssets();
    announce(`已筛选${button.textContent}证据`);
  });

  $('filter').addEventListener('input', (event) => {
    state.query = event.target.value.trim();
    renderAssets();
  });

  $('state-filter').addEventListener('change', (event) => {
    state.evidenceState = EVIDENCE_STATES.has(event.target.value) ? event.target.value : 'all';
    renderAssets();
    announce(`已按${state.evidenceState === 'all' ? '全部状态' : evidenceStateText(state.evidenceState)}筛选`);
  });

  $('coverage-filter').addEventListener('input', (event) => {
    state.coverageQuery = event.target.value.trim();
    renderCoverage();
  });

  $('coverage-state-filter').addEventListener('change', (event) => {
    state.coverageState = COVERAGE_STATES.has(event.target.value) ? event.target.value : 'all';
    renderCoverage();
    announce(`已按${state.coverageState === 'all' ? '全部状态' : event.target.options[event.target.selectedIndex].textContent}筛选覆盖目标`);
  });

  $('coverage-clear-filter').addEventListener('click', () => {
    state.coverageQuery = '';
    state.coverageState = 'all';
    $('coverage-filter').value = '';
    $('coverage-state-filter').value = 'all';
    renderCoverage();
    announce('已清除覆盖筛选');
  });

  $('clear-filter').addEventListener('click', clearFilter);
  $('regenerate-answer').addEventListener('click', regenerateAnswer);
  $('detail-close').addEventListener('click', closeDetail);
  $('detail-scrim').addEventListener('click', closeDetail);
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !$('detail-panel').hidden) {
      event.preventDefault();
      closeDetail();
    }
  });

  document.querySelectorAll('.answer-metric').forEach((button) => {
    button.addEventListener('click', () => {
      const layer = button.dataset.layer;
      state.tab = 'all';
      state.evidenceState = layer === 'confirmed' ? 'confirmed' : layer === 'reachable' ? 'reachable' : 'passive';
      $('state-filter').value = state.evidenceState;
      renderTabs();
      renderAssets();
      $('ledger-title').scrollIntoView({ behavior: 'smooth', block: 'start' });
      announce(`已进入${button.querySelector('.metric-label').textContent}证据视图`);
    });
  });

  $('reportbtn').addEventListener('click', () => {
    if (!state.current || !TERMINAL.has(state.current.status)) return;
    window.open(`/api/jobs/${encodeURIComponent(state.current.id)}/report.md`, '_blank', 'noopener');
  });

  window.addEventListener('beforeunload', closeEvents);
  boot();
})();
