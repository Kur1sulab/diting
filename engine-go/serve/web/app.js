/* Diting answer card. Dynamic values are escaped before HTML insertion. */
(() => {
  'use strict';

  const $ = (id) => document.getElementById(id);
  const state = {
    env: null,
    jobs: [],
    cur: null,
    assets: [],
    tab: 'all',
    filter: '',
    es: null,
    logs: [],
  };

  const JOB_STATUS = {
    queued: '排队中',
    running: '观察中',
    done: '已完成',
    failed: '失败',
    stopped: '已停止',
  };
  const safeTabs = new Set(['all', 'host', 'port', 'path', 'api']);
  const safeStatuses = new Set(['queued', 'running', 'done', 'failed', 'stopped']);

  const esc = (value) => String(value === null || value === undefined ? '' : value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');

  const text = (value, fallback = '') => {
    if (value === null || value === undefined || value === '') return fallback;
    return String(value);
  };

  const clip = (value, max = 800) => {
    const valueText = text(value);
    return valueText.length > max ? valueText.slice(0, max) + '…' : valueText;
  };

  const number = (value) => {
    const parsed = Number(value);
    return Number.isFinite(parsed) ? parsed : 0;
  };

  const formatDuration = (ms) => {
    if (!Number.isFinite(Number(ms)) || Number(ms) < 0) return '';
    const value = Number(ms);
    if (value < 1000) return `${Math.round(value)}ms`;
    if (value < 60000) return `${(value / 1000).toFixed(1)}s`;
    return `${Math.floor(value / 60000)}m${Math.round((value % 60000) / 1000)}s`;
  };

  const formatTime = (value) => {
    if (!value) return '待确认';
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return '待确认';
    const pad = (part) => String(part).padStart(2, '0');
    return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
  };

  const jobTime = (job) => formatTime(job && (job.ended || job.created));
  const statusText = (status) => JOB_STATUS[status] || text(status, '未开始');

  async function api(path, options = {}) {
    const response = await fetch(path, {
      headers: { 'Content-Type': 'application/json' },
      ...options,
    });
    const raw = await response.text();
    let body = null;
    try { body = raw ? JSON.parse(raw) : null; } catch { body = { error: raw }; }
    if (!response.ok) throw new Error((body && body.error) || `HTTP ${response.status}`);
    return body;
  }

  function setRuntime(status, label) {
    const dot = $('aidot');
    const safeStatus = safeStatuses.has(status) ? status : '';
    dot.className = `status-dot ${safeStatus}`;
    $('topmeta').textContent = label;
    const chip = $('jobstate');
    chip.className = `status-chip ${safeStatus}`;
    chip.textContent = label;
  }

  function updateVersion() {
    const version = $('ver');
    if (!version || !state.env || !state.env.version) return;
    version.textContent = state.env.version;
    version.title = `${text(state.env.platform)} · ${text(state.env.go)}`;
    version.hidden = false;
  }

  async function boot() {
    try {
      state.env = await api('/api/env');
      updateVersion();
    } catch {
      setRuntime('failed', '后端未连接');
    }
    await refreshJobs();
    if (!state.cur) renderIdle();
  }

  async function refreshJobs() {
    try {
      const response = await api('/api/jobs');
      state.jobs = Array.isArray(response && response.jobs) ? response.jobs : [];
      if (!state.cur && state.jobs.length) await selectJob(state.jobs[0].id);
    } catch {
      if (!state.cur) renderIdle();
    }
  }

  async function selectJob(id) {
    if (!id) return;
    if (state.es) {
      state.es.close();
      state.es = null;
    }
    state.cur = await api('/api/jobs/' + encodeURIComponent(id));
    state.logs = Array.isArray(state.cur.logs) ? state.cur.logs.slice() : [];
    renderAll();
    subscribe(id);
  }

  function subscribe(id) {
    const source = new EventSource('/api/jobs/' + encodeURIComponent(id) + '/events');
    state.es = source;
    source.onmessage = (event) => {
      let message;
      try { message = JSON.parse(event.data); } catch { return; }
      if (message.type === 'log' && message.log) {
        state.logs.push(message.log);
        if (state.logs.length > 4000) state.logs.shift();
      }
      if (message.type === 'step' && message.step && state.cur) {
        const current = Array.isArray(state.cur.steps) ? state.cur.steps : [];
        const index = current.findIndex((step) => step.key === message.step.key);
        if (index >= 0) current[index] = message.step;
        else current.push(message.step);
        state.cur.steps = current;
        renderStatus(state.cur);
      }
      if (message.type === 'job' && message.job) {
        state.cur = message.job;
        state.logs = Array.isArray(state.cur.logs) ? state.cur.logs.slice() : state.logs;
        renderAll();
        if (['done', 'failed', 'stopped'].includes(state.cur.status)) {
          refreshJobs();
          window.setTimeout(() => {
            if (state.es === source) {
              source.close();
              state.es = null;
            }
          }, 600);
        }
      }
      // Other event types remain consumable without adding a first-screen control.
      if (message.type === 'ai' && message.ai && state.cur) state.cur.ai = message.ai;
    };
    source.onerror = () => { /* EventSource handles reconnects. */ };
  }

  function renderIdle() {
    state.cur = null;
    state.assets = [];
    setRuntime('', '等待数据');
    $('answer-sentence').textContent = '等待一次观察结果；没有结果时不把线索当成资产。';
    $('answer-scope').textContent = '口径：当前任务已返回的实测条目';
    $('answer-time').textContent = '时间：待确认';
    $('outdir').textContent = '—';
    $('outdir').title = '';
    $('reportbtn').hidden = true;
    $('gobtn').disabled = false;
    $('stopbtn').hidden = true;
    renderMetrics();
    renderAssets();
  }

  function renderStatus(job) {
    const status = safeStatuses.has(job.status) ? job.status : '';
    const activeStep = (job.steps || []).find((step) => step.status === 'running' || step.status === 'queued');
    const suffix = activeStep && activeStep.name ? ` · ${activeStep.name}` : '';
    const label = `${text(job.target, '当前任务')} · ${statusText(job.status)}${suffix}`;
    setRuntime(status, label);
    $('gobtn').disabled = job.status === 'running' || job.status === 'queued';
    $('stopbtn').hidden = !(job.status === 'running' || job.status === 'queued');
    $('stopbtn').dataset.id = text(job.id);
  }

  function renderAll() {
    const job = state.cur;
    if (!job) return renderIdle();
    renderStatus(job);
    state.assets = buildAssets(job);
    renderMetrics();
    renderAssets();
    $('answer-scope').textContent = `口径：${text(job.target, '当前任务')} · 当前接口已返回的实测条目`;
    $('answer-time').textContent = `时间：${jobTime(job)}`;
    $('outdir').textContent = text(job.out, '—');
    $('outdir').title = text(job.out);
    $('reportbtn').hidden = !['done', 'failed', 'stopped'].includes(job.status);
  }

  function renderMetrics() {
    const assets = state.assets || [];
    const confirmed = assets.filter((asset) => asset.confirmed).length;
    const reachable = assets.filter((asset) => asset.reachable).length;
    const passive = assets.filter((asset) => asset.passive && !asset.confirmed).length;
    $('c-confirmed').textContent = String(confirmed);
    $('c-reachable').textContent = String(reachable);
    $('c-passive').textContent = String(passive);

    if (!state.cur) {
      $('answer-sentence').textContent = '等待一次观察结果；没有结果时不把线索当成资产。';
      return;
    }
    const at = jobTime(state.cur);
    const target = text(state.cur.target, '当前目标');
    $('answer-sentence').textContent = state.cur.status === 'running' || state.cur.status === 'queued'
      ? `${target} 正在形成答复；当前已返回 ${confirmed} 个有直接实测依据的条目，${passive} 个仅被动线索仍待确认。`
      : `截至 ${at}，${target} 已返回 ${confirmed} 个有直接实测依据的条目，其中 ${reachable} 个当前可达；${passive} 个仅被动线索仍待确认。`;
  }

  function rawValue(object, keys) {
    if (!object || typeof object !== 'object') return '';
    for (const key of keys) {
      const value = object[key];
      if (value === null || value === undefined || value === '') continue;
      if (typeof value === 'object') {
        try { return JSON.stringify(value); } catch { return ''; }
      }
      return String(value);
    }
    return '';
  }

  function responseExcerpt(object, fallback) {
    const raw = rawValue(object, [
      'raw_excerpt', 'raw_response', 'response_excerpt', 'response_snippet',
      'snippet', 'excerpt', 'body', 'response', 'evidence', 'banner',
    ]);
    if (raw) return clip(raw);
    return clip(fallback || '未提供原始响应片段；当前仅有结构化结果。');
  }

  function hostLabel(job, result) {
    return text(result && result.target, text(job && job.target, '当前目标'));
  }

  function addAsset(assets, asset) {
    const value = text(asset.value, '未命名条目');
    const key = `${text(asset.kind, 'asset')}:${value}`;
    const found = assets.find((item) => item.key === key);
    if (!found) {
      assets.push({
        key,
        kind: text(asset.kind, '资产'),
        value,
        confirmed: Boolean(asset.confirmed),
        reachable: Boolean(asset.reachable),
        passive: Boolean(asset.passive),
        sources: Array.isArray(asset.sources) ? asset.sources.filter(Boolean) : [],
        time: text(asset.time, '待确认'),
        excerpt: text(asset.excerpt, '未提供原始响应片段；当前仅有结构化结果。'),
        sighting: text(asset.sighting, ''),
      });
      return assets[assets.length - 1];
    }
    found.confirmed = found.confirmed || Boolean(asset.confirmed);
    found.reachable = found.reachable || Boolean(asset.reachable);
    found.passive = found.passive || Boolean(asset.passive);
    for (const source of asset.sources || []) {
      if (source && !found.sources.includes(source)) found.sources.push(source);
    }
    if (asset.excerpt && !found.excerpt.includes(asset.excerpt)) found.excerpt += `\n${asset.excerpt}`;
    if (asset.sighting && !found.sighting.includes(asset.sighting)) found.sighting += `；${asset.sighting}`;
    return found;
  }

  function buildAssets(job) {
    const result = job && job.result;
    if (!result) return [];
    const time = jobTime(job);
    const assets = [];
    const base = text(result.base);
    const root = base ? addAsset(assets, {
      kind: '入口',
      value: base,
      confirmed: true,
      reachable: true,
      sources: ['实测 HTTP'],
      time,
      sighting: `已记录 HTTP 入口 ${base}`,
      excerpt: responseExcerpt(result, `已记录 HTTP 入口：${base}`),
    }) : null;

    for (const row of (Array.isArray(result.subs) ? result.subs : [])) {
      const ips = Array.isArray(row.ips) ? row.ips.filter(Boolean) : [];
      const http = row.http && typeof row.http === 'object' ? row.http : {};
      const httpSeen = number(http.status) > 0;
      const dnsSeen = ips.length > 0 || row.alive === true;
      const sources = [];
      if (dnsSeen) sources.push('实测 DNS');
      if (httpSeen) sources.push('实测 HTTP');
      addAsset(assets, {
        kind: '主机',
        value: text(row.host, '未命名主机'),
        confirmed: dnsSeen || httpSeen,
        reachable: Boolean(row.alive === true || httpSeen),
        sources,
        time,
        sighting: sources.length ? `记录到 ${sources.join('、')}` : '',
        excerpt: responseExcerpt(http, dnsSeen
          ? `DNS 地址：${ips.join(', ') || '已解析'}${httpSeen ? `；HTTP ${http.status}` : ''}`
          : '未取得 DNS 或 HTTP 响应。'),
      });
    }

    const host = hostLabel(job, result);
    for (const row of (Array.isArray(result.ports) ? result.ports : [])) {
      const open = row.open === true || Boolean(row.banner) || Boolean(row.service);
      addAsset(assets, {
        kind: '端口',
        value: `${host} · ${text(row.port, '未知端口')}`,
        confirmed: open,
        reachable: open,
        sources: open ? ['实测 端口'] : [],
        time,
        sighting: open ? `端口 ${text(row.port, '未知')} 返回结构化结果` : '',
        excerpt: responseExcerpt(row, open
          ? `端口 ${text(row.port, '未知')}；服务：${text(row.service, '未识别')}`
          : '未取得端口响应。'),
      });
    }

    for (const row of (Array.isArray(result.paths) ? result.paths : [])) {
      const seen = number(row.status) > 0;
      addAsset(assets, {
        kind: '路径',
        value: text(row.path, '未命名路径'),
        confirmed: seen,
        reachable: seen,
        sources: seen ? ['实测 HTTP', '实测路径'] : [],
        time,
        sighting: seen ? `HTTP ${row.status} 已记录` : '',
        excerpt: responseExcerpt(row, seen
          ? `HTTP ${row.status}；类型：${text(row.ctype, '未知')}；大小：${text(row.size, '未知')}B；判定：${text(row.verdict, '未提供')}`
          : '未取得路径响应。'),
      });
    }

    for (const row of (Array.isArray(result.apis) ? result.apis : [])) {
      const seen = row.live === true || number(row.status) > 0 || Boolean(row.marker) || Boolean(row.evidence);
      const endpoint = text(row.path || row.url || row.endpoint || row.name, '未命名 API');
      addAsset(assets, {
        kind: 'API',
        value: endpoint,
        confirmed: seen,
        reachable: row.live === true || number(row.status) > 0,
        sources: seen ? ['实测 HTTP', '实测 API'] : [],
        time,
        sighting: seen ? `API 结果已记录${row.status ? ` · HTTP ${row.status}` : ''}` : '',
        excerpt: responseExcerpt(row, seen
          ? `端点：${endpoint}；证据：${text(row.evidence || row.marker, '已记录结构化结果')}`
          : '未取得 API 响应。'),
      });
    }

    const fingers = Array.isArray(result.finger) ? result.finger : [];
    if (root && fingers.length) {
      root.sources.push('实测指纹');
      root.sighting = `${root.sighting}；记录到 ${fingers.length} 个指纹结果`;
      root.excerpt = `${root.excerpt}\n指纹结果：${fingers.map((hit) => text(hit && hit.name, '未命名')).join('、')}`;
    }

    const passive = Array.isArray(result.passive) ? result.passive : (Array.isArray(result.clues) ? result.clues : []);
    for (const clue of passive) {
      const object = clue && typeof clue === 'object' ? clue : {};
      const value = text(object.asset || object.host || object.target || object.path || object.name, text(clue, '未命名线索'));
      const source = text(object.source || object.provider || object.type);
      addAsset(assets, {
        kind: '被动线索',
        value,
        confirmed: false,
        reachable: false,
        passive: true,
        sources: source ? [`被动线索 · ${source}`] : [],
        time: text(object.time || object.at || object.created, time || '待确认'),
        sighting: source ? `来源记录：${source}` : '',
        excerpt: responseExcerpt(object, '只有被动线索，尚未取得当前可达证据。'),
      });
    }
    return assets;
  }

  function assetStatus(asset) {
    if (asset.passive && !asset.confirmed) return { text: '仅被动线索·待确认', className: 'passive' };
    if (asset.reachable) return { text: '当前可达', className: 'reachable' };
    if (asset.confirmed) return { text: '已确认', className: 'confirmed' };
    return { text: '待确认', className: 'pending' };
  }

  function renderAssets() {
    const wrap = $('tablewrap');
    const query = state.filter.toLowerCase();
    const filtered = (state.assets || []).filter((asset) => {
      const tabMatch = state.tab === 'all' || (state.tab === 'host' && asset.kind === '主机')
        || (state.tab === 'port' && asset.kind === '端口')
        || (state.tab === 'path' && asset.kind === '路径')
        || (state.tab === 'api' && asset.kind === 'API');
      if (!tabMatch) return false;
      if (!query) return true;
      return [asset.kind, asset.value, asset.sources.join(' '), asset.excerpt, assetStatus(asset).text]
        .join(' ').toLowerCase().includes(query);
    });

    if (!filtered.length) {
      wrap.innerHTML = `<div class="empty-state"><strong>${state.cur && state.cur.result ? '当前筛选没有资产条目' : '还没有目击记录'}</strong><span>没有证据的条目标记为待确认，不会被算入已确认外部资产。</span></div>`;
      return;
    }

    wrap.innerHTML = filtered.map((asset) => {
      const status = assetStatus(asset);
      const source = asset.sources.length ? asset.sources.join(' · ') : '待确认';
      const sighting = asset.sighting || (asset.confirmed ? '已记录结构化结果。' : '待确认：当前没有可用目击证据。');
      const excerpt = asset.excerpt || '待确认：没有原始响应摘要。';
      return `<details class="asset-row">
        <summary>
          <span class="asset-main"><span class="asset-name">${esc(asset.value)}</span><span class="asset-kind">${esc(asset.kind)}</span></span>
          <span class="asset-status ${status.className}">${esc(status.text)}</span>
        </summary>
        <dl class="asset-evidence">
          <dt>目击</dt><dd>${esc(sighting)}</dd>
          <dt>来源</dt><dd>${esc(source)}</dd>
          <dt>时间</dt><dd>${esc(asset.time || '待确认')}</dd>
          <dt>原始响应摘要</dt><dd>${esc(excerpt)}</dd>
        </dl>
      </details>`;
    }).join('');
  }

  $('scanform').addEventListener('submit', async (event) => {
    event.preventDefault();
    const target = $('target').value.trim();
    if (!target) {
      $('target').focus();
      return;
    }
    $('gobtn').disabled = true;
    try {
      const job = await api('/api/jobs', { method: 'POST', body: JSON.stringify({ target }) });
      $('target').value = '';
      await selectJob(job.id);
    } catch (error) {
      setRuntime('failed', `启动失败：${text(error.message)}`);
      $('gobtn').disabled = false;
    }
  });

  $('stopbtn').addEventListener('click', async () => {
    const id = $('stopbtn').dataset.id;
    if (!id) return;
    $('stopbtn').disabled = true;
    try {
      state.cur = await api('/api/jobs/' + encodeURIComponent(id) + '/stop', { method: 'POST' });
      renderAll();
    } catch (error) {
      setRuntime('failed', `停止失败：${text(error.message)}`);
    }
    $('stopbtn').disabled = false;
  });

  $('tabs').addEventListener('click', (event) => {
    const button = event.target.closest('[data-tab]');
    if (!button || !safeTabs.has(button.dataset.tab)) return;
    state.tab = button.dataset.tab;
    document.querySelectorAll('[data-tab]').forEach((item) => item.classList.toggle('active', item === button));
    renderAssets();
  });

  $('filter').addEventListener('input', (event) => {
    state.filter = event.target.value.trim();
    renderAssets();
  });

  $('reportbtn').addEventListener('click', () => {
    if (!state.cur) return;
    window.open('/api/jobs/' + encodeURIComponent(state.cur.id) + '/report.md', '_blank', 'noopener');
  });

  boot();
})();
