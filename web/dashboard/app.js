'use strict';
(() => {
  const el = id => document.getElementById(id);
  const text = (id, value) => { el(id).textContent = value; };
  const count = n => Number(n || 0).toLocaleString();
  const bytes = n => Number.isFinite(n) ? n >= 1073741824 ? (n / 1073741824).toFixed(2) + ' GiB' : (n / 1048576).toFixed(1) + ' MiB' : 'Not reported';
  const pages = ['overview', 'query', 'sources', 'api', 'connect', 'system'];
  let metadata, latest, loading = false, currentResult = '', command = '', cursor = null, queryController;
  let resultBlob = null, downloadUrl = null;
  const PREVIEW_BYTES = 64 * 1024, PREVIEW_ITEMS = 1000, RESPONSE_BYTES = 96 * 1024 * 1024;
  let historyData, historyFetched = 0, historyScope = 'run', historyWindow = 3600;
  const publicMode = () => metadata?.public_service === true;
  const selectedPage = () => {
    const name = location.hash.slice(1);
    return pages.includes(name) ? name : 'overview';
  };
  const sampleASN = () => metadata?.sources?.includes('EXAMPLE') ? 'AS64496' : 'AS3333';
  const sampleSet = () => metadata?.sources?.includes('EXAMPLE') ? 'AS64496:AS-DOCS' : 'AS-RIPENCC';
  const sourceDefault = () => metadata?.sources?.includes('RIPE') ? 'RIPE' : metadata?.sources?.[0] || '';

  async function json(url, options = {}) {
    const response = await fetch(url, {cache: 'no-store', signal: AbortSignal.timeout(15000), ...options});
    if (!response.ok) throw new Error(httpFailure(response.status));
    const value = await response.json();
    if (value.errors?.length) throw new Error(value.errors.map(error => error.message).join('; '));
    return value;
  }
  function httpFailure(status) {
    if (status === 429) return 'Rate limit reached (HTTP 429). Wait before retrying; this is the per-client allowance.';
    if (status === 503) return 'The node is busy or under maintenance (HTTP 503). Retry later; no usable result was returned.';
    if (status === 504) return 'The query exceeded the node’s time budget (HTTP 504). Select a source or split the query.';
    if (status === 422) return 'The response exceeds this node’s size budget (HTTP 422). Select a source or split the query; no partial result is provided.';
    return 'Query failed (HTTP ' + status + '). Check the query type and source. For many raw objects, use the paginated source browser.';
  }
  function ago(value) {
    const seconds = Math.max(0, (Date.now() - new Date(value).getTime()) / 1000);
    if (!Number.isFinite(seconds)) return 'Unreported';
    return seconds < 60 ? 'Just now' : seconds < 3600 ? Math.floor(seconds / 60) + 'm ago' : seconds < 86400 ? Math.floor(seconds / 3600) + 'h ago' : Math.floor(seconds / 86400) + 'd ago';
  }

  function setTheme(preference) {
    const light = preference === 'light';
    document.documentElement.dataset.theme = light ? 'light' : 'dark';
    const toggle = el('theme-switch');
    toggle.title = light ? 'Use dark theme' : 'Use light theme';
    toggle.setAttribute('aria-label', toggle.title);
    document.querySelector('meta[name="theme-color"]').content = light ? '#e9eff5' : '#0b1324';
  }
  let theme;
  try { theme = localStorage.getItem('rirrd-theme'); } catch { /* Storage can be blocked. */ }
  setTheme(theme);
  el('theme-switch').addEventListener('click', () => {
    const next = document.documentElement.dataset.theme === 'light' ? 'dark' : 'light';
    setTheme(next);
    try { localStorage.setItem('rirrd-theme', next); } catch { /* Keep the tab preference. */ }
  });
  window.addEventListener('storage', event => {
    if (event.key === 'rirrd-theme') setTheme(event.newValue);
  });
  el('quick-search').addEventListener('submit', event => {
    event.preventDefault();
    if (!metadata) return;
    const value = el('lookup').value.trim();
    if (!value) { el('lookup').focus(); return; }
    el('query-kind').value = 'object';
    el('query-source').value = '';
    el('query-value').value = value;
    queryChanged();
    location.hash = 'query';
    el('query-form').requestSubmit();
    requestAnimationFrame(() => el('query-value').focus({preventScroll:true}));
  });
  document.querySelectorAll('[data-example]').forEach(button => button.addEventListener('click', () => {
    el('lookup').value = button.dataset.example;
    el('quick-search').requestSubmit();
  }));
  window.addEventListener('keydown', event => {
    if (event.key !== '/' || event.metaKey || event.ctrlKey || event.altKey ||
        event.target.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(event.target.tagName)) return;
    if (selectedPage() === 'overview') {
      event.preventDefault();
      el('lookup').focus();
    }
  });

  const menuButton = el('toggle-menu');
  function setMenu(open) {
    menuButton.setAttribute('aria-expanded', String(open));
  }
  menuButton.addEventListener('click', () => setMenu(menuButton.getAttribute('aria-expanded') !== 'true'));
  el('console-nav').addEventListener('click', event => {
    if (event.target.closest('a')) setMenu(false);
  });
  document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && menuButton.getAttribute('aria-expanded') === 'true') {
      setMenu(false);
      menuButton.focus();
    }
  });
  function page() {
    setMenu(false);
    let key = location.hash.slice(1) || 'overview';
    if (key === 'network' && publicMode()) { location.href = '/#nodes'; return; }
    key = selectedPage();
    if (metadata?.rpki) {
      const parent = el(key === 'validation' ? 'validation-workspace' : 'page-query');
      if (el('rpki-panel').parentNode !== parent) parent.append(el('rpki-panel'));
    }
    pages.forEach(name => { el('page-' + name).hidden = key !== name; });
    document.querySelectorAll('[data-page]').forEach(link => {
      if (link.dataset.page === key) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
    });
    const title = document.querySelector('[data-page="' + key + '"]').textContent;
    text('breadcrumb', title); document.title = 'RIRRd · ' + title;
    if (key === 'filters') loadFilters();
    if (metadata) refresh();
    window.scrollTo({top: 0});
  }
  function badge(label, warning = false) {
    const item = document.createElement('span'); item.className = 'badge' + (warning ? ' warning' : ''); item.textContent = label; return item;
  }
  function archived(row) {
    return !row.mirror && row.downloads?.some(file => Number.isSafeInteger(file.archived_at_serial) && file.archived_at_serial > 0);
  }
  function health(row) {
    if (row.state !== 'loaded') return ['Unavailable', true];
    const mirror = row.mirror;
    if (mirror) {
      const checked = mirror.checked_at_unix_seconds, interval = mirror.interval_seconds;
      const succeeded = mirror.last_success_unix_seconds ?? checked;
      if (mirror.state === 'importing') return ['Importing snapshot', false];
      const now = Date.now() / 1000;
      if (!Number.isFinite(checked) || checked <= 0 || !Number.isFinite(succeeded) || succeeded <= 0 || !Number.isFinite(interval) || interval <= 0 || checked > now + 60 || succeeded > now + 60) return ['Check unverified', true];
      const stale = Math.max(now - checked, now - succeeded) > Math.max(180, interval * 3);
      if (mirror.state === 'snapshot' && !stale) return ['Scheduled snapshot', false];
      return stale ? ['Check overdue', true] : mirror.state === 'following' ? ['Live updates', false] : ['Retrying mirror', true];
    }
    if (!publicMode()) return ['Local dataset', false];
    const failures = latest?.last_refresh?.failed;
    if (Array.isArray(failures) && failures.some(item => item.source === row.source)) return ['Snapshot refresh failed', true];
    const checked = Date.parse(row.snapshot_reconciled_at || row.imported_at);
    if (!Number.isFinite(checked) || checked > Date.now() + 60000) return ['Snapshot age unknown', true];
    const stale = Date.now() - checked > 48 * 3600000;
    if (stale) return ['Snapshot check overdue', true];
    if (archived(row)) {
      if (row.downloads.some(file => file.transport === 'local-pinned-archive')) return ['Local archive', true];
      return ['Pinned archive', false];
    }
    return row.snapshot_reconciled_at ? ['Snapshot checked', false] : ['Scheduled snapshot', false];
  }
  function refreshSummary(state) {
    if (!state || typeof state !== 'object') return null;
    const completed = Array.isArray(state.completed) ? state.completed.length : 0;
    const failed = Array.isArray(state.failed) ? state.failed : [];
    const names = failed.map(item => item.source).filter(name => typeof name === 'string');
    if (state.state === 'partial') return ['Snapshot refresh incomplete' + (names.length ? ' · failed sources: ' + names.join(', ') : ''), true];
    if (state.state === 'failed') return ['Snapshot refresh failed · last committed data remains available', true];
    if (state.state === 'running') return ['Snapshot refresh running · ' + completed + ' sources completed' + (names.length ? ' · failed sources: ' + names.join(', ') : ''), failed.length > 0];
    if (state.state === 'complete' || state.state === 'ok') {
      const when = Number.isFinite(Date.parse(state.completed_at)) ? ' · ' + ago(state.completed_at) : '';
      return ['Snapshot refresh completed' + (completed ? ' · ' + completed + ' sources checked' : '') + when, false];
    }
    return null;
  }
  function renderRefresh() {
    const target = el('refresh-observed'), summary = refreshSummary(latest?.last_refresh);
    target.hidden = !summary;
    target.textContent = summary ? summary[0] : '';
    target.classList.toggle('warning', Boolean(summary?.[1]));
  }
  function sourceRows() {
    if (latest?.sources && Array.isArray(latest.sources)) return latest.sources;
    return (metadata?.sources || []).map(source => ({source, state: 'loaded', mirror: latest?.sources?.[source], classes: latest?.class_counts?.[source]}));
  }
  function classes(row) { return latest?.class_counts?.[row.source] || row.classes || {}; }
  function fillSelect(id, names, all = false) {
    const target = el(id), selected = target.value, old = [...target.options].map(o => o.value);
    const values = all ? ['', ...names] : names;
    if (JSON.stringify(old) === JSON.stringify(values)) return;
    target.replaceChildren(); if (all) target.add(new Option('All configured sources', ''));
    names.forEach(name => target.add(new Option(name, name)));
    if (values.includes(selected)) target.value = selected;
  }
  function renderSources() {
    const rows = sourceRows(), filter = el('source-search').value.toUpperCase();
    el('source-rows').replaceChildren(); el('overview-sources').replaceChildren();
    let incremental = 0, warnings = 0, archives = 0;
    const strip = el('health-strip');
    strip.replaceChildren();
    for (const row of rows) {
      const [mode, warning] = health(row); if (mode === 'Live updates') incremental++;
      if (warning) warnings++;
      if (mode === 'Pinned archive') archives++;
      const kind = warning ? 'warning' : row.mirror ? 'mirror' : 'snapshot';
      const segment = document.createElement('span');
      segment.className = kind;
      strip.append(segment);
      const button = document.createElement('button'); button.className = kind; button.type = 'button'; button.textContent = row.source; button.title = mode; button.dataset.warning = String(warning); button.setAttribute('aria-label', row.source + ' · ' + mode);
      button.addEventListener('click', () => { el('source-detail').value = row.source; renderDetail(); location.hash = 'sources'; });
      el('overview-sources').append(button);
      if (!row.source.includes(filter)) continue;
      const counts = classes(row), current = Object.values(counts).reduce((a, b) => a + b, 0);
      const tr = document.createElement('tr'), th = document.createElement('th'), choose = button.cloneNode(true); th.scope = 'row';
      choose.addEventListener('click', () => { el('source-detail').value = row.source; renderDetail(); }); th.append(choose); tr.append(th);
      for (const value of [Object.keys(counts).length ? count(current) : row.objects == null ? '—' : count(row.objects), count(counts.route), count(counts.route6), count(counts['as-set'])]) { const td = document.createElement('td'); td.textContent = value; tr.append(td); }
      const state = document.createElement('td'); state.append(badge(mode, warning)); tr.append(state);
      const check = document.createElement('td'), checked = new Date(row.mirror?.checked_at_unix_seconds * 1000), when = row.mirror ? Number.isFinite(checked.getTime()) ? checked.toISOString() : null : row.snapshot_reconciled_at || row.imported_at;
      check.textContent = when ? ago(when) : 'Unreported'; check.title = when || ''; tr.append(check); el('source-rows').append(tr);
    }
    const names = rows.map(row => row.source);
    fillSelect('source-detail', names); fillSelect('browse-source', names);
    text('source-count', rows.length);
    text('source-summary', warnings ? warnings + (warnings === 1 ? ' needs attention' : ' need attention') : 'No alerts reported');
    el('source-summary').classList.toggle('attention', warnings > 0);
    const other = rows.length - incremental - warnings - archives;
    const summary = [incremental + ' following', other + (publicMode() ? ' snapshot' : ' local') + (other === 1 || !publicMode() ? '' : 's')];
    if (archives) summary.push(archives + (archives === 1 ? ' archive' : ' archives'));
    if (warnings) summary.push(warnings + ' to check');
    text('freshness-summary', summary.join('  \u00b7  '));
    const retained = latest?.classes || metadata.retained_classes;
    text('sources-state', rows.length + ' configured sources' + (Array.isArray(retained) ? ' · ' + retained.length + ' retained object classes' : '')); renderDetail();
  }
  function renderDetail() {
    const row = sourceRows().find(row => row.source === el('source-detail').value); if (!row) return;
    const out = el('source-detail-content');
    const same = out.dataset.source === row.source;
    const opened = new Set(same ? [...out.querySelectorAll('details[open]')].map(item => item.dataset.section) : []);
    const focused = same && out.contains(document.activeElement)
      ? document.activeElement.closest('details')?.dataset.section : null;
    function restore(details, key) {
      details.dataset.section = key;
      details.open = opened.has(key);
      out.append(details);
      if (focused === key) details.querySelector('summary').focus({preventScroll:true});
    }
    out.dataset.source = row.source;
    out.replaceChildren();
    const summary = document.createElement('p'); summary.textContent = row.source + ' · ' + health(row)[0] + (row.provider ? ' · ' + row.provider : ''); out.append(summary);
    for (const message of [row.source_note, row.sync_note]) { if (message) { const note = document.createElement('p'); note.className = 'fine'; note.textContent = message; out.append(note); } }
    const grid = document.createElement('div'); grid.className = 'class-grid';
    for (const [name, total] of Object.entries(classes(row)).sort((a, b) => b[1] - a[1])) { const box = document.createElement('div'), label = document.createElement('span'), number = document.createElement('strong'); label.textContent = name; number.textContent = count(total); box.append(label, number); grid.append(box); }
    out.append(grid);
    const retained = latest?.classes || metadata.retained_classes;
    if (Array.isArray(retained)) {
      const coverage = document.createElement('p'); coverage.className = 'fine';
      coverage.textContent = (latest?.data_profile === 'full' ? 'Full IRRd class profile' : latest?.data_profile === 'routing' ? 'Routing-only profile' : 'Configured import profile') + ' · Retained classes: ' + retained.join(', ') + '.';
      out.append(coverage);
    }
    for (const [field, label] of [['excluded_classes', 'Snapshot classes outside the configured profile'], ['quarantined_records', 'Quarantined snapshot records']]) {
      const values = Object.entries(row[field] || {}).filter(([, value]) => value > 0);
      if (!values.length) continue;
      const details = document.createElement('details'), title = document.createElement('summary'), list = document.createElement('ul');
      title.textContent = label + ' · ' + count(values.reduce((sum, [, value]) => sum + value, 0));
      for (const [name, value] of values) { const item = document.createElement('li'); item.textContent = name + ': ' + count(value); list.append(item); }
      details.append(title, list); restore(details, field);
    }
    const note = document.createElement('p'); note.className = 'fine'; note.textContent = row.mirror ? 'Committed mirror serial: ' + (row.mirror.serial ?? 'Not reported') + '. Last successful check: ' + (row.mirror.last_success_unix_seconds ? new Date(row.mirror.last_success_unix_seconds * 1000).toISOString() : 'Unreported') : (row.snapshot_reconciled_at ? 'Snapshot reconciled: ' + row.snapshot_reconciled_at : 'Snapshot imported: ' + (row.imported_at || 'Unreported')) + '. Publisher timestamps are shown in the receipts below.'; out.append(note);
    if (row.mirror?.state === 'error' && row.mirror.consecutive_failures > 0) {
      note.textContent += '. Consecutive failures ' + count(row.mirror.consecutive_failures) + '.';
      if (row.mirror.next_retry_unix_seconds) {
        note.textContent += ' Next retry at ' + new Date(row.mirror.next_retry_unix_seconds * 1000).toLocaleString() + '.';
      }
    }
    const batch = row.downloads?.[0]?.native_batch;
    if (batch) {
      note.textContent += ' Native HTTPS batch of ' + count(batch.file_count) + ' files, ' + count(batch.network_bytes) + ' bytes received including retries.';
    }
    for (const file of row.downloads || []) {
      const details = document.createElement('details'), title = document.createElement('summary'), info = document.createElement('p'), hash = document.createElement('pre');
      if (Number.isSafeInteger(file.archived_at_serial) && file.archived_at_serial > 0) {
        const provenance = document.createElement('p');
        provenance.textContent = 'Pinned archive at serial ' + file.archived_at_serial + '. Snapshot checks confirm the archived data. They do not indicate new registrations.';
        out.append(provenance);
      }
      if (file.recovery_sha256 && file.empty_response_sha256) {
        const provenance = document.createElement('p');
        provenance.textContent = 'The upstream returned an empty snapshot. This source resumed from a verified baseline of ' +
          count(file.records_received) + ' records at serial ' + file.mirror_serial + '. Check mirror status for subsequent updates.';
        out.append(provenance);
      }
      details.dataset.receipt = file.url;
      title.textContent = 'Publication receipt · ' + (file.url.split('/').pop() || row.source);
      const publication = file.last_modified ? ' · publisher snapshot modified ' + file.last_modified : '';
      const peerSerial = file.mirror_serial != null ? ' · peer serial ' + file.mirror_serial : '';
      const peerUpdate = file.mirror_last_update ? ' · peer source updated ' + file.mirror_last_update : '';
      info.className = 'fine';
      if (file.transport === 'local-pinned-archive') {
        const verified = Number.isFinite(Date.parse(file.verified_at)) ? file.verified_at : 'time unreported';
        info.textContent = 'Upstream unavailable · local archive verified ' + verified + '. No new publication was fetched.';
      } else info.textContent = file.url + ' · fetched ' + file.fetched_at + ' · ' + (file.transport_authenticated ? 'HTTPS' : 'Unauthenticated FTP') + publication + peerSerial + peerUpdate + (!publication && !peerUpdate ? ' · publisher timestamp unreported' : '');
      if (Number.isFinite(file.bytes)) info.textContent += ' / ' + count(file.bytes) + ' bytes';
      if (Number.isFinite(file.attempts)) info.textContent += ' / ' + count(file.attempts) + (file.attempts === 1 ? ' attempt' : ' attempts');
      hash.textContent = 'SHA-256: ' + file.sha256;
      if (file.decoded_sha256) hash.textContent += '\nDecoded snapshot: ' + file.decoded_sha256;
      if (file.recovery_sha256) hash.textContent += '\nRecovered baseline: ' + file.recovery_sha256;
      if (file.empty_response_sha256) hash.textContent += '\nEmpty response: ' + file.empty_response_sha256;
      details.append(title, info, hash); restore(details, 'receipt:' + file.url);
    }
  }
  function renderHistory() {
    if (!historyData) return;
    const cutoff = Date.now() / 1000 - historyWindow;
    const started = latest?.process_started_at_unix_seconds;
    const scoped = historyScope === 'run' && Number.isFinite(started);
    const samples = historyData.samples.filter(p => p.timestamp >= cutoff && (!scoped ||
      (p.timestamp >= started && (!p.run_id || !latest.process_run_id || p.run_id === latest.process_run_id))));
    const events = (historyData.events || []).filter(e => e.end >= cutoff && (!scoped || e.end >= started));
    const charts = window.RIRRdCharts;
    const selected=selectedPage();
    if(selected==='overview'){
    charts.line(el('query-chart'), samples, 'http_qps', 'Public HTTP queries per second', v => v.toFixed(2) + '/s');
    charts.line(el('latency-chart'), samples, 'http_p95_ms', 'Recent HTTP p95 response time', v => v.toFixed(1) + ' ms');
    }
    if(selected==='system'){
    charts.line(el('memory-chart'), samples, 'rss_bytes', 'Registry process resident memory', bytes, {events});
    charts.line(el('cpu-chart'), samples, 'cpu_percent', 'Registry CPU as a percentage of one core', v => v.toFixed(2) + '%', {events});
    }
    const note = (scoped ? 'Current daemon run, started ' + new Date(started * 1000).toLocaleString() : historyScope === 'run' ? 'Run identity unavailable; showing the selected time window' : 'All recorded runs, including maintenance') +
      ' · ' + samples.length + ' measured samples. Gaps and restarts are not interpolated.';
    text('history-note', note); text('resource-history-note', note);
    const out = el('resource-events'); out.replaceChildren();
    for (const event of events) {
      const item = document.createElement('li'); item.textContent = event.label + ' · ' + new Date(event.start * 1000).toLocaleString() + ' to ' + new Date(event.end * 1000).toLocaleString() + ' · shaded in the charts'; out.append(item);
    }
  }
  async function refreshHistory(force) {
    if (!publicMode()) return;
    el('overview-history').hidden = false; el('resource-history').hidden = false; el('resource-history-panel').hidden = false;
    try {
      if (force || Date.now() - historyFetched > 60000) {
        historyData = await json('history.json'); historyFetched = Date.now();
      }
      renderHistory();
    } catch { text('history-note', 'History is temporarily unavailable. No values have been generated to fill the gap.'); }
  }
  async function refresh(force = false) {
    if (!metadata || document.hidden) return;
    const selected = selectedPage();
    if (['query','validation','overview'].includes(selected) && metadata.rpki) refreshValidation();
    if (selected === 'validation' && metadata.bgp) refreshCollector();
    if (selected === 'filters' && force && !filterConfig) loadFilters();
    if (loading) return;
    if (!force && !['overview', 'sources', 'system'].includes(selected)) return;
    loading = true; el('refresh').disabled = true; text('refresh', 'Refreshing…');
    try {
      latest = await json(publicMode() ? 'live.json' : 'mirrors.json');
      if (publicMode() && latest.service !== 'online') throw new Error('Node service is unavailable');
      if (publicMode() && latest.observed_at && (!Number.isFinite(Date.parse(latest.observed_at)) || Math.abs(Date.now() - Date.parse(latest.observed_at)) > 90000)) throw new Error('The latest observation is stale or its clock cannot be verified');
      text('mode-badge', metadata.node?.environment === 'development' ? 'Development' : publicMode() ? 'Live · Read-only' : 'Private instance'); el('mode-badge').classList.remove('warning');
      const totals = {};
      for (const group of Object.values(latest.class_counts || {})) for (const [name, value] of Object.entries(group)) totals[name] = (totals[name] || 0) + value;
      text('live-objects', count(latest.total_objects)); text('count-route', count(totals.route)); text('count-route6', count(totals.route6)); text('count-as-set', count(totals['as-set']));
      text('live-observed', latest.observed_at ? 'Observed ' + new Date(latest.observed_at).toLocaleString() + '. Counts include committed incremental edits.' : 'Committed database counts.');
      renderRefresh();
      if (latest.native_http) {
        el('http-admission').hidden = false; const metrics=el('http-admission-metrics');metrics.replaceChildren();
        for (const [label,value]of [['HTTP attempts',count(latest.native_http.requests)],['Successful HTTP replies',count(latest.native_http.successful)],['Rate limited · 429',count(latest.native_http.rate_limited)],['Admission busy',count(latest.native_http.admission_busy)],['Server errors',count(latest.native_http.server_errors)],['Successful p95',latest.native_http.successful_p95_ms==null?'No samples':latest.native_http.successful_p95_ms.toFixed(3)+' ms']]) {const box=document.createElement('div'),name=document.createElement('span'),number=document.createElement('strong');name.textContent=label;number.textContent=value;box.append(name,number);metrics.append(box);}
      }
      renderSources();
      RIRRdCharts.bars(el('source-chart'), sourceRows().map(row => ({label:row.source,value:Object.values(classes(row)).reduce((n,v)=>n+v,0)})).sort((a,b)=>b.value-a.value), 'Committed IRR objects by source');
      if (['overview','system'].includes(selected) || force) await refreshHistory(force);
      el('resource-metrics').replaceChildren();
      el('resource-metrics').classList.remove('stale');
      const cache = latest.service_file_cache_bytes;
      const rows = [['Application RAM', bytes(latest.process_rss_bytes), 'Current process resident memory (RSS)'],
        [cache == null ? 'Service total' : 'Service file cache', bytes(cache ?? latest.cgroup_memory_bytes), cache == null ? 'Includes charged cache and kernel memory' : bytes(latest.service_reclaimable_cache_bytes) + ' clean inactive pages; reclaimable estimate'],
        ['CPU · one core = 100%', latest.cpu_percent_one_core == null ? 'Waiting for a second sample' : latest.cpu_percent_one_core.toFixed(2) + '%', 'Current interval, not a lifetime peak'],
        ['Logical database file', bytes(latest.database_bytes), 'Logical file length']];
      const volume = latest.shared_storage;
      if (volume?.shared) {
        const available = volume.available && Number.isFinite(volume.used_bytes) && Number.isFinite(volume.total_bytes);
        rows.push(['Shared filesystem used', available ? bytes(volume.used_bytes) : 'Unavailable',
          available ? bytes(volume.total_bytes) + ' total · All data and metadata on the shared filesystem; count once across service tiers.' : 'Configured shared filesystem counters are unavailable.']);
      }
      for (const [label, value, detail] of rows) {
        const card = document.createElement('article'), name = document.createElement('span'), number = document.createElement('strong'), note = document.createElement('small'); name.textContent = label; number.textContent = value; note.textContent = detail; card.append(name, number, note); el('resource-metrics').append(card);
      }
      const accounting = el('resource-accounting'); accounting.replaceChildren();
      for (const [label, value] of [['Service total · includes cache', bytes(latest.cgroup_memory_bytes)],
        ['Service working set · estimate', bytes(latest.service_working_set_bytes)],
        ['Service RAM ceiling · not usage', latest.service_memory_limit_bytes == null ? 'Not reported / unlimited' : (latest.service_memory_limit_bytes / 1073741824).toFixed(2) + ' GiB'],
        ['Historical service peak · includes cache', bytes(latest.cgroup_memory_peak_bytes)]]) {
        const term = document.createElement('dt'), definition = document.createElement('dd'); term.textContent = label; definition.textContent = value; accounting.append(term, definition);
      }
      const observed = latest.observed_at ? new Date(latest.observed_at).toLocaleString() : 'Not reported';
      text('resource-observed', 'Observed ' + observed + (latest.run_kind === 'maintenance' ? ' · Maintenance-enabled daemon run' : latest.run_kind === 'serving' ? ' · Normal serving run' : ''));
      text('resource-note', publicMode() ? 'Counters cover this service. RSS and cgroup accounting differ; do not add them together. Other VM software is excluded.' : 'Host resource telemetry is not exposed by this local console. Use your operating-system service tools for host measurements.');
    } catch (error) { if (publicMode()) { text('mode-badge', 'Unavailable'); el('mode-badge').classList.add('warning'); } text('live-observed', 'Status unavailable: ' + error.message + '. Previously displayed figures may be stale.'); el('resource-metrics').classList.add('stale'); text('resource-observed', 'Live metrics unavailable. Last observation: ' + (latest?.observed_at ? new Date(latest.observed_at).toLocaleString() : 'unknown') + '. Displayed numbers may be stale.'); }
    finally { loading = false; el('refresh').disabled = false; text('refresh', 'Refresh'); }
  }
  function queryText() {
    const value = el('query-value').value.trim(), kind = el('query-kind').value, family = el('query-family').value;
    if (kind === 'object' && value.startsWith('!m')) {
      const match = /^!m([a-z0-9-]+),([^\u0000-\u001f\u007f]+)$/i.exec(value);
      const classes = Array.from(el('browse-class').options, option => option.value);
      if (!match || new TextEncoder().encode(value).length > 512 || !classes.includes(match[1].toLowerCase())) throw new Error('Choose a supported object class and key.');
      return '!m' + match[1].toLowerCase() + ',' + match[2];
    }
    const ipv6 = ['object', 'covering', 'more'].includes(kind) && /^(?:[a-f0-9]+:|::)[a-f0-9:.]*(?:\/\d{1,3})?$/i.test(value);
    if (value.length > 256 || (!ipv6 && !/^[a-z0-9][a-z0-9:._/ -]*$/i.test(value))) throw new Error('Enter an ASN, AS-set, IP address, prefix or object key.');
    const asn = /^(?:AS)?(\d+)$/i.exec(value);
    if (kind === 'origin' || (kind === 'object' && asn)) {
      if (!asn || Number(asn[1]) > 4294967295) throw new Error('Enter an ASN such as ' + sampleASN() + '.');
      const prefix = kind === 'object' ? '' : family === '6' ? '!6' : '!g';
      return prefix + 'AS' + Number(asn[1]);
    }
    if (kind === 'recursive' || kind === 'members') return '!i' + value + (kind === 'recursive' ? ',1' : '');
    if (kind === 'set') return (family === '6' ? '!a6' : '!a4') + value;
    const isIP = ipv6 || /^(?:\d{1,3}\.){3}\d{1,3}(?:\/\d{1,2})?$/.test(value);
    if (!isIP) { if (kind !== 'object') throw new Error('Enter an IP address or prefix.'); return value; }
    const prefix = value.includes('/') ? value : value + (value.includes(':') ? '/128' : '/32');
    return (kind === 'more' ? '-M ' : kind === 'covering' || !value.includes('/') ? '-L ' : '-x ') + prefix;
  }
  function requestPath(q) { const p = new URLSearchParams({q}); if (el('query-source').value) p.set('sources', el('query-source').value); return '/v1/whois/?' + p; }
  function updateCommand() {
    const kind=el('query-kind').value,family=el('query-family').value;
    const sources=metadata?.http_sources || metadata?.sources || [],source=el('query-source').value;
    const order=(source ? 'Using ' + source + ' only. ' : 'Using all configured sources. ') +
      (sources.length ? 'Default source order: ' + sources.join(' → ') + '.' : 'Source order is unavailable.');
    if(el('query-source-order').textContent!==order)text('query-source-order',order);
    document.querySelectorAll('[data-task]').forEach(button=>{
      const active=button.dataset.task===(kind==='origin'?'origin'+family:kind==='set'?'set'+family:kind);
      button.setAttribute('aria-pressed',String(active));
    });

    el('query-family').disabled = !['origin', 'set'].includes(kind);
    const help = {
      object: 'Look up an exact RPSL object or prefix. An IP address returns covering routes; the address determines IPv4 or IPv6.',
      covering: 'Find registered routes that cover this IP address or prefix. The address determines IPv4 or IPv6.',
      more: 'Find registered routes more specific than this prefix. The prefix determines IPv4 or IPv6.',
      origin: 'Return ' + (family === '6' ? 'IPv6' : 'IPv4') + ' prefixes registered with this origin ASN.',
      recursive: 'Expand nested AS-sets and return their ASNs. This returns membership, not prefixes.',
      members: 'Return direct set members, including nested set names without expanding them.',
      set: 'Expand the AS-set and return its members’ registered ' + (family === '6' ? 'IPv6' : 'IPv4') + ' prefixes.'
    };
    text('query-help', help[kind] + ' Select an explicit source for repeatable results.');
    try { command = "curl --fail '" + location.origin + requestPath(queryText()) + "'"; } catch { command = 'Choose a query above.'; }
    text('query-command', command);
  }
  function clearResult() {
    currentResult = ''; resultBlob = null;
    if (downloadUrl) URL.revokeObjectURL(downloadUrl);
    downloadUrl = null;
    el('copy-result').disabled = true; el('download-result').disabled = true;
    text('copy-result', 'Copy results'); text('result-count', '');
    text('result-preview-note', ''); el('result-preview-note').hidden = true;
  }
  function finishQuery() {
    queryController = null;
    el('query-submit').disabled = !metadata;
    el('query-cancel').hidden = true;
    el('query-cancel').disabled = true;
  }
  function queryChanged() {
    // Detach the old request before its abort handler or response can update this scope.
    const previous = queryController;
    finishQuery();
    previous?.abort();
    clearResult();
    text('query-result', 'No query submitted.');
    text('query-status', 'Run the query to see results for this selection.');
    updateCommand();
  }
  async function receiveResult(response, list, signal) {
    let received = 0, items = 0, inside = false, preview = '', yielded = 0;
    const decoder = new TextDecoder(), previewDecoder = new TextDecoder();
    const checkSize = size => { if (size > RESPONSE_BYTES) throw new Error('Response exceeds the console’s 96 MiB download limit. No usable result was retained; use the equivalent HTTP command.'); };
    checkSize(Number(response.headers.get('Content-Length')) || 0);
    const tokens = value => {
      for (let index = 0; index < value.length; index++) {
        const code = value.charCodeAt(index), space = code === 32 || (code >= 9 && code <= 13) || (code > 127 && /\s/.test(value[index]));
        if (!space && !inside) items++;
        inside = !space;
      }
    };
    const stream = response.body?.pipeThrough(new TransformStream({
      async transform(chunk, sink) {
        if (signal.aborted) throw new DOMException('Query cancelled', 'AbortError');
        const previous = received; received += chunk.byteLength; checkSize(received);
        for (let offset = 0; offset < chunk.byteLength; offset += 256 * 1024) {
          if (signal.aborted) throw new DOMException('Query cancelled', 'AbortError');
          const part = chunk.subarray(offset, Math.min(offset + 256 * 1024, chunk.byteLength));
          if (list) tokens(decoder.decode(part, {stream: true}));
          if (previous + offset < PREVIEW_BYTES) preview += previewDecoder.decode(part.subarray(0, PREVIEW_BYTES - previous - offset), {stream: true});
          // Yield between bounded chunks so cancel and navigation stay responsive.
          if (previous + offset + part.byteLength - yielded >= 1024 * 1024) {
            yielded = previous + offset + part.byteLength; text('query-status', 'Receiving complete response · ' + bytes(yielded) + '.');
            await new Promise(resolve => setTimeout(resolve, 0));
          }
        }
        sink.enqueue(chunk);
      }
    }));
    // Blob storage keeps the full payload out of JS token arrays and DOM text.
    const blob = stream ? await new Response(stream).blob() : new Blob([]);
    if (signal.aborted) throw new DOMException('Query cancelled', 'AbortError');
    if (list) tokens(decoder.decode());
    if (received <= PREVIEW_BYTES) preview += previewDecoder.decode();
    const large = received > PREVIEW_BYTES || (list && items > PREVIEW_ITEMS);
    if (list && large && received > PREVIEW_BYTES && /\S$/.test(preview)) preview = preview.replace(/\S+$/, '');
    if (list && large) {
      const matcher = /\S+/g; let match, shown = 0, bounded = '';
      while (shown < PREVIEW_ITEMS && (match = matcher.exec(preview))) { bounded += (shown ? '\n' : '') + match[0]; shown++; }
      return {blob, preview: bounded, items, large, shown};
    }
    const formatted = list ? [...new Set(preview.trim().split(/\s+/).filter(Boolean))].join('\n') : preview.trim();
    return {blob, preview: formatted, items: list && formatted ? formatted.split('\n').length : 0, large};
  }
  async function copyResult() {
    const blob = resultBlob; if (!blob) return;
    try {
      const complete = currentResult || await blob.text();
      if (resultBlob !== blob) return;
      await navigator.clipboard.writeText(complete);
      if (resultBlob === blob) text('query-status', 'Copied the complete result.');
    } catch {
      if (resultBlob === blob) text('query-status', 'The clipboard could not copy the complete result. Use Download complete; the displayed preview may be incomplete.');
    }
  }
  function downloadResult() {
    if (!resultBlob) return;
    if (!downloadUrl) downloadUrl = URL.createObjectURL(resultBlob);
    const link = document.createElement('a'); link.href = downloadUrl; link.download = 'rirrd-query-result.txt';
    document.body.append(link); link.click(); link.remove();
  }
  async function query(event) {
    event.preventDefault(); queryController?.abort(); const controller = new AbortController(); queryController = controller;
    const kind = el('query-kind').value, setQuery = ['set','members','recursive'].includes(kind);
    const timeout = setTimeout(() => controller.abort('timeout'), setQuery ? 120000 : 30000);
    clearResult(); text('query-result', 'Waiting for a complete response…');
    el('query-submit').disabled = true; el('query-cancel').hidden = false; el('query-cancel').disabled = false;
    text('query-status', setQuery ? 'Querying… Large set queries have a two-minute time limit. You can cancel.' : 'Querying… You can cancel.');
    try {
      const q = queryText(), source = el('query-source').value; updateCommand(); const response = await fetch(requestPath(q), {cache: 'no-store', signal: controller.signal});
      if (queryController !== controller) return;
      if (!response.ok) throw new Error(httpFailure(response.status));
      const list = ['origin', 'set', 'members', 'recursive'].includes(kind);
      const result = await receiveResult(response, list, controller.signal);
      if (queryController !== controller) return;
      const nonempty = list ? result.items > 0 : result.blob.size > 0;
      if (nonempty) { resultBlob = result.blob; if (!result.large) currentResult = result.preview; }
      const empty=setQuery ? 'No ' + (kind==='set'?'prefixes':'members') + ' were returned. An empty list does not prove that the set is missing: its first matching definition may be empty or have no usable members in this scope. Select another IRR source to compare its definition.' :
        kind==='origin' ? 'No prefixes were returned for this ASN in the selected sources.' : 'No matching records were returned for this query.';
      text('query-result', nonempty ? result.preview || 'No complete item fits in the preview. Download the complete response.' : empty);
      text('result-count', nonempty ? list ? count(result.items) + ' items' : 'RPSL response' : '0 items');
      if (result.large) {
        text('result-preview-note', 'Preview only — ' + (list ? count(result.shown) + ' of ' + count(result.items) + ' items shown. ' : 'The first 64 KiB of text is shown. ') + 'Download or copy the complete response (' + bytes(result.blob.size) + '). Do not use this preview as a routing policy.');
        el('result-preview-note').hidden = false; text('copy-result', 'Copy complete');
      }
      text('query-status', nonempty ? 'Complete response received from ' + (source || 'configured source order') + (result.large ? '. Preview shown below.' : '. Ready to copy.') : setQuery ? 'Empty list returned. Check source selection before using this as a routing policy.' : 'No results returned in this scope.');
      el('copy-result').disabled = !nonempty; el('download-result').disabled = !nonempty;
    } catch (error) {
      if (queryController !== controller) return;
      controller.abort(controller.signal.reason); clearResult(); text('query-result', 'No usable response was returned.');
      text('query-status', controller.signal.reason === 'user' ? 'Query cancelled. No partial result was retained.' : controller.signal.reason === 'timeout' ? 'The query timed out. No partial result was retained; use the equivalent HTTP command or a narrower query.' : error.name === 'AbortError' ? 'The query was interrupted. No partial result was retained.' : error.message);
    }
    finally { clearTimeout(timeout); if (queryController === controller) finishQuery(); }
  }
  function task(name, run = false) {
    const origin = name.startsWith('origin'), set = name.startsWith('set');
    el('query-kind').value = origin ? 'origin' : set ? 'set' : name === 'recursive' ? 'recursive' : 'object';
    el('query-family').value = name.endsWith('6') ? '6' : '4';
    el('query-value').value = set || name === 'recursive' ? sampleSet() : sampleASN();
    el('query-source').value = ''; queryChanged(); location.hash = 'query';
    if (run) el('query-form').requestSubmit(); else el('query-value').focus();
  }
  async function copy(value, button) {
    try { await navigator.clipboard.writeText(value); const label = button.textContent; button.textContent = 'Copied'; setTimeout(() => { button.textContent = label; }, 1500); }
    catch { text('query-status', 'Select and copy the displayed text.'); }
  }
  function commandCard(title, note, value) {
    const card = document.createElement('article'), heading = document.createElement('h2'), info = document.createElement('p'), code = document.createElement('pre'), button = document.createElement('button');
    card.className = 'command-card'; heading.textContent = title; info.textContent = note; code.textContent = value; button.type = 'button'; button.className = 'secondary'; button.textContent = 'Copy command'; button.addEventListener('click', () => copy(value, button)); card.append(heading, info, code, button); return card;
  }
  function commands() {
    const rawHost = metadata.whois_listen || location.hostname + ':43';
    const port = rawHost?.match(/:(\d+)$/)?.[1] || '4343';
    const boundHost = rawHost?.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    const localOnly = !publicMode() && (boundHost === '::1' || /^127\./.test(boundHost || '') || boundHost === 'localhost');
    const browserHost = location.hostname.replace(/^\[|\]$/g, '');
    let host = publicMode() && boundHost && !['::','0.0.0.0','::1','localhost'].includes(boundHost) && !/^127\./.test(boundHost) ? boundHost : localOnly ? boundHost : browserHost;
    const whois = 'whois -h ' + host + (port === '43' ? '' : ' -p ' + port);
    const asn = sampleASN(), set = sampleSet(), source = sourceDefault();
    el('command-examples').replaceChildren();
    for (const [title, note, q] of [['IPv4 prefixes by ASN', 'Every matching IPv4 route in the selected sources.', '!g' + asn], ['IPv6 prefixes by ASN', 'The IPv6 counterpart of the origin lookup.', '!6' + asn], ['All ASNs in an AS-set', 'Recursive membership, with nested sets expanded.', '!i' + set + ',1'], ['AS-set to IPv4 prefixes', 'Resolve member ASNs to originated IPv4 routes.', '!a4' + set], ['AS-set to IPv6 prefixes', 'Resolve member ASNs to originated IPv6 routes.', '!a6' + set], ['Direct AS-set members', 'Includes nested set names without recursive expansion.', '!i' + set]]) {
      const p = new URLSearchParams({q, sources: source}); const value = (metadata.node?.public_whois === false ? "" : whois + " '" + q + "'\n\n# HTTP, with explicit source selection\n") + "curl --fail '" + location.origin + '/v1/whois/?' + p + "'";
      el('command-examples').append(commandCard(title, note, value));
    }
    const endpoint = host.includes(':') ? '[' + host + ']:' + port : host + ':' + port;
    text('connect-endpoint', publicMode() ? 'Public WHOIS endpoint: ' + endpoint : localOnly ? 'This instance binds WHOIS locally at ' + endpoint + '. Run these commands on this host, or use an authorised management tunnel.' : 'WHOIS endpoint for this host: ' + endpoint + '. Use an address reachable from your router-management host.');
    el('router-commands').replaceChildren();
    if (metadata.node?.public_whois === false) {
      text('connect-endpoint','Development uses HTTPS queries only. TCP WHOIS is private; port 43 on this VM continues to serve production.');
      el('router-guide').href='https://rirrd.net/docs/routers/';return;
    }
    const reserved = asn === 'AS64496' ? ' -p' : '';
    for (const [title, switches, name] of [['BIRD · IPv4 prefix set', '-4 -b', 'IRR_IN4'], ['BIRD · IPv6 prefix set', '-6 -b', 'IRR_IN6'], ['FRR · IPv4 prefix list', '-4', 'IRR_IN4'], ['FRR · IPv6 prefix list', '-6', 'IRR_IN6']]) el('router-commands').append(commandCard(title, 'Generate and review a candidate; choose your real peer or AS-set.', 'bgpq4' + reserved + ' ' + switches + ' -h ' + endpoint + ' -S ' + source + ' -l ' + name + ' ' + set));
    if (publicMode()) el('router-guide').href = '/guides/routers/';
  }
  async function browse(next = false) {
    el('browse-submit').disabled = true;
    try {
      const p = new URLSearchParams({source: el('browse-source').value, class: el('browse-class').value, limit: '30'}); if (next && cursor) p.set('after', cursor);
      const data = await json('/v1/irr/objects?' + p); cursor = data.next_cursor; el('browse-next').disabled = !cursor; el('browse-results').replaceChildren();
      data.keys.forEach(key => { const button = document.createElement('button'); button.type = 'button'; button.textContent = key; button.addEventListener('click', () => { el('query-value').value = '!m' + data.object_class + ',' + key; el('query-kind').value = 'object'; el('query-source').value = data.source; updateCommand(); location.hash = 'query'; el('query-form').requestSubmit(); }); el('browse-results').append(button); });
      text('browse-status', data.keys.length + ' keys from ' + data.source + '. Select a key to inspect it. Live data can change between pages.');
    } catch (error) { text('browse-status', error.message); } finally { el('browse-submit').disabled = false; }
  }
  async function workbench(event, introspect = false) {
    event.preventDefault(); const button = el(introspect ? 'load-schema' : 'graphql-submit'); button.disabled = true;
    try { const query = introspect ? '{ __schema { queryType { name fields { name args { name type { kind name ofType { kind name ofType { kind name } } } } type { kind name ofType { kind name } } } } } }' : el('graphql-query').value; const data = await json('/graphql/', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({query})}); text(introspect ? 'schema-result' : 'graphql-result', JSON.stringify(data, null, 2)); text('graphql-status', 'Request completed.'); }
    catch (error) { text('graphql-status', error.message); } finally { button.disabled = false; }
  }
  async function initialize() {
    try {
      metadata = await json('meta.json');
      if (metadata.prefix_lists === true) {
        pages.push('filters');
        el('filters-link').hidden = false;
        if (location.hash === '#filters') page();
      }
      if (metadata.rpki || metadata.bgp) {
        pages.push('validation');
        el('validation-link').hidden = false;
        el('overview-validation').hidden = el('rpki-panel').hidden = !metadata.rpki;
        el('bgp-observations').hidden = !metadata.bgp;
        if (!metadata.rpki) text('validation-intro', 'Review routes from connected collectors. This node has no validation feed.');
        if (location.hash === '#validation') page();
      }
      if (publicMode() && location.hash === '#network') { location.replace('/#nodes'); return; }
      text('mode-badge', metadata.node?.environment === 'development' ? 'Development' : publicMode() ? 'Live · Read-only' : 'Private instance'); text('brand-caption', publicMode() ? 'Public node' : 'Your instance');
      if (publicMode()) { const brand=metadata.node?.environment==='development'?'RIRRd dev':'irrd.tools';document.querySelector('.brand>span:last-child').firstChild.nodeValue = brand; document.querySelector('.mobile-brand').textContent = brand; }
      text('node-name', metadata.node?.name || 'RIRRd instance');
      text('node-description', publicMode() ? [metadata.node?.location, metadata.node?.provider ? 'Hosted by ' + metadata.node.provider : ''].filter(Boolean).join(' · ') : 'Your independently operated Internet Routing Registry.');
      text('instance-label', publicMode() ? 'Public read-only node' : 'Independent self-hosted instance'); el('community-link').hidden = !publicMode();
      text('mode-notice', publicMode() ? 'Public registry · Read-only access' : 'Independent instance · Local registry data');
      if (metadata.node?.environment === 'development') {
        el('mode-notice').classList.add('development');
        text('mode-notice','Development · '+metadata.version+' · Separate mirror database. Check source freshness before use. Not a production endpoint.');
        text('instance-label','Development · separate database');text('brand-caption','Development console');el('community-link').href='https://irrd.tools/';
      }
      fillSelect('query-source' , metadata.http_sources || metadata.sources, true); commands(); el('query-value').value = sampleASN(); updateCommand(); el('query-submit').disabled = false; el('lookup-submit').disabled = false;
      const taskName = new URLSearchParams(location.search).get('task');
      if (['origin4','origin6','recursive','set4','set6','object'].includes(taskName)) task(taskName);
      const presetValue = new URLSearchParams(location.search).get('value'); if (presetValue && presetValue.length <= 256) { el('query-value').value = presetValue; updateCommand(); }
      const runSearch = new URLSearchParams(location.search).get('run') === '1' && ['origin4','origin6','recursive','set4','set6','object'].includes(taskName);
      if (runSearch) {
        // Consume the explicit user action once; reloading a copied URL is a preset.
        const url = new URL(location.href); url.searchParams.delete('run'); history.replaceState(null, '', url);
        el('query-form').requestSubmit();
      }
      await refresh();
    } catch (error) { text('mode-notice', 'Unable to connect: ' + error.message); el('mode-notice').className = 'notice error'; }
  }
  document.querySelectorAll('[data-history-range]').forEach(control => control.addEventListener('change', () => {
    historyWindow = Number(control.value); document.querySelectorAll('[data-history-range]').forEach(other => { other.value = control.value; }); renderHistory();
  }));
  document.querySelectorAll('[data-history-scope]').forEach(control => control.addEventListener('change', () => {
    historyScope = control.value; document.querySelectorAll('[data-history-scope]').forEach(other => { other.value = control.value; }); renderHistory();
  }));
  window.addEventListener('hashchange', page);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) refresh(); });
  document.querySelectorAll('[data-task]').forEach(button => button.addEventListener('click', () => task(button.dataset.task)));
  ['query-value', 'query-kind', 'query-source', 'query-family'].forEach(id => el(id).addEventListener(id === 'query-value' ? 'input' : 'change', queryChanged));
  function renderRepositoryHealth(health) {
    const details = el('rpki-sync'), rows = el('rpki-sync-rows');
    rows.replaceChildren();
    details.hidden = !health?.failures?.length;
    if (details.hidden) {
      details.open = false;
      return;
    }
    text('rpki-sync-label', count(health.synced) + ' of ' + count(health.total) + ' repositories synced');
    text('rpki-sync-description', 'These repositories did not sync. The validator checks cached data before reuse.'
      + (health.omitted ? ' Showing ' + count(health.failures.length) + ' of ' + count(health.total - health.synced) + ' failures.' : ''));
    const methods = {rrdp: 'RRDP', rsync: 'rsync', https: 'HTTPS', none: 'None'};
    const reasons = {
      dns: 'DNS lookup failed', network_unreachable: 'Network unreachable', connection_refused: 'Connection refused',
      timeout: 'Timed out', tls: 'TLS error', not_fetched: 'Fetch skipped', other: 'Transfer failed'
    };
    for (const item of health.failures) {
      const row = rows.insertRow();
      row.insertCell().textContent = item.host || 'Unavailable';
      row.insertCell().textContent = methods[item.method] || 'Unknown';
      row.insertCell().textContent = reasons[item.category] || 'Unknown';
    }
  }
  let filterConfig, filterRequest, filterOutput, filterBlobUrl, filterUrl, loadingFilters;
  function clearFilter() {
    filterRequest?.abort();
    filterRequest = filterOutput = filterUrl = null;
    if (filterBlobUrl) URL.revokeObjectURL(filterBlobUrl);
    filterBlobUrl = null;
    text('filter-result','Your result will appear here.');
    text('filter-status','');
    el('filter-stop').hidden = true;
    el('filter-copy').disabled = el('filter-download').disabled = el('filter-url-copy').disabled = true;
  }
  async function loadFilters() {
    if (loadingFilters || filterConfig) return;
    loadingFilters = true;
    try {
      const config = await json('/api/prefix-lists');
      if (config.enabled !== true || !config.vendors?.length) throw new Error('This node does not offer filter generation.');
      const select = el('filter-source');
      if (config.allow_source_override) {
        if (config.available_sources.length > 1) select.add(new Option('All visible sources', '*'));
        for (const name of config.available_sources) select.add(new Option(name, name));
      }
      select.disabled = !config.allow_source_override;
      select.options[0].disabled = !config.sources.length;
      if (!config.sources.length) select.selectedIndex = 1;
      for (const key of config.vendors) el('filter-vendor').add(new Option(key, key));
      if (config.vendors.includes('bird')) el('filter-vendor').value = 'bird';
      filterConfig = config;
      updateFilter();
    } catch (error) {
      text('filter-policy', error.message);
    } finally { loadingFilters = false; }
  }
  function updateFilter() {
    clearFilter();
    if (!filterConfig) return;
    const target = el('filter-target').value.trim().toUpperCase(), name = el('filter-name').value.trim();
    const mode = el('filter-mode').value, paths = mode.startsWith('as-path');
    const sources = el('filter-source').value;
    const vendor = el('filter-vendor');
    for (const option of vendor.options) {
      option.disabled = paths ? ['arista','eos','routeros6','routeros7','srlinux'].includes(option.value) ||
          (mode === 'as-path-out' && ['bird','json'].includes(option.value))
        : mode === 'v6' && option.value === 'ext-acl';
    }
    if (vendor.selectedOptions[0]?.disabled) vendor.value = 'cisco';
    const plain = vendor.value === 'junos-prefix-list';
    el('filter-path').hidden = !paths;
    el('filter-merge').hidden = paths || plain;
    const peer = el('filter-peer').value.trim();
    const params = new URLSearchParams({name});
    if (!paths && !plain) params.set('aggregate',el('filter-aggregate').value);
    if (paths && peer) params.set('asn',peer);
    const selected = sources === '*' ? filterConfig.available_sources : sources ? [sources] : filterConfig.sources;
    if (sources) params.set('sources', selected.join(','));
    const policy = paths ? 'AS-path filters use the target AS or the members of its set.'
      : 'Maximum length /' + filterConfig.limits[mode] + '. ' +
        (filterConfig.rpki ? 'Invalid origins excluded. A current validator feed is required.' : 'No RPKI filter on this node.');
    text('filter-policy', policy + ' Sources in order: ' + selected.join(', ') + '.');
    const valid = /^[A-Z0-9:_-]{3,50}$/.test(target) && /^[a-z0-9._-]{1,64}$/i.test(name) &&
      (!paths || (peer ? /^(AS)?[0-9]{1,10}$/i.test(peer) : /^AS[0-9]+$/.test(target)));
    if (valid) filterUrl = '/' + vendor.value + '/' + mode + '/' + target + '?' + params;
    text('filter-url', valid ? location.origin + filterUrl : 'Enter a valid target and list name.' + (paths ? ' AS-sets require a peer ASN.' : ''));
    el('filter-run').disabled = el('filter-url-copy').disabled = !valid;
  }
  el('filter-form').addEventListener('input',updateFilter);
  el('filter-url-copy').addEventListener('click',event => {
    if (filterUrl) copy(location.origin + filterUrl, event.currentTarget);
  });
  el('filter-stop').addEventListener('click',() => filterRequest?.abort('user'));
  el('filter-form').addEventListener('submit',async event => {
    event.preventDefault();
    if (!filterUrl || filterRequest) return;
    const request = new AbortController();
    filterRequest = request;
    const timer = setTimeout(() => request.abort('timeout'), 75000);
    el('filter-run').disabled = true;
    el('filter-stop').hidden = false;
    el('filter-copy').disabled = el('filter-download').disabled = true;
    filterOutput = null;
    text('filter-result', '');
    text('filter-status','Generating filter...');
    try {
      const response = await fetch(filterUrl,{signal:request.signal,cache:'no-store'});
      if (!response.ok) throw new Error(response.status === 400 ? 'Check the target, source order and output format.' : httpFailure(response.status));
      const result = await receiveResult(response, false, request.signal);
      if (request !== filterRequest) return;
      const rpki = response.headers.get('X-RIRRd-RPKI');
      const label = rpki === 'invalid-excluded' ? ' RPKI-invalid routes excluded.' : rpki === 'disabled' ? ' RPKI filtering disabled.' : '';
      text('filter-result',result.preview || 'No entries were generated.');
      text('filter-status', count(result.blob.size) + ' bytes received.' + label + (result.large ? ' Preview only. Download the complete result.' : ''));
      if (result.blob.size) {
        filterOutput = result.blob;
        el('filter-download').disabled = false;
        el('filter-copy').disabled = result.large;
      }
    } catch (error) {
      if (request === filterRequest) text('filter-status',request.signal.reason === 'user' ? 'Cancelled.' : request.signal.aborted ? 'Timed out.' : error.message);
    } finally {
      clearTimeout(timer);
      if (request === filterRequest) {
        filterRequest = null;
        el('filter-stop').hidden = true;
        el('filter-run').disabled = false;
      }
    }
  });
  el('filter-copy').addEventListener('click',async event => {
    const blob = filterOutput, button = event.currentTarget;
    if (!blob) return;
    const result = await blob.text();
    if (blob === filterOutput) copy(result,button);
  });
  el('filter-download').addEventListener('click',() => {
    if (!filterOutput) return;
    if (filterBlobUrl) URL.revokeObjectURL(filterBlobUrl);
    filterBlobUrl = URL.createObjectURL(filterOutput);
    const link = document.createElement('a');
    link.href = filterBlobUrl;
    link.download = el('filter-vendor').value === 'json' ? 'rirrd-filter.json' : 'rirrd-filter.txt';
    link.click();
  });
  window.addEventListener('pagehide',clearFilter);
  function renderValidation(state) {
    const valid = state?.available === true;
    el('overview-validation').classList.toggle('degraded', !valid || state.degraded === true);
    const coverage = state?.repository_health;
    const summary = coverage ? count(coverage.synced) + ' of ' + count(coverage.total) + ' repositories synced'
      : state?.degraded ? count(state.unsynced_repositories) + ' repositories unavailable' : 'Origin validation';
    text('validation-brief', valid ? count(state.vrps) + ' VRPs \u00b7 ' + count(state.aspas) + ' ASPAs \u00b7 ' + summary
      : 'No current validation data');
    const anchors = valid ? Object.entries(state.trust_anchors || {}).sort(([a],[b]) => a.localeCompare(b)) : [];
    el('anchor-panel').hidden = !anchors.length;
    const target = el('anchor-counts');
    const largest = Math.max(1, ...anchors.map(([,n]) => n));
    target.replaceChildren();
    for (const [name,total] of anchors) {
      const block = document.createElement('div'), label = document.createElement('span');
      const number = document.createElement('strong'), bar = document.createElement('progress');
      label.textContent = name.toUpperCase(); number.textContent = count(total);
      bar.max = largest; bar.value = total;
      bar.setAttribute('aria-label', label.textContent + ' relative to the largest trust anchor');
      block.append(label, number, bar);
      target.append(block);
    }
    const deadline = seconds => new Date(seconds * 1000).toLocaleString();
    let expiry = '';
    if (valid && Number.isFinite(state.valid_until)) {
      if (Number.isFinite(state.max_age_until) && state.max_age_until >= state.valid_until) {
        if (state.valid_until < state.max_age_until) expiry = 'Next record expiry ' + deadline(state.valid_until) + ' · ';
        expiry += 'Publication age limit ' + deadline(state.max_age_until);
      } else expiry = 'Next expiry or age limit ' + deadline(state.valid_until);
    }
    text('validation-expiry', expiry);
  }
  let collectorRequest = 0, observationRequest = 0;
  async function refreshCollector() {
    const generation = ++collectorRequest;
    try {
      const status = await json('/v1/bgp/status');
      if (collectorRequest !== generation) return;
      text('bgp-sessions', status.sessions.map(peer => peer.session + ' \u00b7 ' + peer.state + ' \u00b7 ' + count(peer.prefixes) + ' prefixes').join(' / '));
    } catch (error) {
      if (collectorRequest === generation) text('bgp-sessions', error.message);
    }
  }
  function clearObservations() {
    observationRequest++;
    el('bgp-results').hidden = true;
    el('bgp-rows').replaceChildren();
    text('bgp-note', '');
  }
  el('bgp-key').addEventListener('input', clearObservations);
  el('bgp-form').addEventListener('submit', async event => {
    event.preventDefault();
    if (!metadata?.bgp) return;
    clearObservations();
    const request = observationRequest;
    const key = el('bgp-key').value.trim();
    const params = /^(AS)?[0-9]+$/i.test(key) ? {asn:key.replace(/^AS/i, '')} : {prefix:key};
    text('bgp-note', 'Looking up observations...');
    try {
      const result = await json('/v1/bgp/routes?' + new URLSearchParams(params));
      if (request !== observationRequest) return;
      for (const route of result.routes) {
        const row = el('bgp-rows').insertRow();
        const path = route.path.map(segment => segment.sequence ? segment.sequence.join(' ') : '{' + segment.set.join(', ') + '}').join(' ');
        const provider = route.listed_provider === null ? 'Unknown'
          : 'AS' + route.adjacent_as + (route.listed_provider ? ' listed' : ' unlisted');
        for (const field of [route.session,route.prefix,path,route.origin === null ? 'Unknown' : 'AS' + route.origin, route.rpki_status || 'Unavailable',provider]) {
          row.insertCell().textContent = field;
        }
      }
      el('bgp-results').hidden = !result.routes.length;
      text('bgp-note', 'Observed at ' + new Date().toLocaleTimeString() + '. Showing ' + count(result.routes.length) +
        ' of ' + count(result.total) + ' paths from connected collectors.' + (result.truncated ? ' Narrow the search to an exact prefix.' : ''));
    } catch (error) {
      if (request === observationRequest) text('bgp-note', error.message);
    }
  });
  let repositoryRequest = 0;
  async function refreshValidation() {
    const request = ++repositoryRequest;
    try {
      const state = await json('/v1/rpki/status');
      if (request !== repositoryRequest) return;
      renderValidation(state);
      text('rpki-summary', state.available
        ? count(state.vrps) + ' validated route authorizations and ' + count(state.aspas) + ' ASPAs. Published ' + new Date(state.generated * 1000).toLocaleString() + '.'
          + (state.degraded ? ' Partial coverage. ' + count(state.unsynced_repositories) + (state.unsynced_repositories === 1 ? ' repository' : ' repositories') + ' did not sync.' : '')
        : 'Awaiting a current validation feed.');
      renderRepositoryHealth(state.available && state.degraded ? state.repository_health : null);
    } catch (error) {
      if (request !== repositoryRequest) return;
      renderValidation(null);
      renderRepositoryHealth(null);
      text('rpki-summary', error.message);
    }
  }

  let validationPage;
  let validationRequest = 0;
  function updateValidationMode() {
    validationRequest++;
    validationPage = undefined;
    el('rpki-pages').hidden = true;
    el('rpki-cover').hidden = true;
    el('rpki-submit').disabled = false;
    text('rpki-result', '');
    const route = el('rpki-prefix').value.trim();
    el('rpki-submit').textContent = route ? 'Check origin' : 'Look up ASN';
    document.querySelector('label[for="rpki-asn"]').textContent = route ? 'Origin ASN' : 'ASN';
  }
  el('rpki-prefix').addEventListener('input', updateValidationMode);
  el('rpki-asn').addEventListener('input', updateValidationMode);
  updateValidationMode();
  el('rpki-form').addEventListener('submit', event => {
    event.preventDefault();
    lookupValidation();
  });
  el('rpki-next').addEventListener('click', () => lookupValidation(validationPage.next_offset, validationPage.revision));
  el('rpki-prev').addEventListener('click', () => lookupValidation(Math.max(0, validationPage.offset - 100), validationPage.revision));
  async function lookupValidation(offset = 0, revision) {
    const request = ++validationRequest;
    el('rpki-pages').hidden = true;
    const prefix = el('rpki-prefix').value.trim();
    const asn = el('rpki-asn').value.trim().replace(/^AS/i, '');
    el('rpki-cover').hidden = true;
    el('rpki-rows').replaceChildren();
    if (!/^[0-9]{1,10}$/.test(asn) || Number(asn) > 4294967295) {
      text('rpki-result', 'Enter an ASN between 0 and 4294967295.');
      return;
    }
    const query = new URLSearchParams({asn});
    if (prefix) query.set('prefix', prefix);
    if (revision) {
      query.set('offset', offset);
      query.set('revision', revision);
    }
    el('rpki-submit').disabled = true;
    text('rpki-result', 'Checking the current publication...');
    try {
      const result = await json('/v1/rpki/' + (prefix ? 'validate?' : 'roas?') + query);
      if (request !== validationRequest) return;
      const rows = prefix ? result.covering : result.roas;
      text('rpki-column', prefix ? 'Covering prefix' : 'Authorized prefix');
      if (!prefix) {
        const providers = !result.providers
          ? 'No provider authorization in this feed for AS' + asn + '.'
          : result.providers.length === 1 && result.providers[0] === 0
            ? 'AS' + asn + ' declares no providers.'
            : 'AS' + asn + ' authorizes ' + result.providers.map(provider => 'AS' + provider).join(', ') + '.';
        const range = rows.length
          ? ' Showing ' + count(offset + 1) + ' to ' + count(offset + rows.length) + ' of ' + count(result.total) + ' route authorizations.'
          : ' No route authorizations for this ASN.';
        text('rpki-result', providers + range);
        validationPage = result;
        el('rpki-prev').disabled = offset === 0;
        el('rpki-next').disabled = result.next_offset === null;
        el('rpki-pages').hidden = result.total <= 100;
      } else {
        const reason = {
          authorized: 'Valid. A covering ROA permits this origin and prefix length.',
          invalid_asn: 'Invalid origin. No covering ROA permits this ASN.',
          invalid_length: 'Invalid length. The announcement is more specific than permitted.',
          no_covering_roa: 'Not found. No ROA covers this prefix.'
        };
        text('rpki-result', reason[result.reason] + (result.truncated ? ' Showing 100 of ' + count(result.covering_count) + ' covering records.' : ''));
      }
      for (const row of rows) {
        const tr = document.createElement('tr');
        for (const value of [row.prefix, 'AS' + row.asn, row.maxLength, row.expires ? new Date(row.expires * 1000).toLocaleString() : 'Unspecified', row.ta]) {
          const cell = document.createElement('td');
          cell.textContent = value;
          tr.append(cell);
        }
        el('rpki-rows').append(tr);
      }
      el('rpki-cover').hidden = !rows.length;
    } catch (error) {
      if (request === validationRequest) text('rpki-result', error.message.includes('HTTP 409')
        ? 'The publication changed. Submit the ASN again to start from the first page.' : error.message);
    } finally {
      if (request === validationRequest) {
        el('rpki-submit').disabled = false;
        refreshValidation();
      }
    }
  }
  el('query-form').addEventListener('submit', query); el('refresh').addEventListener('click', () => refresh(true));
  el('copy-result').addEventListener('click', copyResult); el('copy-command').addEventListener('click', event => copy(command, event.currentTarget));
  el('download-result').addEventListener('click', downloadResult);
  el('query-cancel').addEventListener('click', () => queryController?.abort('user'));
  window.addEventListener('pagehide', queryChanged);
  el('source-search').addEventListener('input', renderSources); el('source-detail').addEventListener('change', renderDetail);
  ['browse-source', 'browse-class'].forEach(id => el(id).addEventListener('change', () => { cursor = null; el('browse-next').disabled = true; el('browse-results').replaceChildren(); text('browse-status', 'Choose Browse to load this selection.'); }));
  el('browse-form').addEventListener('submit', event => { event.preventDefault(); cursor = null; browse(); }); el('browse-next').addEventListener('click', () => browse(true));
  el('graphql-form').addEventListener('submit', event => workbench(event)); el('load-schema').addEventListener('click', event => workbench(event, true));
  page(); initialize(); setInterval(() => refresh(), 30000);
})();
