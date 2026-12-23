'use strict';
// RPKI page: one announcement, everything registered for a prefix, or one network.
window.RIRRdRpki = ({json, el, text, count, ago}) => {
  const PAGE = 100;
  const STATES = {valid: 'Valid', invalid: 'Invalid', not_found: 'Not found'};
  const ICONS = {valid: 'M5 12.5l4.5 4.5L19 7.5', invalid: 'M6.5 6.5l11 11m0-11l-11 11', not_found: 'M9 9a3 3 0 1 1 4 3c-.7.3-1 .8-1 1.5M12 17.5v.01'};
  const REASONS = {
    authorized: 'A ROA permits this origin',
    invalid_asn: 'ROAs name other origins only',
    invalid_length: 'More specific than the ROA permits',
    no_covering_roa: 'No ROA covers it'
  };
  let request = 0, view = null, state = null, fetched = 0;

  function make(tag, className, ...children) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    item.append(...children.filter(child => child !== null && child !== undefined));
    return item;
  }
  function icon(name) {
    const ns = 'http://www.w3.org/2000/svg', svg = document.createElementNS(ns, 'svg'), path = document.createElementNS(ns, 'path');
    svg.setAttribute('viewBox', '0 0 24 24'); svg.setAttribute('class', 'state-icon'); svg.setAttribute('aria-hidden', 'true');
    path.setAttribute('d', ICONS[name]); svg.append(path);
    return svg;
  }
  const pill = name => make('span', 'state-pill ' + name, icon(name), STATES[name]);
  const target = params => '#validation?' + new URLSearchParams(params);
  function link(label, params, title) {
    const item = make('a', 'data-link', label);
    item.href = target(params);
    if (title) item.title = title;
    return item;
  }
  const network = asn => link('AS' + asn, {asn}, 'Show this network');

  /// Accepts what people paste: a prefix, an address, an ASN, or a prefix with its origin.
  function read(first, second = '') {
    const words = (first + ' ' + second).trim().replace(/(\/\d{1,3})(?=AS\d)/i, '$1 ').split(/[\s,]+/).filter(Boolean);
    const found = {};
    for (const word of words) {
      const asn = /^(?:AS)?(\d{1,10})$/i.exec(word);
      if (asn && Number(asn[1]) <= 4294967295 && found.asn === undefined) found.asn = String(Number(asn[1]));
      else if (/^[0-9a-f:.]+(?:\/\d{1,3})?$/i.test(word) && /[.:]/.test(word) && !found.prefix) found.prefix = word.toLowerCase();
      else throw new Error('Enter a prefix, an IP address or an AS number. For example 1.1.1.0/24, 8.8.8.8 or AS3333.');
    }
    if (!words.length) throw new Error('Enter a prefix, an IP address or an AS number.');
    return found;
  }

  function table(caption, headings, rows) {
    const head = make('tr', ''), body = make('tbody', '');
    for (const name of headings) { const cell = make('th', '', name); cell.scope = 'col'; head.append(cell); }
    for (const row of rows) body.append(make('tr', '', ...row.map((cell, index) => {
      const data = make('td', '', cell);
      data.dataset.label = headings[index];
      return data;
    })));
    const box = make('div', 'table-scroll stack', make('table', '', make('thead', '', head), body));
    box.tabIndex = 0; box.setAttribute('role', 'region'); box.setAttribute('aria-label', caption);
    return box;
  }
  const expiry = seconds => seconds ? new Date(seconds * 1000).toLocaleDateString(undefined, {day: 'numeric', month: 'short', year: 'numeric'}) : 'Not stated';
  function registrations(rows, origin = true) {
    return table('Registered routes', origin ? ['Prefix', 'Origin', 'RPKI', 'Why', 'Registered in'] : ['Prefix', 'RPKI', 'Why', 'Registered in'],
      rows.map(row => {
        const cells = [link(row.prefix, {prefix: row.prefix, asn: row.asn}, 'Check this announcement'), pill(row.status), REASONS[row.reason], row.sources.join(', ')];
        if (origin) cells.splice(1, 0, network(row.asn));
        return cells;
      }));
  }
  function section(title, note, ...children) {
    const heading = make('div', 'panel-heading', make('h2', '', title), note ? make('span', 'fine', note) : null);
    return make('article', 'panel', heading, ...children);
  }
  const plural = (n, one, many = one + 's') => count(n) + ' ' + (n === 1 ? one : many);
  const nothing = message => make('p', 'empty-note', message);

  /// Which ROAs decided: the answer first, then the ones that did not match.
  function evidence(answer, asn) {
    const length = Number(answer.prefix.split('/')[1]);
    const order = {'Permits this': 0, 'Too specific': 1, 'Other origin': 2};
    const rows = answer.covering.map(roa => {
      const match = asn === undefined ? '' : roa.asn !== asn || asn === 0 ? 'Other origin' : length <= roa.maxLength ? 'Permits this' : 'Too specific';
      return {roa, match};
    }).sort((a, b) => (order[a.match] || 0) - (order[b.match] || 0));
    if (!rows.length) return section('ROAs', null, nothing('No route origin authorization covers this prefix.'));
    const headings = ['ROA prefix', 'Origin', 'Max length', 'Trust anchor', 'Expires'];
    if (asn !== undefined) headings.unshift('Result');
    return section('ROAs covering ' + answer.prefix, plural(answer.covering_count, 'record') + (answer.truncated ? ', first ' + PAGE + ' shown' : ''),
      table('Covering ROAs', headings, rows.map(({roa, match}) => {
        const cells = [link(roa.prefix, {prefix: roa.prefix}), network(roa.asn), '/' + roa.maxLength, roa.ta.toUpperCase(), expiry(roa.expires)];
        if (asn !== undefined) cells.unshift(make('span', 'match ' + (match === 'Permits this' ? 'yes' : 'no'), match));
        return cells;
      })));
  }
  function verdict(answer) {
    const length = answer.prefix.split('/')[1], origin = 'AS' + answer.asn;
    const own = answer.covering.filter(roa => roa.asn === answer.asn).map(roa => roa.maxLength);
    const others = [...new Set(answer.covering.map(roa => roa.asn))].filter(asn => asn !== 0);
    const [summary, advice] = {
      authorized: [origin + ' may announce ' + answer.prefix + '.', 'A ROA names this origin and permits a /' + length + '. Networks that check RPKI accept this route.'],
      invalid_asn: [origin + ' is not authorized to announce ' + answer.prefix + '.',
        (others.length ? 'The holder authorized ' + others.slice(0, 5).map(asn => 'AS' + asn).join(', ') + (others.length > 5 ? ' and others' : '') + '. ' : 'The holder states that no network may announce it. ') + 'Networks that check RPKI drop this route.'],
      invalid_length: [answer.prefix + ' is more specific than permitted.',
        origin + ' is authorized for this address space' + (own.length ? ' up to /' + Math.max(...own) : '') + '. Networks that check RPKI drop this route.'],
      no_covering_roa: ['No ROA covers ' + answer.prefix + '.', 'RPKI says nothing about this route, so networks usually accept it. The holder can protect it by creating a ROA with their regional registry.']
    }[answer.reason];
    const box = make('article', 'verdict ' + answer.status, make('span', 'verdict-icon', icon(answer.status)),
      make('div', '', make('p', 'verdict-state', STATES[answer.status]), make('h2', '', summary), make('p', '', advice)));
    box.id = 'rpki-verdict'; box.dataset.reason = answer.reason;
    return box;
  }
  function split(totals, selected, choose) {
    const bar = make('div', 'state-bar'), chips = make('div', 'state-chips');
    bar.setAttribute('aria-hidden', 'true');
    for (const name of ['valid', 'invalid', 'not_found']) {
      if (totals[name]) { const part = make('span', name); part.style.flexGrow = totals[name]; bar.append(part); }
      const share = totals.total ? 100 * totals[name] / totals.total : 0;
      const label = [make('strong', '', count(totals[name])), make('span', '', STATES[name]), make('small', '', totals[name] && share < 0.1 ? '<0.1%' : share.toFixed(share === 0 || share === 100 ? 0 : 1) + '%')];
      const chip = make(choose ? 'button' : 'div', 'state-chip ' + name, ...label);
      if (choose) {
        chip.type = 'button'; chip.setAttribute('aria-pressed', String(selected === name));
        chip.disabled = !totals[name] && selected !== name;
        chip.addEventListener('click', () => choose(selected === name ? undefined : name));
      }
      chips.append(chip);
    }
    return make('div', 'state-split', bar, chips);
  }
  function pager(from, shown, total, previous, next) {
    if (total <= PAGE) return null;
    const back = make('button', 'secondary', 'Previous'), forward = make('button', 'secondary', 'Next');
    back.type = forward.type = 'button'; back.disabled = !previous; forward.disabled = !next;
    if (previous) back.addEventListener('click', previous);
    if (next) forward.addEventListener('click', next);
    return make('div', 'pager', make('span', 'fine', shown ? count(from + 1) + ' to ' + count(from + shown) + ' of ' + count(total) : 'No rows on this page'), back, forward);
  }

  const ask = (path, params) => json('/v1/rpki/' + path + '?' + new URLSearchParams(params));
  async function showPrefix(prefix, asn, current) {
    const out = el('rpki-output');
    const decision = asn === undefined ? null : await ask('validate', {prefix, asn});
    if (!current()) return;
    if (decision) out.replaceChildren(verdict(decision), evidence(decision, decision.asn));
    // The registry reads follow, so the answer itself never waits for them.
    let answer;
    try { answer = await ask('validate', {prefix}); }
    catch (error) { if (!decision) throw error; if (current()) out.append(section('Registered routes', null, nothing(error.message))); return; }
    if (!current()) return;
    const found = answer.registered, parts = [];
    if (!decision) {
      const lead = found.total ? plural(found.total, 'registered route') + ' for ' + answer.prefix.replace(/\/(32|128)$/, '') : 'No route is registered for ' + answer.prefix.replace(/\/(32|128)$/, '');
      const intro = section(lead, null, found.total ? split(found) : nothing(answer.covering_count
        ? 'ROAs cover this address space, but no registry on this node holds a route for it.' : 'No registry on this node holds a route for it, and no ROA covers it.'),
        found.total ? registrations(found.routes) : '',
        make('p', 'fine', (found.truncated ? 'First ' + PAGE + ' shown. ' : '') + 'Add an origin AS above to check one announcement.'));
      parts.push(intro);
    }
    if (decision && found.total) parts.push(section('Registered in the IRR',
      'Routes covering ' + answer.prefix + (found.truncated ? ', first ' + PAGE + ' shown' : ''), registrations(found.routes)));
    else if (decision) parts.push(section('Registered in the IRR', null, nothing('No registry on this node holds a route covering this prefix.')));
    if (!decision) parts.push(evidence(answer));
    const more = answer.more_specific;
    if (more.routes.length) {
      const details = make('details', 'panel fold', make('summary', '', 'More specific routes', make('span', 'count-tag', more.truncated ? 'first ' + PAGE : count(more.routes.length))), registrations(more.routes));
      parts.push(details);
    }
    out.append(...parts);
  }
  async function showNetwork(asn, current) {
    const out = el('rpki-output');
    const [answer, roas] = await Promise.all([ask('validate', {asn}), ask('roas', {asn})]);
    if (!current()) return;
    const list = make('div', ''), signed = make('div', '');
    function routes(value, status) {
      const found = value.registered, again = (state, offset) => reload(list, () => ask('validate', {asn, ...(state ? {status: state} : {}), ...(offset ? {offset} : {})}), next => routes(next, state), current);
      list.replaceChildren(section('Registered routes of AS' + asn, plural(found.total, 'prefix', 'prefixes') + ' in the IRR',
        found.total ? split(found, status, state => again(state, 0)) : nothing('No registry on this node holds a route with this origin.'),
        found.routes.length ? registrations(found.routes, false) : '',
        pager(found.offset, found.routes.length, found.selected, found.offset ? () => again(status, Math.max(0, found.offset - PAGE)) : null,
          found.next_offset === null ? null : () => again(status, found.next_offset)) || ''));
    }
    function authorizations(value) {
      const again = offset => reload(signed, () => ask('roas', {asn, offset, revision: value.revision}), authorizations, current);
      signed.replaceChildren(section('ROAs for AS' + asn, plural(value.total, 'authorized prefix', 'authorized prefixes'),
        value.roas.length ? table('ROAs', ['Prefix', 'Max length', 'Trust anchor', 'Expires'], value.roas.map(roa =>
          [link(roa.prefix, {prefix: roa.prefix, asn}), '/' + roa.maxLength, roa.ta.toUpperCase(), expiry(roa.expires)])) : nothing('No ROA names this network as an origin.'),
        pager(value.offset, value.roas.length, value.total, value.offset ? () => again(Math.max(0, value.offset - PAGE)) : null,
          value.next_offset === null ? null : () => again(value.next_offset)) || ''));
    }
    const providers = roas.providers, chips = make('div', 'provider-list');
    if (providers && !(providers.length === 1 && providers[0] === 0)) for (const provider of providers) chips.append(network(provider));
    routes(answer); authorizations(roas);
    out.replaceChildren(list, section('Upstream providers (ASPA)', null,
      !providers ? nothing('AS' + asn + ' has not published an ASPA, so its providers are not declared.')
        : chips.childElementCount ? chips : nothing('AS' + asn + ' declares that it has no providers.')), signed);
  }
  async function reload(box, load, show, current) {
    const token = box.token = (box.token || 0) + 1;
    box.setAttribute('aria-busy', 'true');
    try {
      const value = await load();
      if (current() && box.token === token) { show(value); box.scrollIntoView({block: 'nearest'}); }
    } catch (error) {
      if (current() && box.token === token) text('rpki-result', error.message.includes('HTTP 409') ? 'The RPKI data was updated. Run the check again.' : error.message);
    } finally { if (box.token === token) box.removeAttribute('aria-busy'); }
  }

  async function run(params) {
    const id = ++request, current = () => id === request, out = el('rpki-output');
    view = new URLSearchParams(params).toString();
    text('rpki-result', 'Checking…'); el('rpki-submit').disabled = true;
    out.setAttribute('aria-busy', 'true'); el('rpki-copy').hidden = true;
    if (!out.childElementCount) out.replaceChildren(make('div', 'panel skeleton'));
    try {
      if (params.prefix) {
        if (params.asn === undefined) out.replaceChildren();
        await showPrefix(params.prefix, params.asn, current);
      } else await showNetwork(params.asn, current);
      if (!current()) return;
      text('rpki-result', ''); el('rpki-copy').hidden = false;
    } catch (error) {
      if (!current()) return;
      out.replaceChildren();
      text('rpki-result', error.message.includes('HTTP 400') ? 'That is not a usable prefix or AS number.' : error.message);
    } finally {
      if (current()) { out.removeAttribute('aria-busy'); el('rpki-submit').disabled = false; }
    }
  }
  /// The address holds the check, so that it can be shared, reloaded and undone.
  function open(query) {
    const wanted = new URLSearchParams(query), params = {};
    if (!wanted.get('prefix') && !wanted.get('asn')) {
      if (view !== null) { view = null; request++; el('rpki-output').replaceChildren(); el('rpki-output').removeAttribute('aria-busy'); text('rpki-result', ''); el('rpki-copy').hidden = true; el('rpki-submit').disabled = false; }
      return;
    }
    try { Object.assign(params, read(wanted.get('prefix') || '', wanted.get('asn') || '')); }
    catch (error) { text('rpki-result', error.message); return; }
    el('rpki-prefix').value = params.prefix || 'AS' + params.asn;
    el('rpki-asn').value = params.prefix && params.asn !== undefined ? 'AS' + params.asn : '';
    if (new URLSearchParams(params).toString() !== view) run(params);
  }
  function submit(event) {
    event.preventDefault();
    let params;
    try { params = read(el('rpki-prefix').value, el('rpki-asn').value); }
    catch (error) { text('rpki-result', error.message); el('rpki-prefix').focus(); return; }
    const hash = target(params);
    view = null;
    if (location.hash === hash) open(hash.split('?')[1]); else location.hash = hash;
  }
  el('rpki-form').addEventListener('submit', submit);
  el('rpki-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(location.href); text('rpki-result', 'Link copied.'); }
    catch { text('rpki-result', 'Copy the address of this page to share the check.'); }
  });
  document.querySelectorAll('[data-rpki]').forEach(item => { item.href = '#validation?' + item.dataset.rpki; });

  function anchors(valid) {
    const list = valid ? Object.entries(state.trust_anchors || {}).sort((a, b) => b[1] - a[1]) : [];
    const total = list.reduce((sum, [, n]) => sum + n, 0), largest = Math.max(1, ...list.map(([, n]) => n));
    el('anchor-counts').replaceChildren(...list.map(([name, n]) => {
      const bar = document.createElement('progress');
      bar.max = largest; bar.value = n; bar.setAttribute('aria-label', name.toUpperCase() + ' relative to the largest trust anchor');
      return make('div', '', make('span', '', name.toUpperCase()), make('strong', '', count(n)), bar, make('small', '', (100 * n / total).toFixed(1) + '%'));
    }));
  }
  function repositories() {
    const health = state?.available ? state.repository_health : null;
    el('rpki-repositories').hidden = !health;
    if (!health) return;
    const failed = health.total - health.synced;
    text('rpki-sync-label', count(health.synced) + ' of ' + count(health.total) + ' reached');
    el('rpki-sync-bar').max = health.total || 1; el('rpki-sync-bar').value = health.synced;
    text('rpki-sync-description', failed ? plural(failed, 'repository', 'repositories') + ' could not be reached in the last run. Cached data is checked again before use, and prefixes published only there can show as Not found.'
      : 'Every repository was reached in the last run.');
    const methods = {rrdp: 'RRDP', rsync: 'rsync', https: 'HTTPS', none: 'None'};
    const reasons = {dns: 'DNS lookup failed', network_unreachable: 'Network unreachable', connection_refused: 'Connection refused', timeout: 'Timed out', tls: 'TLS error', not_fetched: 'Fetch skipped', other: 'Transfer failed'};
    const rows = (health.failures || []).map(item => [item.host || 'Unavailable', methods[item.method] || 'Unknown', reasons[item.category] || 'Unknown']);
    el('rpki-sync').hidden = !rows.length;
    if (!rows.length) el('rpki-sync').open = false;
    text('rpki-sync-count', plural(failed, 'unreachable repository', 'unreachable repositories'));
    el('rpki-sync-rows').replaceChildren(...rows.map(row => make('tr', '', ...row.map(cell => make('td', '', cell)))));
  }
  function render(error) {
    const valid = state?.available === true, health = state?.repository_health;
    el('overview-validation').classList.toggle('degraded', !valid);
    text('validation-brief', valid ? count(state.vrps) + ' ROA payloads · ' + count(state.aspas) + ' ASPAs' + (health ? ' · ' + count(health.synced) + ' of ' + count(health.total) + ' repositories reached' : '') : 'No current validation data');
    const badge = el('rpki-summary');
    badge.className = 'badge' + (valid ? '' : ' warning');
    badge.textContent = valid ? 'Data updated ' + ago(state.generated * 1000).toLowerCase() : error || 'Waiting for validation data';
    if (valid) badge.title = new Date(state.generated * 1000).toLocaleString();
    el('rpki-data').hidden = !valid;
    if (!valid) return;
    text('rpki-vrps', count(state.vrps)); text('rpki-aspas', count(state.aspas));
    text('rpki-age', ago(state.generated * 1000)); text('rpki-until', new Date((state.max_age_until || state.valid_until) * 1000).toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'}));
    anchors(valid); repositories();
  }
  /// The publication changes about twice an hour, so polling it often is waste.
  async function refresh(force = false) {
    if (!force && Date.now() - fetched < (state?.available ? 300000 : 25000)) { render(); return; }
    fetched = Date.now();
    try { state = await json('/v1/rpki/status'); render(); }
    catch (error) { state = null; render(error.message); }
  }
  return {open, refresh, read, target};
};
