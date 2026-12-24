'use strict';
// Registry answers as readable cards. The unchanged RPSL text stays one click away.
window.RIRRdResults = ({el, openQuery, check}) => {
  const MAX_CARDS = 50, LINES = 14;
  const REFERENCES = new Set(['mnt-by', 'mnt-lower', 'mnt-routes', 'mnt-ref', 'mnt-domains', 'mnt-irt', 'admin-c', 'tech-c', 'abuse-c', 'zone-c', 'org', 'sponsoring-org',
    'member-of', 'origin', 'members', 'mp-members', 'nic-hdl', 'mbrs-by-ref', 'abuse-mailbox-ref']);
  let chosen = 'cards';

  function make(tag, className, ...children) {
    const item = document.createElement(tag);
    if (className) item.className = className;
    item.append(...children);
    return item;
  }
  /// Attributes in order, with continuation lines joined to their attribute.
  function parse(text) {
    const objects = [];
    for (const block of text.split(/\r?\n[ \t]*\r?\n/)) {
      const rows = [];
      for (const line of block.split(/\r?\n/)) {
        if (/^[%#]/.test(line) || !line.trim()) continue;
        const attribute = /^([A-Za-z][A-Za-z0-9_-]*):[ \t]*(.*)$/.exec(line);
        if (attribute) rows.push([attribute[1].toLowerCase(), attribute[2]]);
        else if (rows.length && /^[ \t+]/.test(line)) rows.at(-1)[1] += '\n' + line.replace(/^\+/, '').trim();
        else return [];
      }
      if (rows.length) objects.push(rows);
    }
    return objects;
  }
  function reference(word) {
    const button = make('button', 'data-link', word);
    button.type = 'button'; button.title = 'Look up ' + word;
    button.addEventListener('click', () => openQuery(word));
    return button;
  }
  function value(name, text) {
    const cell = make('dd', '');
    // Names only: free text such as descriptions is never turned into links.
    if (!REFERENCES.has(name)) { cell.textContent = text; return cell; }
    for (const part of text.split(/(#.*$|[\s,]+)/m)) {
      if (!part) continue;
      const usable = /^[A-Z0-9][A-Z0-9:._-]*(?:\/\d{1,3})?$/i.test(part) && !/^(ANY|NONE)$/i.test(part) && part.length <= 80;
      cell.append(usable ? reference(part) : part);
    }
    return cell;
  }
  function card(rows, only) {
    const [name, key] = rows[0], first = wanted => rows.find(([attribute]) => attribute === wanted)?.[1].split('#')[0].trim();
    const route = name === 'route' || name === 'route6', origin = first('origin'), state = first('rpki-ov-state');
    const head = make('header', '', make('span', 'class-tag', name), make('h3', '', key.split('\n')[0] || 'Unnamed'));
    if (route && origin) head.append(make('span', 'muted', 'from'), reference(origin));
    if (first('source')) head.append(make('span', 'source-tag', first('source')));
    const link = route && /^AS\d+$/i.test(origin || '') ? check({prefix: key.trim().toLowerCase(), asn: origin.slice(2)}) : null;
    if (link) {
      const known = {valid: ['valid', 'RPKI valid'], invalid: ['invalid', 'RPKI invalid'], not_found: ['not_found', 'RPKI not found']}[state] || ['not_found', 'Check RPKI'];
      const item = make('a', 'state-pill ' + known[0], known[1]);
      item.href = link; head.append(item);
    }
    const list = make('dl', 'attributes');
    for (const [attribute, text] of rows.slice(1)) list.append(make('div', '', make('dt', '', attribute), value(attribute, text)));
    const box = make('article', 'object-card', head, list);
    if (!only && rows.length > LINES) {
      const more = make('button', 'link-button', 'Show all ' + (rows.length - 1) + ' attributes');
      more.type = 'button'; list.classList.add('folded');
      more.addEventListener('click', () => { list.classList.remove('folded'); more.remove(); });
      box.append(more);
    }
    return box;
  }
  function draw() {
    const cards = chosen === 'cards';
    el('result-cards').hidden = !cards; el('query-result').hidden = cards;
    el('result-view').querySelectorAll('button').forEach(button => button.setAttribute('aria-pressed', String(button.dataset.view === chosen)));
  }
  function clear() {
    el('result-cards').replaceChildren();
    el('result-cards').hidden = el('result-view').hidden = true;
    el('query-result').hidden = false;
  }
  /// Returns the number of objects, or zero when the answer is not plain RPSL.
  function show(text, partial, wanted = '') {
    let objects = parse(text);
    // The cut of a preview can fall inside its last object.
    if (partial) objects = objects.slice(0, -1);
    if (!objects.length) return 0;
    // An address block can precede the object that was asked for.
    const asked = rows => rows[0][1].split('\n')[0].trim().toUpperCase() === wanted.trim().toUpperCase();
    objects = [...objects.filter(asked), ...objects.filter(rows => !asked(rows))];
    const cards = objects.slice(0, MAX_CARDS).map(rows => card(rows, objects.length === 1));
    if (objects.length > MAX_CARDS) cards.push(make('p', 'fine', 'The first ' + MAX_CARDS + ' of ' + objects.length + ' objects are shown here. RPSL text shows more.'));
    el('result-cards').replaceChildren(...cards);
    el('result-view').hidden = false;
    draw();
    return objects.length;
  }
  el('result-view').addEventListener('click', event => {
    const button = event.target.closest('button');
    if (button) { chosen = button.dataset.view; draw(); }
  });
  return {show, clear};
};
