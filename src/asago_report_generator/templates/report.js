(() => {
  'use strict';
  const VIEWS = ['brief', 'analysis', 'workbench', 'audit'];
  const NAMES = {brief: 'Brief', analysis: 'Analysis', workbench: 'Workbench', audit: 'Audit'};
  const LEGACY = {a: 'brief', b: 'workbench', c: 'audit', d: 'analysis'};
  const body = document.body;
  const baseTitle = document.title;
  const modelEl = document.getElementById('report-model');
  let model = null;
  try { model = JSON.parse(modelEl ? modelEl.textContent : 'null'); } catch (err) { model = null; }
  window.ASAGO_REPORT_MODEL = model;

  const filter = {status: 'all', risk: '', q: ''};
  let currentItem = null;

  function viewKey(value) {
    const k = String(value || '').trim().toLowerCase();
    return VIEWS.includes(k) ? k : (LEGACY[k] || null);
  }
  function setParams(params) {
    try {
      const url = new URL(window.location.href);
      for (const [key, value] of Object.entries(params)) {
        if (value === null || value === undefined || value === '') url.searchParams.delete(key);
        else url.searchParams.set(key, value);
      }
      window.history.replaceState(window.history.state, '', url.href);
    } catch (err) { /* some file:// or sandboxed contexts refuse history updates; the view still switches */ }
  }

  const switchButtons = Array.from(document.querySelectorAll('[data-view-btn]'));
  function setView(value, opts) {
    const o = opts || {};
    const v = viewKey(value) || 'brief';
    const changed = body.dataset.view !== v;
    body.dataset.view = v;
    switchButtons.forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.viewBtn === v)));
    document.title = NAMES[v] + ' \u00b7 ' + baseTitle;
    setParams({variant: v, view: null, item: v === 'workbench' ? currentItem : null});
    if (changed && o.scroll !== false) window.scrollTo(0, 0);
  }
  function stepView(delta) {
    const i = VIEWS.indexOf(body.dataset.view);
    setView(VIEWS[(Math.max(i, 0) + delta + VIEWS.length) % VIEWS.length]);
  }
  switchButtons.forEach((b) => b.addEventListener('click', () => setView(b.dataset.viewBtn)));
  document.querySelectorAll('[data-view-step]').forEach((b) =>
    b.addEventListener('click', () => stepView(Number(b.dataset.viewStep))));

  // Workbench
  const list = document.getElementById('wb-list');
  const inspector = document.getElementById('wb-inspector');
  const q = document.getElementById('wb-q');
  const riskSel = document.getElementById('wb-risk');
  const empty = document.getElementById('wb-empty');
  const countEl = document.getElementById('wb-count');
  const none = document.getElementById('wb-none');
  const railItems = list ? Array.from(list.querySelectorAll('.rail-item')) : [];
  const pills = Array.from(document.querySelectorAll('[data-filter]'));
  const panes = Array.from(document.querySelectorAll('.insp-pane'));

  function passesOther(it) {
    if (filter.risk && it.dataset.risks.indexOf('|' + filter.risk + '|') < 0) return false;
    if (filter.q && it.dataset.q.indexOf(filter.q) < 0 && it.dataset.id.toLowerCase().indexOf(filter.q) < 0) return false;
    return true;
  }
  function applyFilters() {
    const counts = {all: 0};
    let shown = 0;
    railItems.forEach((it) => {
      const other = passesOther(it);
      if (other) {
        counts.all += 1;
        counts[it.dataset.group] = (counts[it.dataset.group] || 0) + 1;
      }
      const ok = other && (filter.status === 'all' || it.dataset.group === filter.status);
      it.parentElement.hidden = !ok;
      if (ok) shown += 1;
    });
    pills.forEach((p) => {
      const n = p.querySelector('.pill-n');
      if (n) n.textContent = String(counts[p.dataset.filter] || 0);
      p.setAttribute('aria-pressed', String(p.dataset.filter === filter.status));
    });
    if (list) list.querySelectorAll('[data-section]').forEach((sec) => {
      sec.hidden = !sec.querySelector('li:not([hidden])');
    });
    if (empty) empty.hidden = shown > 0;
    if (countEl) countEl.textContent = shown + ' of ' + railItems.length + ' items';
  }
  function hydrate(root) {
    root.querySelectorAll('[data-frag]').forEach((el) => {
      const tpl = document.getElementById(el.dataset.frag);
      if (tpl) el.replaceWith(tpl.content.cloneNode(true));
    });
  }
  function selectItem(id, opts) {
    const o = opts || {};
    const it = railItems.find((x) => x.dataset.id === id);
    if (!it) return false;
    railItems.forEach((x) => {
      if (x === it) x.setAttribute('aria-current', 'true'); else x.removeAttribute('aria-current');
    });
    panes.forEach((p) => { p.hidden = p.id !== it.dataset.pane; });
    const shown = document.getElementById(it.dataset.pane);
    if (shown) hydrate(shown);
    if (none) none.hidden = true;
    currentItem = id;
    if (o.reveal !== false && !it.parentElement.hidden) it.scrollIntoView({block: 'nearest'});
    if (inspector) inspector.scrollTop = 0;
    if (body.dataset.view === 'workbench') setParams({item: id});
    if (o.focus) it.focus({preventScroll: true});
    return true;
  }
  function visibleItems() { return railItems.filter((x) => !x.parentElement.hidden); }
  function moveSelection(delta) {
    const vis = visibleItems();
    if (!vis.length) return;
    let i = vis.findIndex((x) => x.dataset.id === currentItem);
    i = i < 0 ? 0 : Math.min(vis.length - 1, Math.max(0, i + delta));
    selectItem(vis[i].dataset.id, {focus: true});
  }
  function resetFilters() {
    filter.status = 'all'; filter.risk = ''; filter.q = '';
    if (q) q.value = '';
    if (riskSel) riskSel.value = '';
    applyFilters();
  }
  function openInWorkbench(id) {
    const it = railItems.find((x) => x.dataset.id === id);
    if (it && it.parentElement.hidden) resetFilters();
    setView('workbench', {scroll: false});
    selectItem(id);
  }

  railItems.forEach((it) => it.addEventListener('click', () => selectItem(it.dataset.id)));
  pills.forEach((p) => p.addEventListener('click', () => { filter.status = p.dataset.filter; applyFilters(); }));
  if (q) q.addEventListener('input', () => { filter.q = q.value.trim().toLowerCase(); applyFilters(); });
  if (riskSel) riskSel.addEventListener('change', () => { filter.risk = riskSel.value; applyFilters(); });

  // Analysis tables: pills, selects and a search box narrow rows by their data-k tokens (dim=value).
  const anState = {};
  function anApply(name) {
    const st = anState[name];
    const rows = Array.from(document.querySelectorAll('[data-an-rows="' + name + '"] [data-an-row]'));
    let shown = 0;
    rows.forEach((r) => {
      const toks = ' ' + r.dataset.k + ' ';
      let ok = Object.keys(st.dims).every((d) => !st.dims[d] || toks.indexOf(' ' + d + '=' + st.dims[d] + ' ') >= 0);
      if (ok && st.q) ok = r.dataset.q.indexOf(st.q) >= 0;
      r.hidden = !ok;
      if (ok) shown += 1;
    });
    document.querySelectorAll('[data-an-pill="' + name + '"]').forEach((p) =>
      p.setAttribute('aria-pressed', String((st.dims[p.dataset.dim] || '') === p.dataset.v)));
    const countText = document.querySelector('[data-an-count="' + name + '"]');
    if (countText) countText.textContent = shown + ' of ' + rows.length + ' shown';
    const noneText = document.querySelector('[data-an-none="' + name + '"]');
    if (noneText) noneText.hidden = shown > 0;
  }
  document.querySelectorAll('[data-an-rows]').forEach((tb) => {
    const name = tb.dataset.anRows;
    const st = anState[name] = {dims: {}, q: ''};
    document.querySelectorAll('[data-an-pill="' + name + '"][aria-pressed="true"]').forEach((p) => { st.dims[p.dataset.dim] = p.dataset.v; });
    anApply(name);
  });
  document.querySelectorAll('[data-an-pill]').forEach((p) => p.addEventListener('click', () => {
    const st = anState[p.dataset.anPill];
    if (!st) return;
    st.dims[p.dataset.dim] = p.dataset.v;
    anApply(p.dataset.anPill);
  }));
  document.querySelectorAll('[data-an-select]').forEach((s) => s.addEventListener('change', () => {
    const st = anState[s.dataset.anSelect];
    if (!st) return;
    st.dims[s.dataset.dim] = s.value;
    anApply(s.dataset.anSelect);
  }));
  document.querySelectorAll('[data-an-search]').forEach((s) => s.addEventListener('input', () => {
    const st = anState[s.dataset.anSearch];
    if (!st) return;
    st.q = s.value.trim().toLowerCase();
    anApply(s.dataset.anSearch);
  }));

  document.addEventListener('click', (e) => {
    const t = e.target instanceof Element ? e.target : null;
    if (!t) return;
    const goto = t.closest('[data-goto-item]');
    if (goto) { e.preventDefault(); openInWorkbench(goto.dataset.gotoItem); return; }
    const viewLink = t.closest('[data-view-link]');
    if (viewLink) { e.preventDefault(); setView(viewLink.dataset.viewLink); return; }
    const rf = t.closest('[data-risk-filter]');
    if (rf) {
      filter.risk = rf.dataset.riskFilter;
      if (riskSel) riskSel.value = filter.risk;
      filter.status = 'all';
      applyFilters();
      return;
    }
    const opener = t.closest('[data-open]');
    if (opener) {
      const target = document.getElementById(opener.dataset.open);
      if (target && target.tagName === 'DETAILS') target.open = true;
    }
  });

  document.querySelectorAll('[data-download-model]').forEach((b) => b.addEventListener('click', () => {
    if (!modelEl) return;
    const blob = new Blob([modelEl.textContent], {type: 'application/json'});
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = 'report-model.json';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 0);
  }));

  document.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
    const t = e.target;
    const tag = t && t.tagName;
    if (tag === 'INPUT' || tag === 'SELECT' || tag === 'TEXTAREA' || (t && t.isContentEditable)) {
      if (e.key === 'Escape' && (t === q || t.matches('[data-an-search]'))) { t.blur(); }
      return;
    }
    if (e.key === 'ArrowLeft') { e.preventDefault(); stepView(-1); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); stepView(1); }
    else if (body.dataset.view === 'workbench') {
      if (e.key === 'ArrowDown' || e.key === 'j') { e.preventDefault(); moveSelection(1); }
      else if (e.key === 'ArrowUp' || e.key === 'k') { e.preventDefault(); moveSelection(-1); }
      else if (e.key === '/' && q) { e.preventDefault(); q.focus(); }
    }
  });

  let reopened = [];
  window.addEventListener('beforeprint', () => {
    panes.forEach(hydrate);
    const root = document.getElementById('view-' + body.dataset.view);
    reopened = root ? Array.from(root.querySelectorAll('details:not([open])')) : [];
    reopened.forEach((d) => { d.open = true; });
  });
  window.addEventListener('afterprint', () => {
    reopened.forEach((d) => { d.open = false; });
    reopened = [];
  });

  const params = new URLSearchParams(window.location.search);
  const wanted = viewKey(params.get('variant')) || viewKey(params.get('view')) || 'brief';
  applyFilters();
  const initialItem = params.get('item');
  if (!(initialItem && selectItem(initialItem, {reveal: false}))) {
    const first = railItems.find((x) => x.dataset.group === 'detected') || railItems[0];
    if (first) selectItem(first.dataset.id, {reveal: false});
  }
  setView(wanted, {scroll: false});
  if (body.dataset.view === 'workbench') {
    const cur = railItems.find((x) => x.dataset.id === currentItem);
    if (cur) cur.scrollIntoView({block: 'nearest'});
  }
})();
