import { Topology } from '/topology.js';

// Every string from an event is attacker-controlled. Build DOM with text nodes only.
const $ = (id) => document.getElementById(id);
function el(tag, cls, ...kids) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  for (const k of kids) if (k != null) n.append(k);
  return n;
}
const SEV = ['low', 'medium', 'high', 'critical'];
const rank = (s) => SEV.indexOf(s);
const ACT = { block: 'blocked', kill: 'killed', would_block: 'would block', would_kill: 'would kill' };
const actTag = (a) => (Object.hasOwn(ACT, a.action) ? el('span', 'act ' + (a.blocked ? 'act-on' : 'act-dry'), ACT[a.action]) : null);
const sevCls = (s) => (rank(s) < 0 ? '' : 'sev-' + s);
const TYPES = ['', 'exec', 'open', 'connect', 'other'];
const group = (t) => (TYPES.includes(t) ? t : 'other');
const COLORS = ['#e8b04b', '#9cc2ae', '#d9a58c', '#ff6b5e', '#9fb6c4'];
const SUBS = ['cred', 'ptrace', 'module', 'memfd'];
const still = matchMedia('(prefers-reduced-motion: reduce)').matches;

const S = { events: [], alerts: [], stats: null, seq: 0, paused: false, held: [], minSev: 0, f: { type: '', ns: '', pod: '', rule: '', text: '' }, up: false, fresh: 0 };

const clock = (t) => String(t).slice(11, 19);
const where = (e) => {
  const w = e.workload;
  if (w.pod) return w.pod;
  if (w.scope === 'host') return 'host';
  return w.container_id ? 'ctr-' + w.container_id.slice(0, 10) : 'cgroup-' + w.cgroup_id;
};
const nsOf = (e) => e.workload.namespace || '(' + e.workload.scope + ')';
const keyOf = (e) => nsOf(e) + '/' + where(e);
function target(e) {
  switch (e.type) {
    case 'connect': return (e.dst_ip.includes(':') ? '[' + e.dst_ip + ']' : e.dst_ip) + ':' + e.dst_port;
    case 'exec': return (e.args?.length ? e.args.join(' ') : e.filename) + (e.args_truncated ? ' …' : '') + (e.unlinked_exe != null ? ' (unlinked: ' + e.unlinked_exe + ')' : '');
    case 'cred': return [e.syscall, ...['uid', 'euid', 'gid', 'egid', 'caps'].filter((k) => e['old_' + k] !== e['new_' + k]).map((k) => k + ' ' + e['old_' + k] + '→' + e['new_' + k])].join(' ');
    case 'ptrace': return e.request + ' pid ' + e.target_pid + (e.target_comm ? ' (' + e.target_comm + ')' : '') + (e.success ? '' : ' denied');
    case 'module': return e.success ? 'loaded ' + e.module : 'load failed' + (e.module ? ': ' + e.module : '');
    case 'memfd': return e.name + ' fd ' + e.fd;
    default: return e.filename;
  }
}
const sevOfRule = (id) => S.stats?.rules.find((r) => r.id === id)?.severity || S.alerts.find((a) => a.alert.rule_id === id)?.alert.severity || 'high';
const worst = (rules) => rules.map(sevOfRule).sort((a, b) => rank(b) - rank(a))[0] || '';

let toastT;
function toast(msg) { const t = $('toast'); t.textContent = msg; t.classList.add('on'); clearTimeout(toastT); toastT = setTimeout(() => t.classList.remove('on'), 1600); }
async function copy(text, what) {
  try { await navigator.clipboard.writeText(text); toast('copied ' + what); }
  catch {
    const ta = el('textarea'); ta.value = text; (document.querySelector('dialog[open]') || document.body).append(ta); ta.select();
    const ok = document.execCommand('copy'); ta.remove(); toast(ok ? 'copied ' + what : 'copy blocked by the browser');
  }
}
function chip(id) {
  const b = el('button', 'chip', id); b.type = 'button'; b.title = 'Copy ' + id;
  b.addEventListener('click', (e) => { e.stopPropagation(); copy(id, id); });
  return b;
}
function clickable(n, fn) {
  n.tabIndex = 0;
  n.addEventListener('click', fn);
  n.addEventListener('keydown', (e) => { if (e.key === 'Enter' && e.target === n) { e.preventDefault(); fn(); } });
  return n;
}

// Topology
const topo = new Topology($('topo'), {
  still,
  onHover(n, x, y) {
    const p = $('probe'); p.hidden = !n; if (!n) return;
    p.replaceChildren(el('b', '', n.label), el('span', '', n.ns), el('span', '', `${n.count} events · ${n.hits} alerts`), el('span', '', [...n.procs.keys()].join(' ')));
    const w = $('scope').clientWidth;
    p.style.transform = `translate(${Math.min(x + 16, w - p.offsetWidth - 8)}px, ${y + 16}px)`;
  },
  onPick(k) { S.f.ns = ''; S.f.pod = k === S.f.pod ? '' : k; applyFilters(); },
});
const feed = (it, live) => topo.add(keyOf(it.event), where(it.event), nsOf(it.event), it.event, worst(it.rules), live);
document.querySelectorAll('[data-cam]').forEach((b) => b.addEventListener('click', () => topo.move(b.dataset.cam)));

// Stats
const chans = [...document.querySelectorAll('.ch')];
function spark(c, data, color, bars) {
  const w = c.clientWidth, h = c.clientHeight, d = devicePixelRatio || 1;
  if (!w) return;
  c.width = w * d; c.height = h * d;
  const g = c.getContext('2d'); g.scale(d, d);
  const max = Math.max(1, ...data), step = w / data.length;
  g.fillStyle = '#ffffff14'; g.fillRect(0, h - 1, w, 1);
  if (bars) { g.fillStyle = color; data.forEach((v, i) => { if (v) { const bh = 6 + (v / max) * (h - 8); g.fillRect(i * step, h - bh, Math.max(2, step - 1.5), bh); } }); return; }
  g.beginPath(); g.moveTo(0, h - 1);
  data.forEach((v, i) => { const y = h - 1 - (v / max) * (h - 4); g.lineTo(i * step, y); g.lineTo((i + 1) * step, y); });
  g.strokeStyle = color; g.lineWidth = 1.25; g.stroke();
  g.lineTo(w, h); g.lineTo(0, h); g.globalAlpha = 0.12; g.fillStyle = color; g.fill();
}
let rulesSig = '';
function renderStats() {
  const s = S.stats; if (!s) return;
  const totals = [s.events.exec, s.events.open, s.events.connect, s.alerts, s.events.other ?? 0];
  chans.forEach((c, i) => {
    // Older agents send four values per second; the fifth is the "other" total.
    const data = s.history.map((b) => b[i] ?? 0);
    c.querySelector('output').textContent = totals[i].toLocaleString();
    const sum = data.reduce((a, b) => a + b, 0);
    c.querySelector('.rate').textContent = i === 3 ? sum + ' / 60s' : (sum / data.length).toFixed(1) + '/s';
    spark(c.querySelector('canvas'), data, COLORS[i], i === 3);
  });
  renderSubs(s);
  $('s-pods').textContent = s.pods_tracked; $('s-rules').textContent = s.rules_loaded;
  $('s-dropped').textContent = s.dropped; $('s-dropped').classList.toggle('bad', s.dropped > 0);
  $('s-sampled').textContent = s.sampled_out;
  $('node').textContent = s.node; $('version').textContent = 'kernelwatch ' + s.version;
  renderLink();
  const sig = JSON.stringify(s.rules);
  if (sig !== rulesSig) { rulesSig = sig; renderRules(); fillOptions(); }
}
// Breakdown of the "other" channel. Hovering or focusing a type overlays its
// own 60-second trace on the channel; clicking filters the stream to it.
const subs = [...document.querySelectorAll('[data-sub]')];
let subFocus = '';
function renderSubs(s) {
  for (const b of subs) {
    const t = b.dataset.sub;
    b.querySelector('.n').textContent = (s.events[t] ?? 0).toLocaleString();
    b.setAttribute('aria-pressed', String(S.f.type === t));
  }
  const ch = chans[4]; if (!ch) return;
  if (subFocus) {
    const i = 5 + SUBS.indexOf(subFocus);
    spark(ch.querySelector('canvas'), s.history.map((b) => b[i] ?? 0), COLORS[4], false);
    ch.querySelector('.rate').textContent = subFocus + ' ' + s.history.reduce((a, b) => a + (b[i] ?? 0), 0) + ' / 60s';
  }
}
for (const b of subs) {
  const t = b.dataset.sub;
  const focus = (on) => { subFocus = on ? t : ''; if (S.stats) renderStats(); };
  b.addEventListener('pointerenter', () => focus(true));
  b.addEventListener('pointerleave', () => focus(false));
  b.addEventListener('focus', () => focus(true));
  b.addEventListener('blur', () => focus(false));
  b.addEventListener('click', () => {
    S.f.type = S.f.type === t ? '' : t;
    applyFilters();
    document.getElementById('stream').scrollIntoView({ behavior: still ? 'auto' : 'smooth', block: 'start' });
  });
}
chans.forEach((c, i) => {
  if (i === 3) return;
  c.tabIndex = 0;
  c.setAttribute('role', 'button');
  const pick = () => { const t = ['exec', 'open', 'connect', '', 'other'][i]; S.f.type = S.f.type === t ? '' : t; applyFilters(); };
  c.addEventListener('click', (e) => { if (!e.target.closest('[data-sub]')) pick(); });
  c.addEventListener('keydown', (e) => { if ((e.key === 'Enter' || e.key === ' ') && e.target === c) { e.preventDefault(); pick(); } });
});

function renderLink() {
  const l = $('link'), m = S.up ? (S.stats?.mode === 'replay' ? 'replay' : 'live') : 'down';
  l.dataset.state = m; l.textContent = S.up ? m : 'offline';
}

function renderRules() {
  const rules = [...S.stats.rules].sort((a, b) => b.hits - a.hits || rank(b.severity) - rank(a.severity));
  const max = Math.max(1, ...rules.map((r) => r.hits));
  $('rule-rows').replaceChildren(...rules.map((r) => {
    const bar = el('i'); bar.style.width = (r.hits / max) * 130 + 'px';
    const tr = el('tr', sevCls(r.severity) + (r.hits ? '' : ' idle'),
      el('td', 'tag', r.severity), el('td', '', r.id, r.action === 'block' || r.action === 'kill' ? el('span', 'act act-rule', r.action) : null, el('span', 'desc', r.description)),
      el('td', 'c-type t-' + r.event_type, r.event_type), el('td', 'c-mitre', el('div', 'chips', ...r.mitre.map(chip))),
      el('td', 'num', el('div', 'hits', bar, el('span', r.hits ? '' : 'dim', String(r.hits)))));
    return clickable(tr, () => { S.f.rule = r.id; applyFilters(); go('stream'); });
  }));
}

// Alerts
function renderAlerts() {
  const list = $('alert-list'), focused = document.activeElement?.dataset?.seq;
  const items = S.alerts.filter((a) => rank(a.alert.severity) >= S.minSev && (!S.f.pod || keyOf(a.alert.event) === S.f.pod)).reverse();
  list.replaceChildren(...items.map((it) => {
    const a = it.alert, e = a.event;
    const li = el('li', 'al ' + sevCls(a.severity) + (it.seq > S.fresh ? ' fresh' : ''),
      el('div', 'al-top', el('span', 'tag', a.severity + (a.suppressed ? ' +' + a.suppressed : '')), el('time', '', clock(a.time))),
      el('div', 'al-rule', a.rule_id, actTag(a)),
      el('div', 'al-what', el('b', '', e.process.comm), ' ' + ((a.blocked ? { exec: 'tried to run', open: 'tried to open', connect: '→' } : { exec: 'ran', open: 'opened', connect: '→' })[e.type] || e.type) + ' ', el('b', '', target(e))),
      el('div', 'al-where', keyOf(e) + ' · pid ' + e.process.pid),
      el('div', 'chips', ...a.mitre.map(chip)));
    li.dataset.seq = it.seq;
    return clickable(li, () => openAlert(a));
  }));
  if (focused) list.querySelector(`[data-seq="${focused}"]`)?.focus({ preventScroll: true });
  $('alert-empty').hidden = items.length > 0;
  $('alert-empty').textContent = S.alerts.length ? 'No alerts match this filter.' : 'No alerts. The trace is clean.';
}

// Stream
function options(sel, fixed, values, cur) {
  const all = [...new Set(cur ? [...values, cur] : values)].filter((v) => !fixed.some((f) => f[0] === v)).sort();
  const want = [...fixed, ...all.map((v) => [v, v])];
  const sig = JSON.stringify(want);
  if (sel.dataset.sig !== sig) { sel.dataset.sig = sig; sel.replaceChildren(...want.map(([v, t]) => new Option(t, v))); }
  sel.value = cur;
}
function fillOptions() {
  const evs = S.events.map((i) => i.event);
  options($('f-ns'), [['', 'any']], evs.map(nsOf), S.f.ns);
  options($('f-pod'), [['', 'any']], evs.filter((e) => !S.f.ns || nsOf(e) === S.f.ns).map(keyOf), S.f.pod);
  options($('f-rule'), [['', 'any'], ['*', 'triggered']], (S.stats?.rules || []).map((r) => r.id), S.f.rule);
}
function match(it) {
  const e = it.event, f = S.f;
  return (!f.type || group(e.type) === f.type || e.type === f.type) && (!f.ns || nsOf(e) === f.ns) && (!f.pod || keyOf(e) === f.pod)
    && (!f.rule || (f.rule === '*' ? it.rules.length > 0 : it.rules.includes(f.rule)))
    && (!f.text || (e.process.comm + ' ' + target(e) + ' ' + (e.filename || '') + ' ' + keyOf(e) + ' ' + e.process.pid).toLowerCase().includes(f.text));
}
function renderEvents() {
  const rows = S.events.filter(match);
  $('stream-count').textContent = `${rows.length} of ${S.events.length} recent` + (S.paused ? ' · on hold' : '');
  $('event-empty').hidden = rows.length > 0;
  const focused = $('event-rows').contains(document.activeElement) ? document.activeElement.dataset.ev : null;
  $('event-rows').replaceChildren(...rows.slice(-200).reverse().map((it) => {
    const e = it.event, hit = it.rules.length > 0;
    const tr = el('tr', (hit ? 'hit ' + sevCls(worst(it.rules)) : '') + (it.seq > S.fresh ? ' fresh' : ''),
      el('td', 'dim', String(e.time).slice(11, 23)), el('td', 't-' + e.type, e.type),
      el('td', '', e.process.comm, el('span', 'dim pid', ' ' + e.process.pid)), el('td', '', target(e)),
      el('td', 'c-pod dim', keyOf(e)), el('td', 'c-rule', it.rules.join(', ')));
    tr.dataset.ev = it.seq; tr.children[3].title = target(e);
    return clickable(tr, () => openEvent(it));
  }));
  if (focused) $('event-rows').querySelector(`[data-ev="${focused}"]`)?.focus({ preventScroll: true });
}
function press(group, attr, val) { for (const b of $(group).children) b.setAttribute('aria-pressed', String(b.dataset[attr] === String(val))); }
function scopeSub() {
  $('scope-sub').textContent = S.f.pod ? 'isolated: ' + S.f.pod + '  (x to clear)' : topo.nodes.size ? `${topo.nodes.size} workloads · ${topo.ends.size} destinations` : 'waiting for events';
}
function applyFilters() {
  press('types', 'type', SUBS.includes(S.f.type) ? 'other' : S.f.type);
  for (const b of subs) b.setAttribute('aria-pressed', String(S.f.type === b.dataset.sub));
  chans.forEach((c, i) => c.classList.toggle('sel', !!S.f.type && S.f.type === ['exec', 'open', 'connect', '', 'other'][i])); fillOptions(); topo.setFocus(S.f.pod); scopeSub(); renderAlerts(); renderEvents();
}
function clearFilters() { S.f = { type: '', ns: '', pod: '', rule: '', text: '' }; $('f-text').value = ''; applyFilters(); }
$('types').addEventListener('click', (e) => { if (e.target.dataset.type != null) { S.f.type = e.target.dataset.type; applyFilters(); } });
$('sev').addEventListener('click', (e) => { if (e.target.dataset.sev != null) { S.minSev = +e.target.dataset.sev; press('sev', 'sev', S.minSev); renderAlerts(); } });
for (const k of ['ns', 'pod', 'rule']) $('f-' + k).addEventListener('change', (e) => { S.f[k] = e.target.value; if (k === 'ns') S.f.pod = ''; applyFilters(); });
$('f-text').addEventListener('input', (e) => { S.f.text = e.target.value.toLowerCase(); renderEvents(); });
$('f-clear').addEventListener('click', clearFilters);
$('filters').addEventListener('submit', (e) => e.preventDefault());

// Detail
let current = null;
function highlight(json) {
  const out = []; let last = 0;
  for (const m of json.matchAll(/("(?:\\.|[^"\\])*")(\s*:)?|-?\d+(?:\.\d+)?/g)) {
    out.push(json.slice(last, m.index));
    if (m[1]) { out.push(el('span', m[2] ? 'k' : 'str', m[1])); if (m[2]) out.push(m[2]); } else out.push(el('span', 'n', m[0]));
    last = m.index + m[0].length;
  }
  out.push(json.slice(last)); return out;
}
function openDetail({ title, kicker, sev, desc, mitre, e, raw }) {
  const json = JSON.stringify(raw, null, 2); current = { json, e };
  $('detail').className = 'drawer ' + sevCls(sev);
  $('d-kicker').textContent = kicker; $('d-title').textContent = title; $('d-desc').textContent = desc; $('d-desc').hidden = !desc;
  $('d-chips').replaceChildren(...mitre.map(chip));
  const p = e.process, w = e.workload;
  const fields = [['time', e.time], ['action', raw.kind === 'alert' ? raw.action || 'alert' : null], ['blocked', raw.kind === 'alert' ? (raw.blocked ? 'yes' : 'no') : null], ['event', e.type], ['target', e.type === 'exec' ? e.filename : target(e)], ['args', e.args?.length ? e.args.map((a) => JSON.stringify(a)).join(' ') + (e.args_truncated ? ' (truncated)' : '') : null], ['unlinked', e.unlinked_exe], ['process', `${p.comm}  pid ${p.pid}  ppid ${p.ppid}  uid ${p.uid}`], ['workload', keyOf(e)], ['container', w.container], ['cgroup', w.cgroup_path || w.cgroup_id]];
  $('d-fields').replaceChildren(...fields.filter((f) => f[1] != null).flatMap(([k, v]) => [el('dt', '', k), el('dd', '', String(v))]));
  $('d-json').replaceChildren(...highlight(json));
  $('detail').showModal(); $('detail').scrollTop = 0;
}
const openAlert = (a) => openDetail({ title: a.rule_id, kicker: a.severity + ' alert', sev: a.severity, desc: a.description, mitre: a.mitre, e: a.event, raw: a });
const openEvent = (it) => openDetail({ title: it.event.process.comm, kicker: it.event.type + ' event', sev: worst(it.rules), desc: it.rules.length ? 'Triggered ' + it.rules.join(', ') : '', mitre: [], e: it.event, raw: it.event });
$('d-close').addEventListener('click', () => $('detail').close());
$('d-copy').addEventListener('click', () => copy(current.json, 'json'));
$('d-isolate').addEventListener('click', () => { S.f.ns = ''; S.f.pod = keyOf(current.e); $('detail').close(); applyFilters(); go('scope'); });
$('help-open').addEventListener('click', () => $('help').showModal());
$('help-close').addEventListener('click', () => $('help').close());
for (const d of document.querySelectorAll('dialog')) {
  d.addEventListener('click', (e) => { const r = d.getBoundingClientRect(); if (e.target === d && (e.clientX < r.left || e.clientX > r.right || e.clientY < r.top || e.clientY > r.bottom)) d.close(); });
  d.addEventListener('close', () => document.body.append($('toast')));
  new MutationObserver(() => { if (d.open) d.append($('toast')); }).observe(d, { attributes: true, attributeFilter: ['open'] });
}

// Data flow
function ingest(kind, it, live) {
  if (it.seq <= S.seq) return;
  S.seq = it.seq;
  if (kind === 'kernel') { S.events.push(it); if (S.events.length > 500) S.events.shift(); feed(it, live); }
  else { S.alerts.push(it); if (S.alerts.length > 200) S.alerts.shift(); }
}
let timer = 0, alertsDirty = false;
function schedule() {
  if (timer) return;
  timer = setTimeout(() => {
    timer = 0; fillOptions(); scopeSub(); renderEvents();
    if (alertsDirty) { alertsDirty = false; renderAlerts(); }
    S.fresh = S.seq;
  }, 250);
}
function pauseLabel() {
  $('pause').setAttribute('aria-pressed', String(S.paused));
  $('pause-label').textContent = S.paused ? 'Resume' + (S.held.length ? ' +' + S.held.length : '') : 'Hold';
}
function togglePause() {
  S.paused = !S.paused;
  if (!S.paused) { for (const [k, v] of S.held) accept(k, v); S.held = []; }
  pauseLabel(); renderEvents();
}
function accept(kind, v) {
  if (S.paused) { if (S.held.length < 5000) S.held.push([kind, v]); pauseLabel(); return; }
  if (kind === 'stats') { S.stats = v; renderStats(); return; }
  ingest(kind, v, true); if (kind === 'alert') alertsDirty = true; schedule();
}
$('pause').addEventListener('click', togglePause);

async function load() {
  const get = (p) => fetch('/api/' + p).then((r) => { if (!r.ok) throw new Error(p); return r.json(); });
  const [stats, events, alerts] = await Promise.all([get('stats'), get('events'), get('alerts')]);
  Object.assign(S, { stats, events: [], alerts: [], seq: 0, held: [] });
  topo.clear();
  [...events.map((i) => ['kernel', i]), ...alerts.map((i) => ['alert', i])].sort((a, b) => a[1].seq - b[1].seq).forEach(([k, i]) => ingest(k, i, false));
  S.fresh = S.seq; rulesSig = '';
  renderStats(); applyFilters();
}
function connect() {
  const es = new EventSource('/api/stream');
  let queue = null;
  es.onopen = () => {
    S.up = true; renderLink(); queue = [];
    load().catch(() => {}).finally(() => { const q = queue; queue = null; q.forEach(([k, v]) => accept(k, v)); });
  };
  for (const k of ['kernel', 'alert', 'stats']) es.addEventListener(k, (m) => { const v = JSON.parse(m.data); if (queue) queue.push([k, v]); else accept(k, v); });
  es.addEventListener('lagged', () => load().catch(() => {}));
  es.onerror = () => { S.up = false; renderLink(); if (es.readyState === EventSource.CLOSED) setTimeout(connect, 3000); };
}
connect();

// Navigation and keys
const SECTIONS = ['scope', 'alerts', 'stream', 'rules'];
function go(id) { if (id === 'scope' || (id === 'alerts' && innerWidth > 1100)) scrollTo({ top: 0 }); else $(id).scrollIntoView(); }
const io = new IntersectionObserver((es) => es.forEach((e) => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } }), { rootMargin: '0px 0px -40px' });
document.querySelectorAll('.sheet').forEach((s) => { s.classList.add('reveal'); io.observe(s); });
const links = [...document.querySelectorAll('nav a')];
function onScroll() {
  $('bar').classList.toggle('tight', scrollY > 40);
  topo.setScroll(Math.min(1, scrollY / innerHeight));
  let cur = 'scope';
  for (const id of ['stream', 'rules']) if ($(id).getBoundingClientRect().top < innerHeight * 0.4) cur = id;
  links.forEach((a) => a.classList.toggle('on', a.hash === '#' + cur));
}
addEventListener('scroll', onScroll, { passive: true }); onScroll();
addEventListener('resize', renderStats);

document.addEventListener('keydown', (e) => {
  if (e.ctrlKey || e.metaKey || e.altKey) return;
  const t = e.target, typing = t.matches('input, select');
  if (typing) { if (e.key === 'Escape') t.blur(); return; }
  if ($('detail').open) { if (e.key === 'c') copy(current.json, 'json'); return; }
  if ($('help').open) return;
  const k = e.key;
  if (k === ' ' && !t.matches('button')) { e.preventDefault(); togglePause(); }
  else if (k >= '1' && k <= '4') go(SECTIONS[k - 1]);
  else if (k === '/') { e.preventDefault(); $('f-text').focus(); }
  else if (k === '?') $('help').showModal();
  else if (k === 'x') clearFilters();
  else if (k === 't') { S.f.type = TYPES[(TYPES.indexOf(S.f.type) + 1) % TYPES.length]; applyFilters(); }
  else if (k === 'j' || k === 'k') {
    const items = [...$('alert-list').children]; if (!items.length) return;
    const i = items.indexOf(t.closest?.('.al'));
    items[Math.max(0, Math.min(items.length - 1, i < 0 ? 0 : i + (k === 'j' ? 1 : -1)))].focus();
  } else {
    const cam = { '[': 'left', ']': 'right', '+': 'in', '=': 'in', '-': 'out', 0: 'reset' }[k];
    if (cam) topo.move(cam);
  }
});
