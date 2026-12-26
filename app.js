(() => {
'use strict';
const T = TwinEngine, $ = s => document.querySelector(s), NS = 'http://www.w3.org/2000/svg';
/* Every string reaches the page through text nodes or attributes, never as HTML: network names are hostile input. */
function el(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const k in props || {}) { const v = props[k]; if (v == null || v === false) continue; if (k === 'on') for (const n in v) e.addEventListener(n, v[n]); else if (k === 'class') e.className = v; else if (k === 'checked' || k === 'value' || k === 'disabled' || k === 'selected') e[k] = v; else e.setAttribute(k, v); }
  kids.flat(9).forEach(c => { if (c != null && c !== false) e.append(c); }); return e;
}
function sv(tag, a, ...kids) { const e = document.createElementNS(NS, tag); for (const k in a || {}) if (a[k] != null) k === 'on' ? Object.keys(a.on).forEach(n => e.addEventListener(n, a.on[n])) : e.setAttribute(k, a[k]); kids.flat().forEach(c => c != null && e.append(c)); return e; }
const IC = {
  logo: 'M2 19c4 0 3.5-9 7-9s3 9 7 9M8 19c4 0 3.5-14 7-14s3 14 7 14', watch: 'M3 18c3 0 3-12 6-12s3 12 6 12 3-7 6-7', nets: 'M2.5 9.5a14 14 0 0 1 19 0M6 13a9 9 0 0 1 12 0M9.3 16.4a4.2 4.2 0 0 1 5.4 0M12 20h.01',
  alerts: 'M12 4 2.8 20h18.4L12 4ZM12 10v4.5M12 17.4v.1', check: 'M12 3 4.5 6v5.5c0 4.5 3.2 8 7.5 9.5 4.3-1.5 7.5-5 7.5-9.5V6L12 3ZM8.7 12l2.4 2.4 4.4-4.6', settings: 'M4 7h9M17 7h3M4 17h3M11 17h9M15 4.5v5M9 14.5v5',
  x: 'M6 6l12 12M18 6 6 18', ok: 'M5 12.5l4.5 4.5L19 7.5', na: 'M6 12h12', bad: 'M12 5v9M12 18.5v.1' };
const icon = (n, c) => sv('svg', { viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': 1.8, 'stroke-linecap': 'round', 'stroke-linejoin': 'round', 'aria-hidden': 'true', class: c }, sv('path', { d: IC[n] }));
const btn = (label, fn, cls, k, dis) => el('button', { class: 'btn ' + (cls || ''), on: { click: fn }, 'data-k': k || label, disabled: dis, type: 'button' }, label);
const plural = (n, w) => n + ' ' + w + (n === 1 ? '' : 's');
const ago = t => { const s = Math.max(0, Math.round((Date.now() - t) / 1000)); return s < 5 ? 'just now' : s < 60 ? s + ' s ago' : s < 3600 ? Math.floor(s / 60) + ' min ago' : s < 86400 ? Math.floor(s / 3600) + ' h ago' : new Date(t).toLocaleDateString(); };
const when = t => new Date(t).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });
const VERD = { danger: 'Likely evil twin', warn: 'Suspicious', note: 'Minor oddity', ok: 'No signs of a fake' };
const nm = n => n.ssid ? '“' + n.ssid + '”' : 'Hidden network';

/* ---------- vendors ---------- */
let ouiMap; function vendor(o) { if (!ouiMap) { ouiMap = new Map(); for (const n in OUI) { const s = OUI[n]; for (let i = 0; i < s.length; i += 6) ouiMap.set(s.substr(i, 6), n); } } return ouiMap.get(o) || ''; }

/* ---------- state ---------- */
const S = { view: 'watch', band: '', filter: 'all', q: '', sel: null, busy: false, err: null, note: '', check: null, checking: false, sim: null,
  settings: { interval: Host.platform === 'android' ? 30 : 15, monitor: true, notify: true, tray: false }, alerts: [] };
let real = new T.Engine({ vendor }), eng = real, res = null, simAlerts = [];
const curAlerts = () => S.sim ? simAlerts : S.alerts;
let saveT; function save() { clearTimeout(saveT); saveT = setTimeout(() => Host.save({ v: 1, trusted: real.trusted, alerts: S.alerts, settings: S.settings }).catch(() => toast('Could not save settings')), 250); }
let toastT; function toast(m) { const t = $('#toast'); t.textContent = m; t.className = 'on'; clearTimeout(toastT); toastT = setTimeout(() => t.className = '', 3800); }
const pushConfig = () => Host.config({ interval: S.settings.interval, monitor: S.settings.monitor, tray: S.settings.tray }).catch(() => {});

/* ---------- scanning ---------- */
const ERR = {
  no_adapter: ['No Wi-Fi adapter found', 'Plug in or enable a Wi-Fi adapter, then scan again.', null],
  wifi_off: ['Wi-Fi is turned off', 'Turn Wi-Fi on so nearby networks can be checked. You do not need to connect to one.', 'Open Wi-Fi settings'],
  location_denied: ['Windows is blocking the Wi-Fi scan', 'Windows treats nearby networks as location data. Turn on Location services and “Let desktop apps access your location”, then scan again. TwinGuard does not send your location anywhere.', 'Open location settings'],
  permission: ['Allow location to scan Wi-Fi', 'Android only lets an app see nearby networks if it has precise location permission. TwinGuard does not store or send your location.', 'Allow'],
  location_off: ['Location is turned off', 'Android hides nearby networks while Location is off. Turn it on, then scan again.', 'Open location settings'],
  service: ['The Windows Wi-Fi service is not running', 'Start the “WLAN AutoConfig” service, then scan again.', null],
  failed: ['The scan did not work', 'The Wi-Fi driver returned an error. Try again; if it keeps happening, turn Wi-Fi off and on.', null] };

async function scan(manual) {
  if (S.busy || S.sim) return;
  S.busy = true; if (manual) render();
  let r; try { r = await Host.scan(); } catch (e) { r = { ok: false, error: 'failed' }; }
  S.busy = false; if (S.sim) return;
  if (!r || !r.ok) { S.err = (r && ERR[r.error]) ? r.error : 'failed'; S.detail = r && r.detail; res = null; render(); return; }
  S.err = null; S.note = r.fresh === false ? 'Your device limited scanning, so this is its most recent result.' : '';
  res = eng.analyse(r); raise(res); render();
}
function raise(r) {
  const list = curAlerts(), now = Date.now(); let fresh = [];
  for (const n of r.nets) for (const a of n.aps) {
    if (a.score < T.SUSPECT) continue;
    const top = a.findings.slice().sort((x, y) => y.w - x.w)[0], key = n.id + '|' + a.bssid;
    const old = list.find(x => x.key === key && now - x.last < 3600000);
    if (old) { old.last = now; if (a.level === 'danger' && old.level !== 'danger') { old.level = a.level; old.title = top.title; old.detail = top.detail; old.read = false; fresh.push([n, a, top]); } continue; }
    list.unshift({ key, id: n.id, ssid: n.ssid, bssid: a.bssid, level: a.level, title: top.title, detail: top.detail, ts: now, last: now, read: S.view === 'alerts' });
    fresh.push([n, a, top]);
  }
  if (list.length > 300) list.length = 300;
  if (!S.sim && fresh.length) {
    save();
    const f = fresh.find(x => x[1].level === 'danger') || fresh.find(x => x[0].trusted || x[0].connected);
    if (f && S.settings.notify) Host.notify({ title: (f[1].level === 'danger' ? 'Likely evil twin: ' : 'Suspicious network: ') + (f[0].ssid || 'hidden network'), body: f[2].title }).catch(() => {});
  }
}

/* ---------- simulation ---------- */
let simT;
function startSim(k) {
  stopSim(true); S.sim = { k, n: 0 }; simAlerts = []; S.sel = null; S.view = 'watch'; S.band = '2.4'; S.err = null; S.note = '';
  eng = new T.Engine({ vendor });
  const step = () => { res = eng.analyse(Sim.scan(k, S.sim.n), Date.now()); if (S.sim.n === 1) eng.trust('Home', res.aps, res.link); if (S.sim.n === 1) res = eng.analyse(Sim.scan(k, 1)); S.sim.n++; raise(res); render(); };
  step(); simT = setInterval(step, 1600); $('#main').scrollTop = 0;
}
function stopSim(quiet) { clearInterval(simT); if (!S.sim) return; S.sim = null; eng = real; res = real.last; S.sel = null; S.band = ''; if (!quiet) { render(); scan(); } }

/* ---------- spectrum ---------- */
const AX = { '2.4': { lo: 2400, hi: 2486, ticks: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13].map(c => [2407 + c * 5, c]) },
  '5': { segs: [[5160, 5340], [5480, 5730], [5735, 5905]], ticks: [36, 44, 52, 60, 100, 108, 116, 124, 132, 140, 149, 157, 165].map(c => [5000 + c * 5, c]) },
  '6': { lo: 5945, hi: 7125, ticks: [1, 33, 65, 97, 129, 161, 193, 225].map(c => [5950 + c * 5, c]) } };
function centre(a) {
  const n = a.width / 20;
  if (a.band === '2.4') return a.width === 40 ? a.freq + (a.sec2 === 3 ? -10 : 10) : a.freq;
  if (n <= 1) return a.freq;
  const b0 = a.band === '6' ? 1 : a.ch >= 149 ? 149 : a.ch >= 100 ? 100 : 36, i = (a.ch - b0) / 4, blk = Math.floor(i / n) * n;
  return a.freq + (blk + (n - 1) / 2 - i) * 20;
}
function spectrum(aps, link) {
  const W = innerWidth < 760 ? 420 : 900, H = innerWidth < 760 ? 250 : 270, L = 34, R = 8, top = 26, bot = H - 24, ax = AX[S.band];
  let X;
  if (ax.segs) { const tot = ax.segs.reduce((s, g) => s + g[1] - g[0], 0) + 30, k = (W - L - R) / tot; X = f => { let x = L; for (const g of ax.segs) { if (f <= g[1] || g === ax.segs[2]) return x + Math.max(0, f - g[0]) * k; x += (g[1] - g[0]) * k + 15 * k; } }; X.k = k; }
  else { const k = (W - L - R) / (ax.hi - ax.lo); X = f => L + (f - ax.lo) * k; X.k = k; }
  const Y = r => bot - (Math.max(-95, Math.min(-25, r)) + 95) / 70 * (bot - top);
  const g = sv('svg', { viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': `Signal strength by channel, ${S.band} GHz. The Networks page lists the same access points as text.` });
  [-40, -60, -80].forEach(d => { g.append(sv('line', { x1: L, x2: W - R, y1: Y(d), y2: Y(d), class: 'grid' }), sv('text', { x: L - 6, y: Y(d) + 4, 'text-anchor': 'end' }, String(d))); });
  let lastX = -99; ax.ticks.forEach(([f, c]) => { const x = X(f); if (x - lastX < 26) return; lastX = x; g.append(sv('text', { x, y: H - 7, 'text-anchor': 'middle' }, String(c))); });
  const sel = S.sel && res && res.nets.find(n => n.id === S.sel);
  const list = aps.filter(a => a.band === S.band).sort((a, b) => a.score - b.score || b.rssi - a.rssi), labs = [];
  list.sort((a, b) => (a.score >= .4) - (b.score >= .4) || a.score - b.score);
  list.forEach(a => {
    const c = X(centre(a)), w = Math.max(9, a.width * 1.1 * X.k / 2), y = Y(a.rssi), lv = a.score >= .4 ? a.level : link && a.bssid === link.bssid ? 'conn' : '';
    const p = sv('path', { d: `M${c - w} ${bot}C${c - w * .62} ${bot} ${c - w * .72} ${y} ${c} ${y}S${c + w * .62} ${bot} ${c + w} ${bot}`, class: `wv ${lv} ${sel && sel.aps.includes(a) ? 'peer' : ''}`, on: { click: () => open(a.ssid || '\u0000' + a.bssid) } }, sv('title', {}, `${a.ssid || 'Hidden'}  ${a.rssi} dBm, channel ${a.ch}`));
    g.append(p); if (a.ssid) labs.push({ a, x: c, y: y - 6, lv });
  });
  g.append(sv('line', { x1: L, x2: W - R, y1: bot, y2: bot, class: 'base' }));
  const put = [];
  labs.sort((p, q) => (q.lv ? 1 : 0) - (p.lv ? 1 : 0) || q.a.score - p.a.score || q.a.rssi - p.a.rssi).forEach(l => {
    if (put.length > 9) return;
    const t = l.a.ssid.length > 18 ? l.a.ssid.slice(0, 17) + '…' : l.a.ssid, hw = t.length * 3.5 + 3, x = Math.max(L + hw, Math.min(W - R - hw, l.x));
    for (let k = 0; k < (l.lv ? 4 : 1); k++) { const y = Math.max(12, l.y) + (l.y < 40 ? 1 : -1) * k * 15; if (put.some(q => Math.abs(q.x - x) < q.hw + hw && Math.abs(q.y - y) < 14)) continue; put.push({ x, y, hw }); g.append(sv('text', { x, y, 'text-anchor': 'middle', class: 'lab ' + l.lv }, t)); break; }
  });
  return list.length ? el('div', { class: 'spec' }, g) : el('p', { class: 'empty' }, `No ${S.band} GHz networks in range.`);
}
function bars(r, lv) { const n = r > -55 ? 4 : r > -67 ? 3 : r > -78 ? 2 : 1; return sv('svg', { viewBox: '0 0 26 22', class: 'sig', role: 'img', 'aria-label': r + ' dBm' }, [0, 1, 2, 3].map(i => sv('rect', { x: 1 + i * 6.5, y: 15 - i * 4.5, width: 4.5, height: 6 + i * 4.5, rx: 1.2, fill: lv ? `var(--${lv})` : 'currentColor', opacity: i < n ? 1 : .2 }))); }
function spark(h) { const p = h.slice(-40); if (p.length < 3) return null; const X = i => i / (p.length - 1) * 300, Y = v => 32 - (Math.max(-95, Math.min(-25, v)) + 95) / 70 * 30; return sv('svg', { viewBox: '0 0 300 34', class: 'spark', preserveAspectRatio: 'none', role: 'img', 'aria-label': 'Recent signal strength' }, sv('polyline', { points: p.map((v, i) => X(i).toFixed(1) + ',' + Y(v[1]).toFixed(1)).join(' '), fill: 'none', stroke: 'var(--wave)', 'stroke-width': 1.6, 'vector-effect': 'non-scaling-stroke' })); }

/* ---------- pages ---------- */
function verdictBlock() {
  const scanBtn = S.sim ? null : btn(S.busy ? 'Scanning…' : 'Scan now', () => scan(true), 'pri', 'scan', S.busy);
  if (S.err) { const e = ERR[S.err]; const fix = e[2] && btn(e[2], () => Host.fix(S.err).then(() => setTimeout(scan, 800)), 'pri', 'fix'); if (fix) scanBtn.className = 'btn'; return el('section', { class: 'verdict warn' }, el('div', {}, el('h1', {}, e[0]), el('p', {}, e[1])), el('div', { class: 'acts' }, fix, scanBtn)); }
  if (!res) return el('section', { class: 'verdict idle' }, el('div', {}, el('h1', {}, 'Listening for nearby networks'), el('p', { class: 'mute' }, 'The first scan takes a few seconds.')), el('div', { class: 'acts' }, scanBtn));
  const bad = res.nets.filter(n => n.score >= T.LIKELY), sus = res.nets.filter(n => n.score >= T.SUSPECT && n.score < T.LIKELY);
  const count = `${plural(res.nets.length, 'network')} on ${plural(res.aps.length, 'access point')}, checked ${ago(res.ts)}.`;
  let c = 'ok', h = 'No fake networks detected', p = count;
  if (bad.length) { c = 'danger'; h = bad.length === 1 ? (bad[0].aps.length > 1 ? `${nm(bad[0])} has a likely evil twin` : `${nm(bad[0])} is a likely fake`) : `${bad.length} networks are likely fakes`; p = bad[0].worst.findings.slice().sort((x, y) => y.w - x.w)[0].title + '. ' + (bad[0].onRogue ? 'You are connected to the fake one. Disconnect now.' : bad[0].connected ? 'You are on the genuine access point, but your device could switch to the fake one.' : 'Do not connect to it or type a password into it.'); }
  else if (sus.length) { c = 'warn'; h = sus.length === 1 ? `${nm(sus[0])} looks suspicious` : `${sus.length} networks look suspicious`; p = 'There is some evidence of a fake, but not enough to be sure. ' + count; }
  else if (!res.nets.length) { c = 'idle'; h = 'No networks in range'; }
  const one = bad[0] || sus[0];
  return el('section', { class: 'verdict ' + c }, el('div', {}, el('h1', {}, h), el('p', {}, p), S.note && el('p', { class: 'mute small' }, S.note)), el('div', { class: 'acts' }, one && btn('See the evidence', () => open(one.id), scanBtn ? '' : 'pri', 'ev'), scanBtn));
}
function netRow(n) {
  const lv = n.score >= .4 ? n.level : '', vend = n.aps.map(a => a.vendor).find(Boolean);
  const top = lv && n.worst.findings.slice().sort((x, y) => y.w - x.w)[0];
  const secs = Array.from(new Set(n.aps.map(T.secLabel))).join(' and ');
  return el('button', { class: 'row' + (S.sel === n.id ? ' sel' : ''), 'data-k': 'n' + n.id, type: 'button', on: { click: () => open(n.id) } }, bars(n.rssi, lv), el('span', {}, el('span', { class: 'name' }, n.ssid || 'Hidden network'), el('span', { class: 'sub ' + lv }, top ? top.title : [secs, plural(n.aps.length, 'access point'), vend].filter(Boolean).join(', '))),
    el('span', { class: 'tags' }, lv && el('span', { class: 'tag ' + lv }, VERD[lv]), n.connected && el('span', { class: 'tag conn' }, 'Connected'), !lv && n.trusted && el('span', { class: 'tag ok' }, 'Trusted'), !lv && !n.trusted && n.exposure.some(e => e.id === 'open' || e.id === 'wep') && el('span', { class: 'tag' }, 'Not protected')));
}
const pages = {
  watch() {
    const out = [verdictBlock()]; if (!res || S.err) return out;
    const bands = ['2.4', '5', '6'].filter(b => b !== '6' || res.aps.some(a => a.band === '6'));
    if (!S.band || !bands.includes(S.band)) { const w = res.nets.find(n => n.score >= .4); S.band = w ? w.worst.band : res.link && (res.aps.find(a => a.bssid === res.link.bssid) || {}).band || '2.4'; }
    out.push(el('section', { class: 'panel' }, el('div', { class: 'phead' }, el('div', {}, el('h2', {}, 'What is on the air'), el('p', { class: 'mute small' }, 'Height is signal strength in dBm, position is the channel')), el('div', { class: 'seg' }, bands.map(b => el('button', { 'aria-pressed': String(S.band === b), 'data-k': 'b' + b, type: 'button', on: { click: () => { S.band = b; render(); } } }, b + ' GHz')))), spectrum(res.aps, res.link)));
    const l = res.link, cn = l && l.ssid && res.nets.find(n => n.ssid === l.ssid);
    const flagged = res.nets.filter(n => n.score >= .4);
    out.push(el('div', { class: 'cols' },
      el('section', { class: 'panel' }, el('div', { class: 'phead' }, el('h2', {}, 'Your connection'), cn && !cn.trusted && cn.score < .4 && btn('Trust this network', () => trust(cn), '', 'tr')),
        l && l.ssid ? el('div', { class: 'pad' }, el('dl', { class: 'kv' }, kv('Network', l.ssid), kv('Status', cn ? cn.onRogue ? 'Connected to a flagged access point' : cn.trusted ? 'Trusted' : 'Not in your trusted list' : 'Not seen in the last scan'), l.bssid && kv('Access point', l.bssid, 1), l.ip && kv('Your address', l.ip, 1), l.gw && kv('Router', l.gw + (l.gwMac ? ' (' + (vendor(T.normalise({ bssid: l.gwMac, freq: 2412 }).bssid.replace(/:/g, '').slice(0, 6)) || l.gwMac) + ')' : ''), 1))) : el('p', { class: 'empty' }, 'Not connected to Wi-Fi. Monitoring works without a connection.')),
      el('section', { class: 'panel' }, el('div', { class: 'phead' }, el('h2', {}, 'Needs attention')), flagged.length ? el('div', { class: 'rows' }, flagged.slice(0, 5).map(netRow)) : el('p', { class: 'empty' }, Object.keys(eng.trusted).length ? 'Nothing right now. Your trusted networks match what was recorded.' : 'Nothing right now. Trust your own network so TwinGuard can recognise a copy of it, even one that uses a password.'))));
    return out;
  },
  nets() {
    const f = el('input', { type: 'search', placeholder: 'Name, address or maker', 'aria-label': 'Filter networks', value: S.q, 'data-k': 'q', on: { input: e => { S.q = e.target.value; render(); } } });
    const opt = [['all', 'All'], ['flag', 'Flagged'], ['trust', 'Trusted'], ['open', 'Not protected']];
    const list = (res ? res.nets : []).filter(n => (S.filter === 'all' || (S.filter === 'flag' && n.score >= .4) || (S.filter === 'trust' && n.trusted) || (S.filter === 'open' && n.aps.some(a => T.RANK[a.sec] < 2))) && (!S.q || (n.ssid + ' ' + n.aps.map(a => a.bssid + ' ' + a.vendor).join(' ')).toLowerCase().includes(S.q.toLowerCase())));
    return [el('div', { class: 'head' }, el('div', {}, el('h1', {}, 'Networks'), el('p', { class: 'mute' }, 'Access points that share a name are grouped. Choose one to see why it is or is not flagged.')), !S.sim && btn(S.busy ? 'Scanning…' : 'Scan now', () => scan(true), '', 'scan', S.busy)),
      el('div', { class: 'bar2' }, el('div', { class: 'seg' }, opt.map(([k, t]) => el('button', { 'aria-pressed': String(S.filter === k), 'data-k': 'f' + k, type: 'button', on: { click: () => { S.filter = k; render(); } } }, t))), f),
      el('section', { class: 'panel' }, list.length ? el('div', { class: 'rows' }, list.map(netRow)) : el('p', { class: 'empty' }, S.err ? ERR[S.err][0] + '. ' + ERR[S.err][1] : res && res.nets.length ? 'No networks match this filter.' : 'No networks yet.'))];
  },
  alerts() {
    const l = curAlerts(); l.forEach(a => a.read = true); if (!S.sim) save();
    return [el('div', { class: 'head' }, el('div', {}, el('h1', {}, 'Alerts'), el('p', { class: 'mute' }, 'Every time something suspicious was seen, newest first.')), el('div', { class: 'acts' }, l.length > 0 && !S.sim && btn('Clear', () => { S.alerts = []; save(); render(); }), btn('Save report', report))),
      el('section', { class: 'panel' }, l.length ? el('div', { class: 'rows' }, l.map(a => el('button', { class: 'row', type: 'button', 'data-k': 'a' + a.key + a.ts, on: { click: () => res && res.nets.some(n => n.id === a.id) ? open(a.id) : toast('That network is no longer in range') } }, icon('alerts', 'chk ' + a.level), el('span', {}, el('span', { class: 'name' }, a.ssid || 'Hidden network'), el('span', { class: 'sub' }, a.title), el('span', { class: 'sub mono' }, a.bssid)), el('span', { class: 'mute small' }, ago(a.ts))))) : el('p', { class: 'empty' }, 'No alerts. To see what one looks like, run a practice attack in Settings.'))];
  },
  check() {
    const c = S.check, L = { ok: ['ok', 'ok'], bad: ['bad', 'danger'], warn: ['bad', 'warn'], na: ['na', 'na'] };
    const worst = c && (c.some(i => i.state === 'bad') ? 'bad' : c.some(i => i.state === 'warn') ? 'warn' : c.every(i => i.state === 'na') ? 'na' : 'ok');
    return [el('div', { class: 'head' }, el('div', {}, el('h1', {}, 'Connection check'), el('p', { class: 'mute' }, 'Tests whether someone on the network you are using now is intercepting your traffic. It contacts Google and Cloudflare, and only when you press the button.')), btn(S.checking ? 'Checking…' : 'Check my connection', runCheck, 'pri', 'chk', S.checking)),
      c && el('section', { class: 'verdict ' + { ok: 'ok', warn: 'warn', bad: 'danger', na: 'idle' }[worst] }, el('div', {}, el('h2', {}, { ok: 'No interception found', warn: 'Something is unusual', bad: 'Your traffic may be intercepted', na: 'Could not complete the check' }[worst]), el('p', {}, { ok: 'The tests that ran came back clean.', warn: 'Read the notes below before you sign in to anything.', bad: 'Disconnect from this network and use mobile data. Do not sign in to anything here.', na: 'Connect to a network with internet access and try again.' }[worst]))),
      el('section', { class: 'panel' }, c ? el('div', { class: 'rows' }, c.map(i => el('div', { class: 'row', style: '' }, icon(L[i.state][0], 'chk ' + L[i.state][1]), el('span', {}, el('span', { class: 'name' }, i.title), el('span', { class: 'sub' }, i.detail))))) : el('div', { class: 'pad' }, el('dl', { class: 'kv' }, kv('Sign-in page', 'Is a login page rewriting web traffic?'), kv('Certificates', 'Do secure sites present genuine certificates?'), kv('DNS', 'Are website names answered truthfully?'), Host.platform !== 'android' && kv('Router address', 'Is another device posing as your router?'))))];
  },
  settings() {
    const s = S.settings, set = (k, v) => { s[k] = v; save(); pushConfig(); render(); };
    const row = (t, d, c) => el('div', { class: 'set' }, el('div', {}, el('h3', {}, t), d && el('p', {}, d)), c);
    const sw = (k, t) => el('input', { type: 'checkbox', class: 'sw', role: 'switch', 'aria-label': t, checked: s[k], 'data-k': 's' + k, on: { change: e => set(k, e.target.checked) } });
    const ivs = Host.platform === 'android' ? [30, 60, 300] : [10, 15, 30, 60, 300], tr = Object.values(real.trusted);
    return [el('div', { class: 'head' }, el('div', {}, el('h1', {}, 'Settings'))),
      el('section', { class: 'panel' }, el('div', { class: 'phead' }, el('h2', {}, 'Monitoring')),
        row('Keep watching', Host.platform === 'android' ? 'Scans continue while you use other apps. Android shows a permanent notification and it uses some battery.' : 'Scans repeat on their own while TwinGuard is open or minimised.', sw('monitor', 'Keep watching')),
        row('Time between scans', Host.platform === 'android' ? 'Android allows about four scans every two minutes.' : 'Very short intervals can briefly slow your own Wi-Fi.', el('div', { class: 'seg', role: 'group', 'aria-label': 'Time between scans' }, ivs.map(i => el('button', { 'aria-pressed': String(i === s.interval), 'data-k': 'iv' + i, type: 'button', on: { click: () => set('interval', i) } }, i < 60 ? i + ' s' : i / 60 + ' min')))),
        row('Notifications', 'For likely evil twins, and anything suspicious about networks you trust or use.', sw('notify', 'Notifications')),
        Host.platform === 'windows' && row('Close to the system tray', 'Closing the window keeps monitoring in the background. Right-click the tray icon to quit.', sw('tray', 'Close to the system tray'))),
      el('section', { class: 'panel' }, el('div', { class: 'phead' }, el('h2', {}, 'Trusted networks')), tr.length ? tr.map(p => row(p.ssid, `${plural(Object.keys(p.aps).length, 'access point')} recorded ${when(p.added)}`, btn('Stop trusting', () => { real.untrust(p.ssid); save(); rerun(); }, 'bad', 'u' + p.ssid))) : el('p', { class: 'empty' }, 'None yet. When you are at home or work, open your network and choose “Trust this network”.')),
      el('section', { class: 'panel' }, el('div', { class: 'phead' }, el('h2', {}, 'Practice attacks'), el('span', { class: 'mute small' }, 'Simulated on screen. Nothing is transmitted.')), Object.keys(Sim.list).map(k => row(Sim.list[k].name, Sim.list[k].text, btn('Run', () => startSim(k), '', 'sim' + k)))),
      el('section', { class: 'panel pad' }, el('h2', {}, 'What TwinGuard cannot see'), el('ul', { class: 'lim' }, ['A perfect copy: same name, address, channel and hardware type, with the real access point switched off, can pass unnoticed.', 'Disconnect (deauthentication) attacks. Seeing those needs a special monitor-mode adapter.', 'Networks out of range, or switched on after the last scan.', '“No fake networks detected” means no evidence was found. It is not a guarantee, so use a VPN on public Wi-Fi.'].map(x => el('li', {}, x))), el('p', { class: 'mute small', style: '' }, 'TwinGuard ' + VERSION + '. All data stays on this device.'))];
  }
};
const kv = (k, v, m) => [el('dt', {}, k), el('dd', { class: m ? 'mono' : '' }, v)];

/* ---------- details ---------- */
function open(id) { S.sel = id; render(); const d = $('#detail'); d.scrollTop = 0; const x = d.querySelector('.x'); if (x) x.focus({ preventScroll: true }); }
function close() { const id = S.sel; S.sel = null; render(); const b = document.querySelector(`[data-k="${CSS.escape('n' + id)}"]`); if (b) b.focus({ preventScroll: true }); }
function rerun() { if (res && eng.last && res.aps.length) { eng.scans--; res = recheck(); } render(); }
let lastScanRaw = null; function recheck() { return lastScanRaw ? eng.analyse(Object.assign({}, lastScanRaw, { fresh: false })) : res; }
function trust(n) {
  if (n.score >= .4 && !confirm('This network is flagged. Trust it only if you are certain it is yours. Continue?')) return;
  if (eng.trust(n.ssid, res.aps, res.link)) { if (!S.sim) save(); toast('Trusted. You will be warned if a copy appears.'); rerun(); }
}
function detail() {
  const box = $('#detail'), n = S.sel != null && res && res.nets.find(x => x.id === S.sel);
  if (S.sel == null) { box.hidden = true; box.replaceChildren(); return; }
  const top = box.scrollTop; box.hidden = false;
  const x = el('button', { class: 'x', 'aria-label': 'Close details', 'data-k': 'x', type: 'button', on: { click: close } }, icon('x'));
  if (!n) { box.replaceChildren(el('div', { class: 'top' }, el('h2', { class: 't' }, S.sel[0] === '\u0000' ? 'Hidden network' : S.sel), x), el('p', { class: 'mute' }, 'Not seen in the last scan. It may be out of range or switched off.')); return; }
  const ev = n.worst.findings.concat(n.findings).sort((a, b) => b.w - a.w), lv = n.score >= .4 ? n.level : 'ok';
  const advice = n.level === 'danger' ? (n.onRogue ? 'You are connected to it now. Disconnect, choose “Forget” for this network, and change any password you typed since you joined.' : n.connected ? 'You are on the genuine access point for now. Turn Wi-Fi off or use mobile data until the copy is gone, because devices switch between access points without asking.' : 'Do not connect. Turn off auto-join for this name until the copy is gone, and use mobile data if you need to get online.') : n.level === 'warn' ? 'Avoid it until you know why it changed. If this is your network, check whether someone added a router or extender.' : null;
  box.replaceChildren(...[el('div', { class: 'top' }, el('div', {}, el('h2', { class: 't' }, n.ssid || 'Hidden network'), el('div', { class: 'tags', style: '' }, el('span', { class: 'tag ' + (lv === 'ok' && n.exposure.some(e => e.id === 'open') ? '' : lv) }, lv === 'ok' ? VERD.ok : `${VERD[lv]}, ${Math.min(99, Math.round(n.score * 100))}/100`), n.trusted && el('span', { class: 'tag ok' }, 'Trusted'), n.connected && el('span', { class: 'tag conn' }, 'Connected'))), x),
    advice && el('p', { class: 'do ' + n.level }, advice),
    ev.length > 0 && el('div', { class: 'sect' }, el('h3', {}, lv === 'ok' ? 'Small differences' : 'Evidence'), ev.map(f => el('div', { class: 'ev' }, el('h3', {}, f.title), el('p', {}, f.detail), el('div', { class: 'bar', role: 'img', 'aria-label': 'Weight ' + Math.round(f.w * 100) + ' of 100' }, ((b) => { b.style.width = f.w * 100 + '%'; return b; })(el('i', { class: f.w >= .75 ? 'danger' : f.w >= .4 ? 'warn' : '' })))))),
    n.exposure.length > 0 && el('div', { class: 'sect' }, el('h3', {}, 'Weak protection'), n.exposure.map(f => el('div', { class: 'ev' }, el('h3', {}, f.title), el('p', {}, f.detail)))),
    el('div', { class: 'sect' }, el('h3', {}, plural(n.aps.length, 'access point')), n.aps.map(a => el('div', { class: 'ap ' + (a.score >= .4 ? a.level : '') }, el('div', { class: 'l1' }, el('span', { class: 'mono' }, a.bssid), el('span', { class: 'tag ' + (a.score >= .4 ? a.level : '') }, a.score >= .4 ? VERD[a.level] : n.trusted && eng.trusted[n.ssid].aps[a.bssid] ? 'Recorded' : res.link && res.link.bssid === a.bssid ? 'In use' : a.rssi + ' dBm')),
      el('div', { class: 'l2' }, [a.vendor || (a.local ? 'Randomised or secondary address' : 'Unknown maker'), T.secLabel(a), `channel ${a.ch} (${a.band} GHz)`, a.rssi + ' dBm'].join(', ')), spark(a.h.rssi),
      n.trusted && !eng.trusted[n.ssid].aps[a.bssid] && T.RANK[a.sec] >= 2 && btn('This one is mine, approve it', () => { if (a.score >= .4 && !confirm('Approve ' + a.bssid + '? Check that this address is printed on your router or extender.')) return; eng.approve(n.ssid, a); if (!S.sim) save(); rerun(); }, '', 'ap' + a.bssid)))),
    !n.hidden && el('div', { class: 'sect acts' }, n.trusted ? btn('Stop trusting', () => { eng.untrust(n.ssid); if (!S.sim) save(); rerun(); }, 'bad') : btn('Trust this network', () => trust(n), n.score < .4 ? 'pri' : ''))].filter(Boolean));
  box.scrollTop = top;
}

/* ---------- connection check ---------- */
async function runCheck() {
  S.checking = true; render(); let r; try { r = await Host.check(); } catch (e) { r = null; }
  S.checking = false; S.check = r && r.items && r.items.length ? r.items : [{ state: 'na', title: 'No result', detail: 'You are not connected to a network, or the check could not start.' }]; render();
}

/* ---------- report ---------- */
function report() {
  const e = s => String(s == null ? '' : s).replace(/[&<>"']/g, c => '&#' + c.charCodeAt(0) + ';');
  const rows = (h, d) => `<table><tr>${h.map(x => `<th>${x}</th>`).join('')}</tr>${d.map(r => `<tr>${r.map(x => `<td>${e(x)}</td>`).join('')}</tr>`).join('')}</table>`;
  const nets = res ? res.nets : [];
  const html = `<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>TwinGuard report</title><style>body{font:14px/1.5 "Segoe UI",Roboto,sans-serif;max-width:900px;margin:32px auto;padding:0 16px;color:#13232e}table{border-collapse:collapse;width:100%;margin:8px 0 26px}th,td{border-bottom:1px solid #d2dadf;padding:6px 8px;text-align:left;vertical-align:top;overflow-wrap:anywhere}</style><h1>TwinGuard report</h1><p>${S.sim ? '<b>SIMULATED DATA from a practice attack.</b> ' : ''}Created ${e(when(Date.now()))}. ${nets.length} networks in the last scan.</p><h2>Networks</h2>${rows(['Name', 'Result', 'Score', 'Evidence'], nets.map(n => [n.ssid || 'Hidden', n.score >= .4 ? VERD[n.level] : VERD.ok, Math.round(n.score * 100), n.worst.findings.map(f => f.title).join('; ')]))}<h2>Access points</h2>${rows(['Name', 'Address', 'Maker', 'Channel', 'dBm', 'Security'], (res ? res.aps : []).map(a => [a.ssid || 'Hidden', a.bssid, a.vendor, a.ch + ' (' + a.band + ' GHz)', a.rssi, T.secLabel(a)]))}<h2>Alert history</h2>${rows(['Time', 'Name', 'Address', 'Finding'], curAlerts().map(a => [when(a.ts), a.ssid || 'Hidden', a.bssid, a.title + '. ' + a.detail]))}`;
  const d = new Date(), z = x => String(x).padStart(2, '0');
  Host.exportFile({ name: `TwinGuard-report-${d.getFullYear()}-${z(d.getMonth() + 1)}-${z(d.getDate())}-${z(d.getHours())}${z(d.getMinutes())}${z(d.getSeconds())}.html`, text: html }).then(r => toast(r && r.ok ? 'Report saved to ' + (r.where || 'Downloads') : 'Could not save the report'), () => toast('Could not save the report'));
}

/* ---------- shell ---------- */
const NAV = [['watch', 'Watch'], ['nets', 'Networks'], ['alerts', 'Alerts'], ['check', 'Check'], ['settings', 'Settings']];
function go(v) { S.view = v; if (innerWidth <= 1080) S.sel = null; render(); $('#main').scrollTop = 0; }
let shown = '';
function render() {
  const act = document.activeElement, k = act && act.dataset && act.dataset.k, pos = act && act.tagName === 'INPUT' && act.type === 'search' ? act.selectionStart : null, inD = act && act.closest('#detail');
  const main = $('#main'), y = main.scrollTop;
  const unread = curAlerts().filter(a => !a.read).length;
  $('#view').replaceChildren(el('div', { class: 'stack' }, pages[S.view]()));
  $('#nav').replaceChildren(el('div', { class: 'brand' }, icon('logo'), 'TwinGuard'), ...NAV.map(([v, t]) => el('button', { class: 'navb', type: 'button', 'data-k': 'v' + v, 'aria-current': S.view === v ? 'page' : null, on: { click: () => go(v) } }, icon(v), t, v === 'alerts' && unread > 0 && S.view !== 'alerts' && el('span', { class: 'badge', 'aria-label': unread + ' unread' }, unread > 99 ? '99+' : String(unread)))));
  const sb = $('#simbar'); sb.hidden = !S.sim; if (S.sim) sb.replaceChildren(el('span', {}, `Practice attack: ${Sim.list[S.sim.k].name}. ${S.sim.n <= Sim.warm ? 'Learning the normal surroundings first…' : 'These networks are not real.'}`), btn('Stop', () => stopSim(), '', 'simstop'));
  const rog = !S.err && res && res.nets.find(n => n.onRogue), dg = $('#danger'), msg = rog ? `You are connected to an access point posing as “${rog.ssid}”. Disconnect now.` : ''; if (msg !== shown) { shown = msg; dg.textContent = msg; } dg.hidden = !msg;
  detail(); main.scrollTop = y;
  if (k) { const c = Array.from(document.querySelectorAll(`[data-k="${CSS.escape(k)}"]`)), t = c.find(e => !!e.closest('#detail') === !!inD) || c[0]; if (t) { t.focus({ preventScroll: true }); if (pos != null) t.setSelectionRange(pos, pos); } }
}
document.addEventListener('keydown', e => { if (e.key === 'Escape' && S.sel != null) close(); });
let rw = innerWidth; addEventListener('resize', () => { if ((rw < 760) !== (innerWidth < 760)) render(); rw = innerWidth; });
window.__tgBack = () => { if (S.sel != null) { close(); return true; } if (S.view !== 'watch') { go('watch'); return true; } return false; };
window.__tgScan = () => { if (S.err) scan(); };
setInterval(() => { if (S.view === 'watch' && !document.hidden && !S.busy && res && !S.sim) { const p = document.querySelector('.verdict.ok p,.verdict.warn p'); if (p) p.textContent = p.textContent.replace(/checked .*\.$/, `checked ${ago(res.ts)}.`); } }, 5000);

const origAnalyse = T.Engine.prototype.analyse;
T.Engine.prototype.analyse = function (r, now) { lastScanRaw = r; return origAnalyse.call(this, r, now); };
Host.onTick(() => { if (S.settings.monitor) scan(); });
(async () => {
  render();
  try { const st = await Host.load(); if (st && st.v === 1) { Object.assign(S.settings, st.settings); S.alerts = Array.isArray(st.alerts) ? st.alerts : []; real = eng = new T.Engine({ vendor, trusted: st.trusted }); } } catch (e) { /* first run */ }
  pushConfig(); render(); scan();
})();
})();
