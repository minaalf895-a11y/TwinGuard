/* TwinGuard detection engine. Pure logic, no DOM, shared by Windows and Android.
   Input: normalised scans. Output: per-network findings with evidence and a score. */
(function (root) {
'use strict';

const RANK = { OPEN: 0, WEP: 1, WPA: 2, OWE: 3, WPA2: 4, WPA3: 5 };
const LABEL = { OPEN: 'Open', WEP: 'WEP', WPA: 'WPA', OWE: 'Enhanced Open', WPA2: 'WPA2', WPA3: 'WPA3' };
const LIKELY = 0.75, SUSPECT = 0.4, NOTE = 0.15;

/* ---------- 802.11 information elements ---------- */
function hexBytes(h) {
  const n = (h || '').length >> 1, b = new Uint8Array(n);
  for (let i = 0; i < n; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
  return b;
}
function hx(b, a, z) { let s = ''; for (let i = a; i < z && i < b.length; i++) s += (b[i] < 16 ? '0' : '') + b[i].toString(16); return s; }

function parseIEs(hex) {
  const b = hexBytes(hex), o = { ids: [], vendors: [], akm: [], ciphers: [], wpa: false, wps: false, rsn: false, pmf: 0 };
  for (let i = 0; i + 2 <= b.length;) {
    const id = b[i], len = b[i + 1], s = i + 2, e = s + len;
    if (e > b.length) break;                       // truncated or malformed: stop, never over-read
    o.ids.push(id);
    if (id === 48 && len >= 2) {
      o.rsn = true;
      let p = s + 2;
      if (p + 4 <= e) p += 4;                      // group cipher
      const list = (out) => {
        if (p + 2 > e) return false;
        const n = b[p] | (b[p + 1] << 8); p += 2;
        if (p + n * 4 > e) return false;
        for (let k = 0; k < n; k++, p += 4) if (hx(b, p, p + 3) === '000fac') out.push(b[p + 3]);
        return true;
      };
      if (list(o.ciphers) && list(o.akm) && p + 2 <= e) {
        const c = b[p] | (b[p + 1] << 8);
        o.pmf = (c & 0x40) ? 2 : (c & 0x80) ? 1 : 0;
      }
    } else if (id === 221 && len >= 4) {
      const oui = hx(b, s, s + 3), t = b[s + 3];
      if (oui === '0050f2' && t === 1) o.wpa = true;
      else if (oui === '0050f2' && t === 4) o.wps = true;
      else if (o.vendors.indexOf(oui) < 0) o.vendors.push(oui);
    } else if (id === 7 && len >= 2) o.country = String.fromCharCode(b[s], b[s + 1]).replace(/[^A-Z]/g, '');
    else if (id === 45) o.ht = hx(b, s, s + 2) + hx(b, s + 3, s + 7);
    else if (id === 191) o.vht = hx(b, s, s + 4);
    else if (id === 61 && len >= 2) { if ((b[s + 1] & 3) && !(o.width > 40)) o.width = 40; if (!o.sec2) o.sec2 = b[s + 1] & 3; }
    else if (id === 192 && len >= 3) { if (b[s] === 1) { const g = Math.abs(b[s + 1] - b[s + 2]); o.width = b[s + 2] && (g === 8 || g === 16) ? 160 : 80; } else if (b[s] > 1) o.width = 160; }
    else if (id === 1) o.rates = hx(b, s, e);
    i = e;
  }
  return o;
}

function secFromIE(ie, privacy) {
  if (ie.rsn) {
    const sae = ie.akm.some(a => a === 8 || a === 9 || a === 24 || a === 25 || a === 12 || a === 13);
    const wpa2 = ie.akm.some(a => [1, 2, 3, 4, 5, 6].indexOf(a) >= 0);
    if (ie.akm.length && ie.akm.every(a => a === 18)) return { sec: 'OWE' };
    const tkip = ie.wpa || ie.ciphers.indexOf(2) >= 0;
    if (sae && !wpa2) return { sec: 'WPA3', tkip };
    return { sec: 'WPA2', trans: sae, tkip, ent: ie.akm.some(a => a === 1 || a === 3 || a === 5) };
  }
  if (ie.wpa) return { sec: 'WPA', tkip: true };
  return { sec: privacy ? 'WEP' : 'OPEN' };
}
function secFromCaps(c) {                           // Android capability string
  c = String(c || '').toUpperCase();
  const sae = /SAE|SUITE_B|SUITE-B/.test(c), rsn = /RSN|WPA2/.test(c);
  const w2 = rsn && /PSK|EAP(?!_SUITE)/.test(c), w1 = /\[WPA-/.test(c);
  const tkip = /TKIP/.test(c);
  if (sae && !/PSK/.test(c)) return { sec: 'WPA3', tkip: false };
  if (sae) return { sec: 'WPA2', trans: true, tkip };
  if (w2) return { sec: 'WPA2', tkip: tkip || w1, ent: /EAP/.test(c) };
  if (/OWE/.test(c) && !/OWE_TRANSITION/.test(c)) return { sec: 'OWE' };
  if (w1) return { sec: 'WPA', tkip: true };
  if (/WEP/.test(c)) return { sec: 'WEP' };
  return { sec: 'OPEN' };
}

/* ---------- radio helpers ---------- */
function channel(f) {
  if (f === 2484) return 14;
  if (f >= 2412 && f <= 2472) return (f - 2407) / 5;
  if (f >= 5955) return (f - 5950) / 5;
  if (f === 5935) return 2;
  if (f >= 5000) return (f - 5000) / 5;
  return 0;
}
function band(f) { return f < 3000 ? '2.4' : f < 5935 ? '5' : '6'; }
function isLocal(b) { return !!(parseInt(b.substr(0, 2), 16) & 2); }
function oui(b) { return b.replace(/:/g, '').substr(0, 6); }
function num(b) { return b.split(':').map(x => parseInt(x, 16)); }
/* Routers derive the BSSIDs of their other bands and guest networks from one base address:
   either the last bytes step by a few, or the first byte / one nibble changes. */
function siblings(a, b) {
  const x = num(a), y = num(b);
  const mid = x[1] === y[1] && x[2] === y[2];
  const d = Math.abs(((x[3] << 16) | (x[4] << 8) | x[5]) - ((y[3] << 16) | (y[4] << 8) | y[5]));
  if (mid && d <= 32) return true;
  let diff = 0;
  for (let i = 0; i < 6; i++) if (x[i] !== y[i]) diff++;
  return diff <= 1;
}

/* ---------- look-alike names ---------- */
const CONF = { '0': 'o', '1': 'l', 'i': 'l', '|': 'l', '!': 'l', '3': 'e', '5': 's', '$': 's', '@': 'a',
  'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'у': 'y', 'х': 'x', 'і': 'l', 'ѕ': 's', 'ԁ': 'd', 'ո': 'n',
  'α': 'a', 'ο': 'o', 'ν': 'v', 'ρ': 'p', 'ı': 'l', 'һ': 'h', 'к': 'k', 'т': 't', 'м': 'm', 'н': 'h', 'в': 'b' };
function skeleton(s) {
  let r = '';
  const t = String(s).normalize('NFKC').toLowerCase().normalize('NFD');
  for (const ch of t) {
    if (/[\s\u200b-\u200f\u2060\ufeff\u00ad._\-]/.test(ch) || /[\u0300-\u036f]/.test(ch)) continue;
    r += CONF[ch] || ch;
  }
  return r.replace(/rn/g, 'm').replace(/vv/g, 'w');
}
/* True when b imitates a. Names that differ only in digits (Flat 1 / Flat 2) keep different skeletons. */
function lookalike(a, b) {
  if (a === b || !a || !b) return false;
  const s = skeleton(a);
  return s.length >= 3 && s === skeleton(b);
}

/* ---------- normalise one raw AP from a host ---------- */
function normalise(raw) {
  const ie = parseIEs(raw.ies);
  const s = raw.caps ? secFromCaps(raw.caps) : secFromIE(ie, !!raw.privacy);
  const ssid = String(raw.ssid || '').replace(/\0/g, '');
  const wps = ie.wps || /WPS/.test(raw.caps || '');
  return {
    ssid, hidden: !ssid, bssid: String(raw.bssid).toLowerCase(), freq: raw.freq | 0, ch: channel(raw.freq | 0),
    band: band(raw.freq | 0), width: raw.width || ie.width || 20, sec2: ie.sec2 || 0, rssi: raw.rssi | 0, sec: s.sec, trans: !!s.trans, tkip: !!s.tkip,
    ent: !!s.ent, wps, pmf: ie.pmf, beacon: raw.beacon || 0, tsf: raw.tsf || 0, host: raw.host || 0,
    fp: ie.ht || ie.rates ? [ie.rates || '', ie.ht || '', ie.vht || ''].join('/') : '',
    vendorIEs: ie.vendors, country: ie.country || ''
  };
}
function secLabel(a) {
  let l = LABEL[a.sec];
  if (a.trans) l = 'WPA2/WPA3';
  else if (a.sec === 'WPA2' && a.tkip) l = 'WPA/WPA2';
  return a.ent ? l + ' Enterprise' : l;
}

/* Independent pieces of evidence combine without ever exceeding 1. */
function combine(ws) { return 1 - ws.reduce((p, w) => p * (1 - w), 1); }
function level(s) { return s >= LIKELY - 1e-9 ? 'danger' : s >= SUSPECT - 1e-9 ? 'warn' : s >= NOTE - 1e-9 ? 'note' : 'ok'; }

/* Network names are attacker-controlled, so maps keyed by them have no prototype. */
function dict() { return Object.create(null); }

/* ---------- engine ---------- */
class Engine {
  constructor(opts) {
    opts = opts || {};
    this.vendor = opts.vendor || (() => '');
    this.trusted = Object.assign(dict(), opts.trusted);   // ssid -> profile
    this.reset();
  }
  reset() { this.radios = {}; this.groups = {}; this.scans = 0; this.last = null; }

  /* Pin what the network looks like now. Only access points that share the strongest
     security seen are pinned, so an open twin nearby is never pinned by accident. */
  trust(ssid, aps, link, now) {
    const same = aps.filter(a => a.ssid === ssid);
    if (!same.length) return null;
    const best = Math.max.apply(null, same.map(a => RANK[a.sec]));
    const keep = same.filter(a => RANK[a.sec] === best || (RANK[a.sec] >= RANK.WPA2 && best >= RANK.WPA2));
    const p = { ssid, added: now || Date.now(), minSec: Math.min.apply(null, keep.map(a => RANK[a.sec])), aps: {}, gwMac: '' };
    keep.forEach(a => { p.aps[a.bssid] = this.pin(a); });
    if (link && link.ssid === ssid && link.gwMac && p.aps[link.bssid]) p.gwMac = link.gwMac;
    this.trusted[ssid] = p;
    return p;
  }
  pin(a) { return { sec: a.sec, fp: a.fp, beacon: a.beacon, rssi: a.rssi, ch: a.ch }; }
  approve(ssid, ap) { const p = this.trusted[ssid]; if (p) { p.aps[ap.bssid] = this.pin(ap); p.minSec = Math.min(p.minSec, RANK[ap.sec]); } }
  untrust(ssid) { delete this.trusted[ssid]; }

  observe(a, now) {
    const h = this.radios[a.bssid] || (this.radios[a.bssid] = { first: now, scan: this.scans, ssids: dict(), secs: dict(), dup: 0, clock: 0, leaps: 0, rssi: [], tsfOk: 0 });
    h.seen = now; h.seenScan = this.scans;
    if (a.ssid) h.ssids[a.ssid] = now;
    h.secs[a.sec + '|' + a.ssid] = now;
    const lastR = h.rssi[h.rssi.length - 1];
    if (lastR && now - lastR[0] < 90000 && Math.abs(lastR[1] - a.rssi) >= 25) h.leaps++;
    h.rssi.push([now, a.rssi]); if (h.rssi.length > 60) h.rssi.shift();
    /* Every AP keeps a microsecond uptime counter in its beacons. One radio's counter tracks real time;
       two radios sharing an address give readings that disagree. A lone backwards step is just a reboot. */
    if (a.tsf && a.host) {
      if (h.tsf && a.host > h.host) {
        const drift = Math.abs((a.tsf - h.tsf) - (a.host - h.host)) / 1e6;
        const back = a.tsf < h.tsf;
        if (drift < 1) h.tsfOk++;
        else if (h.tsfOk >= 2 && a.freq === h.freq) { h.clock++; if (back) h.backs = (h.backs || 0) + 1; else h.fwd = (h.fwd || 0) + 1; }
      }
      h.tsf = a.tsf; h.host = a.host; h.freq = a.freq;
    }
    return h;
  }

  analyse(scan, now) {
    now = now || Date.now();
    this.scans++;
    const seen = dict(), aps = [];
    (scan.aps || []).forEach(r => {
      const a = normalise(r);
      if (!/^([0-9a-f]{2}:){5}[0-9a-f]{2}$/.test(a.bssid) || !a.freq) return;
      const k = a.bssid + '@' + a.freq + '#' + a.ssid + '#' + a.sec;
      if (seen[k]) { if (a.rssi > seen[k].rssi) seen[k].rssi = a.rssi; return; }
      a.key = k; a.vendor = isLocal(a.bssid) ? '' : this.vendor(oui(a.bssid)); a.local = isLocal(a.bssid);
      a.findings = []; seen[k] = a; aps.push(a);
    });
    const byB = {};
    aps.forEach(a => { a.h = this.observe(a, now); (byB[a.bssid] = byB[a.bssid] || []).push(a); });
    for (const b in byB) {
      const chans = new Set(byB[b].map(a => a.freq));
      const h = this.radios[b];
      if (scan.fresh !== false) h.dup = chans.size > 1 ? h.dup + 1 : 0;   // cached results are not new evidence
      h.dupCh = byB[b].map(a => a.ch);
    }
    const link = scan.link || null;
    const nets = dict();
    aps.forEach(a => {
      const id = a.ssid || '\u0000' + a.bssid;
      (nets[id] = nets[id] || { id, ssid: a.ssid, hidden: a.hidden, aps: [], findings: [], exposure: [] }).aps.push(a);
    });
    const visible = Object.values(nets).filter(n => !n.hidden);

    for (const n of Object.values(nets)) {
      n.aps.sort((x, y) => y.rssi - x.rssi);
      n.trusted = !n.hidden && !!this.trusted[n.ssid];
      n.connected = !!link && !!link.ssid && link.ssid === n.ssid;
      this.rules(n, visible, link, now);
      n.aps.forEach(a => { a.score = combine(a.findings.map(f => f.w)); a.level = level(a.score); });
      const worst = n.aps.reduce((m, a) => a.score > m.score ? a : m, n.aps[0]);
      n.score = Math.max(worst.score, combine(n.findings.map(f => f.w)));
      n.level = level(n.score);
      n.worst = worst;
      const own = link && n.aps.find(a => a.bssid === link.bssid);
      n.onRogue = !!(n.connected && own && own.score >= SUSPECT);
      this.exposure(n);
      n.rssi = n.aps[0].rssi;
    }
    for (const b in this.radios) if (now - this.radios[b].seen > 3600000) delete this.radios[b];
    const list = Object.values(nets).sort((x, y) => (y.score >= SUSPECT ? y.score : 0) - (x.score >= SUSPECT ? x.score : 0) || y.connected - x.connected || y.trusted - x.trusted || y.rssi - x.rssi);
    this.last = { ts: now, nets: list, aps, link, score: list.reduce((m, n) => Math.max(m, n.score), 0) };
    this.last.level = level(this.last.score);
    return this.last;
  }

  rules(n, visible, link, now) {
    const add = (a, id, w, title, detail) => { a.findings.push({ id, w, title, detail }); };
    const T = n.trusted ? this.trusted[n.ssid] : null;
    const secured = n.aps.filter(a => RANK[a.sec] >= RANK.WPA);

    for (const a of n.aps) {
      const h = a.h, weak = RANK[a.sec] < RANK.WPA;
      /* 1. Open copy beside a password-protected network of the same name */
      if (!n.hidden && weak && secured.length)
        add(a, 'open-twin', T ? 0.95 : 0.85, 'Unprotected copy of a protected network',
          `This access point uses the name “${n.ssid}” with ${a.sec === 'OPEN' ? 'no password' : 'broken WEP encryption'}, while ${secured.length} other${secured.length > 1 ? 's' : ''} nearby use${secured.length > 1 ? '' : 's'} ${secLabel(secured[0])}. A real network does not mix the two.`);

      if (T) {
        const pin = T.aps[a.bssid];
        /* 2. Security weaker than what was pinned */
        const floor = pin ? RANK[pin.sec] : T.minSec;
        if (RANK[a.sec] < floor) {
          const w = weak ? 0.95 : a.sec === 'WPA' ? 0.8 : 0.45;
          add(a, 'downgrade', w, 'Security is weaker than when you trusted it',
            `You trusted this network with ${LABEL[Object.keys(RANK).find(k => RANK[k] === floor)]}. This access point offers ${secLabel(a)}.`);
        }
        /* 3. Access point that was not there when the network was trusted */
        if (!pin) {
          const ids = Object.keys(T.aps);
          if (ids.some(b => siblings(b, a.bssid))) {
            add(a, 'sibling', 0.1, 'New access point, probably the same router',
              'Its address is numbered next to one you already trust, which is normal for a second band or a mesh unit.');
          } else {
            add(a, 'unknown-ap', 0.45, 'Unrecognised access point using a trusted name',
              `“${n.ssid}” is trusted, but ${a.bssid} was not part of it. If you recently added a router or extender, approve it. Otherwise do not connect.`);
            const vends = ids.map(b => this.vendor(oui(b))).filter(Boolean);
            const brand = v => v.toLowerCase().split(/[\s-]/)[0];
            if (a.vendor && vends.length && !vends.some(v => brand(v) === brand(a.vendor)))
              add(a, 'vendor', 0.3, 'Different manufacturer', `Made by ${a.vendor}. Your trusted equipment is made by ${vends[0]}.`);
            const known = n.aps.filter(x => T.aps[x.bssid]);
            if (known.length && a.rssi >= known[0].rssi + 12)
              add(a, 'overpower', 0.25, 'Louder than the real network', `It is ${a.rssi - known[0].rssi} dB stronger than your trusted access point, which makes devices prefer it.`);
          }
        } else {
          /* 4. Pinned address, different hardware behind it */
          if (pin.fp && a.fp && pin.fp !== a.fp)
            add(a, 'fingerprint', 0.4, 'Same address, different radio hardware',
              'The capabilities it announces do not match the ones recorded when you trusted it. A firmware update can cause this; so can a cloned address.');
          if (pin.beacon && a.beacon && pin.beacon !== a.beacon)
            add(a, 'beacon', 0.15, 'Beacon timing changed', `It now announces itself every ${a.beacon} units instead of ${pin.beacon}.`);
        }
        /* 5. Router behind the network changed */
        if (link && link.ssid === n.ssid && link.bssid === a.bssid && T.gwMac && link.gwMac && link.gwMac !== T.gwMac)
          add(a, 'gateway', 0.6, 'The router behind this network changed', `Traffic now leaves through ${link.gwMac}; it was ${T.gwMac} when you trusted the network.`);
      }

      /* 6. One address on two channels: a radio cannot do that */
      if (h.dup >= 2)
        add(a, 'cloned-bssid', 0.75, 'Same hardware address on two channels',
          `${a.bssid} is transmitting on channels ${Array.from(new Set(h.dupCh)).join(' and ')} at the same time. Addresses are unique, so one of them is a clone.`);
      /* 7. Clock disagreement, in both directions = two transmitters */
      if ((h.backs || 0) >= 1 && (h.fwd || 0) >= 1 && h.clock >= 3)
        add(a, 'clock', 0.6, 'Two devices appear to share this address', 'Its internal clock keeps jumping between two different values, as if two transmitters were answering with one address.');
      /* 8. Security flipped while watching, same name */
      const secs = Object.keys(h.secs).filter(k => now - h.secs[k] < 600000 && k.slice(k.indexOf('|') + 1) === a.ssid).map(k => k.split('|')[0]);
      if (!n.hidden && new Set(secs).size > 1 && Math.min.apply(null, secs.map(s => RANK[s])) < RANK.WPA)
        add(a, 'flip', 0.6, 'Security changed while you were watching', `This address has announced ${Array.from(new Set(secs)).map(s => LABEL[s]).join(' and ')} within ten minutes.`);
      /* 9. KARMA: one radio claiming many names */
      const names = Object.keys(h.ssids).filter(s => now - h.ssids[s] < 600000);
      if (names.length >= 3)
        add(a, 'karma', 0.9, 'One device is claiming many network names',
          `${a.bssid} has used ${names.length} names in ten minutes, including “${names.slice(0, 3).join('”, “')}”. Attack tools do this to lure devices that remember those names.`);
      else if (names.length === 2)
        add(a, 'renamed', 0.25, 'This device changed its name', `It has announced both “${names[0]}” and “${names[1]}”.`);
      /* 10. Known attack hardware */
      if (oui(a.bssid) === '001337' || /^pineapple[_ -]/i.test(a.ssid))
        add(a, 'attack-gear', 0.6, 'Matches known Wi-Fi attack equipment', 'Its address or name matches the factory settings of a Wi-Fi Pineapple, a tool used to run fake access points.');
      /* 11. Repeated large signal leaps */
      if (h.leaps >= 3)
        add(a, 'leaps', 0.2, 'Signal strength keeps leaping', 'The signal has jumped by 25 dB or more several times. This can mean two transmitters in different places, or simply that you are moving around.');
    }

    if (n.hidden) return;
    /* 12. Look-alike names */
    for (const t in this.trusted) if (!n.trusted && lookalike(t, n.ssid)) {
      const open = n.aps.some(a => RANK[a.sec] < RANK.WPA);
      n.aps.forEach(a => add(a, 'lookalike', open ? 0.8 : 0.5, 'Name imitates a network you trust', `“${n.ssid}” is easily mistaken for “${t}”, but it is a different network.`));
      n.imitates = t; break;
    }
    if (!n.trusted && !n.imitates && n.aps.every(a => RANK[a.sec] < RANK.WPA)) {
      const o = visible.find(v => v !== n && lookalike(v.ssid, n.ssid) && v.aps.every(a => RANK[a.sec] >= RANK.WPA) &&
        !v.aps.some(x => n.aps.some(y => siblings(x.bssid, y.bssid))));
      if (o) { n.imitates = o.ssid; n.aps.forEach(a => add(a, 'lookalike', 0.5, 'Open network imitating a protected neighbour', `“${n.ssid}” has no password and is easily mistaken for “${o.ssid}”, which does.`)); }
    }
    /* 13. Late, louder arrival under a name already in the air */
    if (!n.trusted && this.scans > 4) for (const a of n.aps) {
      const old = n.aps.filter(x => x !== a && x.h.scan <= 2 && x.band === a.band);
      if (a.h.scan > 4 && now - a.h.first < 900000 && old.length && a.rssi >= old[0].rssi + 15 && a.rssi > -60 &&
        !n.aps.some(x => x !== a && siblings(x.bssid, a.bssid)))
        a.findings.push({ id: 'latecomer', w: 0.3, title: 'A louder access point just joined this network', detail: `It appeared after monitoring started and is ${a.rssi - old[0].rssi} dB stronger than the one that was already here.` });
    }
    /* 14. Mixed manufacturers, weak on its own */
    if (!n.trusted && secured.length > 1) {
      const v = Array.from(new Set(n.aps.map(a => a.vendor).filter(Boolean)));
      if (v.length > 1 && n.aps.length <= 4)
        n.findings.push({ id: 'mixed', w: 0.1, title: 'Equipment from different manufacturers', detail: `${v.slice(0, 3).join(', ')}. Common with extenders, so this alone means little.` });
    }
  }

  /* Weak protection is a risk but not evidence of an impostor, so it never raises the score. */
  exposure(n) {
    const e = n.exposure, has = f => n.aps.some(f);
    if (has(a => a.sec === 'OPEN')) e.push({ id: 'open', title: 'No password', detail: 'Anyone nearby can read unencrypted traffic, and an open network is trivial to imitate. Use a VPN here.' });
    if (has(a => a.sec === 'WEP')) e.push({ id: 'wep', title: 'WEP encryption', detail: 'WEP can be broken in minutes. Treat it as open.' });
    if (has(a => a.sec === 'WPA' || (a.sec === 'WPA2' && a.tkip))) e.push({ id: 'tkip', title: 'Old WPA mode enabled', detail: 'The router still accepts the outdated WPA/TKIP mode. Set it to WPA2-AES or WPA3 only.' });
    if (has(a => a.wps)) e.push({ id: 'wps', title: 'WPS is on', detail: 'WPS PINs can be guessed on many routers. Turn WPS off in the router settings.' });
  }
}

const api = { Engine, normalise, parseIEs, secFromIE, secFromCaps, secLabel, channel, band, siblings, lookalike, skeleton, combine, level, RANK, LABEL, LIKELY, SUSPECT };
if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.TwinEngine = api;
})(typeof self !== 'undefined' ? self : this);
