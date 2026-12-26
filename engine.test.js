const t = require('node:test'), A = require('node:assert'), E = require('../core/engine.js');
const RSN = (akm, pmf = 0) => { const a = akm.map(x => '000fac0' + x.toString(16)).join(''); const body = '0100000fac040100000fac04' + '0' + akm.length + '00' + a + (pmf === 2 ? 'c000' : pmf === 1 ? '8000' : '0000'); return '30' + (body.length / 2).toString(16).padStart(2, '0') + body; };
const WPA2 = RSN([2]), WPA3 = RSN([8], 2), MIX = RSN([2, 8], 1);
const WPA1 = 'dd160050f20101000050f20201000050f20201000050f202';
const HT = c => '2d1a' + c + '17ffff0000' + '00'.repeat(19);
const ap = (ssid, bssid, ies = WPA2, o = {}) => ({ ssid, bssid, freq: 2437, rssi: -55, ies, privacy: ies !== '', beacon: 100, ...o });
const V = { 'a42bb0': 'TP-Link', 'e8de27': 'TP-Link', '9c5c8e': 'ASUS', '24a43c': 'Ubiquiti' };
const mk = () => new E.Engine({ vendor: o => V[o] || '' });
const run = (e, aps, n = 1, link, t0 = 1e12) => { let r; for (let i = 0; i < n; i++) r = e.analyse({ aps, link }, t0 + (e.scans) * 15000); return r; };
const net = (r, s) => r.nets.find(n => n.ssid === s);
const ids = a => a.findings.map(f => f.id);
const H = 'a4:2b:b0:11:22:33', X = '9c:5c:8e:aa:bb:cc';

t('security parsing from IEs', () => {
  const s = (i, p = true) => E.normalise(ap('x', H, i, { privacy: p }));
  A.equal(s(WPA2).sec, 'WPA2'); A.equal(s(WPA3).sec, 'WPA3'); A.equal(s(WPA3).pmf, 2);
  A.equal(E.secLabel(s(MIX)), 'WPA2/WPA3'); A.equal(s(WPA1).sec, 'WPA'); A.equal(E.secLabel(s(WPA1 + WPA2)), 'WPA/WPA2');
  A.equal(s(HT('ef19')).sec, 'WEP'); A.equal(s(HT('ef19'), false).sec, 'OPEN');
  A.equal(s('301a0100000fac040100000fac040100000fac12c000000000000000').sec, 'OWE');
});
t('security parsing from Android capability strings', () => {
  const s = c => E.secLabel({ ...E.secFromCaps(c) });
  A.equal(s('[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS][WPS]'), 'WPA2'); A.equal(s('[RSN-SAE-CCMP][ESS][MFPR][MFPC]'), 'WPA3');
  A.equal(s('[RSN-PSK+SAE-CCMP][ESS]'), 'WPA2/WPA3'); A.equal(s('[WPA-PSK-TKIP][ESS]'), 'WPA'); A.equal(s('[WPA-PSK-CCMP+TKIP][WPA2-PSK-CCMP+TKIP][ESS]'), 'WPA/WPA2');
  A.equal(s('[ESS]'), 'Open'); A.equal(s('[WEP][ESS]'), 'WEP'); A.equal(s('[RSN-OWE-CCMP][ESS]'), 'Enhanced Open'); A.equal(s('[RSN-OWE_TRANSITION-CCMP][ESS]'), 'Open');
  A.equal(s('[WPA2-EAP/SHA1-CCMP][RSN-EAP/SHA1-CCMP][ESS]'), 'WPA2 Enterprise');
});
t('malformed IEs never throw or over-read', () => {
  for (const h of ['30', '30ff', '3002', '30020100', 'dd', 'dd04', '30140100000fac04ffff000fac04', 'zz', undefined]) E.normalise(ap('x', H, h));
  for (let i = 0; i < 5000; i++) { let h = ''; for (let k = 0; k < Math.random() * 80; k++) h += (Math.random() * 256 | 0).toString(16).padStart(2, '0'); E.normalise(ap('x', H, h)); }
});
t('channels', () => { A.equal(E.channel(2437), 6); A.equal(E.channel(5180), 36); A.equal(E.channel(5955), 1); A.equal(E.channel(2484), 14); A.equal(E.band(5955), '6'); A.equal(E.band(5885), '5'); });

t('ordinary neighbourhood raises nothing', () => {
  const e = mk(); const aps = [ap('Home', H), ap('Home', 'a4:2b:b0:11:22:34', WPA2, { freq: 5180 }), ap('Neighbour', X, MIX), ap('Cafe', '24:a4:3c:00:00:01', '', { privacy: false }), ap('Flat 1', 'e8:de:27:00:00:01'), ap('Flat 2', 'e8:de:27:10:00:01'), ap('', 'e8:de:27:20:00:01')];
  const r = run(e, aps, 20); r.nets.forEach(n => A.ok(n.score < 0.15, n.ssid + n.score));
  A.equal(net(r, 'Cafe').exposure[0].id, 'open');
});
t('large enterprise and mesh networks stay quiet', () => {
  const e = mk(); const aps = []; for (let i = 0; i < 24; i++) aps.push(ap('Campus', `24:a4:3c:${(i * 9).toString(16).padStart(2, '0')}:10:01`, WPA2, { freq: 5180 + 20 * (i % 8), rssi: -50 - i }));
  A.ok(run(e, aps, 10).score < 0.15);
});
t('guest SSIDs on one router stay quiet', () => {
  const e = mk(); A.ok(run(e, [ap('Home', H), ap('Home Guest', 'a6:2b:b0:11:22:33', '', { privacy: false }), ap('Home-Guest5', 'a6:2b:b0:11:22:34')], 8).score < 0.15);
});
t('open twin', () => {
  const e = mk(); const r = run(e, [ap('Home', H), ap('Home', X, '', { privacy: false, rssi: -40 })]);
  const n = net(r, 'Home'); A.equal(n.level, 'danger'); A.equal(n.worst.bssid, X); A.equal(n.aps.find(a => a.bssid === H).score, 0);
});
t('trust pins only the protected access points', () => {
  const e = mk(); const aps = [ap('Home', H), ap('Home', X, '', { privacy: false })];
  const r = run(e, aps); e.trust('Home', r.aps); A.deepEqual(Object.keys(e.trusted.Home.aps), [H]);
  A.equal(net(run(e, aps), 'Home').level, 'danger');
});
t('encrypted twin with the right password type, different vendor', () => {
  const e = mk(); const r0 = run(e, [ap('Home', H)]); e.trust('Home', r0.aps);
  const n = net(run(e, [ap('Home', H), ap('Home', X, WPA2, { rssi: -35 })]), 'Home');
  A.ok(n.score >= 0.7, n.score); A.deepEqual(ids(n.worst), ['unknown-ap', 'vendor', 'overpower']);
});
t('real AP absent, open impostor alone', () => {
  const e = mk(); e.trust('Home', run(e, [ap('Home', H)]).aps);
  const n = net(run(e, [ap('Home', X, '', { privacy: false })]), 'Home'); A.equal(n.level, 'danger'); A.ok(ids(n.worst).includes('downgrade'));
});
t('new band on the trusted router is not an alarm; approve works', () => {
  const e = mk(); e.trust('Home', run(e, [ap('Home', H)]).aps);
  A.ok(net(run(e, [ap('Home', H), ap('Home', 'a4:2b:b0:11:22:35', WPA2, { freq: 5200 })]), 'Home').score < 0.15);
  const r = run(e, [ap('Home', H), ap('Home', X)]); A.ok(net(r, 'Home').score > 0.4);
  e.approve('Home', r.aps.find(a => a.bssid === X)); A.ok(net(run(e, [ap('Home', H), ap('Home', X)]), 'Home').score < 0.15);
});
t('cloned BSSID on two channels, but one stale entry after a channel change is ignored', () => {
  const two = [ap('Home', H), ap('Home', H, WPA2, { freq: 2462 })];
  let e = mk(); A.equal(net(run(e, two), 'Home').level, 'ok'); A.equal(net(run(e, two), 'Home').level, 'danger');
  e = mk(); run(e, [two[0]]); run(e, two); A.equal(net(run(e, [two[1]]), 'Home').level, 'ok');
});
t('karma', () => {
  const e = mk(); let r; ['FreeWifi', 'Airport', 'Hotel'].forEach(s => { r = run(e, [ap(s, X, '', { privacy: false })]); });
  A.equal(net(r, 'Hotel').level, 'danger');
});
t('clock: two transmitters flagged, reboot and steady clock not', () => {
  const go = f => { const e = mk(); let r; for (let i = 0; i < 12; i++) r = run(e, [ap('Home', H, WPA2, { host: (i + 1) * 15e6, tsf: f(i) })]); return net(r, 'Home').score; };
  A.equal(go(i => 9e9 + i * 15e6), 0); A.equal(go(i => i < 6 ? 9e9 + i * 15e6 : (i - 5) * 15e6), 0);
  A.ok(go(i => (i < 4 || i % 2 ? 9e9 : 2e8) + i * 15e6) >= 0.6); A.equal(go(i => Math.random() * 1e12), 0, 'junk clocks from bad drivers ignored');
});
t('look-alike names', () => {
  A.ok(E.lookalike('CoffeeShop', 'Coffee5hop')); A.ok(E.lookalike('CoffeeShop', 'CoffeeShop ')); A.ok(E.lookalike('PTCL-BB', 'PTCL_BB')); A.ok(E.lookalike('Home', 'Hоme'));
  A.ok(!E.lookalike('Flat 1', 'Flat 2')); A.ok(!E.lookalike('Home', 'Home_5G')); A.ok(!E.lookalike('PTCL-1234', 'PTCL-1244'));
  const e = mk(); e.trust('CoffeeShop', run(e, [ap('CoffeeShop', H)]).aps);
  A.equal(net(run(e, [ap('CoffeeShop', H), ap('Coffee5hop', X, '', { privacy: false })]), 'Coffee5hop').level, 'danger');
});
t('fingerprint and gateway changes on a pinned address', () => {
  const e = mk(), L = m => ({ ssid: 'Home', bssid: H, gwMac: m }); const a = ap('Home', H, WPA2 + HT('ef19'));
  e.trust('Home', run(e, [a]).aps, L('a4:2b:b0:00:00:01'));
  A.equal(net(run(e, [a], 1, L('a4:2b:b0:00:00:01')), 'Home').score, 0);
  const n = net(run(e, [ap('Home', H, WPA2 + HT('0c00'))], 1, L('00:0c:29:00:00:01')), 'Home');
  A.equal(n.level, 'danger'); A.ok(n.onRogue);
});
t('hostile SSIDs and prototype names are plain data', () => {
  const e = mk(); const r = run(e, ['__proto__', 'constructor', 'toString', '<img src=x onerror=alert(1)>'].map((s, i) => ap(s, `24:a4:3c:0${i}:0${i}:01`)), 3);
  A.equal(r.nets.length, 4); A.ok(r.score < 0.15);
});
