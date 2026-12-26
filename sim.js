/* Scripted radio environments for the practice mode. Nothing is transmitted. */
const Sim = (() => {
  const RSN2 = '30140100000fac040100000fac040100000fac020000', RSN3 = '30140100000fac040100000fac040100000fac08c000';
  const J = (v, n) => Math.round(v + Math.sin(n * 1.7 + v) * 2.5);
  const ap = (n, ssid, bssid, freq, rssi, ies, width) => ({ ssid, bssid, freq, rssi: J(rssi, n), ies, privacy: !!ies, beacon: 100, width: width || 20 });
  const base = n => [
    ap(n, 'Home', 'a4:2b:b0:11:22:33', 2437, -58, RSN2), ap(n, 'Home', 'a4:2b:b0:11:22:34', 5220, -63, RSN2, 80),
    ap(n, 'Sunrise Apartments', '24:a4:3c:51:02:10', 2412, -71, RSN2), ap(n, 'Sunrise Apartments', '24:a4:3c:51:0a:90', 5500, -76, RSN2, 40),
    ap(n, 'Khan Family', 'e8:de:27:7a:01:5c', 2462, -66, RSN2), ap(n, 'Studio 4', '9c:5c:8e:03:44:18', 5765, -69, RSN3, 80),
    ap(n, 'Corner Cafe', '24:a4:3c:90:11:01', 2422, -79, '')];
  const X = '9c:5c:8e:aa:bb:cc';
  const S = {
    open: { name: 'Open evil twin', text: 'An attacker copies “Home” without a password, so phones and laptops can join without asking.', add: n => [ap(n, 'Home', X, 2462, -39, '')] },
    encrypted: { name: 'Twin with a password', text: 'The fake “Home” is encrypted too. Only its address, manufacturer and strength give it away.', add: n => [ap(n, 'Home', X, 2462, -36, RSN2)] },
    clone: { name: 'Cloned address', text: 'The fake copies the name and the hardware address, but has to use a different channel.', add: n => [ap(n, 'Home', 'a4:2b:b0:11:22:33', 2462, -41, RSN2)] },
    karma: { name: 'KARMA attack', text: 'One device answers to every network name that nearby phones ask for.', add: n => [ap(n, ['Airport Free WiFi', 'Hotel Guest', 'Metro Bus WiFi', 'Campus'][n % 4], '00:13:37:a6:10:0f', 2452, -44, '')] },
    lookalike: { name: 'Look-alike name', text: 'The fake swaps one letter: “H0me” instead of “Home”.', add: n => [ap(n, 'H0me', X, 2462, -42, '')] }
  };
  return { list: S, warm: 4, scan: (k, n) => ({ ok: true, fresh: true, link: { ssid: 'Home', bssid: 'a4:2b:b0:11:22:33', ip: '192.168.0.12', gw: '192.168.0.1', gwMac: 'a4:2b:b0:11:22:30' }, aps: base(n).concat(n >= 4 ? S[k].add(n) : []) }) };
})();
