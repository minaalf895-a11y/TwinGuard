/* One interface over three hosts: Windows (local HTTP), Android (JS bridge), browser preview. */
const Host = (() => {
  const tick = [];
  const onTick = f => tick.push(f);
  const fire = () => tick.forEach(f => f());
  if (window.TGNative) {                                     // Android
    let id = 0; const wait = new Map();
    window.__tgReply = (i, json) => { const r = wait.get(i); wait.delete(i); if (r) r(JSON.parse(json)); };
    window.__tgTick = fire;
    const call = (m, arg) => new Promise(res => { const i = ++id; wait.set(i, res); TGNative.call(i, m, arg === undefined ? '' : JSON.stringify(arg)); });
    return { platform: 'android', onTick, scan: () => call('scan'), load: () => call('load'), save: s => call('save', s), notify: n => call('notify', n),
      check: () => call('check'), fix: k => call('fix', k), config: c => call('config', c), exportFile: f => call('export', f) };
  }
  if (location.protocol.startsWith('http') && window.name !== 'preview') {   // Windows
    const token = new URLSearchParams(location.search).get('t') || '';
    history.replaceState(null, '', '/');
    const post = async (m, body) => {
      const r = await fetch('/api/' + m, { method: 'POST', headers: { 'X-TwinGuard': token, 'Content-Type': 'application/json' }, body: JSON.stringify(body === undefined ? null : body) });
      if (!r.ok) throw new Error(m + ' ' + r.status);
      return r.json();
    };
    (async function listen() {                               // long-poll drives scans, so a minimised window keeps watching
      for (;;) { try { const r = await post('wait'); if (r.tick) fire(); } catch (e) { await new Promise(s => setTimeout(s, 2000)); } }
    })();
    return { platform: 'windows', onTick, scan: () => post('scan'), load: () => post('load'), save: s => post('save', s), notify: n => post('notify', n),
      check: () => post('check'), fix: k => post('fix', k), config: c => post('config', c), exportFile: f => post('export', f) };
  }
  const none = async () => ({ ok: true });
  return { platform: 'preview', onTick, scan: async () => ({ ok: false, error: 'no_adapter' }), load: async () => null, save: none, notify: none, check: async () => ({ items: [] }), fix: none, config: none, exportFile: none };
})();
