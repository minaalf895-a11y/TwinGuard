import os
from playwright.sync_api import sync_playwright
MOCK='''(()=>{let n=0,perm=false,st=null;window.CALLS=[];window.TGNative={call(id,m,arg){CALLS.push([m,arg]);let r={ok:true};
if(m=='scan'){n++; if(!perm) r={ok:false,error:'permission'}; else {r={ok:true,fresh:n%2==0,link:{ssid:'Home',bssid:'a4:2b:b0:11:22:33',ip:'192.168.1.5',gw:'192.168.1.1'},aps:[{ssid:'Home',bssid:'a4:2b:b0:11:22:33',freq:2437,rssi:-50,caps:'[WPA2-PSK-CCMP][RSN-PSK-CCMP][ESS]',width:20,ies:'0004486f6d65'},{ssid:'Office',bssid:'e8:de:27:11:22:33',freq:5745,rssi:-66,caps:'[RSN-PSK+SAE-CCMP][ESS]',width:80,ies:''}]};
 if(n>3) r.aps.push({ssid:'Home',bssid:'9c:5c:8e:aa:bb:cc',freq:2462,rssi:-40,caps:'[ESS]',width:20,ies:'0004486f6d65'})}}
if(m=='load') r=st; if(m=='save') st=JSON.parse(arg); if(m=='fix'){perm=true;setTimeout(()=>__tgScan(),50)}
if(m=='check') r={items:[]}; setTimeout(()=>__tgReply(id,JSON.stringify(r)),20)}}})()'''
with sync_playwright() as p:
    b=p.chromium.launch();g=b.new_page(viewport={'width':360,'height':760});g.on('pageerror',lambda e:print('ERR',e));g.on('console',lambda m:print(m.text))
    g.add_init_script(MOCK);g.goto('file://'+os.path.abspath(os.path.join(os.path.dirname(__file__),'..','android','assets','index.html')));g.wait_for_timeout(400)
    print(g.inner_text('.verdict'));g.screenshot(path='/tmp/a1.png');g.click('[data-k=fix]');g.wait_for_timeout(1300);print(g.inner_text('.verdict'));g.click('[data-k=tr]')
    g.screenshot(path='/tmp/a2.png')
    for _ in range(3): g.evaluate('__tgTick()');g.wait_for_timeout(150)
    print(g.inner_text('.verdict'));g.screenshot(path='/tmp/a3.png')
    print([c for c in g.evaluate('CALLS') if c[0] in('notify','config')])
    g.click('[data-k=vsettings]');g.wait_for_timeout(100);g.screenshot(path='/tmp/a4.png');print('back',g.evaluate('__tgBack()'),g.evaluate('__tgBack()'),'overflow',g.evaluate('document.documentElement.scrollWidth-innerWidth'))
    g.click('[data-k=ev]');g.wait_for_timeout(100);g.screenshot(path='/tmp/a5.png')
