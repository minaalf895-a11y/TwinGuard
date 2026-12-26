import subprocess,os,json,urllib.request,urllib.error,time
from playwright.sync_api import sync_playwright
EXE=os.path.abspath(os.path.join(os.path.dirname(__file__),'..','dist','TwinGuard.exe'))
def start(mode):
    p=subprocess.Popen(['wine',EXE,'--headless'],env={'HOME':'/root','PATH':os.environ['PATH'],'WINEPREFIX':'/tmp/wp','WINEDEBUG':'-all','WINEDLLOVERRIDES':'wlanapi=n;mscoree,mshtml=','FAKE':mode},stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True)
    return p,p.stdout.readline().strip()
def post(url,m,b=None,tok=None,host=None):
    base,t=url.split('/?t=');h={'X-TwinGuard':t if tok is None else tok}
    if host:h['Host']=host
    op=urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:return json.loads(op.open(urllib.request.Request(base+'/api/'+m,json.dumps(b).encode(),h),timeout=60).read())
    except urllib.error.HTTPError as e:return e.code
def stop(p): subprocess.run(['wineserver','-k'],env={'PATH':os.environ['PATH'],'WINEPREFIX':'/tmp/wp','HOME':'/root'});p.wait()
for m in ('none','service','off','denied'):
    p,u=start(m);r=post(u,'scan');print(m,'->',r['error'],r.get('detail'));stop(p)
p,u=start('normal');t=time.time();r=post(u,'scan');print(json.dumps(r,indent=0)[:1500]);print('scan s',round(time.time()-t,1))
print('bad token',post(u,'scan',tok='x'),'bad host',post(u,'scan',host='evil.com'))
print('check',json.dumps(post(u,'check'))[:900])
with sync_playwright() as pw:
    b=pw.chromium.launch(args=['--no-proxy-server']);g=b.new_page(viewport={'width':1320,'height':860});g.on('pageerror',lambda e:print('ERR',e));g.on('dialog',lambda d:print('DIALOG!',d.message));g.on('console',lambda m:print(m.text))
    g.goto(u);g.wait_for_selector('[data-k=tr]',timeout=20000);g.screenshot(path='/tmp/w1.png');g.click('[data-k=tr]')
    g.click('[data-k=vsettings]');g.click('[data-k=iv10]');g.click('[data-k=vwatch]')
    g.wait_for_selector('.verdict.danger',timeout=40000);print('AUTO DETECT:',g.inner_text('.verdict'));g.screenshot(path='/tmp/w2.png')
    g.click('[data-k=valerts]');g.click('text=Save report');g.wait_for_timeout(800);print(g.inner_text('#toast'))
    g.click('[data-k=vcheck]');g.click('[data-k=chk]');g.wait_for_timeout(9000);g.screenshot(path='/tmp/w3.png');b.close()
stop(p);p,u=start('normal');s=post(u,'load');print('persisted',list(s['trusted']),len(s['alerts']),s['settings']);stop(p)
subprocess.run("find /tmp/wp/drive_c/users -name 'TwinGuard-report*' -o -name state.json",shell=True)
