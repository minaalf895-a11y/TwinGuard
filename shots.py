import os
import sys
from playwright.sync_api import sync_playwright
U='file://'+os.path.abspath(os.path.join(os.path.dirname(__file__),'..','win','assets','index.html'))
with sync_playwright() as p:
    b=p.chromium.launch()
    for nm,w,h,sch in (('d',1320,860,'light'),('m',390,844,'dark')):
        c=b.new_context(viewport={'width':w,'height':h},color_scheme=sch,device_scale_factor=1);g=c.new_page()
        g.on('console',lambda m:print(nm,m.type,m.text)); g.on('pageerror',lambda e:print(nm,'ERR',e))
        g.goto(U);g.wait_for_timeout(500);g.screenshot(path=f'/tmp/{nm}0.png')
        g.click('[data-k=vsettings]');g.screenshot(path=f'/tmp/{nm}1.png')
        g.click('[data-k=simopen]');g.wait_for_timeout(9500);g.screenshot(path=f'/tmp/{nm}2.png')
        g.click('[data-k=ev]');g.wait_for_timeout(300);g.screenshot(path=f'/tmp/{nm}3.png')
        g.keyboard.press('Escape')
        g.click('[data-k=vnets]');g.screenshot(path=f'/tmp/{nm}4.png')
        g.click('[data-k=valerts]');g.wait_for_timeout(100);g.screenshot(path=f'/tmp/{nm}5.png')
        print(nm,'overflow',g.evaluate('document.documentElement.scrollWidth-innerWidth'))
        c.close()
    c=b.new_context(viewport={'width':1320,'height':860});g=c.new_page();g.goto(U);g.on('pageerror',lambda e:print('ERR',e))
    for k in ('encrypted','clone','karma','lookalike'):
        g.click('[data-k=vsettings]');g.click(f'[data-k=sim{k}]');g.wait_for_timeout(13500 if k=='karma' else 9500);print(k,'|',g.inner_text('.verdict h1'),'|',g.inner_text('.verdict p'))
        g.click('[data-k=simstop]')
