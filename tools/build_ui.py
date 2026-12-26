import base64,hashlib,re,os
import os
R=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','');rd=lambda p:open(R+p,encoding='utf8').read()
V='1.0.0'
b64=lambda p:'data:font/woff2;base64,'+base64.b64encode(open(R+p,'rb').read()).decode()
css=rd('ui/style.css').replace('%FONT_UI%',b64('ui/fonts/hanken-grotesk-latin-wght-normal.woff2')).replace('%FONT_MONO%',b64('ui/fonts/ibm-plex-mono-latin-400-normal.woff2'))
js="const VERSION='%s';const OUI=%s;\n"%(V,rd('core/oui.json'))+rd('core/engine.js')+rd('ui/host.js')+rd('ui/sim.js')+rd('ui/app.js')
assert '</script' not in js
h=base64.b64encode(hashlib.sha256(js.encode()).digest()).decode()
csp=f"default-src 'none'; script-src 'sha256-{h}'; style-src 'unsafe-inline'; font-src data:; img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'"
out=rd('ui/index.html').replace('%CSP%',csp).replace('%CSS%',css).replace('%JS%',js)
os.makedirs(R+'win/assets',exist_ok=True);os.makedirs(R+'android/assets',exist_ok=True)
for p in ('win/assets/','android/assets/'): open(R+p+'index.html','w',encoding='utf8',newline='').write(out)
print(len(out))
