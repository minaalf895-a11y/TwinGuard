import re,json,os
names={}
for l in open('/usr/share/ieee-data/oui.txt',encoding='utf8',errors='replace'):
    m=re.match(r'([0-9A-F]{6})\s+\(base 16\)\s+(.+)',l)
    if not m: continue
    n=m[2].strip()
    n=re.sub(r'\(.*?\)','',n)
    n=re.sub(r'(?i)[,.]?\s*\b(co|ltd|inc|corp|corporation|limited|llc|gmbh|technologies|technology|company|international|electronics|electronic|shenzhen|hangzhou|beijing|s\.?a|ag|bv|b\.v|pte|pty|industrial|precision|ind)\b\.?','',n)
    n=re.sub(r'[,.\s]+$','',re.sub(r'\s+',' ',n.replace(',',' '))).strip(' .,&')[:26].strip() or m[2][:26]
    if n.isupper() and len(n)>4: n=n.title()
    n={'Tp-Link':'TP-Link','D-Link':'D-Link','Asustek Computer':'ASUS','Zte':'ZTE'}.get(n,n)
    names.setdefault(n,[]).append(m[1].lower())
open(os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','core','oui.json'),'w').write(json.dumps({k:''.join(v) for k,v in names.items()},ensure_ascii=False,separators=(',',':')))
print(len(names),sum(map(len,names.values())))
