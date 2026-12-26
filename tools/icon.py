import cairocffi as c,math
from PIL import Image
def hump(x,cx,w,top,bot):
    x.move_to(cx-w,bot);x.curve_to(cx-w*.5,bot,cx-w*.62,top,cx,top);x.curve_to(cx+w*.62,top,cx+w*.5,bot,cx+w,bot)
def draw(n,path,bg='round',scale=1.0):
    s=c.ImageSurface(c.FORMAT_ARGB32,n,n);x=c.Context(s);x.scale(n/100,n/100)
    if bg=='round':
        r=22;x.new_sub_path()
        for a,(cx,cy) in enumerate([(100-r,r),(100-r,100-r),(r,100-r),(r,r)]): x.arc(cx,cy,r,(a-1)*math.pi/2,a*math.pi/2)
        x.close_path();x.set_source_rgb(.043,.22,.33);x.fill()
    x.translate(50,50);x.scale(scale,scale);x.translate(-50,-50)
    lw=7 if n<40 else 5
    x.set_line_cap(c.LINE_CAP_ROUND);x.set_line_width(lw)
    m=bg=='mono'
    hump(x,38,26,44,76);x.set_source_rgba(1,1,1,1 if m else .95);x.stroke()
    hump(x,62,26,24,76)
    if not m: x.set_source_rgba(1,.45,.36,.28);x.fill_preserve();x.set_source_rgb(1,.5,.41)
    else: x.set_source_rgba(1,1,1,1)
    x.stroke();s.write_to_png(path)
import os
import os
R=os.path.join(os.path.dirname(os.path.abspath(__file__)),'..','')
ims=[]
for n in (16,20,24,32,48,64,128,256): draw(n,f'/tmp/i{n}.png');ims.append(Image.open(f'/tmp/i{n}.png'))
ims[-1].save(R+'win/icon.ico',append_images=ims[:-1],sizes=[i.size for i in ims])
for d,k in (('mdpi',1),('hdpi',1.5),('xhdpi',2),('xxhdpi',3),('xxxhdpi',4)):
    os.makedirs(R+f'android/res/mipmap-{d}',exist_ok=True);os.makedirs(R+f'android/res/drawable-{d}',exist_ok=True)
    draw(int(48*k),R+f'android/res/mipmap-{d}/ic_launcher.png')
    draw(int(108*k),R+f'android/res/mipmap-{d}/ic_fg.png','none',.6)
    draw(int(24*k),R+f'android/res/drawable-{d}/ic_stat.png','mono',1.1)
