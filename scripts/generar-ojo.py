# Genera ShadowAudit.API/wwwroot/img/ojo.png: ojo original con trama de puntos y mira de escaneo (no es una foto).
# Necesita: pip install pillow numpy. Uso, desde la raiz del repositorio: python scripts/generar-ojo.py
import numpy as np
from PIL import Image, ImageDraw
W,H=480,240
rng=np.random.default_rng(11)
Y,X=np.mgrid[0:H,0:W].astype(float)
def bayer(n):
    if n==1: return np.array([[0]])
    b=bayer(n//2); return np.block([[4*b,4*b+2],[4*b+3,4*b+1]])
T=np.tile((bayer(8)+0.5)/64.0,(H//8+1,W//8+1))[:H,:W]
DARK=np.array([10,22,6],np.uint8); LIGHT=np.array([201,242,92],np.uint8)
def save(img,name):
    g=np.clip((img-0.04)*1.15,0,1); on=g>T
    out=np.where(on[...,None],LIGHT,DARK).astype(np.uint8)
    im=Image.fromarray(out,'RGB').resize((W*2,H*2),Image.NEAREST).convert('P',palette=Image.ADAPTIVE,colors=2)
    im.save(name,optimize=True)
def invert_on(img,mask):  # linea visible sobre claro u oscuro
    return np.where(mask,np.where(img>0.5,0.0,1.0),img)

def eye_base():
    cx,cy=240,124
    dx=(X-cx)/205.0; ins=np.clip(1-dx**2,0,1)
    up=78*ins**0.85; lo=52*ins**1.1; top=cy-up; bot=cy+lo
    eye=(Y>top)&(Y<bot)&(np.abs(dx)<1)
    skin=0.34+0.10*np.sin(X/37.0+Y/53.0)+rng.normal(0,0.02,(H,W))
    skin=skin-0.28*np.exp(-((Y-(cy-up-16*ins))/5.0)**2)*(np.abs(dx)<1.02)
    brow=(Y<cy-up-30*ins-8); hair=0.5+0.5*np.sin((X*0.9+Y*2.2)/2.6)
    skin=np.where(brow,0.12+0.22*hair*rng.random((H,W)),skin)
    sc=0.9-0.55*np.abs(dx)**2.2-0.35*np.exp(-((Y-top)/14.0)**2)-0.25*np.exp(-((Y-bot)/10.0)**2)
    ix,iy=cx+12,cy+4; r=np.hypot(X-ix,Y-iy); ang=np.arctan2(Y-iy,X-ix)
    st=0.5+0.5*np.sin(ang*34+rng.normal(0,0.4,(H,W)))
    ir=0.30+0.40*np.clip((r-24)/30.0,0,1)*st+0.25*np.clip((r-24)/30.0,0,1)
    ir=np.where(r>52,ir-0.55*np.clip((r-52)/9.0,0,1),ir); ir=np.where(r<26,0.02,ir); ir=np.where(r<=62,ir,-1)
    img=np.where(eye,np.where(ir>=0,ir,sc),skin)
    img=np.where(eye,img*(0.55+0.45*np.clip((Y-top)/34.0,0,1)),img)
    img=np.where((np.hypot((X-(ix-18))/11.0,(Y-(iy-16))/6.0)<1)&eye,1.0,img)
    img=img-0.6*np.exp(-((Y-top)/2.2)**2)*(np.abs(dx)<1)-0.35*np.exp(-((Y-bot)/1.8)**2)*(np.abs(dx)<1)
    return np.clip(img,0,1),ix,iy


# ojo con mira de escaneo
img,ix,iy=eye_base()
r=np.hypot(X-ix,Y-iy); ang=np.arctan2(Y-iy,X-ix)
ring=(np.abs(r-80)<1.3)&(((ang+np.pi)/(2*np.pi)*48).astype(int)%2==0)
ring2=(np.abs(r-92)<0.8)
cross=(((np.abs(Y-iy)<0.8)&(np.abs(X-ix)>34)&(np.abs(X-ix)<125))|((np.abs(X-ix)<0.8)&(np.abs(Y-iy)>34)&(np.abs(Y-iy)<108)))
m=20; L=30
br=np.zeros((H,W),bool)
for (x0,y0,sx,sy) in [(m,m,1,1),(W-m,m,-1,1),(m,H-m,1,-1),(W-m,H-m,-1,-1)]:
    br|=((np.abs(Y-y0)<1.2)&((X-x0)*sx>=0)&((X-x0)*sx<=L))|((np.abs(X-x0)<1.2)&((Y-y0)*sy>=0)&((Y-y0)*sy<=L))
img=invert_on(img,ring|ring2|cross|br)
save(img,'ShadowAudit.API/wwwroot/img/ojo.png')

