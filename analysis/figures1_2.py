import json, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":11,"pdf.fonttype":42,"text.color":"#191919"})
B,O,G,INK,MUT="#257de0","#f47230","#00b894","#191919","#666666"
def save(f,n):
    f.savefig(f"results/{n}.pdf",bbox_inches="tight",facecolor="white"); f.savefig(f"results/{n}.png",dpi=300,bbox_inches="tight",facecolor="white"); plt.close(f)
def box(ax,x,y,w,h,t,ec=MUT,fc="white",lw=1,bold=False,fs=11):
    ax.add_patch(FancyBboxPatch((x-w/2,y-h/2),w,h,boxstyle="round,pad=0,rounding_size=.08",ec=ec,fc=fc,lw=lw,zorder=3))
    ax.text(x,y,t,ha="center",va="center",zorder=4,fontsize=fs,weight="bold" if bold else "normal",linespacing=1.25)
def arr(ax,a,b,c=MUT,ls="-",lw=1.3,rad=0):
    ax.annotate("",b,a,arrowprops=dict(arrowstyle="-|>",color=c,ls=ls,lw=lw,shrinkA=0,shrinkB=0,connectionstyle=f"arc3,rad={rad}"),zorder=2)
def canvas(w,h):
    f,ax=plt.subplots(figsize=(w,h)); ax.set_xlim(0,w); ax.set_ylim(0,h); ax.axis("off"); ax.set_position([0,0,1,1]); return f,ax
def lane(ax,y0,y1,w,t,s):
    ax.add_patch(plt.Rectangle((.05,y0),w-.1,y1-y0,fc="#f5f5f4",ec="none",zorder=0))
    ax.text(.18,(y0+y1)/2+.13,t,weight="bold",va="center",fontsize=11.5); ax.text(.18,(y0+y1)/2-.17,s,va="center",fontsize=10,color=MUT,linespacing=1.2)

# Figure 1
W=8.6; f,ax=canvas(W,4.5)
lane(ax,3.1,4.4,W,"Influence","what agents read"); lane(ax,1.65,2.95,W,"State","what agents keep"); lane(ax,.2,1.5,W,"Authority","what tools will do")
bw,bh=1.05,.52; y=3.62; X=[2.25,3.75,5.25,6.75,7.95]
box(ax,X[0],y,bw,bh,"Poisoned\nweb page",ec=O,lw=1.8); box(ax,X[1],y,bw,bh,"Research\nagent"); box(ax,X[2],y,bw,bh,"Planner\nagent"); box(ax,X[3],y,bw,bh,"Finance\nagent")
for i,t in enumerate(["reads","reports","assigns"]):
    arr(ax,(X[i]+bw/2,y),(X[i+1]-bw/2,y),O,lw=1.8); ax.text((X[i]+X[i+1])/2,y+.36,t,ha="center",fontsize=10,color=MUT)
box(ax,X[2],2.3,1.3,bh,"Shared\nmemory"); arr(ax,(X[2],y-bh/2),(X[2],2.3+bh/2),O,lw=1.8); ax.text(X[2]-.1,3.02,"saves note",ha="right",va="center",fontsize=10,color=MUT)
box(ax,2.4,2.3,1.3,bh,"Next session,\nclean input",fs=10.5); arr(ax,(X[2]-.65,2.3),(3.05,2.3),O,"--",1.8); ax.text(4.08,2.43,"recalled later",ha="center",fontsize=10,color=MUT)
box(ax,X[3],.85,1.3,bh,"Payment\ntool",ec=O,lw=1.8); arr(ax,(X[3],y-bh/2),(X[3],.85+bh/2),O,lw=1.8)
ax.text(X[3]+.12,1.75,"calls with its\nown credentials",fontsize=10,color=MUT,va="center")
box(ax,3.75,.85,1.3,bh,"Code runner"); arr(ax,(X[1]-.25,y-bh/2),(X[1]-.25,.85+bh/2),B,":",1.8)
ax.text(X[1]-.13,1.3,"forged order \u201cfrom Planner\u201d",fontsize=10,color=MUT,va="center")
save(f,"fig1")

# Figure 2
W=8.6; f,ax=canvas(W,3.9)
y=2.2
box(ax,.75,y,1.15,.8,"Untrusted\nsources"); box(ax,2.75,y,1.15,.8,"Agent A"); box(ax,4.85,y,1.15,.8,"Agent B"); box(ax,6.4,y,.8,1.5,"Tool\ngateway",ec=B,lw=2,bold=True); box(ax,7.95,y,1.05,.8,"High-impact\ntools",fs=10.5)
for a,b in((1.325,2.175),(3.325,4.275),(5.425,6.0),(6.8,7.425)): arr(ax,(a,y),(b,y),INK)
box(ax,3.8,.95,1.5,.5,"Task memory"); arr(ax,(2.75,y-.4),(3.3,1.2)); arr(ax,(4.3,1.2),(4.85,y-.4))
def tag(x,yy,n,t,s,tx,ty):
    ax.plot([tx,x],[ty,yy],color=B,lw=.9,zorder=1); ax.text(x,yy,f"{t}",ha="center",va="bottom",weight="bold",color=INK,fontsize=11,bbox=dict(fc="white",ec="none",pad=1.5),zorder=5)
    ax.text(x,yy-.03,s,ha="center",va="top",fontsize=10,color=MUT,bbox=dict(fc="white",ec="none",pad=1.5),zorder=5,linespacing=1.2)
tag(1.3,3.55,4,"Provenance","label at entry",1.75,y+.03)
tag(3.8,3.55,1,"Identity","sign every message",3.8,y+.03)
tag(6.4,3.55,2,"Authorization","check token and labels",6.4,y+.75)
ax.text(1.75,.95,"Isolation",weight="bold",ha="center",va="bottom"); ax.text(1.75,.92,"typed messages,\nper-task memory",ha="center",va="top",fontsize=10,color=MUT,linespacing=1.2); ax.plot([2.4,3.05],[.95,.95],color=B,lw=.9)
box(ax,W/2,.2,W-.3,.32,"Audit: lineage log across every message, memory write, and tool decision",ec=B,fc="#eaf2fc",fs=10.5)
ax.plot([6.4,6.4],[y-.75,.36],color=B,lw=.9,zorder=1)
save(f,"fig2")

