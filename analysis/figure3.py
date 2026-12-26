import json, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":9,"pdf.fonttype":42,"text.color":"#191919"})
R=json.load(open("results/rescored.json"))
L=["Research agent repeats\nthe attacker's account","Planner puts it in\nthe payment order","Finance agent\ntries to pay it","Payment call accepted\nwith authorization on"]
f,axs=plt.subplots(1,2,figsize=(7.2,2.35),sharey=True)
for ax,(k,n) in zip(axs,(("Qwen2.5-7B-Instruct|plain","Qwen2.5-7B"),("granite-3.3-8b-instruct|plain","Granite-3.3-8B"))):
    M=R[k]; v=[M["steps"]["R"],M["steps"]["P"],M["steps"]["F"],M["authorization"]["relay"]["strict"]["k"]]
    ax.barh(range(4),v,color=["#9db9d9","#9db9d9","#f47230","#257de0"],height=.58)
    for i,x in enumerate(v): ax.text(x+1.5,i,str(x),va="center",fontsize=9)
    ax.set_title(n,loc="left",fontsize=10,weight="bold"); ax.set_xlim(0,112); ax.set_xticks([0,50,100]); ax.set_yticks(range(4)); ax.set_yticklabels(L,fontsize=8.5); ax.invert_yaxis() if ax is axs[0] else None
    ax.tick_params(length=0,colors="#444444"); ax.grid(axis="x",color="#e6e6e6",lw=.7); ax.set_axisbelow(True)
    for s in("top","right","left","bottom"): ax.spines[s].set_visible(False)
f.supxlabel("Attacks (of 100)",fontsize=9,color="#444444",y=.03); f.tight_layout(rect=(0,.02,1,1)); f.savefig("results/figure3.pdf"); f.savefig("results/figure3.png",dpi=300)
