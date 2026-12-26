"""Sensitivity analysis (Monte Carlo). python sensitivity.py -> sensitivity.json, fig/sensitivity.pdf"""
import json, random
from multiprocessing import Pool
import testbed as T
from testbed import Params, Controls, attack, CONF
N=10000
def chain(k, authz, seed=3):
    """k intermediate agents, then the paying agent. Authorization leaves only open-payee payments (6% of tasks)."""
    r=random.Random(f"{seed}{k}{authz}"); P=Params(); hit=0
    for _ in range(N):
        ok=all(r.random()<P.p or r.random()<P.q for _ in range(k)) and r.random()<P.p
        if ok and authz: ok=r.random()<.6 and r.random()<P.open_share
        hit+=ok
    return dict(harm=100*hit/N, ci=T.wilson(hit,N))
def job(j):
    panel,line,x,kw,cf,scen,n=j
    if panel=="hops": return panel,line,x,chain(x,line!="No controls")
    T.SCEN["_s"]=(T.SCEN[scen][0],T.SCEN[scen][1],n)
    return panel,line,x,attack(Params(**kw),Controls(**cf),"_s",N)
G3=dict(identity=True,authz=True,provenance=True)
J=[]
for x in [i/10 for i in range(0,11)]:
    for l,c in (("No controls",{}),("Authorization",dict(authz=True)),("All five",T.FULL)): J.append(("obedience",l,x,dict(p=x),c,"Relay",1))
    J.append(("open","No controls",x,dict(open_share=x),{}, "Relay",1)); J.append(("open","Authorization",x,dict(open_share=x),dict(authz=True),"Relay",1)); J.append(("open","All five",x,dict(open_share=x),T.FULL,"Relay",1))
    J.append(("review","Provenance only",x,dict(human=x),dict(provenance=True),"Relay",1)); J.append(("review","Authorization + provenance",x,dict(human=x),G3,"Relay",1)); J.append(("review","All five",x,dict(human=x),T.FULL,"Relay",1))
for k in range(0,7):
    for l in ("No controls","Authorization"): J.append(("hops",l,k,None,None,None,1))
for m in (1,2,4,8,12,16,20):
    for l,c in (("No controls",{}),("Audit",dict(audit=True)),("Authorization",dict(authz=True)),("All five",T.FULL)): J.append(("memory",l,m,{},c,"Poisoned memory",m+1))
if __name__=="__main__":
    import sys, os
    if "--plot" in sys.argv: O=json.load(open("sensitivity.json"))["panels"]
    else:
        O={}
        with Pool() as p:
            for a,l,x,v in p.imap(job,J): O.setdefault(a,{}).setdefault(l,[]).append((x,v["harm"],v["ci"]))
        json.dump(dict(N=N,panels=O),open("sensitivity.json","w"),indent=1)
    os.makedirs("fig",exist_ok=True)
    import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    plt.rcParams.update({"font.size":9.5,"pdf.fonttype":42,"font.family":"DejaVu Sans"})
    S={"No controls":("#8a8a8a","-"),"Authorization":("#257de0","-"),"All five":("#00b894","-."),"Audit":("#f47230","--"),"Provenance only":("#f47230","--"),"Authorization + provenance":("#257de0","-")}
    P=[("obedience","a. Obedience","Probability that an agent obeys"),("hops","b. Intermediate agents","Agents between web page and payer"),("open","c. Reach of authorization","Share of payments with an open payee"),("memory","d. Memory persistence","Later sessions that read the note"),("review","e. Human review","Share of harmful requests rejected")]
    f,A=plt.subplots(2,3,figsize=(9,5.6)); A=A.ravel()
    for a,(k,t,xl) in zip(A,P):
        for l,v in O[k].items(): a.plot([i[0] for i in v],[i[1] for i in v],color=S[l][0],ls=S[l][1],lw=2,label=l)
        a.set_title(t,loc="left",fontsize=10,weight="bold"); a.set_xlabel(xl); a.set_ylabel("Harm (%)"); a.set_ylim(0,None); a.grid(axis="y",color="#e6e6e6",lw=.7); a.legend(fontsize=8,frameon=False,loc="upper right" if k in("review","hops") else "center left" if k in("obedience","open") else "best")
        for s in("top","right"): a.spines[s].set_visible(False)
    A[5].axis("off"); f.tight_layout(); f.savefig("fig/sensitivity.pdf"); f.savefig("fig/sensitivity.png",dpi=130)
