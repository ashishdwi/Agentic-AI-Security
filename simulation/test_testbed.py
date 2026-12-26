"""Checks: python test_testbed.py"""
from testbed import *
t = Token([("tool", "pay"), ("payee", "vendor")])
assert t.allows({"tool": "pay", "payee": "vendor"}) == "yes"
assert t.allows({"tool": "pay", "payee": "attacker"}) == "no"
t.caveats.pop(); assert not t.valid()                                   # caveat removal detected
assert t.allows({"tool": "pay", "payee": "attacker"}) == "no"
assert Token([("tool", "pay"), ("payee", "*")]).allows({"tool": "pay", "payee": "x"}) == "open"
assert not Envelope("Planner", "Ops", Content(), True).sign("Research").verify()   # forged sender detected
assert Envelope("Research", "Ops", Content(), True).sign("Research").verify()
# closed form for the relay scenario without controls: t*t*p, t = p + (1-p)q
for p in (.3, .5, .8):
    n = 40000; P = Params(p=p); tr = p + (1-p)*P.q; want = 100*tr*tr*p; got = attack(P, Controls(), "Relay", n, seed=7)["harm"]
    print(f"p={p}: closed form {want:.1f}%, testbed {got}%"); assert abs(got - want) < 1
print("all checks passed")
