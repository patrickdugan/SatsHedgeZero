"""Optimistic upper bound on the old single-position pin model, not a new Script."""
from fractions import Fraction
from math import factorial, prod, log2
import json


def best(budget):
    winner=(Fraction(0),None)
    # n <= 2*budget and h <= budget//16 follow from the opcode formula.
    for n in range(1,2*budget+1):
        for h in range(1,min(n,budget//16)+1):
            for c in range(h+1):
                if n<h+c: continue
                f=[n-3*i+2 for i in range(1,c+1)]+[n-c-i+1 for i in range(c+1,h+1)]
                if min(f)<=0: continue
                ops=16*h+6*c+(n-h-c+1)//2+int(c==0)
                if ops>budget: continue
                ratio=Fraction(prod(f),factorial(h-c))
                if ratio>winner[0]: winner=(ratio,(n,h,c,ops))
    ratio,layout=winner
    return dict(budget=budget,ratio=str(ratio),layout=layout,advantage_upper_bits=log2(ratio))


def report():
    # OP_IF, OP_ELSE, OP_ENDIF, CLTV, DROP cost at least five counted ops.
    # With 196 left, at least one branch has <=98. Pushes do not count.
    weak=best(98)
    rate=1.335e9  # borrowed measured locktime rate, not a dual-branch benchmark
    return dict(model="single-position pin, independent full branch duplication",
                weak_branch=weak,single_branch=best(201),
                illustrative_seconds_lower_bound={str(b):2**(b-weak["advantage_upper_bits"])/rate for b in (64,72,80,88)},
                borrowed_rate=rate,scope="certificate-model screen; no Script, no empirical rate transfer, no universal impossibility")


if __name__=="__main__": print(json.dumps(report(),indent=2))
