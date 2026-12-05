"""Exact finite search of quorum safety threshold; no cryptographic assumption tested."""
import itertools
import json


def main():
    pairs=0; cells=0; safe=0; unsafe=0; witnesses=[]
    for n in range(1,9):
        for q in range(1,n+1):
            sets=list(map(frozenset,itertools.combinations(range(n),q)))
            intersection, A,B=min((len(a&b), tuple(sorted(a)),tuple(sorted(b))) for a,b in itertools.product(sets, repeat=2))
            pairs+=len(sets)**2
            assert intersection==max(0,2*q-n)
            for f in range(n+1):
                cells+=1
                observed=intersection>f
                predicted=2*q>n+f
                assert observed==predicted
                if observed: safe+=1
                else:
                    unsafe+=1
                    witnesses.append(dict(n=n,q=q,f=f,a=A,b=B,corrupt=sorted(set(A)&set(B))))
    report=dict(max_n=8,quorum_pairs=pairs,parameter_cells=cells,safe=safe,unsafe=unsafe,unsafe_witnesses=witnesses)
    print(json.dumps(report,indent=2))

if __name__=='__main__': main()
