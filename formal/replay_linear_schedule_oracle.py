#!/usr/bin/env python3
"""Independent finite shared-edge oracle for the linear scheduling witness generator."""
from solve_linear_schedule import solve,parse,primal_cost,exact_dual
from itertools import product
from time import perf_counter


def model(base, signs, totals, eligible, mode, atomic, q=1):
    E=len(base[0]);K=len(totals);T=len(eligible);cv=K*T;aux=0 if mode==0 else 2*E if mode==1 else E
    cost=[0]*(cv+2*E+aux);cost[cv if not aux else cv+2*E:]=[1]*(2*E if not aux else aux)
    rows=[]
    def row(terms,rhs):rows.append({'terms':sorted((j,a) for j,a in terms.items() if a),'rhs':rhs})
    for t in range(1,T):
        for k in range(K):row({(t-1)*K+k:-1,t*K+k:1},0)
    for k,v in enumerate(totals):
        row({(T-1)*K+k:1},v);row({(T-1)*K+k:-1},-v)
    G=[0]*E;p=None
    for t,epoch in enumerate(base):
        cur=eligible.index(t) if t in eligible else p
        for e,(f,r) in enumerate(epoch):
            left={cv+2*e:1};right={cv+2*e+1:1};nxt=G[e]+f-r
            if not atomic:
                for k,s in enumerate(signs):
                    if s[e]>0:ls,rs,lc,rc=cur,p,-q,q
                    elif s[e]<0:ls,rs,lc,rc=p,cur,q,-q
                    else:continue
                    if ls is not None:left[ls*K+k]=lc
                    if rs is not None:right[rs*K+k]=rc
                bl,br=G[e]+f,r-G[e]
            else:
                if cur is not None:
                    for k,s in enumerate(signs):left[cur*K+k]=-q*s[e];right[cur*K+k]=q*s[e]
                bl,br=nxt,-nxt
            row(left,bl);row(right,br);G[e]=nxt
        p=cur
    for e in range(E):
        l=cv+2*e;r=l+1
        if mode==1:
            a=cv+2*E+2*e;row({l:-1,a:1},-1);row({r:-1,a+1:1},0)
        elif mode==2:row({l:-1,r:-1,cv+2*E+e:1},-1)
    return {'objective':cost,'cycle_upper_bounds':totals*T,'rows':rows}


def score(base,signs,amounts,eligible,mode,atomic):
    data=[[list(v) for v in e] for e in base]
    for k,qs in enumerate(amounts):
        for t,x in zip(eligible,qs):
            for e,s in enumerate(signs[k]):
                if s:data[t][e][0 if s>0 else 1]+=x
    result=0
    for e in range(len(base[0])):
        events=[d[e][:] for d in data]
        if atomic:events=[(max(f-r,0),max(r-f,0)) for f,r in events]
        def feasible(a,b):
            initial=(a,b)
            for f,r in events:
                if a<f or b<r:return False
                a+=r-f;b+=f-r
            assert (a,b)==initial
            return True
        high=sum(f+r for f,r in events)
        L=next(l for l in range(high+1) if feasible(l,high))
        R=next(r for r in range(high+1) if feasible(high,r))
        result+=L+R if mode==0 else max(L-1,0)+R if mode==1 else max(L+R-1,0)
    return result


def check_certificate(m,cert):
    cost,upper,rows=parse(m);inc=primal_cost(cost,rows,cert['primal']);proof=cert['proof'];at=0
    def visit(local):
        nonlocal at
        step=proof[at];at+=1
        if 'Bound' in step:
            d=step['Bound']['denominator'];assert d>0
            rhs=exact_dual(cost,local,step['Bound']['multipliers'],d);assert -((-rhs)//d)>=inc
        elif 'Infeasible' in step:
            assert exact_dual(cost,local,step['Infeasible']['multipliers'],0)>0
        else:
            j=step['Split']['variable'];k=step['Split']['floor'];assert 0<=j<len(upper) and 0<=k<upper[j]
            visit(local+[([(j,-1)],-k)]);visit(local+[([(j,1)],k+1)])
    visit(rows);assert at==len(proof);return inc


def main():
    start=perf_counter();counts={'cases':0,'schedules':0,'root':0,'nodes':0,'max_nodes':0,'max_denominator':0,'failures':0}
    for a0,a1,b0,b1 in product(range(3),repeat=4):
        base=[[(a0+b0,0),(a0,0),(a0,0),(b0,0),(b0,0)],[(0,0)]*5,[(a1+b1,0),(a1,0),(a1,0),(b1,0),(b1,0)],[(0,0)]*5]
        signs=[];tot=[]
        if a0+a1:signs.append([-1,-1,-1,0,0]);tot.append(a0+a1)
        if b0+b1:signs.append([-1,0,0,-1,-1]);tot.append(b0+b1)
        for atomic,eligible,mode in product([False,True],[[0,2],[1,3]],range(3)):
            m=model(base,signs,tot,eligible,mode,atomic)
            cert=solve(m,seconds=10)
            inc=check_certificate(m,cert)
            choices=list(product(*(range(t+1) for t in tot)))
            oracle=min(score(base,signs,[(v,t-v) for v,t in zip(xs,tot)],eligible,mode,atomic) for xs in choices)
            assert inc==oracle,(a0,a1,b0,b1,atomic,eligible,mode,inc,oracle)
            x=cert['primal'];K=len(tot)
            actual=score(base,signs,[(x[k],x[K+k]-x[k]) for k in range(K)],eligible,mode,atomic)
            assert actual==inc
            nodes=len(cert['proof']);counts['cases']+=1;counts['schedules']+=len(choices);counts['nodes']+=nodes;counts['root']+=nodes==1;counts['max_nodes']=max(counts['max_nodes'],nodes)
            counts['max_denominator']=max(counts['max_denominator'],*(s['Bound']['denominator'] for s in cert['proof'] if 'Bound'in s))
    assert counts['cases']==972 and counts['schedules']==8748
    print(counts,'seconds',round(perf_counter()-start,3),flush=True)
    N=10**12
    for atomic,mode in product([False,True],range(3)):
        base=[[(N,0)]*3,[(0,0)]*3,[(N,0)]*3,[(0,0)]*3]
        m=model(base,[[-1,-1,-1]],[2*N],[1,3],mode,atomic)
        cert=solve(m);inc=check_certificate(m,cert)
        assert inc==3*(N if mode==0 else N-1)
        print('wide',atomic,mode,'objective',inc,'nodes',len(cert['proof']),flush=True)
    m={'objective':[0,1],'cycle_upper_bounds':[2],'rows':[{'terms':[(0,2)],'rhs':1},{'terms':[(0,-2),(1,1)],'rhs':-1},{'terms':[(0,-1)],'rhs':-2}]}
    cert=solve(m);assert check_certificate(m,cert)==1 and any('Infeasible'in s for s in cert['proof']);print('Farkas generation',cert,flush=True)


if __name__=='__main__':
    main()
