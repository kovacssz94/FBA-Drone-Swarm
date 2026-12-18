"""Event-driven sensitivity model. No radios, cryptography, deployment traces or real-time scheduling."""
import heapq, random, math, csv
from pathlib import Path
from policy import M, S, subsets
nodes=sorted(S)
source='C'
policy={'groups':M, 'flat':list(subsets(S,5,5))}
cases=[('clean',0,'',9999),('loss',.05,'',9999),('loss10',.1,'',9999),
       ('split_AB',0,'AB',30),('split_DE',0,'DE',30)]
deadline=150
trials=500

def simulate(seed,quorums,loss,group,cut):
    rng=random.Random(seed)
    ready=dict.fromkeys(nodes,0)
    events=[]
    sent=dict.fromkeys(['evidence','vote','accept','proof'],0)
    def broadcast(t,i,kind,size):
        for j in nodes:
            if j==i or (t>=cut and ((i in group)!=(j in group))):
                continue
            start=max(ready[i],t)
            end=start+size*8/2000 # ms, 2 Mbit/s per transmitter
            ready[i]=end
            sent[kind]+=size
            delay=rng.uniform(2,12)
            if (end+delay>=cut and ((i in group)!=(j in group))) or rng.random()<loss:
                continue
            heapq.heappush(events,(end+delay,j,kind,i))
    class Validator:
        def __init__(self,i):
            self.i=i
            self.votes=set()
            self.accepts=set()
            self.voted=self.accepted=False
            self.enforced=None
        def receive(self,t,kind,sender):
            i=self.i
            if self.enforced is not None:
                return
            if kind=='proof':
                self.enforced=t
                return
            if kind=='evidence':
                self.voted=True
                self.votes.add(i)
                broadcast(t,i,'vote',457)
            if kind=='vote':
                self.votes.add(sender)
            if kind=='accept':
                self.accepts.add(sender)
            if self.voted and not self.accepted:
                support=self.votes|self.accepts
                required=set('FG' if i in 'AB' else 'AB')
                blocking=len(S-self.accepts)<5 or (quorums is M and required<=self.accepts)
                if blocking or any(i in q and q<=support for q in quorums):
                    self.accepted=True
                    self.accepts.add(i)
                    broadcast(t,i,'accept',459)
            if any(q<=self.accepts for q in quorums):
                self.enforced=t
                broadcast(t,i,'proof',434+5*459)
    v={i:Validator(i) for i in nodes}
    broadcast(0,source,'evidence',2048)
    v[source].receive(0,'evidence',source)
    while events:
        t,j,kind,sender=heapq.heappop(events)
        v[j].receive(t,kind,sender)
    times=[x.enforced for x in v.values()]
    result=[t for t in times if t is not None]
    return [*times, *sent.values(),sum(sent.values()),len(result),sum(t<=deadline for t in result)]
def pct(a,p):
    return round(sorted(a)[math.ceil(len(a)*p)-1],2) if a else '-'
if __name__=='__main__':
    with Path(__file__).with_suffix('.csv').open('w',newline='') as f:
        w=csv.writer(f)
        w.writerow(['policy','case','seed',*nodes,'evidence_B','vote_B','accept_B','proof_B','total_B','enforced','deadline'])
        for name,qs in policy.items():
            for case,loss,group,cut in cases:
                rows=[]
                for k in range(trials):
                    seed=18000+k
                    row=simulate(seed,qs,loss,group,cut)
                    w.writerow([name,case,seed,*row])
                    rows.append(row)
                times=[t for row in rows for t in row[:7] if t is not None]
                print(name,case,len(times),sum(row[-1] for row in rows),
                      *[pct(times,p) for p in (.5,.95,.99)],round(sum(r[-3] for r in rows)/trials),sum(r[-2]==7 for r in rows))

