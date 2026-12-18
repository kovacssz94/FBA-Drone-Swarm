"""Synthetic window experiment. Units are metres and seconds. No flight data."""
import csv
from pathlib import Path
import numpy as np
from policy import M
TRIALS=10000
seed=20261216
slots='ABCDEFG'
bits=np.arange(7)
legal=np.array([any(all(i & (1<<slots.index(s)) for s in q) for q in M) for i in range(128)])
rng=np.random.default_rng(seed)
shape=(TRIALS,7,12)
target=rng.standard_normal((TRIALS,1,12))*.5
peer=rng.standard_normal(shape)*.5
uwb=rng.standard_normal(shape)*.10
dt=rng.uniform(0,.02,shape)
speed=rng.uniform(-10,10,shape)
raw=target-peer-uwb+speed*dt
# Common positive range bias for all observers, constant within a window.
obstructed=raw-2.0
defaults=dict(tau=.2,v=10.,kd=2.,kv=2.5,md=2,mv=3,L=8,floor=1.)
variants={'base':{},'loose':dict(kd=1.5,kv=2.,mv=2),
          'strict':dict(kd=2.5,kv=3.,md=3,mv=4)}
for key,values in dict(tau=[0.,.5],v=[5.,15.],kd=[1.5,2.5],kv=[2.,3.],
                       md=[3,4],mv=[2,4],L=[6,12],floor=[.75,1.25]).items():
    for value in values:
        variants[key+str(value)]={key:value}

def simulate(e,tau,v,kd,kv,md,mv,L,floor):
    sigma=floor*np.sqrt(.51)
    t=tau+v*dt[:,:,:L]
    a=np.abs(e[:,:,:L])
    detect=np.cumsum(a>t+kd*sigma,axis=2)>=md
    report=detect.any(axis=1)
    votes=(a>t+kv*sigma).sum(axis=2)>=mv
    eligible=legal[votes@(1<<bits)] & report[:,-1]
    triggered=report[:,-1]
    latency=report[triggered].argmax(axis=1)*100
    return dict(reports=int(triggered.sum()),eligible=int(eligible.sum()),
                trigger_ms_median=float(np.median(latency)) if len(latency) else '')

rows=[]
for name,variant in variants.items():
    p={**defaults,**variant}
    for model,signals in [('clear',raw),('range_bias',obstructed)]:
        for shift in (0.,1.,2.,3.,4.):
            r=simulate(signals+shift,**p)
            row=dict(profile=name,noise=model,shift=shift,trials=TRIALS,**p,**r)
            rows.append(row)
            if name in ('base','strict','loose'):
                print(name,model,shift,*r.values())
with Path(__file__).with_suffix('.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=rows[0])
    w.writeheader()
    w.writerows(rows)

