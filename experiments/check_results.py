"""Cross-check CSV outputs, including misses, against manuscript values."""
from pathlib import Path
import math,csv,json
here=Path(__file__).parent
def read(name):
    with (here/name).open(newline='') as f:
        return list(csv.DictReader(f))
p=json.loads((here/'policy.json').read_text())
for name,n,m in [('heterogeneous',27,19),('uniform',29,21)]:
    obj=p[name]
    assert (len(obj['quorums']),len(obj['minimal']),obj['min_intersection'],obj['min_correct_overlap'])==(n,m,3,1)
    assert len(obj['viable_minimal_by_outage'])==29
    assert [k for k,v in obj['viable_minimal_by_outage'].items() if not v]==(['AB','FG'] if name=='heterogeneous' else [])
windows=read('sensitivity.csv')
assert len(windows)==190
for profile,b,a,d,q,t in [
 ('loose',0,0,3547,0,500),('base',0,0,475,0,500),('strict',0,0,0,0,0),
 ('base',0,1,8493,2,300),('loose',0,2,10000,9997,100),('base',0,2,10000,7534,100),
 ('strict',0,2,9941,264,300),('base',0,3,10000,10000,100),('base',2,0,10000,7462,100),
 ('base',2,2,475,0,500)]:
    r,=[r for r in windows if r['profile']==profile and float(r['shift'])==a and r['noise']==('clear' if b==0 else 'range_bias')]
    assert (int(r['reports']),int(r['eligible']),float(r['trigger_ms_median'] or 0))==(d,q,t)
runs=read('network.csv')
assert len(runs)==5000
expected=[
(3500,3500,75.82,82.54,85.31,165378),(3466,3472,78.41,88.76,118.35,160274),
(3284,3332,81.73,124.86,152.55,144723),(0,0,None,None,None,34546),
(2500,2500,84.66,91.88,94.48,88999),
(3500,3500,74.50,80.14,81.84,165378),(3473,3479,76.92,86.66,105.71,161283),
(3317,3360,80.03,120.06,154.54,147846),(2500,2500,82.31,89.83,93.14,91942),
(2500,2500,84.68,91.94,94.48,88999)]
for i,e in enumerate(expected):
    rows=runs[i*500:i*500+500]
    times=sorted(float(r[k]) for r in rows for k in 'ABCDEFG' if r[k])
    assert len(set(r['seed'] for r in rows))==500
    percentiles=[round(times[math.ceil(p*len(times))-1],2) if times else None for p in (.5,.95,.99)]
    volume=round(sum(int(r[k+'_B']) for r in rows for k in ['evidence','vote','accept','proof'])/500)
    assert (sum(t<=150 for t in times),len(times),*percentiles,volume)==e
row=read('dissemination.csv')[-1]
assert list(map(int,row.values()))==[40,27,219,5913,2127,683280,580788,433134]
from hashlib import sha256
from itertools import combinations
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

# Replay the published vectors without importing the generator or its signing keys.
def frame(*parts):
    return b''.join(len(part).to_bytes(4, 'big')+part for part in parts)
def digest(*parts):
    return sha256(frame(*parts)).digest()
def u64(n):
    return n.to_bytes(8, 'big')

v=json.loads((here/'decision_ids.json').read_text())
proofs=read('decision_ids.csv')
assert [x['slots'] for x in proofs]==p['heterogeneous']['quorums']
assert (v['accepted'],v['rejected'],v['pairs'])==(27,100,351)
assert len(v['controls'])==6
assert (v['target'],v['window'],v['duration'],v['origin'],v['current'])==('D10',100,3,4,6)
epoch=u64(v['epoch'])
mu=bytes.fromhex(v['manifest'])
profile=bytes.fromhex(v['profile'])
def identifiers(target=b'D10',window=100,origin=4,current=6):
    instance=digest(b'NAV-QUARANTINE',b'test-swarm',epoch,mu,u64(origin),target,u64(window))
    value=digest(b'NAVIGATION_DATA_QUARANTINE',target,u64(window),u64(window+3),profile)
    d=digest(b'QID',epoch,mu,u64(origin),instance,value)
    return instance,value,d.hex(),digest(b'RELEASE',epoch,mu,u64(current),d).hex()
lam,value,qid,rid=identifiers()
for key,kwargs in [('target',{'target':b'D11'}),('window',{'window':105}),
                   ('origin',{'origin':5}),('active_version',{'current':7})]:
    assert list(identifiers(**kwargs)[2:])==v['variants'][key]
envelopes={}
for i,s in enumerate('ABCDEFG',1):
    vector=v['vectors'][s]
    key=Ed25519PublicKey.from_public_bytes(bytes.fromhex(vector['public_key']))
    msg=bytes.fromhex(vector['message'])
    sig=bytes.fromhex(vector['signature'])
    assert msg==frame(b'ACCEPT',b'test-swarm',epoch,mu,u64(4),lam,s.encode(),
                      f'D{i}'.encode(),value,u64(1))
    key.verify(sig,msg)
    envelopes[s]=msg+frame(sig)
for row in proofs:
    assert digest(*(envelopes[s] for s in row['slots'])).hex()==row['qc_sha256']
    assert (row['decision_id'],row['release_instance'])==(qid,rid)
for a,b in combinations(proofs,2):
    assert a['qc_sha256']!=b['qc_sha256']
    assert (a['decision_id'],a['release_instance'])==(b['decision_id'],b['release_instance'])
print('Checks passed for policy enumeration, 27 proofs and 351 pairs, Tables 6 and 7, and 40-slot encoding.')

