"""Stand-alone binary microbenchmark. Fixed test keys are public and for tests only."""
import hashlib
import struct
import csv
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.exceptions import InvalidSignature

def digest(s):
    return hashlib.sha256(s.encode()).digest()

def run(n):
    q=(2*n+2)//3
    keys=[Ed25519PrivateKey.from_private_bytes(digest(f'test/{i}')) for i in range(n)]
    public=[k.public_key() for k in keys]
    context=struct.pack('>B16sQ32sQ32s32s',2,b'swarm',1,digest(f'manifest/{n}'),0,
                         digest('quarantine'),digest('statement'))
    def payload(i,c):
        return context+struct.pack('>H16sQ',i,bytes([i])*16,c)
    def sign(i):
        message=payload(i,i+1)
        return message+keys[i].sign(message)
    def check(i,c,sig):
        if not (0<=i<n and c==i+1):
            raise ValueError('bad slot or counter for this test instance')
        public[i].verify(sig,payload(i,c))
    full=[sign(i) for i in range(n)]
    # Slot 0 collects. All nodes send. First q by index are selected in this trace.
    for i,rec in enumerate(full):
        assert rec[:-64]==payload(i,i+1)
        check(i,i+1,rec[-64:])
    raw=b''.join(full[:q])
    compact=context+b''.join(struct.pack('>HQ',i,i+1)+rec[-64:] for i,rec in enumerate(full[:q]))
    def verify(blob):
        if blob[:len(context)]!=context or len(blob)!=len(context)+74*q:
            raise ValueError('wrong context or length')
        prior=-1
        decoded=[]
        for i,c,sig in struct.iter_unpack('>HQ64s',blob[len(context):]):
            if i<=prior:
                raise ValueError('duplicate or noncanonical slot')
            check(i,c,sig)
            prior=i
            decoded.append(payload(i,c)+sig)
        return b''.join(decoded)
    for _ in range(n-1):
        assert verify(compact)==raw
    for bad in [compact[:-1],bytes([0])+compact[1:],compact[:-1]+bytes([compact[-1]^1]),
                compact[:-74]+compact[-148:-74]]:
        try:
            verify(bad)
        except (ValueError,InvalidSignature):
            continue
        raise AssertionError('invalid proof accepted')
    unit=len(full[0])
    vote=n*(n-1)*unit
    return dict(n=n,q=q,envelope=unit,raw_qc=len(raw),compact_qc=len(compact),
                all_to_all=2*vote,collector_raw=vote+(n-1)*(unit+len(raw)),
                collector_compact=vote+(n-1)*(unit+len(compact)))
rows=[run(n) for n in (5,10,20,40)]
for row in rows:
    print(row)
with Path(__file__).with_suffix('.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=rows[0])
    w.writeheader()
    w.writerows(rows)

