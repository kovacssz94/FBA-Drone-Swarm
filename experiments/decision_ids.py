"""Section 7.6. Offline Ed25519 test vectors for the decision and release IDs.
Public deterministic test keys only. No live mission, network or sensor inputs.
"""
import csv
import hashlib
import json
from itertools import combinations
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from policy import S, Q, subsets


def h(data):
    return hashlib.sha256(data).digest()


def enc(*fields):
    # Fixed field types per record. Prefix every field with its byte length.
    parts = []
    for x in fields:
        if isinstance(x, int):
            x = x.to_bytes(8, 'big')
        elif isinstance(x, str):
            x = x.encode('ascii')
        parts.append(len(x).to_bytes(4, 'big') + x)
    return b''.join(parts)


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


slots = sorted(S)
keys = {s: Ed25519PrivateKey.from_private_bytes(h(enc('TEST-ONLY', s))) for s in slots}
pub = {s: keys[s].public_key() for s in slots}
holders = {s: 'D'+str(i) for i,s in enumerate(slots, 1)}
swarm, epoch, current, duration = 'test-swarm', 1, 6, 3
profile = h(enc('test-profile', duration))
# Fixed manifest digest and holder map are trusted inputs to this isolated test.
mu = h(enc('test-manifest', swarm, epoch, profile, *(
    enc(s, holders[s], pub[s].public_bytes_raw(), 4, 'FG' if s in 'AB' else 'AB', 1)
    for s in slots)))


def context(target='D10', window=100, origin=4):
    instance = h(enc('NAV-QUARANTINE', swarm, epoch, mu, origin, target, window))
    statement = h(enc('NAVIGATION_DATA_QUARANTINE', target, window, window+duration, profile))
    return origin, instance, statement


def make_pool(ctx, counter):
    origin, instance, statement = ctx
    pool = {}
    for s in slots:
        fields = ('ACCEPT', swarm, epoch, mu, origin, instance, s, holders[s], statement, counter)
        pool[s] = (fields, keys[s].sign(enc(*fields)))
    return pool


def release_id(d, version):
    return h(enc('RELEASE', epoch, mu, version, d))


def verify(proof, expected, counter, version):
    """Check all envelopes before deriving IDs from the authenticated fields."""
    origin, instance, statement = expected
    require(version >= origin, 'version')
    seen = {}
    for fields, signature in proof:
        phase, group, e, manifest, r0, lam, s, holder, value, ctr = fields
        require(s in holders and holder == holders[s], 'holder')
        require(s not in seen, 'duplicate')
        pub[s].verify(signature, enc(*fields))
        require((phase, group, e, manifest, r0, lam, value, ctr) ==
                ('ACCEPT', swarm, epoch, mu, origin, instance, statement, counter), 'context')
        seen[s] = enc(*fields, signature)
    # Independent characterization of the specific seven-slot policy.
    require(len(seen) >= 5 and set(seen) & set('AB') and set(seen) & set('FG'), 'quorum')
    proof_hash = h(enc(*(seen[s] for s in sorted(seen))))
    d = h(enc('QID', e, manifest, r0, lam, value))
    return proof_hash, d, release_id(d, version)


def run():
    original = context()
    pool = make_pool(original, 1)
    rows = []
    rejected = 0
    for group in subsets(S, 1):
        names = ''.join(sorted(group))
        proof = [pool[s] for s in names]
        try:
            ids = verify(proof, original, 1, current)
        except ValueError as exc:
            require(str(exc) == 'quorum' and group not in Q, 'unexpected rejection')
            rejected += 1
            continue
        require(group in Q, 'unexpected signer set')
        require(verify(proof[::-1], original, 1, current) == ids, 'order')
        rows.append((names, *(x.hex() for x in ids)))
    require(len(rows) == 27 and rejected == 100, 'subset totals')
    pairs = 0
    for a,b in combinations(rows, 2):
        require(a[1] != b[1] and a[2:] == b[2:], 'pair mismatch')
        pairs += 1
    require(pairs == 351, 'pair count')

    proof = [pool[s] for s in 'ABCDF']
    base = verify(proof, original, 1, current)
    controls = {}
    def reject(name, records, reason):
        try:
            verify(records, original, 1, current)
        except InvalidSignature:
            require(reason == 'signature', name)
        except ValueError as exc:
            require(str(exc) == reason, name)
        else:
            raise AssertionError(name)
        controls[name] = reason

    fields, sig = proof[0]
    reject('damaged_signature', [(fields, bytes([sig[0]^1])+sig[1:])]+proof[1:], 'signature')
    reject('repeated_slot', proof+[proof[0]], 'duplicate')
    reject('wrong_holder', [(fields[:7]+('D2',)+fields[8:], sig)]+proof[1:], 'holder')
    variants = {}
    for name, ctx in [('target',context(target='D11')),
                      ('window',context(window=105)), ('origin',context(origin=5))]:
        # Isolated fixtures, so all fields except the varied input stay fixed.
        other = make_pool(ctx, 1)
        alt = verify([other[s] for s in 'ABCDF'], ctx, 1, current)
        require(base[1] != alt[1] and base[2] != alt[2], name)
        variants[name] = [x.hex() for x in alt[1:]]
        # A separately signed record for the wrong decision, with the expected counter.
        reject('mixed_'+name, [other['A']]+proof[1:], 'context')
    changed = verify(proof, original, 1, current+1)
    require(changed[:2] == base[:2] and changed[2] != base[2], 'active version')
    variants['active_version'] = [x.hex() for x in changed[1:]]
    require(len({x[1] for x in variants.values()} | {base[2].hex()}) == 5, 'release separation')
    require(len({x[0] for x in variants.values()}) == 4, 'decision separation')

    data = dict(swarm=swarm, epoch=epoch, manifest=mu.hex(), profile=profile.hex(),
                target='D10', window=100, duration=duration, origin=4, current=current,
                accepted=len(rows), rejected=rejected, pairs=pairs, controls=controls,
                variants=variants, vectors={s:dict(holder=holders[s],
                public_key=pub[s].public_bytes_raw().hex(),
                message=enc(*fields).hex(), signature=signature.hex())
                for s,(fields,signature) in pool.items()})
    path = Path(__file__)
    path.with_suffix('.json').write_text(json.dumps(data, indent=2)+'\n', encoding='ascii')
    with path.with_suffix('.csv').open('w', newline='') as f:
        w = csv.writer(f)
        w.writerow(['slots','qc_sha256','decision_id','release_instance'])
        w.writerows(rows)
    print('Valid, rejected, pairs:', len(rows), rejected, pairs)
    print('Unique proof hashes, decisions, release instances:',
          *(len(set(col)) for col in list(zip(*rows))[1:]))
    print('Controls:', controls, 'Variants:', list(variants))


if __name__ == '__main__':
    run()
