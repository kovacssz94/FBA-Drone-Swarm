"""Exact offline reference checker for small manifests. Python 3.12."""
from itertools import combinations
from pathlib import Path
import json

def subsets(s, start=0, stop=None):
    for k in range(start, (len(s) if stop is None else stop)+1):
        for v in combinations(sorted(s), k):
            yield frozenset(v)

S = frozenset("ABCDEFG")
F = list(subsets(S, 0, 2))
rules = {i: (S-{i}, 4, [('FG' if i in 'AB' else 'AB', 1)]) for i in S}

def quorums(policy):
    def holds(i, u):
        trust, threshold, groups = policy[i]
        # Largest eligible candidate slice inside u. All constraints are lower bounds.
        candidate = (u & trust) | {i}
        return len(candidate)-1 >= threshold and all(
            len(candidate & set(g)) >= n for g,n in groups)
    return [u for u in subsets(policy,1) if all(holds(i,u) for i in u)]

def check(qs, faults):
    assert qs and faults
    for i,u in enumerate(qs):
        for v in qs[i:]:
            for b in faults:
                if not ((u & v)-b):
                    return (u,v,b)
    return None

def minimal(qs):
    return [q for q in qs if not any(w < q for w in qs)]

def names(qs):
    return [''.join(sorted(q)) for q in qs]

Q = quorums(rules)
M = minimal(Q)
if __name__ == '__main__':
    data = {}
    for model,qs in [('heterogeneous', Q),('uniform', quorums({i:(S-{i},4,[]) for i in S}))]:
        ms = minimal(qs)
        assert check(qs,F) is None
        assert check(qs,list(subsets(S,3,3))) is not None
        available = {''.join(sorted(b)):names(q for q in ms if q.isdisjoint(b)) for b in F}
        data[model] = dict(quorums=names(qs), minimal=names(ms),
            min_intersection=min(len(u&v) for u in qs for v in qs),
            min_correct_overlap=min(len((u&v)-b) for u in qs for v in qs for b in F),
            viable_minimal_by_outage=available)
        print(model,len(qs),len(ms),[b for b,v in available.items() if not v])
    assert [b for b,v in data['heterogeneous']['viable_minimal_by_outage'].items() if not v]==['AB','FG']
    assert len(M)==19 and len(Q)==27
    Path(__file__).with_suffix('.json').write_text(json.dumps(data,indent=2)+'\n')

