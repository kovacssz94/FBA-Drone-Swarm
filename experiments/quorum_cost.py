"""Time the prototype's unmodified quorum predicate for the Section 7.6 policies."""
import argparse
import csv
import json
import os
from pathlib import Path
import platform
import statistics
import sys
import time

from policy import S, subsets

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "prototype" / "src"))
from fba_uav.quorum import FederatedQuorumSystem, GroupRequirement, QuorumPolicy

WARMUP, BATCHES, SWEEPS = 4, 20, 100
NAMES = ("uniform", "heterogeneous")


def system(groups):
    policies = {}
    for slot in sorted(S):
        required = "FG" if slot in "AB" else "AB"
        rule = {"role": GroupRequirement(frozenset(required), 1)} if groups else {}
        policies[slot] = QuorumPolicy(S - {slot}, 4, rule)
    return FederatedQuorumSystem(policies)


def check(path):
    with path.open(newline="") as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == BATCHES * 2
    medians = []
    for j, name in enumerate(NAMES):
        times = []
        for i in range(BATCHES):
            row = rows[2*i + ((i+j) % 2)]
            assert row["policy"] == name and int(row["batch"]) == i+1
            assert int(row["sweeps"]) == SWEEPS and int(row["sets"]) == 127
            assert int(row["valid_sets"]) == (29, 27)[j] and int(row["elapsed_ns"]) > 0
            times.append(int(row["elapsed_ns"]) / SWEEPS / 1000)
        q1, median, q3 = statistics.quantiles(times, n=4, method="inclusive")
        medians.append(median)
        print(f"{name}: median {median:.3f} us per sweep, quartiles {q1:.3f}, {q3:.3f}, "
              f"sample SD {statistics.stdev(times):.3f} us")
    print(f"Median ratio change: {(medians[1]/medians[0]-1)*100:.2f}%")
    return medians


def measure(out):
    if os.environ.get("PYTHONHASHSEED") != "0":
        raise SystemExit("Set PYTHONHASHSEED=0 before starting the interpreter.")
    candidates = list(subsets(S, 1))
    checks = [system(groups).is_quorum for groups in (False, True)]
    ref = json.loads((HERE / "policy.json").read_text())
    counts = []
    for name, predicate in zip(NAMES, checks):
        accepted = ["".join(sorted(u)) for u in candidates if predicate(u)]
        assert accepted == ref[name]["quorums"]
        counts.append(len(accepted))
    rows = []
    for batch in range(-WARMUP, BATCHES):
        for j in ((0, 1) if batch % 2 == 0 else (1, 0)):
            predicate = checks[j]
            start = time.perf_counter_ns()
            for _ in range(SWEEPS):
                for u in candidates:
                    predicate(u)
            elapsed = time.perf_counter_ns() - start
            if batch >= 0:
                rows.append([batch+1, NAMES[j], SWEEPS, len(candidates), counts[j], elapsed])
    with out.open("x", newline="") as stream:
        w = csv.writer(stream)
        w.writerow(["batch", "policy", "sweeps", "sets", "valid_sets", "elapsed_ns"])
        w.writerows(rows)
    print(platform.system(), platform.release(), platform.machine(), platform.python_version())
    check(out)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="New CSV path. Omit to check archived data.")
    args = parser.parse_args()
    if args.out:
        measure(args.out)
    else:
        check(HERE / "quorum_cost.csv")
