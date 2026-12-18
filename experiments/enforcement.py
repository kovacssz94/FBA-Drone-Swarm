"""Section 7.8. Replay two synthetic no-attack conditions through message delivery."""
import argparse
import csv
import heapq
from pathlib import Path
import random

import numpy as np
import network
from policy import M, S

HERE = Path(__file__).resolve().parent
N = 10000
SLOTS = "".join(sorted(S))
LOSSES = (0, 0.1)


def windows():
    # Match the order and dimensions of the random draws in sensitivity.py.
    rng = np.random.default_rng(20261216)
    shape = (N, 7, 12)
    target = rng.standard_normal((N, 1, 12)) * 0.5
    observer = rng.standard_normal(shape) * 0.5
    uwb = rng.standard_normal(shape) * 0.1
    dt = rng.uniform(0, 0.02, shape)
    speed = rng.uniform(-10, 10, shape)
    raw = target - observer - uwb + speed * dt
    scale = 0.2 + 10 * dt[:, :, :8]
    for bias in (0, 2):
        error = np.abs(raw[:, :, :8] - bias)
        reports = (error > scale + 2 * np.sqrt(0.51)).sum(axis=2) >= 2
        voters = (error > scale + 2.5 * np.sqrt(0.51)).sum(axis=2) >= 3
        for i in range(N):
            names = lambda flags: "".join(s for s, flag in zip(SLOTS, flags) if flag)
            yield bias, i, names(reports[i]), names(voters[i])


def deliver(seed, loss, source, qualified):
    """Unpartitioned network.py schedule with a window-specific reporter and voter set."""
    rng = random.Random(seed)
    queue = []
    ready = dict.fromkeys(SLOTS, 0)
    votes = {s: set() for s in SLOTS}
    accepts = {s: set() for s in SLOTS}
    enforced = {}

    def broadcast(t, i, kind, size):
        for j in SLOTS:
            if j == i:
                continue
            ready[i] = max(t, ready[i]) + size * 8 / 2000
            arrival = ready[i] + rng.uniform(2, 12)
            if rng.random() >= loss:
                heapq.heappush(queue, (arrival, j, kind, i))

    broadcast(0, source, "evidence", 2048)
    heapq.heappush(queue, (0, source, "evidence", source))
    while queue:
        t, i, kind, sender = heapq.heappop(queue)
        if i in enforced:
            continue
        if kind == "proof":
            enforced[i] = t
            continue
        v, a = votes[i], accepts[i]
        if kind == "evidence" and i in qualified:
            v.add(i)
            broadcast(t, i, "vote", 457)
        elif kind == "vote":
            v.add(sender)
        elif kind == "accept":
            a.add(sender)
        if i in v and i not in a:
            required = set("FG" if i in "AB" else "AB")
            blocking = len(S - a) < 5 or required <= a
            if blocking or any(i in q and q <= (v | a) for q in M):
                a.add(i)
                broadcast(t, i, "accept", 459)
        if any(q <= a for q in M):
            enforced[i] = t
            broadcast(t, i, "proof", 434 + 5 * 459)
    return [enforced.get(s) for s in SLOTS]


def replay(path):
    # Cross-check the common special case against the unmodified network study.
    for seed in range(18000, 18500):
        for loss in LOSSES:
            expected = network.simulate(seed, M, loss, "", 9999)[:7]
            assert deliver(seed, loss, "C", SLOTS) == expected
    with path.open("x", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["bias_m", "window", "reporters", "qualified", "loss",
                         "enforced", "by_150ms"])
        for bias, i, reporters, voters in windows():
            for loss in LOSSES:
                times = deliver(29000+i, loss, reporters[0], voters) if reporters else []
                times = [t for t in times if t is not None]
                writer.writerow([bias, i, reporters, voters, loss, len(times),
                                 sum(t <= network.deadline for t in times)])


def check(path):
    totals = {(b, l): np.zeros(6, dtype=int) for b in (0, 2) for l in LOSSES}
    seen = set()
    with path.open(newline="") as stream:
        for row in csv.DictReader(stream):
            b, i, loss = int(row["bias_m"]), int(row["window"]), float(row["loss"])
            assert 0 <= i < N and (b, i, loss) not in seen
            seen.add((b, i, loss))
            report, voters = row["reporters"], set(row["qualified"])
            ok = bool(report) and any(q <= voters for q in M)
            ever, early = int(row["enforced"]), int(row["by_150ms"])
            assert 0 <= early <= ever <= 7
            assert ok or ever == 0
            if loss == 0:
                assert ever == 7 * int(ok)
            totals[b, loss] += [bool(report), ok, ever > 0, ever == 7, early > 0, early == 7]
    assert len(seen) == 4*N
    with (HERE / "sensitivity.csv").open(newline="") as stream:
        baseline = {r["noise"]: r for r in csv.DictReader(stream)
                    if r["profile"] == "base" and float(r["shift"]) == 0}
    for (b, loss), counts in totals.items():
        ref = baseline["range_bias" if b else "clear"]
        assert counts[:2].tolist() == [int(ref[k]) for k in ("reports", "eligible")]
        print(f"Bias {b} m, loss {loss}: report, eligible, any/all, any/all by 150 ms",
              counts.tolist())
    assert totals[2, 0.1].tolist() == [10000, 7462, 6319, 6306, 6319, 5136]
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="New CSV path. Omit to check archived data.")
    args = parser.parse_args()
    if args.out:
        replay(args.out)
    check(args.out or HERE / "enforcement.csv")
