"""Verify the stored Pi measurements and ProVerif transcripts using Python 3.12."""
from collections import defaultdict
import csv
import json
import math
from pathlib import Path
import re
import statistics


ROOT = Path(__file__).resolve().parent
PI = ROOT / "results" / "raspi4b_run_01"
FORMAL = ROOT / "proverif"

# Table 3. Each row gives the mean and p95 in ms for 5 and 40 slots.
PRIMITIVES = {
    "ed25519_sign": (0.250, 0.252, 0.246, 0.250),
    "ed25519_verify": (0.675, 0.806, 0.655, 0.665),
    "manifest_verify": (0.695, 0.715, 1.170, 1.188),
    "x25519_authenticated_handshake": (5.468, 5.956, 5.477, 5.824),
    "pairwise_aesgcm_navigation_roundtrip": (1.446, 2.245, 0.884, 0.916),
    "vote_envelope_sign": (0.661, 0.678, 0.662, 0.682),
    "vote_envelope_verify": (0.802, 0.831, 0.809, 0.824),
    "quorum_certificate_verify": (3.522, 3.571, 22.598, 22.840),
}
SCENARIOS = ("full_quarantine_local_processing", "full_replacement_local_processing")
# Table 4. Threshold, three mean/p95 pairs, normalized quarantine mean.
TIMES = {
    5: (4, 3.522, 3.571, 108.001, 111.470, 115.908, 120.498, 21.600),
    10: (7, 6.218, 6.622, 387.150, 391.751, 405.101, 409.404, 38.715),
    20: (14, 11.864, 12.214, 1493.401, 1496.894, 1550.412, 1558.564, 74.670),
    40: (27, 22.598, 22.840, 6064.247, 6077.664, 6249.336, 6267.731, 151.606),
}
# Table 5. Manifest, quarantine QC, transition, deliveries, unicast and broadcast.
TRAFFIC = {
    5: (3281, 2274, 2325, 40, 18320, 4580),
    10: (7002, 3654, 3705, 180, 82440, 9160),
    20: (17766, 6874, 6925, 760, 348080, 18320),
    40: (52473, 12854, 12905, 3120, 1428960, 36640),
}


def check(ok, label):
    if not ok:
        raise ValueError(f"Archive check failed for {label}")


def verify_board():
    summary = json.loads((PI / "summary.json").read_text(encoding="utf-8"))
    check(summary["parameters"] == dict(sizes=list(TIMES), warmup=10, iterations=100,
                                        scenario_iterations=30), "benchmark parameters")
    samples = defaultdict(dict)
    with (PI / "raw_timings.csv").open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            key = int(row["slot_count"]), row["operation"]
            idx, value = int(row["iteration"]), float(row["wall_us"])
            check(idx not in samples[key] and math.isfinite(value) and value > 0, (key, idx))
            samples[key][idx] = value
    names = set(PRIMITIVES).union(SCENARIOS)
    check(set(samples) == {(n, op) for n in TIMES for op in names}, "operation coverage")
    check([r["slot_count"] for r in summary["results"]] == list(TIMES), "board sizes")
    pairs = {}
    for r in summary["results"]:
        n = r["slot_count"]
        check(set(r["operations"]) == names, f"{n} operations")
        for op, stored in r["operations"].items():
            obs = samples[n, op]
            count = 30 if op in SCENARIOS else 100
            check(set(obs) == set(range(count)), (n, op, "iterations"))
            values = list(obs.values())
            p = statistics.quantiles(values, n=100, method="inclusive")
            computed = dict(samples=count, mean_us=statistics.mean(values),
                            median_us=statistics.median(values), stdev_us=statistics.stdev(values),
                            minimum_us=min(values), p95_us=p[94], p99_us=p[98], maximum_us=max(values))
            for name, value in computed.items():
                check(math.isclose(stored[name], value, rel_tol=1e-12, abs_tol=1e-8), (n, op, name))
            pairs[n, op] = tuple(round(computed[k] / 1000, 3) for k in ("mean_us", "p95_us"))
        row = [(2*n+2)//3]
        for op in ("quorum_certificate_verify", *SCENARIOS):
            row.extend(pairs[n, op])
        row.append(round(statistics.mean(samples[n, SCENARIOS[0]].values()) / (1000*n), 3))
        check(tuple(row) == TIMES[n], ("Table 4", n, row))
        c = r["communication"]
        check(tuple(c[k + "_bytes"] for k in ("four_message_handshake", "navigation_plaintext",
              "protected_navigation_frame", "vote_envelope", "accept_envelope")) ==
              (1167, 290, 735, 457, 459), ("message sizes", n))
        for prefix in ("quarantine", "replacement"):
            check(c[prefix + "_broadcast_transmissions"] == 2*n*(n-1) and
                  c[prefix + "_broadcast_bytes"] == 916*n*(n-1), (prefix, n))
        check((c["signed_manifest_bytes"], c["quarantine_certificate_bytes"],
               c["replacement_certificate_bytes"], 2*n*(n-1), 916*n*(n-1), 916*n) ==
              TRAFFIC[n], ("Table 5", n))
    for op, expected in PRIMITIVES.items():
        check(pairs[5, op] + pairs[40, op] == expected, ("Table 3", op))
    print("3,440 Pi timings, 40 distributions and Tables 3-5 checked.")


def verify_logs():
    for model, markers in {
        "handshake": ("responder_verified_m1(", "initiator_accepted_session(",
                      "responder_accepted_session(", "navigation_received(",
                      "initiator_navigation_secret[]", "responder_navigation_secret[]"),
        "consensus_envelope": ("holder_emitted(", "configuration_activated(",
                               "validator_b_id[]", "configuration_transition_instance(",
                               "statement_5 = statement_6"),
    }.items():
        stem = "K4-fba_uav_" + model
        code = (FORMAL / (stem + ".pv")).read_text(encoding="utf-8")
        log = (FORMAL / (stem + "_result.txt")).read_text(encoding="utf-8")
        lines = [line for line in log.splitlines() if line.startswith("RESULT ")]
        check(len(re.findall(r"^query\s", code, re.M)) == len(lines) == len(markers), stem)
        for line, marker in zip(lines, markers):
            check(marker in line and line.endswith(" is true."), marker)
    print("Table 2 checked against 11 stored ProVerif results. No prover invocation.")


if __name__ == "__main__":
    verify_board()
    verify_logs()
