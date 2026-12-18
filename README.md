# FBA for drone swarms

Reproducibility materials for *Manifest-Bound Federated Consensus for Byzantine-Resilient Drone Swarms with PUF-Backed Authentication*.

This repository contains the two ProVerif models and their recorded results, the Python benchmark prototype, a single Raspberry Pi 4B measurement campaign and seven supplementary software studies. The prototype measures local processing. It uses synthetic identities and assumes valid sensor and replacement evidence. It does not implement a flight controller or physical PUF reconstruction.

## Reproduce the results

Use Python 3.12 in a clean virtual environment. The supplementary experiments used Python 3.12.3 on Windows. The Pi measurements used a separate environment described in the [benchmark notes](prototype/README.md). From the repository root, create and activate the environment.

```sh
python -m venv .venv
```

In PowerShell use `./.venv/Scripts/Activate.ps1`. On Linux or macOS use `. .venv/bin/activate`. Then run

```sh
python -m pip install -r requirements.txt
python reproduce.py
```

The runner checks the archived Pi statistics and ProVerif result lines, verifies the test vectors, runs four untimed voting checks and 19 prototype tests, and repeats the seven supplementary studies. It compares seven deterministic outputs with the archived copies, ignoring line endings. It also recomputes the original PC timing statistics and measures them again locally. New timings depend on the machine and system load. All new outputs go to a temporary directory. A successful run ends with

```text
All seven studies ran. Seven deterministic outputs match. Local timings vary.
```

For a quick check of the stored results alone, run `python reproduce.py --check-only`. The Python runner neither invokes ProVerif nor performs a new hardware benchmark. See the [ProVerif instructions](proverif/README.md) and [prototype instructions](prototype/README.md) for those separate steps. The experiments run offline after dependency installation. The public test keys must never be used on operational devices.

Run `python experiments/voting_regression.py` for the four signing checks alone. The Pi benchmark assumes a single proposal and continuously valid local inputs. It tracks emissions separately by phase. The [untimed reference wrapper](experiments/README.md#untimed-voting-checks) adds a fresh local check before each signature and a shared in-memory lock across phases. The original timings exclude those checks.

## Map from the manuscript to the files

| Section | Study | Reference output | Expected result |
|---|---|---|---|
| 6.8–6.9, Table 2 | [ProVerif 2.05](proverif/) | [Handshake](proverif/K4-fba_uav_handshake_result.txt) and [transition](proverif/K4-fba_uav_consensus_envelope_result.txt) | 6 and 5 successful queries respectively |
| 7.1 | [Untimed voting checks](experiments/voting_regression.py) | [T1–T4 results](experiments/README.md#untimed-voting-checks) | 5, 4, 4 and 4 accepts respectively. All five validators verify a certificate in each case. |
| 7.1–7.5, Tables 3–5 | [Python prototype](prototype/) | [Raw observations](results/raspi4b_run_01/raw_timings.csv) and [summary](results/raspi4b_run_01/summary.json) | 3,440 observations. At 40 slots, mean QC verification takes 22.598 ms and sequential quarantine processing takes 6,064.247 ms |
| 7.6 | [Quorum policy](experiments/policy.py) | [Quorums and outages](experiments/policy.json) | 27 constrained quorums, 19 minimal, 29 admitted fault sets |
| 7.6 | [Decision identifiers](experiments/decision_ids.py) | [Proofs](experiments/decision_ids.csv) and [signed vectors](experiments/decision_ids.json) | All 351 pairs agree on both identifiers at a fixed release version |
| 7.6 | [Quorum check cost](experiments/quorum_cost.py) | [PC batch timings](experiments/quorum_cost.csv) | Median time per 127 candidates on the reference PC, 293.9 µs uniform and 308.5 µs with group requirements |
| 7.7, Table 6 | [Synthetic windows](experiments/sensitivity.py) | [Counts and delays](experiments/sensitivity.csv) | 190 conditions with 10,000 windows each |
| 7.8, Table 7 | [Network model](experiments/network.py) | [Trial records](experiments/network.csv) | 5,000 trials. At 10% loss, 3,284 of 3,500 node observations meet 150 ms under the group policy |
| 7.8 | [False quarantine replay](experiments/enforcement.py) | [Window outcomes](experiments/enforcement.csv) | With a common 2 m range bias and 10% loss, at least one node enforces in 6,319 of 10,000 windows and all seven enforce by 150 ms in 5,136 |
| 7.9 | [Compact certificates](experiments/dissemination.py) | [Byte counts](experiments/dissemination.csv) | At 40 slots, a 27-signer certificate shrinks from 5,913 to 2,127 bytes in the test format |

See the [experiment notes](experiments/README.md) for seeds, field definitions, negative controls and assumptions. The [checker](experiments/check_results.py) verifies the signed vectors and recalculates selected paper results. Quorum eligibility in synthetic windows does not measure field false-quarantine rates. Network delays exclude computation and radio contention.

## License

The software and accompanying documentation are available under the [MIT License](LICENSE).
