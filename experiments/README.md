# Supplementary software studies

Run with Python 3.12, NumPy 2.3.4 and cryptography 46.0.5. The recommended command is `python reproduce.py` from the repository root. It preserves all archived outputs. The individual commands below run from this directory without Python optimization. The first five overwrite their own outputs. The last three check the stored files. All keys in decision_ids.py and dissemination.py are deterministic public test fixtures. No network connection or radio is used.

```sh
python policy.py
python decision_ids.py
python sensitivity.py
python network.py
python dissemination.py
python check_results.py
python quorum_cost.py
python enforcement.py
```

## Untimed voting checks

Run `python voting_regression.py` from this directory. The four checks in Section 7.1 use a reference wrapper around the archived validator's signing, delivery, support and certificate functions. The wrapper reads a synthetic local validity flag before signing and keeps one statement hash per signer, epoch, configuration and instance across both phases. It uses volatile state in a single process. Sensor validation, durable storage, concurrency and processing time are outside these checks.

Each case starts with a fresh four-of-five policy. After two peers issue ACCEPT, their signatures intersect every slice of slot 000, but no certificate exists yet. The script checks that the original support test succeeds before testing whether slot 000 may sign. The table gives the results for all five slots combined.

| Case | Local condition at slot 000 | VOTE | ACCEPT | ACCEPT at slot 000 | Validators verifying the final proof |
|---|---|---:|---:|---|---:|
| T1 | All inputs remain valid | 5 | 5 | Signed | 5/5 |
| T2 | Invalid throughout | 4 | 4 | Withheld | 5/5 |
| T3 | Valid at VOTE, invalid before ACCEPT | 5 | 4 | Withheld | 5/5 |
| T4 | Valid for both proposals, locked on a different value | 5 | 4 | Blocked by lock | 5/5 |

T1–T3 use a quarantine proposal targeting a non-voting reserve. In T4, slot 000 votes for reserve X and the four peers vote for reserve Y in the same transition instance. All four accepts certify Y. In T2–T4 the script checks that slot 000 is absent from the certificate and can still verify it. None of these checks modifies the benchmark implementation or reruns a timing experiment.

## Seven software studies

* **Section 7.6** — policy.json lists all and minimal quorums, worst overlaps and viable minimal quorums by unavailable set, including the empty set. Each character identifies a distinct slot. Policy entries contain trusted peers, threshold excluding self, and group minima. The checker assumes already well-formed inputs. The command checks this specific seven-slot policy and a negative control admitting triples. This is a reference test, separate from the original manifest parser.
* **Section 7.6, PC timings** — quorum_cost.py uses the prototype's unmodified is_quorum function. Before timing, it checks that both policies accept exactly the signer sets in policy.json. A sweep tests all 127 nonempty subsets in the same order. Four warm-up batches per policy precede 20 measured batches per policy, alternating which policy runs first. Each batch contains 100 sweeps. The timer is perf_counter_ns. Divide elapsed_ns by 100,000 to obtain microseconds per sweep. Policy construction, signature checks and message delivery are excluded. Both accepted and rejected candidates contribute, so early exits affect the comparison.

  The reference host used an AMD Ryzen 7 5800X3D, Windows 11 x64, CPython 3.12.3, PYTHONHASHSEED=0. Median times were 293.898 and 308.542 µs for uniform and group policies. The respective interquartile ranges were 290.796–303.364 and 306.911–311.235 µs. Sample standard deviations were 12.456 and 10.441 µs across batch averages. To preserve a new run, set PYTHONHASHSEED=0 before starting Python and use `python quorum_cost.py --out local_times.csv`.
* **Section 7.6, decision identity** — decision_ids.py signs one Ed25519 ACCEPT per slot A–G for D10 in window 100 of version 4. It tests all 127 nonempty signer sets and reverses the order of every accepted proof. The 27 valid sets yield 351 unordered pairs. decision_ids.csv records the SHA-256 digest of each slot-ordered proof, the decision ID and the release instance in version 6. decision_ids.json contains public keys, messages, signatures and control results. Changing the target, window or original version changes both IDs. Advancing only the release version to 7 changes just the release instance. Six invalid proofs cover a damaged signature, a repeated slot, a wrong holder and records from three other contexts.

  The test prefixes each field with a four-byte big-endian byte count. Integers are unsigned eight-byte big-endian values, labels are ASCII, and digests and signatures are raw bytes. This encoding is specific to the test. The test trusts the manifest digest and the holder map A–G to D1–D7. It omits manifest authentication, physical key reconstruction and release voting.
* **Section 7.7** — sensitivity.csv gives counts per 10,000 synthetic windows, conditional median trigger time from sample zero and all profile variations. Seed 20261216. The same noise draws are reused across conditions. Each shorter window uses the initial samples. A blank delay means no report. A target outside A–G is observed by all seven. An independent report and a qualifying voting quorum are evaluated before any network loss. Positive rates divide counts by trials. For a nonzero differential signal the corresponding miss count is trials minus positives. Quorum eligibility is a proxy. The simulation does not execute release or use a field dataset. The 5 m/s variant deliberately underestimates the simulated maximum.
* **Section 7.8** — network.csv contains all 5000 trials. A–G are local enforcement times in ms. Blanks are failures. Each group of 500 trials uses seeds 18000–18499. The first 5 columns of results after the node times record attempted application bytes by class and total. Deadline and enforced columns count nodes. Delays use nearest-rank percentiles conditional on success. A single event queue schedules independent node states. All observers have qualifying local data. C sends the proposal to peers, then votes. On receipt of a full proof a node enforces without retransmitting it. Only nodes assembling a proof send it. Per-sender serialization is FIFO in alphabetical order with no radio contention. The split removes cross-cut traffic at 30 ms, including in-flight messages. Already queued transmissions still consume bytes. The message sizes for evidence and proof headers are illustrative. No actual signatures are checked in this model.
* **Section 7.8, false quarantine** — enforcement.py regenerates the middle-profile sensor draws with the same seed and array shapes as sensitivity.py. The external target is correct (a = 0). The common ranging bias is either 0 or 2 m. The paired conditions reuse the same 10,000 synthetic windows per bias. At window close the first reporting slot in A–G order proposes. Only qualified slots that receive the evidence may vote or accept. All nodes can enforce a complete proof. No report means no proposal. The 150 ms deadline runs from window close. The model omits sensor collection time, processing and radio contention.

  The replay uses the same unpartitioned event rules as network.py. A control run compares all seven enforcement times with network.py for 500 seeds at each loss rate when C proposes and all slots qualify. In the coupled runs, seed 29000 plus the zero-based window index drives message delivery. For each window the CSV records the bias, index, reporting slots, qualified slots, independent loss probability and counts of enforcing nodes overall and by 150 ms. To generate a fresh file use `python enforcement.py --out local_replay.csv`.

  Each row below summarizes 10,000 windows, including windows without a proposal. A false quarantine here means enforcement against the correct target in a simulation. The results are conditional on the specified bias and cannot estimate its prevalence in flight.

  | Bias (m) | Loss | Report | Eligible | Any enforce | All enforce | Any by 150 ms | All by 150 ms |
  |---:|---:|---:|---:|---:|---:|---:|---:|
  | 0 | 0% | 475 | 0 | 0 | 0 | 0 | 0 |
  | 0 | 10% | 475 | 0 | 0 | 0 | 0 | 0 |
  | 2 | 0% | 10000 | 7462 | 7462 | 7462 | 7462 | 7462 |
  | 2 | 10% | 10000 | 7462 | 6319 | 6306 | 6319 | 5136 |

* **Section 7.9** — dissemination.csv measures a separate fixed binary encoding. The 129-byte shared context contains phase, swarm, epoch, manifest, version, instance and statement. The baseline uses equal-length signed votes and accepts and no additional proof transfer. The collector receives N−1 accepts, retains its own, selects the first q slots and sends the proof N−1 times. Each verifier knows the test mapping and expected counters. Each comparison excludes evidence and transport framing. Only the compact proof is decoded in the adversarial input checks.
* **Consistency check** — check_results.py verifies the seven published signatures and recomputes the 27 proof digests, identifiers and 351 pair comparisons without importing the signing code. It recalculates the reported statistics from the files. It does not independently validate the models. For the archived [board data](../results/raspi4b_run_01/), [benchmark prototype](../prototype/) and [ProVerif models](../proverif/), see the separate directories in this repository.
