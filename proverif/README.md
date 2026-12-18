# ProVerif models for Table 2

These are the K4 models for Sections 6.8 and 6.9. The earlier models bundled with the benchmark distribution have fewer queries and are excluded here. With ProVerif 2.05 on the executable search path, run each command from the repository root.

```sh
proverif proverif/K4-fba_uav_handshake.pv
proverif proverif/K4-fba_uav_consensus_envelope.pv
```

Compare lines beginning with `RESULT` against the stored transcripts. Generated variable names can differ between executions.

| Queries | Scope | Expected results |
|---|---|---|
| Q1–Q6 | Opening message origin, two session correspondences, protected delivery and two directional secrecy queries | [Six true results](K4-fba_uav_handshake_result.txt) |
| Q7–Q11 | Envelope binding, successor authorization, transition origin, canonical transition instance and single-value application | [Five true results](K4-fba_uav_consensus_envelope_result.txt) |

The consensus model has two certificate validators and one-shot processes. General quorum intersection is checked separately in [policy.py](../experiments/policy.py). The archived files cover the eleven main queries. Temporary reachability checks and negative-control variants are outside this archive.

## Scope of the revision

The eleven results refer to the original message flows. The models do not verify reserve ranking, sample numbering across holder changes, state reconciliation or the revised quarantine and release identifiers. The [identifier experiment](../experiments/decision_ids.py) checks signer-set independence for one seven-slot policy. It does not execute a release vote.
