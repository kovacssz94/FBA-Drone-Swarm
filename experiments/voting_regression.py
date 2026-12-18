"""Section 7.1. Untimed checks of two signing rules in a single-process reference wrapper."""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "prototype" / "src"))
from fba_uav.messages import Phase
from fba_uav.navigation import quarantine_statement
from fba_uav.scenarios import build_demo_swarm
from fba_uav.transition import replacement_statement


def check(condition, message):
    if not condition:
        raise AssertionError(message)


class ReferenceSigner:
    """One signer per fixed slot. Validity is a synthetic input, locks are volatile."""

    def __init__(self, node):
        self.node = node
        self.valid = True
        self.locks = {}

    def sign(self, phase, value):
        node = self.node
        key = (node.manifest.epoch, node.configuration.version, value.instance_id)
        if node.can_confirm(value):
            return None, "confirmed"
        if key in self.locks and self.locks[key] != value.statement_hash:
            return None, "locked"
        if phase is Phase.ACCEPT and not node.should_accept(value):
            return None, "insufficient support"
        # Read the current predicate on both paths, including after an earlier VOTE.
        if not self.valid:
            return None, "invalid"
        self.locks[key] = value.statement_hash
        return node.emit(phase, value), "signed"


def proposals(swarm, competing):
    if not competing:
        value = quarantine_statement(
            manifest=swarm.manifest, configuration=swarm.configuration,
            target_id="drone-reserve-000", window_index=42,
            window_start_us=100_000_000, profile=swarm.profile,
        )
        return value, value

    def replacement(reserve):
        return replacement_statement(
            manifest=swarm.manifest, configuration=swarm.configuration,
            slot_id="slot-000", new_holder_id=reserve, reason="leave",
            suspend_old_holder=False, activation_marker=9001,
        )

    x, y = replacement("drone-reserve-000"), replacement("drone-reserve-001")
    check(x.instance_id == y.instance_id, "Expected one transition instance")
    check(x.statement_hash != y.statement_hash, "Expected different proposals")
    return x, y


def run_case(case, expected_votes, expected_accepts, expected_reason):
    swarm = build_demo_swarm(5, reserve_count=2)
    nodes = swarm.nodes()
    probe, *peers = sorted(nodes)
    signers = {s: ReferenceSigner(n) for s, n in nodes.items()}
    first, value = proposals(swarm, competing=(case == "T4"))
    signers[probe].valid = case != "T2"

    def deliver(envelope, statement):
        for node in nodes.values():
            check(node.receive(envelope, statement), f"{case} delivery failed")

    votes = set()
    for slot, signer in signers.items():
        proposal = first if slot == probe else value
        vote, reason = signer.sign(Phase.VOTE, proposal)
        if vote is None:
            check(slot == probe and case == "T2" and reason == "invalid",
                  f"{case} unexpected abstention")
            continue
        deliver(vote, proposal)
        votes.add(vote.slot_id)
    check(len(votes) == expected_votes, f"{case} VOTE count")
    if case == "T3":
        check(probe in votes, "T3 withdrawal must follow a signed vote")
        signers[probe].valid = False

    # Two accepts block every slice of the probe under four-of-five. No QC yet.
    accepted = set()
    for slot in peers[:2]:
        envelope, reason = signers[slot].sign(Phase.ACCEPT, value)
        check(reason == "signed", f"{case} missing early ACCEPT")
        deliver(envelope, value)
        accepted.add(envelope.slot_id)
    node = nodes[probe]
    check(node.fbas.is_blocking(probe, accepted) and node.should_accept(value),
          f"{case} missing support for probe")
    check(not node.can_confirm(value), f"{case} premature confirmation")
    check(signers[probe].valid == (case in ("T1", "T4")), f"{case} validity")

    # Decide all remaining emissions before delivering any of them.
    pending = []
    for slot in [probe, *peers[2:]]:
        envelope, reason = signers[slot].sign(Phase.ACCEPT, value)
        expected = expected_reason if slot == probe else "signed"
        check(reason == expected and (envelope is not None) == (expected == "signed"),
              f"{case} {slot} expected {expected}, got {reason}")
        if envelope is not None:
            pending.append(envelope)
    for envelope in pending:
        deliver(envelope, value)
        accepted.add(envelope.slot_id)

    check(len(accepted) == expected_accepts, f"{case} ACCEPT count")
    check(accepted == (set(nodes) if case == "T1" else set(peers)), f"{case} signers")
    for recipient in nodes.values():
        check(recipient.can_confirm(value), f"{case} missing confirmation")
        qc = recipient.build_certificate(value)
        qc.verify(swarm.manifest, swarm.configuration)
        check(len(qc.signer_slots) == 4 and qc.signer_slots <= accepted,
              f"{case} unexpected certificate signers")
    print(f"{case} PASS  VOTE={len(votes)}  ACCEPT={len(accepted)}  "
          f"probe={expected_reason}  verified={len(nodes)}/5")


if __name__ == "__main__":
    run_case("T1", 5, 5, "signed")
    run_case("T2", 4, 4, "invalid")
    run_case("T3", 5, 4, "invalid")
    run_case("T4", 5, 4, "locked")
