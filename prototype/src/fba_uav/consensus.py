from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping

from .errors import ProtocolError
from .messages import ConsensusEnvelope, ConsensusStatement, Phase, QuorumCertificate
from .node import ValidatorNode


@dataclass(frozen=True)
class ConsensusRun:
    statement: ConsensusStatement
    vote_envelopes: tuple[ConsensusEnvelope, ...]
    accept_envelopes: tuple[ConsensusEnvelope, ...]
    certificates: Mapping[str, QuorumCertificate]
    network_message_count: int
    network_bytes: int
    rounds: int


def _broadcast(envelope: ConsensusEnvelope, statement: ConsensusStatement, nodes: Mapping[str, ValidatorNode]) -> tuple[int, int]:
    for node in nodes.values():
        node.receive(envelope, statement)
    remote_recipients = max(0, len(nodes) - 1)
    return remote_recipients, remote_recipients * len(envelope.wire_bytes)


def run_synchronous_consensus(
    nodes: Mapping[str, ValidatorNode],
    statement: ConsensusStatement,
    locally_valid_slots: Iterable[str] | None = None,
    maximum_rounds: int = 8,
) -> ConsensusRun:
    """Run deterministic Vote/Accept propagation without pretending to model radio delay."""
    voters = set(nodes) if locally_valid_slots is None else set(locally_valid_slots)
    if not voters <= set(nodes):
        raise ProtocolError("A locally valid slot is not part of the active validator set")
    votes: list[ConsensusEnvelope] = []
    accepts: list[ConsensusEnvelope] = []
    message_count = network_bytes = 0
    for slot in sorted(voters):
        envelope = nodes[slot].emit(Phase.VOTE, statement)
        votes.append(envelope)
        count, size = _broadcast(envelope, statement, nodes)
        message_count += count
        network_bytes += size

    rounds = 0
    for rounds in range(1, maximum_rounds + 1):
        newly_accepted = [
            node.emit(Phase.ACCEPT, statement)
            for _, node in sorted(nodes.items())
            if node.should_accept(statement)
        ]
        if not newly_accepted:
            break
        for envelope in newly_accepted:
            accepts.append(envelope)
            count, size = _broadcast(envelope, statement, nodes)
            message_count += count
            network_bytes += size
    certificates = {
        slot: node.build_certificate(statement)
        for slot, node in nodes.items()
        if node.can_confirm(statement)
    }
    return ConsensusRun(
        statement, tuple(votes), tuple(accepts), certificates,
        message_count, network_bytes, rounds,
    )
