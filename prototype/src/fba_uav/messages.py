from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import sha256, verify_ed25519
from .errors import AuthorizationError, ConfigurationError, ProtocolError, QuorumError
from .manifest import MissionManifest
from .quorum import FederatedQuorumSystem
from .serialization import canonical_json


class Phase(str, Enum):
    VOTE = "VOTE"
    ACCEPT = "ACCEPT"


@dataclass(frozen=True)
class ConsensusStatement:
    kind: str
    instance_id: bytes
    payload: Mapping[str, Any]

    def __post_init__(self) -> None:
        object.__setattr__(self, "payload", MappingProxyType(dict(self.payload)))

    def to_dict(self) -> dict:
        return {"kind": self.kind, "instance_id": self.instance_id, "payload": dict(self.payload)}

    @property
    def statement_hash(self) -> bytes:
        return sha256(canonical_json(self.to_dict()))

    @property
    def wire_bytes(self) -> bytes:
        return canonical_json(self.to_dict())


def derive_instance_id(kind: str, context: Mapping[str, Any]) -> bytes:
    return sha256(canonical_json({"domain": "FBA-INSTANCE", "kind": kind, "context": dict(context)}))


@dataclass(frozen=True)
class ConsensusEnvelope:
    phase: Phase
    swarm_id: str
    epoch: int
    manifest_id: bytes
    configuration_version: int
    instance_id: bytes
    slot_id: str
    holder_id: str
    statement_hash: bytes
    counter: int
    signature: bytes

    def unsigned_dict(self) -> dict:
        return {
            "phase": self.phase.value,
            "swarm_id": self.swarm_id,
            "epoch": self.epoch,
            "manifest_id": self.manifest_id,
            "configuration_version": self.configuration_version,
            "instance_id": self.instance_id,
            "slot_id": self.slot_id,
            "holder_id": self.holder_id,
            "statement_hash": self.statement_hash,
            "counter": self.counter,
        }

    @property
    def signing_bytes(self) -> bytes:
        return canonical_json({"domain": "FBA-CONSENSUS-ENVELOPE", **self.unsigned_dict()})

    @property
    def wire_bytes(self) -> bytes:
        return canonical_json({**self.unsigned_dict(), "signature": self.signature})

    @classmethod
    def create(
        cls,
        *,
        phase: Phase,
        swarm_id: str,
        epoch: int,
        manifest_id: bytes,
        configuration_version: int,
        instance_id: bytes,
        slot_id: str,
        holder_id: str,
        statement_hash: bytes,
        counter: int,
        private_key: Ed25519PrivateKey,
    ) -> "ConsensusEnvelope":
        unsigned = cls(
            phase, swarm_id, epoch, manifest_id, configuration_version,
            instance_id, slot_id, holder_id, statement_hash, counter, b""
        )
        return cls(**{**unsigned.__dict__, "signature": private_key.sign(unsigned.signing_bytes)})

    def verify(self, manifest: MissionManifest, configuration: "ConfigurationView") -> None:
        if (
            self.swarm_id != manifest.swarm_id
            or self.epoch != manifest.epoch
            or self.manifest_id != manifest.manifest_id
        ):
            raise ProtocolError("Consensus envelope is bound to another mission manifest")
        if self.configuration_version != configuration.version:
            raise ConfigurationError("Consensus envelope uses a different configuration version")
        if configuration.holder_map.get(self.slot_id) != self.holder_id:
            raise AuthorizationError("The sender is not the active holder of the claimed logical slot")
        if self.holder_id in configuration.revoked_ids:
            raise AuthorizationError("The active identity is suspended")
        entry = manifest.registry.get(self.holder_id)
        if entry is None:
            raise AuthorizationError("Unknown physical identity")
        if self.counter <= 0 or len(self.instance_id) != 32 or len(self.statement_hash) != 32:
            raise ProtocolError("Malformed consensus envelope")
        verify_ed25519(entry.identity_public_key, self.signature, self.signing_bytes)


class ConfigurationView:
    version: int
    holder_map: Mapping[str, str]
    revoked_ids: frozenset[str]


@dataclass(frozen=True)
class QuorumCertificate:
    statement: ConsensusStatement
    envelopes: tuple[ConsensusEnvelope, ...]

    @property
    def signer_slots(self) -> frozenset[str]:
        return frozenset(envelope.slot_id for envelope in self.envelopes)

    @property
    def wire_bytes(self) -> bytes:
        return canonical_json({
            "statement": self.statement.to_dict(),
            "accept_envelopes": [
                {**envelope.unsigned_dict(), "signature": envelope.signature}
                for envelope in sorted(self.envelopes, key=lambda e: e.slot_id)
            ],
        })

    @property
    def certificate_hash(self) -> bytes:
        return sha256(self.wire_bytes)

    def verify(
        self,
        manifest: MissionManifest,
        configuration: ConfigurationView,
        fbas: FederatedQuorumSystem | None = None,
    ) -> None:
        if not self.envelopes:
            raise QuorumError("An empty quorum certificate is invalid")
        expected_hash = self.statement.statement_hash
        slots: set[str] = set()
        for envelope in self.envelopes:
            if envelope.phase is not Phase.ACCEPT:
                raise QuorumError("A certificate may contain only ACCEPT envelopes")
            if envelope.instance_id != self.statement.instance_id or envelope.statement_hash != expected_hash:
                raise QuorumError("Certificate envelopes do not certify the supplied statement")
            if envelope.slot_id in slots:
                raise QuorumError("A logical slot appears more than once in a certificate")
            envelope.verify(manifest, configuration)
            slots.add(envelope.slot_id)
        quorum_system = manifest.fbas() if fbas is None else fbas
        if not quorum_system.is_quorum(slots):
            raise QuorumError("Certificate signers do not form a policy-derived quorum")


def select_certificate_envelopes(
    envelopes: Iterable[ConsensusEnvelope], fbas: FederatedQuorumSystem
) -> tuple[ConsensusEnvelope, ...]:
    by_slot = {envelope.slot_id: envelope for envelope in envelopes}
    quorum = fbas.inclusion_minimal_quorum_within(by_slot)
    if quorum is None:
        raise QuorumError("No quorum can be formed from the supplied ACCEPT envelopes")
    return tuple(by_slot[slot] for slot in sorted(quorum))
