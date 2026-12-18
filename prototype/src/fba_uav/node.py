from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import ReplayWindow, ed25519_public_bytes, sha256
from .errors import AuthorizationError, ProtocolError
from .manifest import MissionManifest
from .messages import ConsensusEnvelope, ConsensusStatement, Phase, QuorumCertificate, select_certificate_envelopes
from .state import ConfigurationState


@dataclass(frozen=True)
class InstanceKey:
    instance_id: bytes
    statement_hash: bytes


class ValidatorNode:
    """State held by one physical drone occupying one logical validator slot."""

    def __init__(
        self,
        *,
        drone_id: str,
        slot_id: str,
        private_key: Ed25519PrivateKey,
        manifest: MissionManifest,
        configuration: ConfigurationState,
    ):
        configuration.validate(manifest)
        entry = manifest.registry.get(drone_id)
        if entry is None or ed25519_public_bytes(private_key.public_key()) != entry.identity_public_key:
            raise AuthorizationError("The local key does not match the mission registry")
        if configuration.holder_map.get(slot_id) != drone_id:
            raise AuthorizationError("This drone is not the active holder of the requested slot")
        self.drone_id = drone_id
        self.slot_id = slot_id
        self.private_key = private_key
        self.manifest = manifest
        self.configuration = configuration
        self.fbas = manifest.fbas()
        self._next_counter = 1
        self._seen_wire_hashes: set[bytes] = set()
        self._counter_windows: dict[tuple[str, str], ReplayWindow] = {}
        self._votes: dict[InstanceKey, dict[str, ConsensusEnvelope]] = defaultdict(dict)
        self._accepts: dict[InstanceKey, dict[str, ConsensusEnvelope]] = defaultdict(dict)
        self._emitted: dict[tuple[Phase, bytes], bytes] = {}
        self._seen_statement_by_slot: dict[tuple[Phase, bytes, str], bytes] = {}

    def _instance_key(self, statement: ConsensusStatement) -> InstanceKey:
        return InstanceKey(statement.instance_id, statement.statement_hash)

    def emit(self, phase: Phase, statement: ConsensusStatement) -> ConsensusEnvelope:
        key = self._instance_key(statement)
        marker = (phase, statement.instance_id)
        if marker in self._emitted:
            raise ProtocolError(f"Correct node attempted to emit conflicting or duplicate {phase.value} for one instance")
        envelope = ConsensusEnvelope.create(
            phase=phase,
            swarm_id=self.manifest.swarm_id,
            epoch=self.manifest.epoch,
            manifest_id=self.manifest.manifest_id,
            configuration_version=self.configuration.version,
            instance_id=statement.instance_id,
            slot_id=self.slot_id,
            holder_id=self.drone_id,
            statement_hash=statement.statement_hash,
            counter=self._next_counter,
            private_key=self.private_key,
        )
        self._next_counter += 1
        self._emitted[marker] = statement.statement_hash
        return envelope

    def receive(self, envelope: ConsensusEnvelope, statement: ConsensusStatement) -> bool:
        if envelope.instance_id != statement.instance_id or envelope.statement_hash != statement.statement_hash:
            raise ProtocolError("Envelope and statement mismatch")
        envelope.verify(self.manifest, self.configuration)
        wire_hash = sha256(envelope.wire_bytes)
        if wire_hash in self._seen_wire_hashes:
            return False
        sender_key = (envelope.holder_id, envelope.slot_id)
        counter_window = self._counter_windows.setdefault(sender_key, ReplayWindow())
        counter_window.check(envelope.counter)
        equivocation_key = (envelope.phase, envelope.instance_id, envelope.slot_id)
        prior_statement_hash = self._seen_statement_by_slot.get(equivocation_key)
        if prior_statement_hash is not None and prior_statement_hash != envelope.statement_hash:
            raise ProtocolError("Equivocation by one logical slot in a consensus instance")
        instance_key = self._instance_key(statement)
        target = self._votes if envelope.phase is Phase.VOTE else self._accepts
        previous = target[instance_key].get(envelope.slot_id)
        if previous is not None and previous.wire_bytes != envelope.wire_bytes:
            raise ProtocolError("Conflicting envelope from the same logical slot")
        counter_window.commit(envelope.counter)
        self._seen_statement_by_slot[equivocation_key] = envelope.statement_hash
        self._seen_wire_hashes.add(wire_hash)
        target[instance_key][envelope.slot_id] = envelope
        return True

    def should_accept(self, statement: ConsensusStatement) -> bool:
        key = self._instance_key(statement)
        if (Phase.ACCEPT, statement.instance_id) in self._emitted:
            return False
        supporting = set(self._votes[key]) | set(self._accepts[key])
        quorum = self.fbas.find_quorum_within(supporting, required_slot=self.slot_id)
        if quorum is not None:
            return True
        return self.fbas.is_blocking(self.slot_id, self._accepts[key])

    def can_confirm(self, statement: ConsensusStatement) -> bool:
        key = self._instance_key(statement)
        return self.fbas.find_quorum_within(self._accepts[key]) is not None

    def build_certificate(self, statement: ConsensusStatement) -> QuorumCertificate:
        key = self._instance_key(statement)
        selected = select_certificate_envelopes(self._accepts[key].values(), self.fbas)
        certificate = QuorumCertificate(statement, selected)
        certificate.verify(self.manifest, self.configuration, self.fbas)
        return certificate
