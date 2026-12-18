from __future__ import annotations

import time
from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .compat import cached_property
from .crypto import ed25519_public_bytes, sha256, verify_ed25519
from .errors import AuthorizationError, ConfigurationError
from .quorum import FederatedQuorumSystem, QuorumPolicy
from .serialization import canonical_json


@dataclass(frozen=True)
class RegistryEntry:
    drone_id: str
    identity_public_key: bytes
    role: str
    enrollment_commitment: bytes = b""

    def to_dict(self) -> dict:
        return {
            "drone_id": self.drone_id,
            "identity_public_key": self.identity_public_key,
            "role": self.role,
            "enrollment_commitment": self.enrollment_commitment,
        }


@dataclass(frozen=True)
class SlotDefinition:
    slot_id: str
    authorized_holders: tuple[str, ...]
    policy: QuorumPolicy

    def __post_init__(self) -> None:
        object.__setattr__(self, "authorized_holders", tuple(self.authorized_holders))

    def to_dict(self) -> dict:
        return {
            "slot_id": self.slot_id,
            "authorized_holders": list(self.authorized_holders),
            "policy": self.policy.to_dict(),
        }


@dataclass(frozen=True)
class MissionManifest:
    swarm_id: str
    epoch: int
    valid_from: int
    valid_until: int
    registry: Mapping[str, RegistryEntry]
    slots: Mapping[str, SlotDefinition]
    initial_holders: Mapping[str, str]
    maximum_byzantine_slots: int
    navigation_profile: Mapping[str, int | str]
    protocol_version: int = 1

    def __post_init__(self) -> None:
        object.__setattr__(self, "registry", MappingProxyType(dict(self.registry)))
        object.__setattr__(self, "slots", MappingProxyType(dict(self.slots)))
        object.__setattr__(self, "initial_holders", MappingProxyType(dict(self.initial_holders)))
        object.__setattr__(self, "navigation_profile", MappingProxyType(dict(self.navigation_profile)))

    def to_dict(self) -> dict:
        return {
            "protocol_version": self.protocol_version,
            "swarm_id": self.swarm_id,
            "epoch": self.epoch,
            "valid_from": self.valid_from,
            "valid_until": self.valid_until,
            "registry": {k: v.to_dict() for k, v in sorted(self.registry.items())},
            "slots": {k: v.to_dict() for k, v in sorted(self.slots.items())},
            "initial_holders": dict(sorted(self.initial_holders.items())),
            "maximum_byzantine_slots": self.maximum_byzantine_slots,
            "navigation_profile": dict(sorted(self.navigation_profile.items())),
        }

    def wire_bytes(self) -> bytes:
        return self._wire_bytes

    @cached_property
    def _wire_bytes(self) -> bytes:
        return canonical_json(self.to_dict())

    @cached_property
    def manifest_id(self) -> bytes:
        return sha256(self.wire_bytes())

    def fbas(self) -> FederatedQuorumSystem:
        return self._fbas

    @cached_property
    def _fbas(self) -> FederatedQuorumSystem:
        return FederatedQuorumSystem({slot: definition.policy for slot, definition in self.slots.items()})

    def validate_structure(self, validate_intersection: bool = True) -> None:
        if self.protocol_version != 1 or not self.swarm_id or self.epoch < 0:
            raise ConfigurationError("Invalid manifest context")
        if self.valid_until <= self.valid_from:
            raise ConfigurationError("Invalid manifest validity interval")
        if self.maximum_byzantine_slots < 0 or self.maximum_byzantine_slots >= len(self.slots):
            raise ConfigurationError("Invalid Byzantine slot bound")
        if set(self.registry) != {entry.drone_id for entry in self.registry.values()}:
            raise ConfigurationError("Registry identifiers are not unique and canonical")
        if any(len(entry.identity_public_key) != 32 for entry in self.registry.values()):
            raise ConfigurationError("Every Ed25519 public key must contain 32 bytes")
        if set(self.slots) != {definition.slot_id for definition in self.slots.values()}:
            raise ConfigurationError("Slot identifiers are not unique and canonical")
        if set(self.initial_holders) != set(self.slots):
            raise ConfigurationError("The initial holder map must cover every logical slot exactly once")
        if len(set(self.initial_holders.values())) != len(self.initial_holders):
            raise ConfigurationError("One physical drone cannot hold multiple active voting slots")
        for slot, definition in self.slots.items():
            if not definition.authorized_holders or len(set(definition.authorized_holders)) != len(definition.authorized_holders):
                raise ConfigurationError(f"Slot {slot} has an invalid authorized-holder list")
            if not set(definition.authorized_holders) <= set(self.registry):
                raise ConfigurationError(f"Slot {slot} references an unknown physical drone")
            if self.initial_holders[slot] not in definition.authorized_holders:
                raise ConfigurationError(f"Initial holder of {slot} is not authorized")
        fbas = self.fbas()
        if validate_intersection:
            fbas.validate_byzantine_resilient_intersection(self.maximum_byzantine_slots)


@dataclass(frozen=True)
class SignedManifest:
    manifest: MissionManifest
    signature: bytes

    @classmethod
    def issue(cls, manifest: MissionManifest, gs_private_key: Ed25519PrivateKey) -> "SignedManifest":
        manifest.validate_structure()
        return cls(manifest, gs_private_key.sign(manifest.manifest_id))

    def wire_bytes(self) -> bytes:
        return canonical_json({"manifest": self.manifest.to_dict(), "gs_signature": self.signature})

    def verify(self, gs_public_key: bytes, now: int | None = None, validate_intersection: bool = True) -> bytes:
        self.manifest.validate_structure(validate_intersection=validate_intersection)
        verify_ed25519(gs_public_key, self.signature, self.manifest.manifest_id)
        current = int(time.time()) if now is None else now
        if current < self.manifest.valid_from or current > self.manifest.valid_until:
            raise AuthorizationError("Mission manifest is outside its validity interval")
        return self.manifest.manifest_id


def gs_public_key_bytes(gs_private_key: Ed25519PrivateKey) -> bytes:
    return ed25519_public_bytes(gs_private_key.public_key())
