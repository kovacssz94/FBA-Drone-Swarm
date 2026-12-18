from __future__ import annotations

from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Mapping

from .errors import ConfigurationError
from .manifest import MissionManifest


@dataclass(frozen=True)
class ConfigurationState:
    manifest_id: bytes
    version: int
    holder_map: Mapping[str, str]
    revoked_ids: frozenset[str] = frozenset()
    transition_hashes: tuple[bytes, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        object.__setattr__(self, "holder_map", MappingProxyType(dict(self.holder_map)))
        object.__setattr__(self, "revoked_ids", frozenset(self.revoked_ids))
        object.__setattr__(self, "transition_hashes", tuple(self.transition_hashes))

    @classmethod
    def initial(cls, manifest: MissionManifest) -> "ConfigurationState":
        return cls(manifest.manifest_id, 0, dict(manifest.initial_holders))

    def validate(self, manifest: MissionManifest) -> None:
        if self.manifest_id != manifest.manifest_id or self.version < 0:
            raise ConfigurationError("Configuration does not belong to this manifest")
        if set(self.holder_map) != set(manifest.slots):
            raise ConfigurationError("Configuration holder map does not cover the logical slots")
        if len(set(self.holder_map.values())) != len(self.holder_map):
            raise ConfigurationError("One physical identity occupies multiple active slots")
        for slot, holder in self.holder_map.items():
            if holder not in manifest.slots[slot].authorized_holders:
                raise ConfigurationError("Configuration contains an unauthorized slot holder")
            if holder in self.revoked_ids:
                raise ConfigurationError("A suspended identity cannot remain an active holder")
