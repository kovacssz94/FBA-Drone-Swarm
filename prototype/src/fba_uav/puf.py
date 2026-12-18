from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .compat import hkdf_sha256


class ReconstructedPUFKeyProvider(ABC):
    """Boundary to a real PUF plus fuzzy-extractor implementation.

    Production implementations must return the uniformly distributed 32-byte
    K_i reconstructed by Rep(PUF(C_i), HD_i). This repository deliberately does
    not claim to emulate physical PUF timing or reliability.
    """

    @abstractmethod
    def reconstruct_key(self) -> bytes:
        raise NotImplementedError


@dataclass
class StaticTestKeyProvider(ReconstructedPUFKeyProvider):
    """Deterministic test fixture; never a substitute for a physical PUF."""

    key: bytes

    def reconstruct_key(self) -> bytes:
        if len(self.key) != 32:
            raise ValueError("The reconstructed PUF key must be 32 bytes")
        return self.key


def derive_identity_private_key(
    reconstructed_key: bytes,
    salt: bytes,
    swarm_id: str,
    drone_id: str,
) -> Ed25519PrivateKey:
    if len(reconstructed_key) != 32:
        raise ValueError("The reconstructed PUF key must be 32 bytes")
    info = b"PUF-ID-SIGN\x00" + swarm_id.encode() + b"\x00" + drone_id.encode()
    seed = hkdf_sha256(reconstructed_key, length=32, salt=salt, info=info)
    return Ed25519PrivateKey.from_private_bytes(seed)
