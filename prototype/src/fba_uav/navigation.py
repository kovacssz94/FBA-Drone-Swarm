from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Iterable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .compat import euclidean_distance
from .crypto import sha256, verify_ed25519
from .errors import ProtocolError
from .manifest import MissionManifest
from .messages import ConsensusStatement, derive_instance_id
from .serialization import canonical_json
from .state import ConfigurationState


@dataclass(frozen=True)
class NavigationProfile:
    profile_id: str
    base_margin_mm: int
    maximum_relative_speed_mm_s: int
    detector_kappa_milli: int
    vote_kappa_milli: int
    detector_count: int
    vote_count: int
    reevaluation_delay_us: int

    def threshold_mm(
        self,
        *,
        alignment_error_us: int,
        sigma_target_mm: int,
        sigma_observer_mm: int,
        sigma_uwb_mm: int,
        voting: bool,
    ) -> float:
        kappa = self.vote_kappa_milli if voting else self.detector_kappa_milli
        motion = self.maximum_relative_speed_mm_s * alignment_error_us / 1_000_000
        uncertainty = (kappa / 1000) * math.sqrt(
            sigma_target_mm**2 + sigma_observer_mm**2 + sigma_uwb_mm**2
        )
        return self.base_margin_mm + motion + uncertainty


@dataclass(frozen=True)
class NavigationRecord:
    swarm_id: str
    epoch: int
    manifest_id: bytes
    configuration_version: int
    drone_id: str
    sequence: int
    timestamp_us: int
    position_mm: tuple[int, int, int]
    velocity_mm_s: tuple[int, int, int]
    quality_code: int

    @property
    def wire_bytes(self) -> bytes:
        return canonical_json({"type": "NAV-STATE", **self.__dict__})

    @property
    def record_hash(self) -> bytes:
        return sha256(self.wire_bytes)


@dataclass(frozen=True)
class LocalObservation:
    swarm_id: str
    epoch: int
    manifest_id: bytes
    configuration_version: int
    reporter_id: str
    target_id: str
    window_index: int
    sample_sequence: int
    navigation_record_hash: bytes
    uwb_range_mm: int
    uwb_timestamp_us: int
    local_position_mm: tuple[int, int, int]
    predicted_range_mm: int
    residual_mm: int
    threshold_mm: int
    profile_id: str
    signature: bytes = b""

    def unsigned_dict(self) -> dict:
        return {key: value for key, value in self.__dict__.items() if key != "signature"}

    @property
    def signing_bytes(self) -> bytes:
        return canonical_json({"domain": "NAV-OBSERVATION-ATTESTATION", **self.unsigned_dict()})

    @property
    def wire_bytes(self) -> bytes:
        return canonical_json({**self.unsigned_dict(), "signature": self.signature})

    def sign(self, private_key: Ed25519PrivateKey) -> "LocalObservation":
        return LocalObservation(**{**self.unsigned_dict(), "signature": private_key.sign(self.signing_bytes)})

    def verify(self, manifest: MissionManifest) -> None:
        if (
            self.swarm_id != manifest.swarm_id
            or self.epoch != manifest.epoch
            or self.manifest_id != manifest.manifest_id
        ):
            raise ProtocolError("Observation is bound to another mission manifest")
        entry = manifest.registry.get(self.reporter_id)
        if entry is None:
            raise ProtocolError("Unknown observation reporter")
        verify_ed25519(entry.identity_public_key, self.signature, self.signing_bytes)


def build_observation(
    *,
    reporter_id: str,
    reporter_position_mm: tuple[int, int, int],
    target_record: NavigationRecord,
    uwb_range_mm: int,
    uwb_timestamp_us: int,
    window_index: int,
    profile: NavigationProfile,
    alignment_error_us: int,
    sigma_target_mm: int,
    sigma_observer_mm: int,
    sigma_uwb_mm: int,
    private_key: Ed25519PrivateKey,
    voting: bool = False,
) -> LocalObservation:
    predicted = round(euclidean_distance(reporter_position_mm, target_record.position_mm))
    residual = abs(predicted - uwb_range_mm)
    threshold = math.ceil(profile.threshold_mm(
        alignment_error_us=alignment_error_us,
        sigma_target_mm=sigma_target_mm,
        sigma_observer_mm=sigma_observer_mm,
        sigma_uwb_mm=sigma_uwb_mm,
        voting=voting,
    ))
    return LocalObservation(
        swarm_id=target_record.swarm_id,
        epoch=target_record.epoch,
        manifest_id=target_record.manifest_id,
        configuration_version=target_record.configuration_version,
        reporter_id=reporter_id,
        target_id=target_record.drone_id,
        window_index=window_index,
        sample_sequence=target_record.sequence,
        navigation_record_hash=target_record.record_hash,
        uwb_range_mm=uwb_range_mm,
        uwb_timestamp_us=uwb_timestamp_us,
        local_position_mm=reporter_position_mm,
        predicted_range_mm=predicted,
        residual_mm=residual,
        threshold_mm=threshold,
        profile_id=profile.profile_id,
    ).sign(private_key)


def window_is_inconsistent(
    observations: Iterable[LocalObservation], profile: NavigationProfile, voting: bool = False
) -> bool:
    observations = tuple(observations)
    if not observations:
        return False
    target = observations[0].target_id
    window = observations[0].window_index
    if any(obs.target_id != target or obs.window_index != window or obs.profile_id != profile.profile_id for obs in observations):
        raise ProtocolError("Observation window mixes targets, windows, or profiles")
    required = profile.vote_count if voting else profile.detector_count
    return sum(obs.residual_mm > obs.threshold_mm for obs in observations) >= required


def quarantine_statement(
    *,
    manifest: MissionManifest,
    configuration: ConfigurationState,
    target_id: str,
    window_index: int,
    window_start_us: int,
    profile: NavigationProfile,
) -> ConsensusStatement:
    if target_id not in manifest.registry:
        raise ProtocolError("Unknown quarantine target")
    context = {
        "swarm_id": manifest.swarm_id,
        "epoch": manifest.epoch,
        "manifest_id": manifest.manifest_id,
        "configuration_version": configuration.version,
        "target_id": target_id,
        "window_index": window_index,
    }
    instance_id = derive_instance_id("NAVIGATION_DATA_QUARANTINE", context)
    return ConsensusStatement(
        kind="NAVIGATION_DATA_QUARANTINE",
        instance_id=instance_id,
        payload={
            **context,
            "window_start_us": window_start_us,
            "reevaluate_not_before_us": window_start_us + profile.reevaluation_delay_us,
            "navigation_profile_id": profile.profile_id,
        },
    )


@dataclass(frozen=True)
class EvidenceProposal:
    statement_hash: bytes
    instance_id: bytes
    reporter_id: str
    evidence_hash: bytes
    counter: int
    signature: bytes = b""

    def unsigned_dict(self) -> dict:
        return {key: value for key, value in self.__dict__.items() if key != "signature"}

    @property
    def signing_bytes(self) -> bytes:
        return canonical_json({"domain": "NAV-QUARANTINE-PROPOSAL", **self.unsigned_dict()})

    @property
    def wire_bytes(self) -> bytes:
        return canonical_json({**self.unsigned_dict(), "signature": self.signature})

    @classmethod
    def create(
        cls,
        statement: ConsensusStatement,
        reporter_id: str,
        observations: Iterable[LocalObservation],
        counter: int,
        private_key: Ed25519PrivateKey,
    ) -> "EvidenceProposal":
        evidence = canonical_json([obs.wire_bytes for obs in observations])
        unsigned = cls(statement.statement_hash, statement.instance_id, reporter_id, sha256(evidence), counter)
        return cls(**{**unsigned.unsigned_dict(), "signature": private_key.sign(unsigned.signing_bytes)})

    def verify(self, manifest: MissionManifest, statement: ConsensusStatement) -> None:
        if self.counter <= 0 or self.instance_id != statement.instance_id or self.statement_hash != statement.statement_hash:
            raise ProtocolError("Proposal context does not match the consensus statement")
        entry = manifest.registry.get(self.reporter_id)
        if entry is None:
            raise ProtocolError("Unknown proposal reporter")
        verify_ed25519(entry.identity_public_key, self.signature, self.signing_bytes)
