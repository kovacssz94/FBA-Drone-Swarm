from __future__ import annotations

import hashlib
import math
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .consensus import ConsensusRun, run_synchronous_consensus
from .crypto import ed25519_public_bytes
from .manifest import MissionManifest, RegistryEntry, SignedManifest, SlotDefinition, gs_public_key_bytes
from .messages import QuorumCertificate
from .navigation import NavigationProfile, quarantine_statement
from .node import ValidatorNode
from .puf import derive_identity_private_key
from .quorum import GroupRequirement, QuorumPolicy
from .state import ConfigurationState
from .transition import apply_replacement, replacement_statement


def _seed(label: str) -> bytes:
    return hashlib.sha256(label.encode("utf-8")).digest()


@dataclass
class DemoSwarm:
    signed_manifest: SignedManifest
    gs_public_key: bytes
    identity_keys: dict[str, Ed25519PrivateKey]
    configuration: ConfigurationState
    profile: NavigationProfile

    @property
    def manifest(self) -> MissionManifest:
        return self.signed_manifest.manifest

    def nodes(self, configuration: ConfigurationState | None = None) -> dict[str, ValidatorNode]:
        state = self.configuration if configuration is None else configuration
        return {
            slot: ValidatorNode(
                drone_id=holder,
                slot_id=slot,
                private_key=self.identity_keys[holder],
                manifest=self.manifest,
                configuration=state,
            )
            for slot, holder in state.holder_map.items()
        }


def build_demo_swarm(slot_count: int = 5, reserve_count: int = 1) -> DemoSwarm:
    if slot_count < 4:
        raise ValueError("The demonstration requires at least four validator slots")
    if reserve_count < 1:
        raise ValueError("The demonstration requires at least one reserve identity")
    slot_ids = [f"slot-{index:03d}" for index in range(slot_count)]
    holder_ids = [f"drone-{index:03d}" for index in range(slot_count)]
    reserve_ids = [f"drone-reserve-{index:03d}" for index in range(reserve_count)]
    all_ids = holder_ids + reserve_ids
    identity_keys = {
        drone_id: derive_identity_private_key(
            _seed(f"puf-key:{drone_id}"), _seed(f"salt:{drone_id}"), "research-swarm", drone_id
        )
        for drone_id in all_ids
    }
    registry = {
        drone_id: RegistryEntry(
            drone_id,
            ed25519_public_bytes(identity_keys[drone_id].public_key()),
            "reserve" if drone_id in reserve_ids else ("relay" if index % 3 == 0 else "sensing"),
            _seed(f"enrollment:{drone_id}"),
        )
        for index, drone_id in enumerate(all_ids)
    }
    region_a = frozenset(slot_ids[::2])
    region_b = frozenset(slot_ids[1::2])
    quorum_size = math.ceil(2 * slot_count / 3)
    slots: dict[str, SlotDefinition] = {}
    for index, slot in enumerate(slot_ids):
        groups = {"region_a": GroupRequirement(region_a, 1)}
        if region_b:
            groups["region_b"] = GroupRequirement(region_b, 1)
        policy = QuorumPolicy(
            trusted_slots=frozenset(slot_ids) - {slot},
            threshold=quorum_size - 1,
            groups=groups,
        )
        authorized = tuple([holder_ids[index]] + reserve_ids) if index == 0 else (holder_ids[index],)
        slots[slot] = SlotDefinition(slot, authorized, policy)
    profile = NavigationProfile(
        profile_id="nav-profile-v1",
        base_margin_mm=150,
        maximum_relative_speed_mm_s=15_000,
        detector_kappa_milli=3000,
        vote_kappa_milli=4000,
        detector_count=3,
        vote_count=3,
        reevaluation_delay_us=5_000_000,
    )
    manifest = MissionManifest(
        swarm_id="research-swarm",
        epoch=7,
        valid_from=1_700_000_000,
        valid_until=4_000_000_000,
        registry=registry,
        slots=slots,
        initial_holders=dict(zip(slot_ids, holder_ids)),
        maximum_byzantine_slots=(slot_count - 1) // 3,
        navigation_profile={
            "profile_id": profile.profile_id,
            "base_margin_mm": profile.base_margin_mm,
            "detector_count": profile.detector_count,
            "vote_count": profile.vote_count,
        },
    )
    gs_key = Ed25519PrivateKey.from_private_bytes(_seed("ground-station-signing-key"))
    signed_manifest = SignedManifest.issue(manifest, gs_key)
    signed_manifest.verify(gs_public_key_bytes(gs_key), now=2_000_000_000)
    return DemoSwarm(signed_manifest, gs_public_key_bytes(gs_key), identity_keys, ConfigurationState.initial(manifest), profile)


def run_quarantine_scenario(swarm: DemoSwarm, target_id: str | None = None) -> ConsensusRun:
    target = target_id or next(iter(swarm.configuration.holder_map.values()))
    statement = quarantine_statement(
        manifest=swarm.manifest,
        configuration=swarm.configuration,
        target_id=target,
        window_index=42,
        window_start_us=100_000_000,
        profile=swarm.profile,
    )
    return run_synchronous_consensus(swarm.nodes(), statement)


def run_replacement_scenario(swarm: DemoSwarm) -> tuple[ConsensusRun, QuorumCertificate, ConfigurationState]:
    slot = sorted(swarm.configuration.holder_map)[0]
    statement = replacement_statement(
        manifest=swarm.manifest,
        configuration=swarm.configuration,
        slot_id=slot,
        new_holder_id="drone-reserve-000",
        reason="suspected compromise",
        suspend_old_holder=True,
        activation_marker=9001,
    )
    run = run_synchronous_consensus(swarm.nodes(), statement)
    certificate = next(iter(run.certificates.values()))
    new_configuration = apply_replacement(
        manifest=swarm.manifest,
        old_configuration=swarm.configuration,
        certificate=certificate,
    )
    return run, certificate, new_configuration
