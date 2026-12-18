import dataclasses
import unittest

from fba_uav.errors import ConfigurationError, CryptoValidationError, QuorumError
from fba_uav.manifest import SignedManifest
from fba_uav.quorum import FederatedQuorumSystem, QuorumPolicy
from fba_uav.scenarios import build_demo_swarm


class ManifestAndQuorumTests(unittest.TestCase):
    def test_signed_manifest_validates(self):
        swarm = build_demo_swarm(5)
        self.assertEqual(
            swarm.signed_manifest.verify(swarm.gs_public_key, now=2_000_000_000),
            swarm.manifest.manifest_id,
        )

    def test_manifest_signature_tampering_is_rejected(self):
        swarm = build_demo_swarm(5)
        tampered = bytearray(swarm.signed_manifest.signature)
        tampered[-1] ^= 1
        signed = SignedManifest(swarm.manifest, bytes(tampered))
        with self.assertRaises(CryptoValidationError):
            signed.verify(swarm.gs_public_key, now=2_000_000_000)

    def test_duplicate_active_holder_is_rejected(self):
        swarm = build_demo_swarm(5)
        holders = dict(swarm.manifest.initial_holders)
        slots = sorted(holders)
        holders[slots[1]] = holders[slots[0]]
        invalid = dataclasses.replace(swarm.manifest, initial_holders=holders)
        with self.assertRaises(ConfigurationError):
            invalid.validate_structure()

    def test_quorum_and_blocking_semantics(self):
        slots = frozenset(f"s{i}" for i in range(5))
        fbas = FederatedQuorumSystem({
            slot: QuorumPolicy(slots - {slot}, 3) for slot in slots
        })
        self.assertTrue(fbas.is_quorum({"s0", "s1", "s2", "s3"}))
        self.assertFalse(fbas.is_quorum({"s0", "s1", "s2"}))
        self.assertFalse(fbas.is_blocking("s0", {"s1"}))
        self.assertTrue(fbas.is_blocking("s0", {"s1", "s2"}))
        fbas.validate_byzantine_resilient_intersection(1)

    def test_unsafe_policy_is_rejected(self):
        slots = frozenset(f"s{i}" for i in range(5))
        fbas = FederatedQuorumSystem({
            slot: QuorumPolicy(slots - {slot}, 2) for slot in slots
        })
        with self.assertRaises(QuorumError):
            fbas.validate_byzantine_resilient_intersection(1)


if __name__ == "__main__":
    unittest.main()

