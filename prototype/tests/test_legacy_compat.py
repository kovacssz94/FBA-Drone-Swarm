from unittest import TestCase
from unittest.mock import patch

from cryptography.hazmat.primitives.kdf.hkdf import HKDF as CurrentHKDF

from fba_uav.compat import euclidean_distance, hkdf_sha256
from fba_uav.crypto import authenticated_pairwise_handshake
from fba_uav.scenarios import build_demo_swarm


class LegacyCryptographyCompatibilityTests(TestCase):
    def test_euclidean_distance_does_not_require_math_dist(self):
        with patch("fba_uav.compat.math.dist", side_effect=AssertionError("math.dist must not be used"), create=True):
            self.assertEqual(euclidean_distance((0, 0, 0), (3, 4, 12)), 13.0)

    def test_hkdf_always_receives_explicit_backend(self):
        observed = {}

        class BackendRequiredHKDF:
            def __init__(self, algorithm, length, salt, info, backend):
                observed["backend"] = backend
                observed["length"] = length

            def derive(self, key_material):
                observed["key_material"] = key_material
                return b"\xa5" * observed["length"]

        with patch("fba_uav.compat.HKDF", BackendRequiredHKDF):
            output = hkdf_sha256(
                b"k" * 32,
                length=48,
                salt=b"salt",
                info=b"context",
            )

        self.assertIsNotNone(observed["backend"])
        self.assertEqual(observed["key_material"], b"k" * 32)
        self.assertEqual(output, b"\xa5" * 48)

    def test_demo_and_handshake_run_with_backend_required_hkdf_api(self):
        class BackendRequiredHKDF:
            def __init__(self, algorithm, length, salt, info, backend):
                self._inner = CurrentHKDF(
                    algorithm=algorithm,
                    length=length,
                    salt=salt,
                    info=info,
                    backend=backend,
                )

            def derive(self, key_material):
                return self._inner.derive(key_material)

        with patch("fba_uav.compat.HKDF", BackendRequiredHKDF):
            swarm = build_demo_swarm(5)
            result = authenticated_pairwise_handshake(
                swarm_id=swarm.signed_manifest.manifest.swarm_id,
                epoch=swarm.signed_manifest.manifest.epoch,
                manifest_id=swarm.signed_manifest.manifest.manifest_id,
                initiator_id="drone-000",
                initiator_key=swarm.identity_keys["drone-000"],
                responder_id="drone-001",
                responder_key=swarm.identity_keys["drone-001"],
            )

        wire = result.initiator.outgoing.seal("LEGACY-SMOKE", b"ok", 0)
        self.assertEqual(result.responder.incoming.open(wire, "LEGACY-SMOKE", 0), b"ok")
