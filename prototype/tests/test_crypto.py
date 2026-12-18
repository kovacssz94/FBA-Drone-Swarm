import unittest

from fba_uav.errors import CryptoValidationError, ReplayError
from fba_uav.scenarios import build_demo_swarm
from fba_uav.session import establish_authorized_pairwise_session
from fba_uav.crypto import sha256, verify_ed25519
from fba_uav.serialization import canonical_json, parse_canonical_json, typed_bytes


class CryptoTests(unittest.TestCase):
    def setUp(self):
        self.swarm = build_demo_swarm(5)
        self.holders = list(self.swarm.configuration.holder_map.values())

    def handshake(self):
        return establish_authorized_pairwise_session(
            manifest=self.swarm.manifest,
            configuration=self.swarm.configuration,
            initiator_id=self.holders[0],
            initiator_key=self.swarm.identity_keys[self.holders[0]],
            responder_id=self.holders[1],
            responder_key=self.swarm.identity_keys[self.holders[1]],
        )

    def test_pairwise_roundtrip_and_replay_rejection(self):
        session = self.handshake()
        wire = session.initiator.outgoing.seal("NAV-STATE", b"payload", 0)
        self.assertEqual(session.responder.incoming.open(wire, "NAV-STATE", 0), b"payload")
        with self.assertRaises(ReplayError):
            session.responder.incoming.open(wire, "NAV-STATE", 0)

    def test_context_and_ciphertext_tampering_are_rejected(self):
        session = self.handshake()
        wire = session.initiator.outgoing.seal("NAV-STATE", b"payload", 0)
        obj = parse_canonical_json(wire)
        ciphertext = bytearray(typed_bytes(obj["ciphertext"]))
        ciphertext[0] ^= 1
        obj["ciphertext"] = bytes(ciphertext)
        with self.assertRaises(CryptoValidationError):
            session.responder.incoming.open(canonical_json(obj), "NAV-STATE", 0)

    def test_wrong_configuration_version_is_rejected(self):
        session = self.handshake()
        wire = session.initiator.outgoing.seal("NAV-STATE", b"payload", 0)
        with self.assertRaises(CryptoValidationError):
            session.responder.incoming.open(wire, "NAV-STATE", 1)

    def test_m1_is_signed_and_m3_contains_only_key_confirmation(self):
        session = self.handshake()
        m1, _, m3, m4 = map(parse_canonical_json, session.wire_messages)
        self.assertEqual(m1["responder_id"], self.holders[1])
        signature = typed_bytes(m1["signature"])
        initial_transcript = canonical_json({
            "domain": "UAV-NEIGHBOR-HANDSHAKE",
            "phase": "INIT",
            "swarm_id": self.swarm.manifest.swarm_id,
            "epoch": self.swarm.manifest.epoch,
            "manifest_id": self.swarm.manifest.manifest_id,
            "initiator_id": self.holders[0],
            "responder_id": self.holders[1],
            "nonce_i": typed_bytes(m1["nonce_i"]),
            "ephemeral_i": typed_bytes(m1["ephemeral_i"]),
        })
        verify_ed25519(
            self.swarm.manifest.registry[self.holders[0]].identity_public_key,
            signature,
            sha256(initial_transcript),
        )
        self.assertNotIn("signature", m3)
        self.assertEqual(typed_bytes(m3["transcript_hash"]), session.transcript_hash)
        self.assertEqual(typed_bytes(m4["transcript_hash"]), session.transcript_hash)


if __name__ == "__main__":
    unittest.main()
