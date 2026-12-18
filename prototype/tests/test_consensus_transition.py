import unittest

from fba_uav.consensus import run_synchronous_consensus
from fba_uav.errors import ConfigurationError, ProtocolError, QuorumError
from fba_uav.messages import ConsensusEnvelope, ConsensusStatement, Phase
from fba_uav.navigation import quarantine_statement
from fba_uav.scenarios import build_demo_swarm, run_quarantine_scenario, run_replacement_scenario
from fba_uav.transition import replacement_statement


class ConsensusAndTransitionTests(unittest.TestCase):
    def setUp(self):
        self.swarm = build_demo_swarm(5)

    def statement(self):
        target = next(iter(self.swarm.configuration.holder_map.values()))
        return quarantine_statement(
            manifest=self.swarm.manifest,
            configuration=self.swarm.configuration,
            target_id=target,
            window_index=1,
            window_start_us=10_000,
            profile=self.swarm.profile,
        )

    def test_quorum_of_independent_voters_confirms(self):
        run = run_synchronous_consensus(
            self.swarm.nodes(), self.statement(), locally_valid_slots={"slot-000", "slot-001", "slot-002", "slot-003"}
        )
        self.assertEqual(len(run.vote_envelopes), 4)
        self.assertEqual(len(run.certificates), 5)
        for certificate in run.certificates.values():
            certificate.verify(self.swarm.manifest, self.swarm.configuration)

    def test_insufficient_votes_do_not_confirm(self):
        run = run_synchronous_consensus(
            self.swarm.nodes(), self.statement(), locally_valid_slots={"slot-000", "slot-001", "slot-002"}
        )
        self.assertFalse(run.certificates)
        self.assertFalse(run.accept_envelopes)

    def test_replacement_is_certified_under_old_configuration(self):
        run, certificate, new_state = run_replacement_scenario(self.swarm)
        self.assertEqual(new_state.version, 1)
        self.assertEqual(new_state.holder_map["slot-000"], "drone-reserve-000")
        self.assertIn("drone-000", new_state.revoked_ids)
        with self.assertRaises(ConfigurationError):
            certificate.verify(self.swarm.manifest, new_state)

    def test_conflicting_replacements_share_one_instance_and_correct_nodes_do_not_sign_both(self):
        swarm = build_demo_swarm(5, reserve_count=2)
        common = dict(
            manifest=swarm.manifest,
            configuration=swarm.configuration,
            slot_id="slot-000",
            reason="suspected compromise",
            suspend_old_holder=True,
            activation_marker=9001,
        )
        first = replacement_statement(new_holder_id="drone-reserve-000", **common)
        second = replacement_statement(new_holder_id="drone-reserve-001", **common)
        self.assertEqual(first.instance_id, second.instance_id)
        self.assertNotEqual(first.statement_hash, second.statement_hash)

        nodes = swarm.nodes()
        first_run = run_synchronous_consensus(nodes, first)
        self.assertTrue(first_run.certificates)
        with self.assertRaises(ProtocolError):
            run_synchronous_consensus(nodes, second)

    def test_quarantine_certificate_cannot_be_relabelled(self):
        run = run_quarantine_scenario(self.swarm)
        certificate = next(iter(run.certificates.values()))
        replacement_run, _, _ = run_replacement_scenario(self.swarm)
        replacement_statement = replacement_run.statement
        from fba_uav.messages import QuorumCertificate

        relabelled = QuorumCertificate(replacement_statement, certificate.envelopes)
        with self.assertRaises(QuorumError):
            relabelled.verify(self.swarm.manifest, self.swarm.configuration)

    def test_counter_window_allows_reordering_but_detects_equivocation(self):
        statement = self.statement()
        receiver = self.swarm.nodes()["slot-004"]
        key = self.swarm.identity_keys["drone-000"]
        common = dict(
            swarm_id=self.swarm.manifest.swarm_id,
            epoch=self.swarm.manifest.epoch,
            manifest_id=self.swarm.manifest.manifest_id,
            configuration_version=0,
            instance_id=statement.instance_id,
            slot_id="slot-000",
            holder_id="drone-000",
            statement_hash=statement.statement_hash,
            private_key=key,
        )
        vote = ConsensusEnvelope.create(phase=Phase.VOTE, counter=1, **common)
        accept = ConsensusEnvelope.create(phase=Phase.ACCEPT, counter=2, **common)
        receiver.receive(accept, statement)
        receiver.receive(vote, statement)

        conflicting = ConsensusStatement(statement.kind, statement.instance_id, {**statement.payload, "window_start_us": 999})
        equivocation = ConsensusEnvelope.create(
            phase=Phase.VOTE,
            counter=3,
            **{**common, "statement_hash": conflicting.statement_hash},
        )
        with self.assertRaises(ProtocolError):
            receiver.receive(equivocation, conflicting)


if __name__ == "__main__":
    unittest.main()
