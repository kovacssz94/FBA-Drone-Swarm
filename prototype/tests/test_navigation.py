import unittest

from fba_uav.navigation import NavigationRecord, build_observation, window_is_inconsistent
from fba_uav.scenarios import build_demo_swarm


class NavigationTests(unittest.TestCase):
    def test_window_requires_repeated_independent_residuals(self):
        swarm = build_demo_swarm(5)
        target = "drone-000"
        reporter = "drone-001"
        observations = []
        for sequence in range(3):
            record = NavigationRecord(
                swarm.manifest.swarm_id,
                swarm.manifest.epoch,
                swarm.manifest.manifest_id,
                0,
                target,
                sequence,
                1_000_000 + sequence * 100_000,
                (10_000, 0, 0),
                (0, 0, 0),
                100,
            )
            observation = build_observation(
                reporter_id=reporter,
                reporter_position_mm=(0, 0, 0),
                target_record=record,
                uwb_range_mm=5_000,
                uwb_timestamp_us=record.timestamp_us,
                window_index=9,
                profile=swarm.profile,
                alignment_error_us=100,
                sigma_target_mm=50,
                sigma_observer_mm=50,
                sigma_uwb_mm=30,
                private_key=swarm.identity_keys[reporter],
            )
            observation.verify(swarm.manifest)
            observations.append(observation)
        self.assertFalse(window_is_inconsistent(observations[:2], swarm.profile))
        self.assertTrue(window_is_inconsistent(observations, swarm.profile))


if __name__ == "__main__":
    unittest.main()

