from __future__ import annotations

import argparse
import json

from .scenarios import build_demo_swarm, run_quarantine_scenario, run_replacement_scenario
from .session import establish_authorized_pairwise_session


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the FBA-UAV research-prototype demonstration")
    parser.add_argument("--slots", type=int, default=5)
    args = parser.parse_args()
    swarm = build_demo_swarm(args.slots)
    holders = list(swarm.configuration.holder_map.values())
    handshake = establish_authorized_pairwise_session(
        manifest=swarm.manifest,
        configuration=swarm.configuration,
        initiator_id=holders[0],
        initiator_key=swarm.identity_keys[holders[0]],
        responder_id=holders[1],
        responder_key=swarm.identity_keys[holders[1]],
    )
    protected = handshake.initiator.outgoing.seal("DEMO", b"authenticated telemetry", 0)
    recovered = handshake.responder.incoming.open(protected, "DEMO", 0)
    quarantine = run_quarantine_scenario(swarm)
    replacement, certificate, new_state = run_replacement_scenario(swarm)
    print(json.dumps({
        "slot_count": args.slots,
        "manifest_bytes": len(swarm.signed_manifest.wire_bytes()),
        "handshake_bytes": handshake.communication_bytes,
        "protected_frame_bytes": len(protected),
        "protected_payload_recovered": recovered.decode(),
        "quarantine_confirming_nodes": len(quarantine.certificates),
        "quarantine_network_messages": quarantine.network_message_count,
        "quarantine_network_bytes": quarantine.network_bytes,
        "quorum_certificate_bytes": len(next(iter(quarantine.certificates.values())).wire_bytes),
        "replacement_certificate_bytes": len(certificate.wire_bytes),
        "new_configuration_version": new_state.version,
        "suspended_identities": sorted(new_state.revoked_ids),
    }, indent=2))


if __name__ == "__main__":
    main()
