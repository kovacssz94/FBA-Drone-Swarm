from __future__ import annotations

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import HandshakeResult, authenticated_pairwise_handshake, ed25519_public_bytes
from .errors import AuthorizationError
from .manifest import MissionManifest
from .state import ConfigurationState


def establish_authorized_pairwise_session(
    *,
    manifest: MissionManifest,
    configuration: ConfigurationState,
    initiator_id: str,
    initiator_key: Ed25519PrivateKey,
    responder_id: str,
    responder_key: Ed25519PrivateKey,
) -> HandshakeResult:
    """Authorize both mission members, then execute the cryptographic handshake.

    The caller is expected to have verified the GS signature once when accepting
    the mission manifest. This function rechecks membership and current local
    suspension state for every new channel.
    """
    configuration.validate(manifest)
    authorized_holders = {
        holder
        for definition in manifest.slots.values()
        for holder in definition.authorized_holders
    }
    for drone_id, private_key in ((initiator_id, initiator_key), (responder_id, responder_key)):
        entry = manifest.registry.get(drone_id)
        if entry is None or drone_id not in authorized_holders:
            raise AuthorizationError("Peer is not an authorized primary or reserve mission member")
        if drone_id in configuration.revoked_ids:
            raise AuthorizationError("Peer identity is suspended in the current configuration")
        if ed25519_public_bytes(private_key.public_key()) != entry.identity_public_key:
            raise AuthorizationError("Peer private key does not match the signed registry")
    return authenticated_pairwise_handshake(
        swarm_id=manifest.swarm_id,
        epoch=manifest.epoch,
        manifest_id=manifest.manifest_id,
        initiator_id=initiator_id,
        initiator_key=initiator_key,
        responder_id=responder_id,
        responder_key=responder_key,
    )
