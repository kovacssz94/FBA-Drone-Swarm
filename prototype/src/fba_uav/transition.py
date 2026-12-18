from __future__ import annotations

from .errors import ConfigurationError
from .manifest import MissionManifest
from .messages import ConsensusStatement, QuorumCertificate, derive_instance_id
from .state import ConfigurationState


def configuration_transition_instance_id(
    *,
    manifest: MissionManifest,
    configuration: ConfigurationState,
) -> bytes:
    """Identify the unique serialized transition from r to r+1.

    Candidate-specific fields deliberately do not occur in this identifier.
    All alternatives for the same configuration step must compete in one FBA
    instance so that a correct slot's non-equivocation rule applies to them.
    """
    return derive_instance_id(
        "CONFIGURATION_TRANSITION",
        {
            "epoch": manifest.epoch,
            "manifest_id": manifest.manifest_id,
            "old_configuration_version": configuration.version,
            "new_configuration_version": configuration.version + 1,
        },
    )


def validate_replacement_statement(
    *,
    manifest: MissionManifest,
    configuration: ConfigurationState,
    statement: ConsensusStatement,
) -> None:
    if statement.kind != "SLOT_HOLDER_REPLACEMENT":
        raise ConfigurationError("The statement does not propose a holder replacement")
    expected_instance = configuration_transition_instance_id(
        manifest=manifest,
        configuration=configuration,
    )
    if statement.instance_id != expected_instance:
        raise ConfigurationError("Replacement uses the wrong configuration-transition instance")
    payload = statement.payload
    if (
        payload.get("swarm_id") != manifest.swarm_id
        or payload.get("epoch") != manifest.epoch
        or payload.get("manifest_id") != manifest.manifest_id
        or payload.get("old_configuration_version") != configuration.version
        or payload.get("new_configuration_version") != configuration.version + 1
    ):
        raise ConfigurationError("Replacement is bound to another mission or configuration step")
    slot_id = payload.get("slot_id")
    old_holder = payload.get("old_holder_id")
    new_holder = payload.get("new_holder_id")
    if not isinstance(slot_id, str) or configuration.holder_map.get(slot_id) != old_holder:
        raise ConfigurationError("The proposed old holder is no longer current")
    definition = manifest.slots.get(slot_id)
    if definition is None or new_holder not in definition.authorized_holders or new_holder == old_holder:
        raise ConfigurationError("The proposed replacement is not a distinct manifest-authorized holder")
    if new_holder in configuration.holder_map.values() or new_holder in configuration.revoked_ids:
        raise ConfigurationError("The proposed replacement identity is unavailable")
    if not isinstance(payload.get("activation_marker"), int) or payload["activation_marker"] < 0:
        raise ConfigurationError("The replacement activation marker is invalid")
    if not isinstance(payload.get("reason"), str) or not payload["reason"]:
        raise ConfigurationError("The replacement reason is missing")
    if not isinstance(payload.get("suspend_old_holder"), bool):
        raise ConfigurationError("The old-holder suspension decision is malformed")


def replacement_statement(
    *,
    manifest: MissionManifest,
    configuration: ConfigurationState,
    slot_id: str,
    new_holder_id: str,
    reason: str,
    suspend_old_holder: bool,
    activation_marker: int,
) -> ConsensusStatement:
    old_holder = configuration.holder_map.get(slot_id)
    definition = manifest.slots.get(slot_id)
    if old_holder is None or definition is None:
        raise ConfigurationError("Unknown logical slot")
    if new_holder_id not in definition.authorized_holders or new_holder_id == old_holder:
        raise ConfigurationError("The replacement is not a distinct pre-authorized holder")
    if new_holder_id in configuration.holder_map.values() or new_holder_id in configuration.revoked_ids:
        raise ConfigurationError("The replacement identity is unavailable")
    payload = {
        "swarm_id": manifest.swarm_id,
        "epoch": manifest.epoch,
        "manifest_id": manifest.manifest_id,
        "old_configuration_version": configuration.version,
        "new_configuration_version": configuration.version + 1,
        "slot_id": slot_id,
        "old_holder_id": old_holder,
        "new_holder_id": new_holder_id,
        "activation_marker": activation_marker,
        "reason": reason,
        "suspend_old_holder": suspend_old_holder,
    }
    statement = ConsensusStatement(
        kind="SLOT_HOLDER_REPLACEMENT",
        instance_id=configuration_transition_instance_id(
            manifest=manifest,
            configuration=configuration,
        ),
        payload=payload,
    )
    validate_replacement_statement(
        manifest=manifest,
        configuration=configuration,
        statement=statement,
    )
    return statement


def apply_replacement(
    *,
    manifest: MissionManifest,
    old_configuration: ConfigurationState,
    certificate: QuorumCertificate,
) -> ConfigurationState:
    certificate.verify(manifest, old_configuration)
    statement = certificate.statement
    validate_replacement_statement(
        manifest=manifest,
        configuration=old_configuration,
        statement=statement,
    )
    payload = statement.payload
    slot_id = payload.get("slot_id")
    old_holder = payload.get("old_holder_id")
    new_holder = payload.get("new_holder_id")
    holder_map = dict(old_configuration.holder_map)
    holder_map[str(slot_id)] = str(new_holder)
    revoked = set(old_configuration.revoked_ids)
    if payload.get("suspend_old_holder"):
        revoked.add(str(old_holder))
    new_state = ConfigurationState(
        manifest_id=old_configuration.manifest_id,
        version=old_configuration.version + 1,
        holder_map=holder_map,
        revoked_ids=frozenset(revoked),
        transition_hashes=old_configuration.transition_hashes + (certificate.certificate_hash,),
    )
    new_state.validate(manifest)
    return new_state
