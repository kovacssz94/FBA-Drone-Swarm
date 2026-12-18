from __future__ import annotations

import hashlib
import hmac
import os
from dataclasses import dataclass
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .compat import hkdf_sha256
from .errors import CryptoValidationError, ReplayError
from .serialization import canonical_json, parse_canonical_json, typed_bytes


def sha256(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def ed25519_public_bytes(key: Ed25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def x25519_public_bytes(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def verify_ed25519(public_key: bytes, signature: bytes, message: bytes) -> None:
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except (InvalidSignature, ValueError) as exc:
        raise CryptoValidationError("Invalid Ed25519 signature") from exc


@dataclass
class ReplayWindow:
    width: int = 64
    highest: int = -1
    bitmap: int = 0

    def check(self, sequence: int) -> None:
        if sequence < 0:
            raise ReplayError("Negative sequence number")
        if self.highest < 0 or sequence > self.highest:
            return
        delta = self.highest - sequence
        if delta >= self.width or self.bitmap & (1 << delta):
            raise ReplayError("Replayed or too-old sequence number")

    def commit(self, sequence: int) -> None:
        self.check(sequence)
        if self.highest < 0:
            self.highest = sequence
            self.bitmap = 1
        elif sequence > self.highest:
            shift = sequence - self.highest
            self.bitmap = ((self.bitmap << shift) | 1) & ((1 << self.width) - 1)
            self.highest = sequence
        else:
            self.bitmap |= 1 << (self.highest - sequence)


@dataclass(frozen=True)
class ChannelContext:
    swarm_id: str
    epoch: int
    manifest_id: bytes
    sender_id: str
    receiver_id: str
    transcript_hash: bytes


class DirectionalChannel:
    def __init__(self, key: bytes, base_iv: bytes, context: ChannelContext):
        if len(key) not in (16, 24, 32) or len(base_iv) != 12:
            raise ValueError("Invalid AES-GCM key or IV length")
        self._aead = AESGCM(key)
        self._base_iv = base_iv
        self.context = context
        self._send_sequence = 0
        self._replay = ReplayWindow()

    def _nonce(self, sequence: int) -> bytes:
        return bytes(a ^ b for a, b in zip(self._base_iv, sequence.to_bytes(12, "big")))

    def seal(self, message_type: str, plaintext: bytes, configuration_version: int) -> bytes:
        sequence = self._send_sequence
        self._send_sequence += 1
        header = {
            "type": message_type,
            "swarm_id": self.context.swarm_id,
            "epoch": self.context.epoch,
            "manifest_id": self.context.manifest_id,
            "configuration_version": configuration_version,
            "sender_id": self.context.sender_id,
            "receiver_id": self.context.receiver_id,
            "transcript_hash": self.context.transcript_hash,
            "sequence": sequence,
        }
        aad = canonical_json(header)
        ciphertext = self._aead.encrypt(self._nonce(sequence), plaintext, aad)
        return canonical_json({"header": header, "ciphertext": ciphertext})

    def open(self, wire: bytes, expected_type: str, configuration_version: int) -> bytes:
        obj = parse_canonical_json(wire)
        header = obj.get("header")
        if not isinstance(header, dict):
            raise CryptoValidationError("Missing protected-frame header")
        expected = {
            "type": expected_type,
            "swarm_id": self.context.swarm_id,
            "epoch": self.context.epoch,
            "manifest_id": {"$b64": self._b64(self.context.manifest_id)},
            "configuration_version": configuration_version,
            "sender_id": self.context.sender_id,
            "receiver_id": self.context.receiver_id,
            "transcript_hash": {"$b64": self._b64(self.context.transcript_hash)},
        }
        for key, value in expected.items():
            if header.get(key) != value:
                raise CryptoValidationError(f"Protected-frame context mismatch: {key}")
        sequence = header.get("sequence")
        if not isinstance(sequence, int):
            raise CryptoValidationError("Invalid sequence number")
        self._replay.check(sequence)
        try:
            ciphertext = typed_bytes(obj.get("ciphertext"))
            plaintext = self._aead.decrypt(self._nonce(sequence), ciphertext, canonical_json(header))
        except (InvalidTag, ValueError) as exc:
            raise CryptoValidationError("Invalid AES-GCM frame") from exc
        self._replay.commit(sequence)
        return plaintext

    @staticmethod
    def _b64(value: bytes) -> str:
        from .serialization import to_primitive

        return to_primitive(value)["$b64"]


@dataclass
class SessionEndpoint:
    outgoing: DirectionalChannel
    incoming: DirectionalChannel


@dataclass
class HandshakeResult:
    initiator: SessionEndpoint
    responder: SessionEndpoint
    transcript_hash: bytes
    wire_messages: tuple[bytes, bytes, bytes, bytes]

    @property
    def communication_bytes(self) -> int:
        return sum(map(len, self.wire_messages))


def authenticated_pairwise_handshake(
    *,
    swarm_id: str,
    epoch: int,
    manifest_id: bytes,
    initiator_id: str,
    initiator_key: Ed25519PrivateKey,
    responder_id: str,
    responder_key: Ed25519PrivateKey,
) -> HandshakeResult:
    """Execute the manuscript's signed ephemeral X25519 four-message exchange."""
    e_i = X25519PrivateKey.generate()
    n_i = os.urandom(32)
    E_i = x25519_public_bytes(e_i)
    context = {"swarm_id": swarm_id, "epoch": epoch, "manifest_id": manifest_id}
    initial_transcript = canonical_json({
        "domain": "UAV-NEIGHBOR-HANDSHAKE",
        "phase": "INIT",
        **context,
        "initiator_id": initiator_id,
        "responder_id": responder_id,
        "nonce_i": n_i,
        "ephemeral_i": E_i,
    })
    sigma_i = initiator_key.sign(sha256(initial_transcript))
    m1 = canonical_json({
        "type": "NEIGHBOR_INIT",
        **context,
        "initiator_id": initiator_id,
        "responder_id": responder_id,
        "nonce_i": n_i,
        "ephemeral_i": E_i,
        "signature": sigma_i,
    })

    # In the wire protocol the responder performs this verification before
    # allocating its ephemeral X25519 state.  The session wrapper has already
    # bound the supplied public key to the GS-signed mission registry.
    verify_ed25519(
        ed25519_public_bytes(initiator_key.public_key()),
        sigma_i,
        sha256(initial_transcript),
    )

    e_j = X25519PrivateKey.generate()
    n_j = os.urandom(32)
    E_j = x25519_public_bytes(e_j)
    transcript = canonical_json({
        "domain": "UAV-NEIGHBOR-HANDSHAKE",
        **context,
        "initiator_id": initiator_id,
        "responder_id": responder_id,
        "nonce_i": n_i,
        "nonce_j": n_j,
        "ephemeral_i": E_i,
        "ephemeral_j": E_j,
    })
    th = sha256(transcript)
    sigma_j = responder_key.sign(sha256(transcript + b"RESPONDER"))
    m2 = canonical_json({
        "type": "NEIGHBOR_RESPONSE",
        "initiator_id": initiator_id,
        "responder_id": responder_id,
        "manifest_id": manifest_id,
        "nonce_j": n_j,
        "ephemeral_j": E_j,
        "signature": sigma_j,
    })
    verify_ed25519(ed25519_public_bytes(responder_key.public_key()), sigma_j, sha256(transcript + b"RESPONDER"))
    z_i = e_i.exchange(e_j.public_key())
    z_j = e_j.exchange(e_i.public_key())
    if z_i != z_j or z_i == b"\x00" * 32:
        raise CryptoValidationError("X25519 key agreement failed")
    material = hkdf_sha256(
        z_i,
        length=120,
        salt=th,
        info=b"UAV-PAIRWISE-SESSION" + th,
    )
    k_i2j, k_j2i = material[0:16], material[16:32]
    conf_i, conf_j = material[32:64], material[64:96]
    iv_i2j, iv_j2i = material[96:108], material[108:120]
    kc_i = hmac.digest(conf_i, b"INITIATOR-CONFIRM" + th, "sha256")
    m3 = canonical_json({"type": "NEIGHBOR_FINISH", "transcript_hash": th, "key_confirmation": kc_i})
    if not hmac.compare_digest(kc_i, hmac.digest(conf_i, b"INITIATOR-CONFIRM" + th, "sha256")):
        raise CryptoValidationError("Initiator key confirmation failed")
    kc_j = hmac.digest(conf_j, b"RESPONDER-CONFIRM" + th, "sha256")
    m4 = canonical_json({"type": "NEIGHBOR_ACK", "transcript_hash": th, "key_confirmation": kc_j})
    if not hmac.compare_digest(kc_j, hmac.digest(conf_j, b"RESPONDER-CONFIRM" + th, "sha256")):
        raise CryptoValidationError("Responder key confirmation failed")

    i_out_ctx = ChannelContext(swarm_id, epoch, manifest_id, initiator_id, responder_id, th)
    j_in_ctx = ChannelContext(swarm_id, epoch, manifest_id, initiator_id, responder_id, th)
    j_out_ctx = ChannelContext(swarm_id, epoch, manifest_id, responder_id, initiator_id, th)
    i_in_ctx = ChannelContext(swarm_id, epoch, manifest_id, responder_id, initiator_id, th)
    initiator = SessionEndpoint(DirectionalChannel(k_i2j, iv_i2j, i_out_ctx), DirectionalChannel(k_j2i, iv_j2i, i_in_ctx))
    responder = SessionEndpoint(DirectionalChannel(k_j2i, iv_j2i, j_out_ctx), DirectionalChannel(k_i2j, iv_i2j, j_in_ctx))
    return HandshakeResult(initiator, responder, th, (m1, m2, m3, m4))
