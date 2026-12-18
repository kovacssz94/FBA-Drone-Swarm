class ProtocolError(Exception):
    """Base class for protocol validation failures."""


class AuthorizationError(ProtocolError):
    """The sender or slot is not authorized in the current configuration."""


class CryptoValidationError(ProtocolError):
    """A signature, tag, or key-confirmation value is invalid."""


class ReplayError(ProtocolError):
    """A replayed or too-old sequence/counter was observed."""


class QuorumError(ProtocolError):
    """The supplied set is not a quorum under the signed policy."""


class ConfigurationError(ProtocolError):
    """A configuration transition is invalid."""

