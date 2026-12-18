"""Compatibility helpers for Python 3.7 and legacy ``cryptography`` APIs."""

import math

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

try:
    from functools import cached_property  # type: ignore
except ImportError:  # pragma: no cover - exercised only on Python 3.7
    class cached_property:  # type: ignore
        """Minimal Python 3.8-compatible cached_property implementation."""

        def __init__(self, function):
            self.function = function
            self.__doc__ = getattr(function, "__doc__", None)
            self.attribute_name = None

        def __set_name__(self, owner, name):
            self.attribute_name = name

        def __get__(self, instance, owner=None):
            if instance is None:
                return self
            if self.attribute_name is None:
                raise TypeError("cached_property must be assigned to a class attribute")
            cache = instance.__dict__
            if self.attribute_name not in cache:
                cache[self.attribute_name] = self.function(instance)
            return cache[self.attribute_name]


def hkdf_sha256(
    key_material: bytes,
    *,
    length: int,
    salt: bytes,
    info: bytes,
) -> bytes:
    """Derive key material with an API valid from ``cryptography`` 2.6.

    Raspberry Pi OS Buster ships a 2.6.x build whose HKDF constructor
    requires an explicit backend. Newer releases keep the argument optional,
    so passing it unconditionally provides one deterministic code path for
    both environments without changing the HKDF inputs or output.
    """

    return HKDF(
        algorithm=hashes.SHA256(),
        length=length,
        salt=salt,
        info=info,
        backend=default_backend(),
    ).derive(key_material)


def euclidean_distance(left, right):
    """Return the Euclidean distance without requiring Python 3.8 ``math.dist``.

    The protocol currently uses three-dimensional millimetre coordinates, but
    keeping the helper dimension-independent preserves the behaviour of
    ``math.dist`` for any equally sized coordinate vectors.
    """

    if len(left) != len(right):
        raise ValueError("both points must have the same number of dimensions")
    return math.sqrt(sum((left_value - right_value) ** 2 for left_value, right_value in zip(left, right)))
