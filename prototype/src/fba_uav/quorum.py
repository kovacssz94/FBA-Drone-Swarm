from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Iterable, Mapping

from .errors import QuorumError


@dataclass(frozen=True)
class GroupRequirement:
    slots: frozenset[str]
    minimum: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "slots", frozenset(self.slots))

    def validate(self, known_slots: frozenset[str]) -> None:
        if not self.slots <= known_slots:
            raise QuorumError("A group requirement references an unknown slot")
        if self.minimum < 0 or self.minimum > len(self.slots):
            raise QuorumError("Invalid group minimum")


@dataclass(frozen=True)
class QuorumPolicy:
    trusted_slots: frozenset[str]
    threshold: int
    groups: Mapping[str, GroupRequirement] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "trusted_slots", frozenset(self.trusted_slots))
        object.__setattr__(self, "groups", MappingProxyType(dict(self.groups)))

    def validate(self, own_slot: str, known_slots: frozenset[str]) -> None:
        if own_slot in self.trusted_slots:
            raise QuorumError("A slot must not list itself as a trusted supporting slot")
        if not self.trusted_slots <= known_slots:
            raise QuorumError("A quorum policy references an unknown slot")
        if self.threshold < 0 or self.threshold > len(self.trusted_slots):
            raise QuorumError("Invalid supporting-slot threshold")
        for requirement in self.groups.values():
            requirement.validate(known_slots)
            if not requirement.slots <= (self.trusted_slots | {own_slot}):
                raise QuorumError("A required group contains a slot that this policy cannot place in a slice")

    def to_dict(self) -> dict:
        return {
            "trusted_slots": sorted(self.trusted_slots),
            "threshold": self.threshold,
            "groups": {
                name: {"slots": sorted(req.slots), "minimum": req.minimum}
                for name, req in sorted(self.groups.items())
            },
        }


class FederatedQuorumSystem:
    """Policy-derived FBAS over logical validator slots."""

    def __init__(self, policies: Mapping[str, QuorumPolicy]):
        self.policies = MappingProxyType(dict(policies))
        self.slots = frozenset(self.policies)
        if not self.slots:
            raise QuorumError("An FBAS requires at least one logical slot")
        for slot, policy in self.policies.items():
            policy.validate(slot, self.slots)

    def has_slice_within(self, slot: str, available: Iterable[str]) -> bool:
        available_set = frozenset(available)
        if slot not in available_set or slot not in self.policies:
            return False
        policy = self.policies[slot]
        eligible = (available_set & policy.trusted_slots) | {slot}
        if len(eligible & policy.trusted_slots) < policy.threshold:
            return False
        return all(len(eligible & req.slots) >= req.minimum for req in policy.groups.values())

    def is_slice(self, slot: str, candidate: Iterable[str]) -> bool:
        candidate_set = frozenset(candidate)
        policy = self.policies.get(slot)
        if policy is None or not candidate_set <= (policy.trusted_slots | {slot}):
            return False
        return self.has_slice_within(slot, candidate_set)

    def is_quorum(self, members: Iterable[str]) -> bool:
        member_set = frozenset(members)
        return bool(member_set) and member_set <= self.slots and all(
            self.has_slice_within(slot, member_set) for slot in member_set
        )

    def is_blocking(self, slot: str, members: Iterable[str]) -> bool:
        """Return true iff members intersect every policy-allowed slice of slot."""
        blocking_set = frozenset(members)
        if not blocking_set <= self.slots or slot not in self.slots:
            return False
        if slot in blocking_set:
            return True
        return not self.has_slice_within(slot, self.slots - blocking_set)

    def find_quorum_within(self, available: Iterable[str], required_slot: str | None = None) -> frozenset[str] | None:
        available_set = frozenset(available) & self.slots
        if required_slot is not None and required_slot not in available_set:
            return None
        if self.is_quorum(available_set):
            return available_set
        if len(available_set) > 18:
            raise QuorumError("Exact subset search is capped at 18 slots; provide a quorum candidate explicitly")
        ordered = sorted(available_set)
        for size in range(1, len(ordered) + 1):
            for candidate in itertools.combinations(ordered, size):
                if required_slot is not None and required_slot not in candidate:
                    continue
                if self.is_quorum(candidate):
                    return frozenset(candidate)
        return None

    def inclusion_minimal_quorum_within(
        self, available: Iterable[str], required_slot: str | None = None
    ) -> frozenset[str] | None:
        """Deterministically remove redundant signers from a known quorum.

        The result is inclusion-minimal, which is sufficient for a compact
        certificate, but is not claimed to be a globally minimum-cardinality
        quorum for arbitrary group-constrained policies.
        """
        quorum = self.find_quorum_within(available, required_slot=required_slot)
        if quorum is None:
            return None
        candidate = set(quorum)
        for slot in sorted(quorum, reverse=True):
            if slot == required_slot:
                continue
            reduced = candidate - {slot}
            if self.is_quorum(reduced):
                candidate = reduced
        return frozenset(candidate)

    def enumerate_quorums(self, maximum_slots: int = 18) -> list[frozenset[str]]:
        if len(self.slots) > maximum_slots:
            raise QuorumError(f"Exact quorum enumeration is capped at {maximum_slots} slots")
        ordered = sorted(self.slots)
        result: list[frozenset[str]] = []
        for size in range(1, len(ordered) + 1):
            result.extend(
                frozenset(candidate)
                for candidate in itertools.combinations(ordered, size)
                if self.is_quorum(candidate)
            )
        return result

    def validate_byzantine_resilient_intersection(self, maximum_byzantine_slots: int) -> None:
        """Require every two quorums to share more than f logical slots.

        This is the manuscript's conservative condition for an adversary that may
        control any set of at most f active slot holders.
        """
        if maximum_byzantine_slots < 0:
            raise QuorumError("The Byzantine bound must be non-negative")
        uniform_threshold = {p.threshold for p in self.policies.values()}
        all_trust = all(p.trusted_slots == self.slots - {s} for s, p in self.policies.items())
        if len(uniform_threshold) == 1 and all_trust:
            minimum_quorum_size = next(iter(uniform_threshold)) + 1
            lower_bound = 2 * minimum_quorum_size - len(self.slots)
            if lower_bound <= maximum_byzantine_slots:
                raise QuorumError("The policy does not guarantee an honest quorum intersection")
            return
        quorums = self.enumerate_quorums()
        if not quorums:
            raise QuorumError("The policy induces no quorum")
        for first in quorums:
            for second in quorums:
                if len(first & second) <= maximum_byzantine_slots:
                    raise QuorumError("The policy admits two quorums without a guaranteed honest intersection")
