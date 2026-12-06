"""Small deterministic safety model. Signature flags represent verified inputs.

This file models application safety conditions. The executable Rust adapter is
tested separately. Passing this model cannot establish RPC or crypto correctness.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, replace
from hashlib import sha256
import json
from typing import Iterable

MAX_U128 = (1 << 128) - 1


def digest(value: object) -> str:
    return sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


class Rejected(ValueError):
    pass


@dataclass(frozen=True)
class Context:
    network: str = "regtest"
    venue: str = "Lightninger"
    domain: str = "shared-risk-partition"
    anchor: str = "anchor-a"
    electorate: str = "snapshot-a"
    configuration: str = "config-a"


@dataclass(frozen=True)
class Member:
    anchor: str
    operator: str
    weight: int


@dataclass(frozen=True)
class Electorate:
    context: Context
    members: tuple[Member, ...]

    def weights(self) -> dict[str, int]:
        if not self.members:
            raise Rejected("empty electorate")
        anchors: set[str] = set()
        operators: set[str] = set()
        total = 0
        for member in self.members:
            if member.anchor in anchors or member.operator in operators:
                raise Rejected("duplicate eligible identity")
            if not member.anchor or not member.operator or not 0 < member.weight <= MAX_U128:
                raise Rejected("invalid member")
            anchors.add(member.anchor)
            operators.add(member.operator)
            total += member.weight
            if total > MAX_U128:
                raise Rejected("weight overflow")
        return {member.anchor: member.weight for member in self.members}


@dataclass(frozen=True)
class Proposal:
    context: Context
    ballot: int
    parent: str
    commands: tuple[tuple[str, str, int], ...] = ()
    available: bool = True
    replay_valid: bool = True

    def digest(self) -> str:
        return digest(asdict(self))


@dataclass(frozen=True)
class Vote:
    anchor: str
    proposal: str
    context: Context
    signature_valid: bool = True


def verify(electorate: Electorate, proposal: Proposal, votes: Iterable[Vote]) -> int:
    weights = electorate.weights()
    if proposal.context != electorate.context:
        raise Rejected("wrong context")
    if not proposal.available or not proposal.replay_valid:
        raise Rejected("payload not available and replayed")
    total = sum(weights.values())
    weight = 0
    seen: set[str] = set()
    for vote in votes:
        if vote.anchor in seen:
            raise Rejected("duplicate voter")
        if vote.anchor not in weights:
            raise Rejected("unknown voter")
        if not vote.signature_valid or vote.context != proposal.context or vote.proposal != proposal.digest():
            raise Rejected("invalid vote")
        seen.add(vote.anchor)
        weight += weights[vote.anchor]
    # Division-free comparison is mathematically equivalent. Rust must prevent
    # multiplication overflow, or use quotient/remainder as an exact comparison.
    if 3 * weight <= 2 * total:
        raise Rejected("strict application quorum unavailable")
    return weight


@dataclass(frozen=True)
class Authorization:
    ordered: bool = True
    available: bool = True
    replay_valid: bool = True
    reserved: bool = True
    owner: bool = True
    peer: bool = True
    monitor: bool = True

    def allowed(self) -> bool:
        return all(asdict(self).values())


@dataclass
class Coordinator:
    context: Context = field(default_factory=Context)
    next_ballot: int = 1
    parent: str = "genesis"
    frozen: bool = False
    balances: dict[tuple[str, str], int] = field(default_factory=dict)
    fences: dict[str, str] = field(default_factory=dict)
    reservations: dict[str, str] = field(default_factory=dict)
    accepted: dict[int, str] = field(default_factory=dict)
    wal: list[dict] = field(default_factory=list)

    def _apply(self, proposal: Proposal) -> None:
        old = self.accepted.get(proposal.ballot)
        if old == proposal.digest():
            return
        if self.frozen or proposal.context != self.context:
            raise Rejected("frozen or changed context")
        if proposal.ballot != self.next_ballot or proposal.parent != self.parent:
            raise Rejected("gap, conflict, or wrong parent")
        if not proposal.available or not proposal.replay_valid:
            raise Rejected("unavailable or invalid payload")
        delta_per_asset: dict[str, int] = {}
        balances = dict(self.balances)
        for asset, owner, delta in proposal.commands:
            delta_per_asset[asset] = delta_per_asset.get(asset, 0) + delta
            key = asset, owner
            balances[key] = balances.get(key, 0) + delta
        if any(delta_per_asset.values()) or any(value < 0 for value in balances.values()):
            raise Rejected("invalid asset delta")
        self.balances = balances
        self.accepted[proposal.ballot] = proposal.digest()
        self.parent = proposal.digest()
        self.next_ballot += 1

    def accept(self, proposal: Proposal, electorate: Electorate, votes: Iterable[Vote], crash: str = "") -> None:
        verify(electorate, proposal, votes)
        if proposal.ballot in self.accepted:
            if self.accepted[proposal.ballot] == proposal.digest():
                return
            raise Rejected("conflicting accepted proposal")
        # Preview isolates failed decisions from the durable prefix.
        preview = replace(self, balances=dict(self.balances), accepted=dict(self.accepted), wal=[])
        preview._apply(proposal)
        self.wal.append({"kind": "prepare", "proposal": asdict(proposal)})
        if crash == "after_prepare":
            return
        self._apply(proposal)
        if crash == "after_apply":
            return
        self.wal.append({"kind": "checkpoint", "ballot": proposal.ballot, "digest": proposal.digest()})

    def claim(self, operation: str, reservation: str, payload: str, auth: Authorization = Authorization()) -> None:
        if not auth.allowed() or self.frozen:
            raise Rejected("authorization incomplete")
        if operation in self.fences:
            raise Rejected("operation already claimed")
        if reservation in self.reservations:
            raise Rejected("collateral already reserved")
        self.wal.append({"kind": "claim", "operation": operation, "reservation": reservation, "payload": payload})
        self.fences[operation] = payload
        self.reservations[reservation] = operation

    def reorg(self, anchor: str) -> None:
        self.wal.append({"kind": "reorg", "anchor": anchor})
        self.context = replace(self.context, anchor=anchor)
        self.frozen = True

    def resume(self) -> None:
        # Only a separate recovery authority may invoke this in an implementation.
        self.wal.append({"kind": "resume"})
        self.frozen = False

    @classmethod
    def recover(cls, wal: list[dict], initial: dict[tuple[str, str], int] | None = None) -> "Coordinator":
        state = cls(balances=dict(initial or {}), wal=list(wal))
        for event in wal:
            if event["kind"] == "prepare":
                raw = dict(event["proposal"])
                raw["context"] = Context(**raw["context"])
                raw["commands"] = tuple(tuple(row) for row in raw["commands"])
                state._apply(Proposal(**raw))
            elif event["kind"] == "checkpoint":
                if state.accepted.get(event["ballot"]) != event["digest"]:
                    raise Rejected("checkpoint conflict")
            elif event["kind"] == "claim":
                operation, reservation = event["operation"], event["reservation"]
                if operation in state.fences or reservation in state.reservations:
                    raise Rejected("replayed double claim")
                state.fences[operation] = event["payload"]
                state.reservations[reservation] = operation
            elif event["kind"] == "reorg":
                state.context = replace(state.context, anchor=event["anchor"])
                state.frozen = True
            elif event["kind"] == "resume":
                state.frozen = False
            else:
                raise Rejected("unsupported durable event")
        return state


def electorate(weights: tuple[int, ...] = (1, 1, 1, 1, 1), context: Context = Context()) -> Electorate:
    return Electorate(context, tuple(Member(f"bond-{i}", f"operator-{i}", weight) for i, weight in enumerate(weights)))


def votes_for(proposal: Proposal, anchors: tuple[int, ...] = (0, 1, 2, 3)) -> tuple[Vote, ...]:
    return tuple(Vote(f"bond-{i}", proposal.digest(), proposal.context) for i in anchors)
