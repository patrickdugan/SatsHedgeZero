"""HD-02D: PBFT-style single-slot safety reference.

Ideal authenticated receipts and non-rollback replica memory are modeled.
No network, actual signature authentication, persistent replica store,
leader election, or liveness guarantee. Fixed membership and fault set.
"""
from dataclasses import dataclass
from hash_dlc import key_id

@dataclass(frozen=True)
class Vote:
    member: int
    epoch: str
    key: str
    view: int
    phase: str
    value: bytes
    prepared: tuple = ()

class Model:
    def __init__(self, epoch="research", faults=()):
        self.epoch = epoch
        self.faults = frozenset(faults)
        if not self.faults <= set(range(4)) or len(self.faults) > 1:
            raise ValueError("fault bound exceeded")
        self.issued = set()
        self.floor = {}
        self.prepares = {}
        self.prepared = {}

    def _issue(self, vote):
        self.issued.add(vote)
        return vote

    def _valid(self, vote, key, view, phase):
        return (isinstance(vote, Vote) and vote in self.issued
                and vote.member in range(4) and vote.epoch == self.epoch
                and (vote.key, vote.view, vote.phase) == (key, view, phase))

    def qc(self, votes, key, view, phase, value):
        return (len(votes) >= 3 and len({v.member for v in votes}) == len(votes)
                and all(self._valid(v, key, view, phase) and v.value == value for v in votes))

    def change(self, member, key, view):
        slot = member, key
        if view <= self.floor.get(slot, -1):
            raise ValueError("stale view")
        self.floor[slot] = view
        prior = self.prepared.get(slot, ())
        return self._issue(Vote(member,self.epoch,key,view,"change",b"",prior))

    def proposal(self, key, view, value, changes):
        if len(changes) < 3 or len({v.member for v in changes}) != len(changes):
            raise ValueError("view change quorum")
        candidates = []
        for v in changes:
            if not self._valid(v,key,view,"change"):
                raise ValueError("invalid view change")
            if v.prepared:
                p = v.prepared[0]
                if p.view >= view or not self.qc(v.prepared,key,p.view,"prepare",p.value):
                    raise ValueError("invalid prepared evidence")
                candidates.append(p)
        if candidates:
            highest = max(p.view for p in candidates)
            values = {p.value for p in candidates if p.view == highest}
            if values != {value}:
                raise ValueError("must carry highest prepared value")
        return value

    def prepare(self, member, key, view, value, changes):
        self.proposal(key,view,value,changes)
        slot = member,key
        if view < self.floor.get(slot,-1):
            raise ValueError("stale view")
        self.floor[slot] = view
        ballot = member,key,view
        old = self.prepares.get(ballot,value)
        if old != value:
            raise ValueError("double prepare")
        self.prepares[ballot] = value
        return self._issue(Vote(member,self.epoch,key,view,"prepare",value))

    def commit(self, member, key, view, value, prepares):
        if not self.qc(prepares,key,view,"prepare",value):
            raise ValueError("missing prepare quorum")
        slot = member,key
        if view < self.floor.get(slot,-1):
            raise ValueError("stale view")
        if self.prepares.get((member,key,view)) != value:
            raise ValueError("own prepare required")
        self.floor[slot] = view
        self.prepared[slot] = tuple(prepares)
        return self._issue(Vote(member,self.epoch,key,view,"commit",value))

    def corrupt_vote(self, member, key, view, phase, value, prepared=()):
        if member not in self.faults:
            raise ValueError("not a faulty replica")
        return self._issue(Vote(member,self.epoch,key,view,phase,value,tuple(prepared)))

    def sign(self, signer, message, view, commits):
        key = key_id(signer.public)
        if not self.qc(commits,key,view,"commit",message):
            raise ValueError("commit certificate required")
        return signer.sign(message)
