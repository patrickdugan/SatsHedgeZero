"""HD-02B: fixed-membership, one-shot quorum reservation simulator.

Replicas are trusted local interfaces representing authenticated independent
authorities. At most f may equivocate, lose state or be rolled back.
A caller must not bypass reservation to access the raw signing seed.
This is a safety protocol, not Byzantine consensus: split locks can deadlock.
No network, membership changes, or distributed key custody are implemented.
"""
import sqlite3
from dataclasses import dataclass
from durable_signer import ReservationAuthority

class QuorumUnavailable(RuntimeError):
    pass

@dataclass(frozen=True)
class Replica:
    identity: str
    authority: ReservationAuthority

class QuorumAuthority:
    def __init__(self, replicas, quorum, faults):
        self.replicas = tuple(replicas)
        self.quorum = quorum
        n = len(self.replicas)
        if type(quorum) is not int or type(faults) is not int:
            raise ValueError("integer thresholds required")
        if not (0 <= faults < n and 0 < quorum <= n-faults and 2*quorum > n+faults):
            raise ValueError("unsafe quorum")
        if len({r.identity for r in self.replicas}) != n:
            raise ValueError("duplicate replica identity")

    def reserve(self, kid, message):
        if not isinstance(message, bytes):
            raise TypeError("message must be bytes")
        accepted = []
        for replica in self.replicas:
            try:
                replica.authority.reserve(kid, message)
            except (ValueError, OSError, RuntimeError, sqlite3.Error):
                continue
            accepted.append(replica.identity)
            if len(accepted) == self.quorum:
                return tuple(accepted)
        # Partial locks are deliberately retained: unlocking would risk safety.
        raise QuorumUnavailable("insufficient durable reservations")
