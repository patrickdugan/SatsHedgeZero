"""HASH-DLC-01: executable research model, not Bitcoin consensus or wallet code.
One-shot oracle Lamport signatures authenticate a contract-scoped outcome.
An abstract ledger enforces the payout predicate and one-spend rule.
"""
from dataclasses import dataclass
from hashlib import sha256
import hmac
import json
import secrets


def digest(domain, data):
    return sha256(domain + b'\x00' + data).digest()


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def bits(msg):
    return [(byte >> k) & 1 for byte in digest(b'HDLC/msg/v1', msg) for k in range(7, -1, -1)]


def nat(v):
    return type(v) is int and v >= 0


class LamportSigner:
    """Volatile, one-shot signer; rollback protection is NOT implemented."""
    def __init__(self, seed=None):
        seed = secrets.token_bytes(32) if seed is None else seed
        if len(seed) != 32:
            raise ValueError('expected 32-byte seed')
        self._secrets = tuple(tuple(hmac.digest(seed, b'HDLC/lamport/v1' + i.to_bytes(2, 'big') + bytes([j]), 'sha256') for j in range(2)) for i in range(256))
        self.public = tuple(tuple(digest(b'HDLC/leaf/v1', s) for s in row) for row in self._secrets)
        self._signed = None

    def sign(self, msg):
        if self._signed is not None and self._signed != msg:
            raise ValueError('one-time key already used for another message')
        self._signed = msg
        return tuple(self._secrets[i][b] for i, b in enumerate(bits(msg)))


def verify(public, msg, signature):
    if not isinstance(signature, tuple) or len(signature) != 256 or len(public) != 256:
        return False
    return all(isinstance(s, bytes) and len(s) == 32 and hmac.compare_digest(digest(b'HDLC/leaf/v1', s), public[i][b]) for i, (b, s) in enumerate(zip(bits(msg), signature)))


def key_id(public):
    return digest(b'HDLC/pubkey/v1', b''.join(a+b for a,b in public)).hex()


@dataclass(frozen=True)
class Contract:
    chain: str
    outpoint: str
    event: str
    a_address: str
    b_address: str
    a: int
    b: int
    strike: int
    slope: int
    max_price: int
    start: int
    expiry: int
    quorum: int
    faults: int
    oracle_keys: tuple

    def __post_init__(self):
        nums = (self.a, self.b, self.strike, self.slope, self.max_price, self.start, self.expiry, self.quorum, self.faults)
        if not all(nat(x) for x in nums):
            raise ValueError('nonnegative integers required')
        if not all(isinstance(s, str) and s for s in (self.chain,self.outpoint,self.event,self.a_address,self.b_address)) or self.a_address == self.b_address:
            raise ValueError('invalid contract identifiers')
        n = len(self.oracle_keys)
        if not all(isinstance(k, tuple) and len(k) == 256 and all(isinstance(row, tuple) and len(row)==2 and all(isinstance(v, bytes) and len(v)==32 for v in row) for row in k) for k in self.oracle_keys):
            raise ValueError('invalid keys')
        if len({key_id(k) for k in self.oracle_keys}) != n:
            raise ValueError('duplicate oracle keys')
        if not (self.a+self.b > 0 and self.start < self.expiry and self.strike <= self.max_price and 0 < self.quorum <= n-self.faults and 2*self.quorum > n+self.faults):
            raise ValueError('unsafe or invalid parameters')

    @property
    def collateral(self):
        return self.a + self.b

    @property
    def cid(self):
        obj = {k: v for k,v in vars(self).items() if k != 'oracle_keys'}
        obj['oracle_keys'] = [key_id(k) for k in self.oracle_keys]
        return digest(b'HDLC/contract/v1', canonical(obj)).hex()

    def message(self, price):
        if not nat(price) or price > self.max_price:
            raise ValueError('invalid price')
        return canonical({'contract': self.cid, 'price': price})

    def payout(self, price):
        self.message(price)
        a = min(self.collateral, max(0, self.a + self.slope * (price - self.strike)))
        return ((self.a_address, a), (self.b_address, self.collateral-a))

    def refund(self):
        return ((self.a_address, self.a), (self.b_address, self.b))


def certificate(c, price, votes):
    try:
        msg = c.message(price)
    except ValueError:
        return False
    if not isinstance(votes, tuple) or not c.quorum <= len(votes) <= len(c.oracle_keys):
        return False
    seen = set()
    for vote in votes:
        if not isinstance(vote, tuple) or len(vote) != 2:
            return False
        i, sig = vote
        if not nat(i) or i >= len(c.oracle_keys) or i in seen or not verify(c.oracle_keys[i],msg,sig):
            return False
        seen.add(i)
    return True


class Ledger:
    """Idealized UTXO covenant: consensus enforces all these predicates atomically."""
    def __init__(self):
        self._utxos = {}
        self._spent = set()

    def fund(self, c):
        if c.outpoint in self._utxos or c.outpoint in self._spent:
            return False
        self._utxos[c.outpoint] = c
        return True

    def spend(self, outpoint, *, height, outputs, price=None, votes=()):
        c = self._utxos.get(outpoint)
        if c is None or not nat(height):
            return False
        if not isinstance(outputs, tuple) or any(not isinstance(o, tuple) or len(o)!=2 or not isinstance(o[0],str) or not nat(o[1]) for o in outputs):
            return False
        if price is None:
            valid = height >= c.expiry and outputs == c.refund() and votes == ()
        else:
            valid = c.start <= height < c.expiry and certificate(c, price, votes) and outputs == c.payout(price)
        if valid:
            del self._utxos[outpoint]
            self._spent.add(outpoint)
        return valid
