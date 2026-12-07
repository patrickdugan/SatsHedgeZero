"""CPU orchestration adapter for private-regtest prepared PQSB spends.

Trusted local callbacks are required for candidate checking, witness assembly,
consensus verification, UTXO observation and policy. No signing or RPC here.
Uses the pinned PQSB-01 store; callers must isolate the fence rollback domain.
"""
from dataclasses import dataclass, asdict, field
import json
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pqsb_01"))
from custody import CustodyError, VaultBinding, _transaction, digest

DOMAIN = b"SHZ/PQ-DLC-08/prepared/v1\0"
MAX_MONEY = 21_000_000 * 100_000_000


def require(ok, reason):
    if not ok:
        raise CustodyError(reason)


def hex32(s):
    return type(s) is str and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def compact(n):
    require(type(n) is int and 0 <= n <= 65535, "unsupported compact size")
    return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)


@dataclass(frozen=True)
class Policy:
    pool: str
    txid: str
    vout: int
    script_hash: str
    genesis: str
    event: str
    transcript: str
    amount: int
    fee: int
    destination: str  # P2WSH scriptPubKey, hex
    maturity: int
    expiry: int
    maturity_gate: bool
    mode: str  # compressed_direct or compressed_imm_rec_6a
    role: str  # beneficiary or owner
    oracle_hash: str | None
    limits: tuple
    pins: int

    def __post_init__(self):
        require(all(hex32(x) for x in (self.pool, self.txid, self.script_hash, self.genesis, self.event, self.transcript)), "bad identity")
        require(type(self.vout) is int and 0 <= self.vout < 2**32, "bad vout")
        require(type(self.amount) is int and type(self.fee) is int and 0 < self.fee < self.amount <= MAX_MONEY and self.amount-self.fee >= 330, "bad amount or fee")
        require(type(self.destination) is str and self.destination.startswith("0020") and hex32(self.destination[4:]) and self.destination != "0020"+self.script_hash, "distinct P2WSH destination required")
        require(type(self.maturity) is int and type(self.expiry) is int and 0 < self.maturity < self.expiry < 500_000_000, "bad height window")
        require(type(self.maturity_gate) is bool and self.mode in ("compressed_direct", "compressed_imm_rec_6a") and self.role in ("beneficiary", "owner"), "bad mode or role")
        require(type(self.limits) is tuple and 1 <= len(self.limits) <= 10 and all(type(x) is int and 30 <= x <= 59 for x in self.limits) and type(self.pins) is int and 0 <= self.pins <= len(self.limits), "bad witness shape")
        needs_hash = self.role == "beneficiary" or self.mode == "compressed_imm_rec_6a"
        require(hex32(self.oracle_hash) if needs_hash else self.oracle_hash is None, "bad oracle binding")

    @property
    def identity(self):
        return digest(DOMAIN + b"policy\0" + canonical(asdict(self)))

    @property
    def binding(self):
        return VaultBinding(self.pool, self.txid, self.vout, self.script_hash, self.genesis, self.identity)

    @property
    def spk(self):
        return bytes.fromhex("0020"+self.script_hash)

    def locktime(self, branch):
        allowed = ("settle",) if self.role == "beneficiary" else (("refund", "immediate_recovery") if self.mode == "compressed_imm_rec_6a" else ("refund",))
        require(branch in allowed, "branch not owned by pool")
        return self.expiry if branch == "refund" else (self.maturity if self.maturity_gate else 0)

    def unsigned(self, branch, nonce):
        require(type(nonce) is bytes and len(nonce) == 32, "bad nonce")
        dst = bytes.fromhex(self.destination)
        # Exact one-input, two-output template, fixed version/sequence and locktime.
        return (struct.pack("<I", 2) + b"\x01" + bytes.fromhex(self.txid)[::-1]
                + struct.pack("<I", self.vout) + b"\x00\xfe\xff\xff\xff\x02"
                + struct.pack("<Q", self.amount-self.fee) + compact(len(dst)) + dst
                + bytes(8) + b"\x22\x6a\x20" + nonce + struct.pack("<I", self.locktime(branch)))


@dataclass(frozen=True, repr=False)
class Prepared:
    policy_id: str
    branch: str
    nonce: bytes = field(repr=False)
    unsigned: bytes = field(repr=False)

    @property
    def plan(self):
        # Entire exact transaction, including the selected nonce, is committed.
        return DOMAIN + b"plan\0" + canonical(dict(policy=self.policy_id, branch=self.branch, unsigned=self.unsigned.hex()))


def check_prepared(policy, candidate):
    require(type(candidate) is Prepared and candidate.policy_id == policy.identity, "prepared policy mismatch")
    require(candidate.unsigned == policy.unsigned(candidate.branch, candidate.nonce), "prepared template mismatch")


def prepare(policy, branch, nonce, check_candidate):
    """Local private readiness only; checker must not generate/export witness material."""
    candidate = Prepared(policy.identity, branch, nonce, policy.unsigned(branch, nonce))
    require(check_candidate(candidate) is True, "candidate failed private check")
    return candidate


@dataclass(frozen=True)
class Observation:
    genesis: str
    txid: str
    vout: int
    script: bytes
    amount: int
    height: int
    confirmations: int
    network: str = "regtest"
    network_active: bool = False
    peers: int = 0


def check_observation(policy, candidate, obs, new_claim):
    require(type(obs) is Observation and obs.network == "regtest" and obs.network_active is False and type(obs.peers) is int and obs.peers == 0, "observer not isolated regtest")
    require(type(obs.vout) is int and type(obs.amount) is int and type(obs.script) is bytes, "bad observed funding types")
    require((obs.genesis, obs.txid, obs.vout, obs.script, obs.amount) == (policy.genesis, policy.txid, policy.vout, policy.spk, policy.amount), "funding observation mismatch")
    require(type(obs.height) is int and obs.height >= 0 and type(obs.confirmations) is int and obs.confirmations >= 1, "funding unconfirmed or height invalid")
    if candidate.branch == "refund":
        require(obs.height >= policy.expiry, "refund before expiry")
    else:
        require(obs.height >= policy.maturity, "before maturity")
        # New gated claims stop at expiry; previously sealed spends can race refunds.
        require(not new_claim or obs.height < policy.expiry, "new gated claim at or after expiry")


def check_secret(policy, branch, secret):
    if branch == "refund":
        require(secret is None, "refund requires no oracle secret")
    else:
        require(type(secret) is bytes and len(secret) == 32 and digest(secret) == policy.oracle_hash, "oracle commitment mismatch")


def read_stack(data):
    """Independent strict witness-stack parser (small canonical CompactSize values)."""
    pos = 0
    def size():
        nonlocal pos
        require(pos < len(data), "truncated witness")
        n = data[pos]; pos += 1
        if n == 253:
            require(pos+2 <= len(data), "truncated CompactSize")
            n = int.from_bytes(data[pos:pos+2], "little"); pos += 2
            require(n >= 253, "noncanonical CompactSize")
        else:
            require(n < 253, "oversize CompactSize")
        return n
    n = size()
    require(1 <= n <= 100, "witness count out of range")
    stack = []
    for _ in range(n):
        k = size()
        require(pos+k <= len(data), "truncated witness item")
        stack.append(data[pos:pos+k]); pos += k
    require(pos == len(data), "trailing witness bytes")
    return stack


def validate_structure(policy, candidate, script, raw, expected_secret=None):
    """Exact tx/witness shape and flags; independent consensus is still mandatory."""
    require(type(script) is bytes and len(script) <= 3600 and digest(script) == policy.script_hash, "wrong witness script")
    u = candidate.unsigned
    prefix = u[:4] + b"\x00\x01" + u[4:-4]
    require(type(raw) is bytes and len(prefix)+4 < len(raw) <= 16000 and raw.startswith(prefix) and raw[-4:] == u[-4:], "signed transaction differs from frozen unsigned template")
    stack = read_stack(raw[len(prefix):-4])
    require(stack[-1] == script and all(len(x) <= 80 for x in stack[:-1]), "wrong script or oversized witness item")
    i = 0
    for pos in reversed(range(len(policy.limits))):
        i += int(pos < policy.pins)
        require(i+5 <= len(stack), "missing gate group")
        short, a, opening, b, _ = stack[i:i+5]
        require(len(short) == policy.limits[pos] and short[-1:] == b"\x01" and opening[-1:] == b"\x01" and len(a) == len(b) == 33, "gate shape or SIGHASH_ALL mismatch")
        i += 5
    require(i < len(stack) and stack[i][-1:] == b"\x01", "cosig SIGHASH_ALL mismatch")
    tail = stack[i+1:-1]
    if candidate.branch == "refund":
        require(tail == ([b""] if policy.mode == "compressed_direct" else [b"", b""]), "wrong refund selectors")
    else:
        selectors = [b"\x01"] if candidate.branch == "settle" else [b"\x01", b""]
        require(len(tail) == len(selectors)+1 and tail[1:] == selectors, "wrong oracle branch selectors")
        check_secret(policy, candidate.branch, tail[0])
        require(expected_secret is None or expected_secret == tail[0], "different oracle secret")
    return True


class Finalizer:
    """Mandatory local adapter. Callbacks must stay within trusted private boundary."""
    def __init__(self, policy, store, script, observe, check_candidate, assemble, consensus, policy_accept):
        require(store.binding == policy.binding and type(script) is bytes and digest(script) == policy.script_hash and len(script) <= 3600, "enrollment or script mismatch")
        self.p, self.store, self.script = policy, store, script
        self.observe, self.check_candidate, self.assemble = observe, check_candidate, assemble
        self.consensus, self.policy_accept = consensus, policy_accept

    def _validate(self, c, raw, secret=None):
        validate_structure(self.p, c, self.script, raw, secret)
        require(self.consensus(raw, self.p.spk, self.p.amount) is True, "independent consensus rejection")
        return True

    def finalize(self, c, oracle_secret=None):
        """Returns only the artifact digest; claim precedes all witness assembly."""
        check_prepared(self.p, c)
        check_secret(self.p, c.branch, oracle_secret)
        check_observation(self.p, c, self.observe(), new_claim=True)
        require(self.check_candidate(c) is True, "prepared candidate no longer valid")
        def sign(plan):
            require(plan == c.plan, "claim/template mismatch")
            self.store.fence.check(self.store.binding, self.store.plan_hash(plan))
            check_observation(self.p, c, self.observe(), new_claim=True)
            return self.assemble(c, oracle_secret)
        return self.store.generate_once(c.plan, sign, lambda plan, raw: plan == c.plan and self._validate(c, raw, oracle_secret))

    def release(self, c):
        """Revalidate sealed bytes locally, then record exposure before returning them.

        Policy rejection keeps the verified cache available for identical retry.
        Trusted local consensus/policy checks are inside the custody boundary.
        """
        check_prepared(self.p, c)
        check_observation(self.p, c, self.observe(), new_claim=False)
        plan = self.store.plan_hash(c.plan)
        # Pinned private VaultStore API: never call release just to inspect bytes.
        with _transaction(self.store.path) as db:
            row = self.store._read(db, require_artifact=True)
            require(row[1] == plan, "cached plan mismatch")
            self.store.fence.check(self.store.binding, plan)
            raw, ah = row[2], row[3]
            sealed = self.store.fence.status(self.store.binding)["artifact_sha256"]
            require(sealed in (None, ah), "cached artifact conflicts with fence")
        self._validate(c, raw)
        # Also handles cache-to-seal interruption without a second signature.
        require(self.store.resume_seal() == ah, "cache changed before seal")
        require(self.policy_accept(raw) is True, "local relay policy rejected; retry exact cached bytes")
        check_observation(self.p, c, self.observe(), new_claim=False)
        result = self.store.release("broadcaster")
        require(result == raw, "cache changed before release")
        return result
