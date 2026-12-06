"""Private-regtest PQ-DLC policy. Trusted custody service, not a trustless DLC."""
from dataclasses import dataclass, asdict
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tempfile

DOMAIN = b"SHZ/PQ-DLC-01/v1\0"
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")
MAX_MONEY = 21_000_000 * 100_000_000
OUTCOMES = ("A", "B", "refund")


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def hex32(s):
    return type(s) is str and len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def pq_key(key):
    return type(key) is bytes and len(key) == 50 and key.startswith(SPKI_PREFIX)


def p2wsh(script):
    return type(script) is bytes and len(script) == 34 and script[:2] == b"\x00\x20"


@dataclass(frozen=True)
class Terms:
    pool: str
    txid: str
    vout: int
    script_hash: str
    genesis: str
    event: str
    amount: int
    fee: int
    maturity: int
    expiry: int
    script_a: bytes
    script_b: bytes
    payouts: tuple  # A wins, B wins, refund: tuples (amount_a, amount_b)
    oracle_keys: tuple  # fixed 3-of-4 SLH-DSA-SHA2-128s, canonical DER SPKI

    def __post_init__(self):
        require(all(hex32(x) for x in (self.pool,self.txid,self.script_hash,self.genesis,self.event)), "bad identity")
        require(type(self.vout) is int and 0 <= self.vout < 2**32, "bad vout")
        require(type(self.amount) is int and type(self.fee) is int and 0 < self.fee < self.amount <= MAX_MONEY, "bad amounts")
        require(type(self.maturity) is int and type(self.expiry) is int and 0 < self.maturity < self.expiry < 500_000_000, "bad height window")
        require(p2wsh(self.script_a) and p2wsh(self.script_b) and self.script_a != self.script_b, "distinct P2WSH recipients required")
        require(bytes.fromhex("0020"+self.script_hash) not in (self.script_a,self.script_b), "no source script reuse")
        require(type(self.payouts) is tuple and len(self.payouts)==3, "three payout rows required")
        for row in self.payouts:
            require(type(row) is tuple and len(row)==2 and all(type(x) is int and x>=1000 for x in row), "two positive outputs >=1000 sats")
            require(sum(row)+self.fee==self.amount, "nonconserving payout")
        require(len(set(self.payouts))==3, "distinct outcome templates required")
        require(type(self.oracle_keys) is tuple and len(self.oracle_keys)==4 and all(pq_key(k) for k in self.oracle_keys), "four SLH-DSA keys required")
        require(len(set(self.oracle_keys))==4, "duplicate oracle key")

    @property
    def contract_id(self):
        record=asdict(self)
        for k in ("script_a","script_b"):
            record[k]=record[k].hex()
        record["oracle_keys"]=[k.hex() for k in self.oracle_keys]
        record.update(network="regtest", quorum=3, schema="pq-dlc-01")
        return digest(DOMAIN+json.dumps(record,sort_keys=True,separators=(",",":")).encode())

    def plan(self,outcome):
        require(outcome in OUTCOMES, "unknown outcome")
        a,b=self.payouts[OUTCOMES.index(outcome)]
        locktime=self.expiry if outcome=="refund" else self.maturity
        # Canonical v2, one input, nonfinal sequence, two outputs. Existing
        # PQSB-01 signer appends its own zero-value OP_RETURN nonce output.
        return (struct.pack("<I",2)+b"\x01"+bytes.fromhex(self.txid)[::-1]
                +struct.pack("<I",self.vout)+b"\x00"+struct.pack("<I",0xfffffffe)+b"\x02"
                +struct.pack("<Q",a)+b"\x22"+self.script_a
                +struct.pack("<Q",b)+b"\x22"+self.script_b+struct.pack("<I",locktime))

    def message(self,outcome):
        require(outcome in OUTCOMES, "unknown outcome")
        return DOMAIN+b"decision\0"+bytes.fromhex(self.contract_id)+outcome.encode()+bytes.fromhex(digest(self.plan(outcome)))


def verify_slh(key,message,signature):
    if not pq_key(key) or type(signature) is not bytes or len(signature)!=7856:
        return False
    with tempfile.TemporaryDirectory(prefix="pq-dlc-verify-") as root:
        root=Path(root)
        for name,data in (("key.der",key),("message",message),("sig",signature)):
            (root/name).write_bytes(data)
        result=subprocess.run(["openssl","pkeyutl","-verify","-rawin","-pubin","-keyform","DER",
                               "-inkey",str(root/"key.der"),"-in",str(root/"message"),"-sigfile",str(root/"sig")],
                              capture_output=True,timeout=10)
        return result.returncode==0


@dataclass(frozen=True)
class Observation:
    # Must come from the trusted local isolated Core adapter, never a client.
    height: int
    genesis: str
    txid: str
    vout: int
    amount: int
    script: bytes
    confirmations: int
    network: str="regtest"


def instruction(terms,outcome,approvals,observation):
    require(outcome in OUTCOMES, "unknown outcome")
    o=observation
    require(o.network=="regtest" and o.genesis==terms.genesis and o.txid==terms.txid and o.vout==terms.vout
            and o.amount==terms.amount and o.script==bytes.fromhex("0020"+terms.script_hash), "funding observation mismatch")
    require(type(o.confirmations) is int and o.confirmations>=1 and type(o.height) is int and o.height>=0, "unconfirmed or invalid observation")
    require(type(approvals) is tuple, "immutable approvals required")
    if outcome=="refund":
        require(o.height>=terms.expiry and not approvals, "refund height or approvals invalid")
    else:
        require(terms.maturity<=o.height<terms.expiry, "outside settlement window")
        require(len(approvals)==3, "three approvals required")
        seen=set()
        for index,sig in approvals:
            require(type(index) is int and 0<=index<4 and index not in seen, "invalid or duplicate oracle index")
            require(verify_slh(terms.oracle_keys[index],terms.message(outcome),sig), "invalid oracle signature")
            seen.add(index)
    plan=terms.plan(outcome)
    return plan, dict(statement_sha256=digest(terms.message(outcome)),template_sha256=digest(plan),
                      deployment=terms.contract_id,payout_sats=terms.amount-terms.fee,rollover_sats=0,fee_sats=terms.fee)


def authorize(registry,terms,outcome,approvals,observe,signer,validator):
    """Trusted service entrypoint. Signer and full Script/template validator are local dependencies.

    Enrollment must set VaultBinding.deployment=terms.contract_id and verify terms
    with both traders. The existing independent fence supplies irreversible claim.
    """
    vault,record,_=registry.open(terms.pool)
    b=vault.binding
    require((b.key_id,b.funding_txid,b.funding_vout,b.witness_script_sha256,b.chain_genesis,b.deployment,b.network)
            ==(terms.pool,terms.txid,terms.vout,terms.script_hash,terms.genesis,terms.contract_id,"regtest"), "contract differs from enrolled binding")
    require(record["sats"]==terms.amount and record["script"]=="0020"+terms.script_hash and record["scheme"]=="pqsb_segwit", "reserve enrollment mismatch")
    plan,ins=instruction(terms,outcome,approvals,observe())
    return registry.authorize(terms.pool,plan,ins,signer,validator)
