"""Synthetic-only batch transaction template; no signing, keys or network."""
from dataclasses import dataclass
import struct

MAX_MONEY = 21_000_000 * 100_000_000
MAX_PAYOUTS = 32
DUST = 330


def require(ok, message):
    if not ok:
        raise ValueError(message)


def hex32(x):
    return type(x) is str and len(x) == 64 and all(c in '0123456789abcdef' for c in x)


@dataclass(frozen=True)
class Payout:
    destination: str
    amount: int


def validate_payouts(payouts, amount, fee, funding_script):
    require(type(amount) is int and 0 < amount <= MAX_MONEY, 'invalid input amount')
    require(type(fee) is int and 0 < fee < amount, 'invalid fee')
    require(type(funding_script) is str and funding_script.startswith('0020') and hex32(funding_script[4:]), 'invalid funding script')
    require(type(payouts) is tuple and 1 <= len(payouts) <= MAX_PAYOUTS, 'invalid payout count')
    seen = set()
    total = 0
    for p in payouts:
        require(type(p) is Payout, 'invalid payout record')
        require(type(p.destination) is str and p.destination.startswith('0020') and hex32(p.destination[4:]), 'P2WSH payout required')
        require(p.destination != funding_script and p.destination not in seen, 'duplicate or funding destination')
        require(type(p.amount) is int and DUST <= p.amount <= MAX_MONEY, 'invalid payout amount')
        seen.add(p.destination)
        total += p.amount
    require(total == amount - fee, 'payout sum does not match input minus fee')


def serialize(txid, vout, payouts, amount, fee, funding_script, nonce, locktime):
    require(hex32(txid), 'invalid funding txid')
    require(type(vout) is int and 0 <= vout < 2**32, 'invalid vout')
    require(type(nonce) is bytes and len(nonce) == 32, 'invalid nonce')
    require(type(locktime) is int and 0 <= locktime < 500_000_000, 'invalid height locktime')
    validate_payouts(payouts, amount, fee, funding_script)
    # Counts and all script lengths remain below 253: single-byte CompactSize.
    outputs = b''.join(struct.pack('<Q', p.amount) + b'\x22' + bytes.fromhex(p.destination) for p in payouts)
    raw = (struct.pack('<I', 2) + b'\x01' + bytes.fromhex(txid)[::-1] + struct.pack('<I', vout)
           + b'\x00\xfe\xff\xff\xff' + bytes([len(payouts)+1]) + outputs
           + bytes(8) + b'\x22\x6a\x20' + nonce + struct.pack('<I', locktime))
    require(parse(raw) == (txid, vout, payouts, nonce, locktime), 'independent parser disagreement')
    return raw


def parse(raw):
    """Independent strict parser for the deliberately narrow unsigned template."""
    require(type(raw) is bytes and 137 <= len(raw) <= 137+43*(MAX_PAYOUTS-1), 'invalid unsigned length')
    at = 0

    def take(n):
        nonlocal at
        require(at+n <= len(raw), 'truncated transaction')
        item = raw[at:at+n]
        at += n
        return item

    def integer(n):
        return int.from_bytes(take(n), 'little')

    require(integer(4) == 2 and integer(1) == 1, 'invalid version or input count')
    txid, vout = take(32)[::-1].hex(), integer(4)
    require(integer(1) == 0 and integer(4) == 0xfffffffe, 'invalid scriptSig or sequence')
    count = integer(1)
    require(2 <= count <= MAX_PAYOUTS+1, 'invalid output count')
    payouts = []
    seen = set()
    total = 0
    for _ in range(count-1):
        amount = integer(8)
        require(DUST <= amount <= MAX_MONEY and integer(1) == 34, 'invalid output')
        script = take(34)
        require(script[:2] == b'\x00\x20' and script not in seen, 'invalid or duplicate payout script')
        seen.add(script)
        total += amount
        require(total <= MAX_MONEY, 'output sum exceeds MAX_MONEY')
        payouts.append(Payout(script.hex(), amount))
    require(integer(8) == 0 and integer(1) == 34 and take(2) == b'\x6a\x20', 'invalid nonce output')
    nonce, locktime = take(32), integer(4)
    require(at == len(raw) and locktime < 500_000_000, 'trailing bytes or invalid locktime')
    return txid, vout, tuple(payouts), nonce, locktime


def check_exact(raw, txid, vout, payouts, amount, fee, funding_script, nonce, locktime):
    """Binding check, not a Bitcoin consensus verifier or authorizer."""
    expected = serialize(txid, vout, payouts, amount, fee, funding_script, nonce, locktime)
    require(type(raw) is bytes and raw == expected, 'frozen transaction mismatch')
    return True
