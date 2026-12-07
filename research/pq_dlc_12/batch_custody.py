"""Research-only adapter over the pinned PQ-DLC-08 custody and Core interfaces."""
from dataclasses import asdict, dataclass
from pathlib import Path
import sys

from batch_template import Payout, serialize, validate_payouts

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'pq_dlc_08'))
from prepared_custody import Policy, prepare, canonical, digest, require, CustodyError
from core_bridge import bind_finalizer

BACKEND = 'EspressoSystems/PQSB@944bc932151ea61bfd4774b6855a36a2b96b62bb'
DOMAIN = b'SHZ/PQ-DLC-12/batch/v1\0'


@dataclass(frozen=True)
class BatchPolicy(Policy):
    payouts: tuple[Payout, ...]

    def __post_init__(self):
        super().__post_init__()
        try:
            validate_payouts(self.payouts, self.amount, self.fee, self.spk.hex())
        except ValueError as exc:
            raise CustodyError(str(exc)) from exc
        require(self.destination == self.payouts[0].destination, 'first payout must match inherited destination')

    @property
    def identity(self):
        return digest(DOMAIN + canonical(dict(backend=BACKEND, policy=asdict(self))))

    def unsigned(self, branch, nonce):
        try:
            return serialize(self.txid, self.vout, self.payouts, self.amount, self.fee,
                             self.spk.hex(), nonce, self.locktime(branch))
        except ValueError as exc:
            raise CustodyError(str(exc)) from exc


def prepare_batch(policy, branch, nonce, check_candidate):
    require(type(policy) is BatchPolicy, 'batch policy required')
    # The inherited Prepared.plan incorporates the new domain-separated policy ID
    # and every unsigned byte. The pinned fence remains keyed to the same pool ID.
    return prepare(policy, branch, nonce, check_candidate)


def bind_batch(policy, store, vault, pool, node, verifier, sc, qtx, pins):
    require(type(policy) is BatchPolicy, 'batch policy required')
    # Existing bridge checks isolated Core, BIP143 parity, branch ownership,
    # candidate predicate, cutoff, consensus, and policy via separate callbacks.
    # A new host-side nonce search must use the actual batch output vector.
    return bind_finalizer(policy, store, vault, pool, node, verifier, sc, qtx, pins)
