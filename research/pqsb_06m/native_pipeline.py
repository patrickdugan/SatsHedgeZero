"""Private-regtest qualification of Python Pin -> Rust native verifier subprocess."""
import argparse
import json
import subprocess
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pqsb_06l"))

from verified_pin import Denied, Pin, Verifier, ZERO


def require(ok, label):
    if not ok:
        raise RuntimeError(label)


def run(a):
    genesis=a.genesis.read_bytes();candidate=a.candidate.read_bytes()
    verifier=Verifier(a.verifier,a.config)
    pin=Pin(a.db,genesis,verifier)
    expected=(a.sequence,a.digest,candidate)
    if a.phase=='before-reorg':
        pin.provision()
        require(pin.reconcile(candidate)[0]=='verify-pending-extension','pending state')
        require(pin.advance(candidate)==('advanced',a.sequence,a.digest),'derived head')
        require(pin.read()==expected,'stored history')
        require(pin.advance(candidate)==('exact-retry',a.sequence,a.digest),'exact retry')
        require(pin.reconcile(genesis)[0]=='restore-required','stale worker')
        mutated=bytearray(candidate);mutated[0]^=1
        try:pin.advance(bytes(mutated))
        except Denied:pass
        else:raise RuntimeError('mutated prefix accepted')
        return {'native_subprocess_advance':True,'exact_retry':True,'stale_local_recovery':True,
                'mutated_prefix_refused':True,'sequence':a.sequence,'digest':a.digest}
    # Same authority, same evidence, now orphaned. Revalidate through the real
    # subprocess, without erasing the irreversible historical pin.
    require(pin.read()==expected,'history lost across reorg')
    try:verifier(genesis,candidate,0,ZERO)
    except subprocess.CalledProcessError:pass
    else:raise RuntimeError('orphaned native extension accepted')
    require(pin.read()==expected,'pin changed after reorg')
    return {'orphaned_native_extension_refused':True,'pinned_history_preserved':True,
            'sequence':a.sequence,'digest':a.digest}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--phase',choices=('before-reorg','after-reorg'),required=True)
    for name in ('genesis','candidate','verifier','config','db'):
        p.add_argument('--'+name,type=Path,required=True)
    p.add_argument('--sequence',type=int,required=True);p.add_argument('--digest',required=True)
    print(json.dumps(run(p.parse_args()),sort_keys=True))
