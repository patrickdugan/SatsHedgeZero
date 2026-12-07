"""Generate a separate worker from exact pinned source; never edit inherited files."""
from pathlib import Path
import hashlib
import sys

PINS = {
    'pqsb_01/nonce_search.cu':'039de0dfa533c80677bf37e445b52509de2dc993',
    'pq_dlc_07/persistent_seeded_nonce.cu':'7ba5d66612d973508c53fb459b1f05331ef8ba5e',
}


def git_blob(data):
    return hashlib.sha1(b'blob '+str(len(data)).encode()+b'\0'+data).hexdigest()


def replace_once(src,old,new):
    if src.count(old)!=1:
        raise ValueError('source shape mismatch: '+old)
    return src.replace(old,new,1)


def transform(lib,worker):
    lib=replace_once(lib,'uint8_t outputs[256];','uint32_t output_mid[8];\n    uint8_t outputs[128];')
    lib=replace_once(lib,'uint32_t w[64], st[8];','uint32_t w[32], st[8];')
    lib=replace_once(lib,'sha256_init(st);\n    for (uint32_t b = 0; b < j->out_blocks;',
                     'for (int i = 0; i < 8; ++i) st[i] = j->output_mid[i];\n    for (uint32_t b = 0; b < j->out_blocks;')
    lib=replace_once(lib,'"PQSB256\\0"','"PQSB13\\0\\0"')
    lib=replace_once(lib,'j->out_blocks > 4','j->out_blocks > 2')
    lib=replace_once(lib,'rd(f, j->outputs, j->out_blocks*64);','rd(f, j->output_mid, 32);\n    rd(f, j->outputs, j->out_blocks*64);')
    worker=replace_once(worker,'#include "../pqsb_01/nonce_search.cu"','#include "nonce_search_batch.cu"')
    worker=replace_once(worker,'protocol=seeded-v1','protocol=batch-seeded-v1')
    return lib,worker


def generate(research,out):
    sources=[]
    for name,sha in PINS.items():
        data=(research/name).read_bytes()
        if git_blob(data)!=sha:
            raise ValueError('source blob mismatch: '+name)
        sources.append(data.decode('utf8'))
    lib,worker=transform(*sources)
    out.mkdir(parents=True,exist_ok=False)
    (out/'nonce_search_batch.cu').write_text(lib,encoding='utf8')
    (out/'persistent_batch.cu').write_text(worker,encoding='utf8')


if __name__=='__main__':
    if len(sys.argv)!=2:
        raise SystemExit('usage: build_worker.py <new-output-directory>')
    generate(Path(__file__).resolve().parents[1],Path(sys.argv[1]))
