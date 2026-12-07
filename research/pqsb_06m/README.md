# PQSB-06M: signed replica receipts and native subprocess qualification

Research-only, draft PR #71. Base 45df75c389c7482a637c7b14376ebb2616cb2894. No Bitcoin signing or witness egress.

## Verified prior evidence

PQSB-06K native and CPU jobs both passed (run 47765392773). Native qualification reported four native proofs, anchor height 144, 40,000,000 endorsed sats and 38.138s total harness time. This is a single throwaway node with five locally controlled synthetic anchors. Native receipt artifact: https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47765392773/artifacts/16036263773. PQSB-06L CPU job passed; its native job was still building upstream at inspection.

## Local replica experiment

quorum_pin.py uses four distinct OpenSSL Ed25519 test keypairs and four separate SQLite databases with the 06L verified-history Pin, using the toy verifier. Each member signs only after its own history transaction commits. Receipt binds membership context (registry, policy, epoch, threshold, sorted public-key fingerprints), sequence, registry digest and full history SHA256. Verify three distinct signatures. Run python3 research/pqsb_06m/quorum_pin.py. Python 3.13.5, OpenSSL 3.5.5, 10/10 tests passed (1.405s final run, 1.554s first run). Final local Git blob c2f33ffb2c363f3673bb7ad42b767da0fee43c8e; SHA256 0633488b73ea67c641b56fb029dcb450be8e0880bc9d8e565565cf3fa37bcb16.

Tests include actual signed quorum, exact retry, changed history/digest/sequence/signature, duplicate votes, stale epoch, one rollback, two rollback negative control, sequential mobile rollback negative control, split vote deadlock, concurrent proposals, invalid extension, restart and catch-up, unsafe epoch reset negative control. Separate files on a single host are not independent fault domains. Ed25519 is classical authentication. No network service, authenticated fresh read, pinned durable membership configuration, Byzantine agreement, key protection, request authorization, actual native replica verification, or safe rotation. Signed historical receipts are not current authorization. Safety for conflicting histories requires a common honest non-equivocating signer at quorum intersection over the lifetime, trusted policy, valid verification and all egress mediated. At most one equivocating identity cumulatively in the four-member fixture. First-write voting can deadlock. Do not add timeout unlocks.

## Native subprocess harness

native_pipeline.py invokes the 06L Python Pin and Verifier through the separately built Rust executable. Before reorg, it requires a derived head, exact retry, restore-required for stale local bytes, and refusal of a changed prefix. After reorg it invokes the Rust executable directly on orphaned evidence and checks that the stored irreversible history is unchanged. In the actual workflow the Rust probe writes only synthetic inputs and authority config into the throwaway datadir and captures JSON receipts. The qualification remains single-node and single-pin; it does not run the four replicas against four native nodes. The new hosted job must succeed before claiming live integration.

Local subprocess smoke used a synthetic executable with one 32-byte extension and an active/orphan marker; both phases passed. This tests wiring only, not actual Char validation. Final harness blob dc28dcecf281d1846755e78728dd83e54b6e477e. The probe and workflow changes are authored but uncompiled locally.

## Advancement gates

Require complete hosted native result at this exact head. Separate independently controlled replica nodes and storage, authenticated authorization policy and immutable membership; prove or use reviewed consensus with safe catch-up, view change, nonrollback exposure history and epoch handover. Validate actual Bitcoin script, outpoint, pool, transaction and witness egress; retain exact witness bytes for recovery. Audit PQ migration and correlated native failures. Preserve fail-closed behavior and no mainnet deployment.
