# Durable outbound Lightning authorization (SHZ-LNCAP-02)

The new `shz_ldk::durable_capability::DurablePaymentGate` is an independent
host-only authorization journal for outbound payments. It does not change the
existing onchain derivatives engine or the LDK clearing lane's settlement
protocol. The simple in-memory CapabilityGate remains a test helper.

## Host contract

* The operator provisions exactly one journal per immutable grant scope:
  principal, authenticated agent, grant ID, full Lightning node identity,
  expiry and lifetime msat budget (amount plus maximum fees).
* The host validates invoice signature, payee, payment hash, amount and
  expiry using its own node. Only then reserve the decoded intent. The host
  binds the executing node/wallet to the grant outside this module.
* `dispatch_once` fsyncs the unique claim before invoking the trusted
  transport closure. A returned RPC error, lost response, crash after claim
  or absent recent-payment entry leaves the attempt claimed and budget held.
  Never infer failure or submit another payment from these observations.
* Reconcile a claimed attempt with the trusted node's terminal payment ID,
  hash and verified debit. Knowledge of a sender-generated keysend preimage
  does not independently prove a payment. Use
  `record_settlement` or `record_confirmed_failure` only after authenticated
  terminal evidence. Authentic excess fees/amount freeze new activity while
  recording the debit. Explicit revocation blocks future claims; it does not
  undo a payment already submitted.
* A duplicate payment hash or attempt ID remains consumed even after
  cancellation or definitive failure. Reserved attempts alone can be
  cancelled before dispatch.

The journal uses length-framed JSON and SHA256-linked frames, with fsync
before exposing a transition. Replay checks the expected immutable scope,
frame chain, and transition invariants. Torn or corrupt files fail closed;
there is no automatic repair or budget reset. A create-new writer lock
prevents concurrent owners of the same path. After a crash, the operator must
establish that the previous writer is dead before removing the stale lock.
Unix creation also fsyncs the containing directory; power-loss and filesystem
semantics on Windows require dedicated testing. The journal must be on an
operator-owned filesystem and its tip checkpointed externally for rollback
or whole-file replacement detection. A hash chain alone is not authentication.

## Integration status

`dispatch_once` is the adapter seam for a trusted host transport. It is
exercised with a synthetic RPC timeout. The current `LdkNode::pay` is a
direct-lane keysend path used by `LdkSettlement`; it is not a general invoice
RPC. No new public payment route, live invoice decoder, agent credential
issuance, keysend capability, or production network request is introduced
here. A later host integration must bind the journal to a specific node,
validated invoice, terminal payment ID and monitor evidence before enabling
agent payments, and test real process-kill recovery in regtest.

```bash
cargo test -p shz-ldk --lib durable_capability
```

## SHZ-LNCAP-03 regtest recovery coverage

The test-only direct LDK lane now exercises the durable authority journal
with a real isolated Bitcoin Core regtest payment. The caller loses the
successful transport reply, reopens the claimed journal, rejects a duplicate
dispatch, and records settlement only after verifying the terminal payment
ID/hash and exact balance changes in both current persisted monitors. A
separate child-process fixture exits without destructors before or after
claim, verifies stale-lock refusal, and reopens only after the child exits.
These are two distinct tests, not a claim of killing a live LDK node during
a journal-authorized payment. The public venue and invoice RPC remain
unchanged. Scope authentication, external anti-rollback checkpoints,
node/wallet identity binding and cross-grant replay protection remain
production host requirements.

```bash
cargo test --locked -p shz-ldk --test capability_process_crash
SHZ_BITCOIND=/path/to/bitcoind cargo test --locked -p shz-ldk --test regtest_settlement ldk_capability_reconciles_lost_response_from_durable_monitors -- --ignored --nocapture
```

## SHZ-LNCAP-04: independent checkpoint boundary

`CheckpointedPaymentGate` wraps the journal with an operator-supplied
`IndependentTipStore`. Provision the genesis tip in an independently durable,
rollback-resistant store, keyed by the authenticated immutable grant scope.
Opening requires equality with its current tip. Each successful reserve,
claim, cancel, terminal observation and revocation advances the checkpoint
by compare-and-swap before returning success. The transport callback runs
only after the claimed state is both fsynced and independently anchored.

If either store disagrees or the external CAS fails, stop. The journal can
be ahead of the checkpoint (including an ambiguous external write result);
never auto-truncate it or replace the independent checkpoint with the local
tip. Reconcile against the independent service and trusted payment evidence
before any further dispatch. There is no automatic recovery, external store
implementation, network endpoint or signing change. The ordinary journal
API remains available for offline tests; a production host must use the
checkpointed API consistently, enforce one journal per authenticated grant,
and bind executing wallet and node identity separately. A mock independent
store validates the boundary, not the durability of a real external service.
