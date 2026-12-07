"""Bind Finalizer to existing local Core, qsb2 and PQ-DLC-06/07 objects.

Only use a pinned upstream source and an isolated regtest node/verifier.
The live cryptographic/consensus integration must still be tested on that host.
"""
from decimal import Decimal
from prepared_custody import Observation, Finalizer, require, check_prepared


def isolated(node):
    net = node.call("getnetworkinfo")
    require(net.get("networkactive") is False and net.get("connections") == 0,
            "Core RPC must be local to the isolated regtest boundary")


def observe_core(node, policy):
    isolated(node)
    tip = node.call("getblockchaininfo")
    require(tip.get("chain") == "regtest", "Core is not regtest")
    genesis = node.call("getblockhash", 0)
    u = node.call("gettxout", policy.txid, policy.vout, True)
    require(isinstance(u, dict), "funding output missing or mempool spent")
    value = Decimal(str(u["value"])) * 100_000_000
    require(value.is_finite() and value == value.to_integral_value(), "invalid Core satoshi value")
    after = node.call("getblockchaininfo")
    require(tip.get("bestblockhash") and tip["bestblockhash"] == u.get("bestblock") == after.get("bestblockhash") and tip["blocks"] == after["blocks"], "tip changed while observing funding")
    isolated(node)
    return Observation(genesis, policy.txid, policy.vout, bytes.fromhex(u["scriptPubKey"]["hex"]), int(value), after["blocks"], u["confirmations"])


def accept_core(node, raw):
    isolated(node)
    require(node.call("getblockchaininfo").get("chain") == "regtest", "Core is not regtest")
    result = node.call("testmempoolaccept", [raw.hex()])
    return isinstance(result, list) and len(result) == 1 and isinstance(result[0], dict) and result[0].get("allowed") is True


def bind_finalizer(policy, store, vault, pool, node, verifier, sc, qtx, pins):
    """The caller supplies actual pinned split_collateral/qsb2 modules and objects.

    No full witness is built by the readiness callback; private predicate
    verification may create ephemeral signature components, as upstream does.
    """
    expected_branch = "settle" if policy.role == "beneficiary" else "refund"
    expected_hash = vault.hash_settle if policy.role == "beneficiary" else vault.hash_recover
    require(vault.mode == policy.mode and tuple(vault.limits) == policy.limits and vault.k == policy.pins and vault.expiry == policy.expiry, "vault parameters mismatch")
    require(vault.maturity_cltv == (policy.maturity if policy.maturity_gate else None), "vault maturity mismatch")
    require((expected_hash.hex() if expected_hash is not None else None) == policy.oracle_hash, "vault oracle hash mismatch")
    require(pool.pool_id == policy.pool and vault.verify_branch_ownership(expected_branch, pool), "pool ownership mismatch")
    require(vault.counted_ops <= 201 and vault.spk == policy.spk and vault.cross_check_upstream_separators() is True, "vault resource or separator mismatch")

    def derive(c):
        check_prepared(policy, c)
        require(vault.verify_branch_ownership(c.branch, pool), "prepared branch not owned")
        tx = qtx.parse_tx(c.unsigned)
        require(tx.serialize(False) == c.unsigned, "unsigned serialization mismatch")
        require(vault.verify_bip143_parity(tx, 0, policy.amount).get("all_exact_match") is True, "BIP143 parity failed")
        sol = sc._try_full_input_solution(vault, pool.lock, tx, 0, policy.amount)
        require(sol is not None, "prepared predicate mismatch")
        got = pins.picks(pool.lock.n, pool.lock.k, [j for j, _ in sol])
        require(got is not None and got is not False, "pins not satisfied")
        _, tags = got
        arr = pins.arrangements(pool.lock.n, pool.lock.h, pool.lock.k, [j for j, _ in sol], tags)
        require(arr <= pool.lock.cutoff, "arrangement cutoff exceeded")
        return tx, sol

    def check(c):
        derive(c)
        return True

    def assemble(c, secret):
        tx, sol = derive(c)
        witness, _ = vault.build_witness(branch=c.branch, pool=pool, tx=tx, input_index=0, amount=policy.amount, sol=sol, oracle_secret=secret)
        tx.inputs[0].witness = witness
        return tx.serialize()

    return Finalizer(policy, store, vault.script, lambda: observe_core(node, policy), check, assemble,
                     lambda raw, spk, sats: sc.verify_consensus_input(verifier, raw.hex(), spk, sats, 0),
                     lambda raw: accept_core(node, raw))
