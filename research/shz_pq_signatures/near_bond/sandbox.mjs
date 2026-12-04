import { strict as assert } from 'node:assert';
import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { Account, JsonRpcProvider, KeyPair, teraToGas } from 'near-api-js';
import { GenesisAccount, Sandbox } from 'near-sandbox';
import { relayProbe } from './relay_probe.mjs';

const [wasmPath, fixturePath, outputPath, relayBin, memberBin] = process.argv.slice(2);
if (!wasmPath || !fixturePath || !outputPath) throw new Error('expected WASM, proof fixtures and output paths');
if (Boolean(relayBin) !== Boolean(memberBin)) throw new Error('supply both the Rust relay and member binaries');

const wasm = readFileSync(wasmPath);
const fixtures = JSON.parse(readFileSync(fixturePath, 'utf8'));
const masterGenesis = GenesisAccount.createDefault();
const contractId = masterGenesis.accountId;
const accounts = ['oracle-1', 'oracle-2', 'oracle-3', 'oracle-4', 'oracle-5', 'challenger', 'treasury', 'governance'];
const near = 10n ** 24n;
const bond = 2n * near + 1n;
const genesis = accounts.map((name) => {
  const key = KeyPair.fromRandom('ed25519');
  return new GenesisAccount(`${name}.sandbox`, key.getPublicKey().toString(), key.toString(), 20n * near);
});
const members = genesis.slice(0, 5).map((account) => account.accountId);
const treasury = genesis[6].accountId;
const network = Array(32).fill(7);
const sandbox = await Sandbox.start({ version: '2.14.0', config: { additionalAccounts: genesis } });
const receipt = {
  network: 'near-sandbox 2.14.0',
  node: process.version,
  wasm_bytes: wasm.length,
  wasm_sha256: createHash('sha256').update(wasm).digest('hex'),
  synthetic_bond_yocto: bond.toString(),
  rejected: [],
  challenge: [],
};

try {
  assert.equal(new URL(sandbox.rpcUrl).hostname, '127.0.0.1');
  const provider = new JsonRpcProvider({ url: sandbox.rpcUrl });
  const account = (identity) => new Account(identity.accountId, provider, identity.privateKey);
  const master = account(masterGenesis);
  const operators = genesis.slice(0, 5).map(account);
  const challenger = account(genesis[5]);
  const treasuryAccount = account(genesis[6]);
  const governance = account(genesis[7]);
  const view = (method, args = {}) => provider.callFunction({ contractId, method, args });
  const roster = (epoch) => view('roster', { epoch });

  async function raw(signer, methodName, args, deposit = 0n, gas = '80') {
    return signer.callFunctionRaw({ contractId, methodName, args, deposit, gas: teraToGas(gas), waitUntil: 'FINAL' });
  }

  async function call(signer, method, args, deposit, gas) {
    const outcome = await raw(signer, method, args, deposit, gas);
    assert.ok(Object.hasOwn(outcome.status, 'SuccessValue'), JSON.stringify(outcome.status));
    return outcome;
  }

  async function rejects(label, error, signer, method, args, deposit, gas) {
    await assert.rejects(
      () => raw(signer, method, args, deposit, gas),
      (failure) => {
        assert.ok(failure.transactionResult?.status?.Failure, `${label}: ${failure.message}`);
        assert.ok(failure.message.includes(error), `${label}: ${failure.message}`);
        return true;
      },
      label,
    );
    receipt.rejected.push(label);
  }

  function result(outcome) {
    const value = outcome.status.SuccessValue;
    return value ? JSON.parse(Buffer.from(value, 'base64').toString()) : null;
  }

  function receiptGas(outcome) {
    return outcome.receipts_outcome.reduce((sum, entry) => sum + BigInt(entry.outcome.gas_burnt), 0n);
  }

  await master.deployContract(wasm);
  await call(master, 'new', {
    owner: governance.accountId, treasury, network, bond: bond.toString(),
    // Leave room for the relay subprocesses between rotation and the old-epoch proofs.
    funding_blocks: '200', signing_blocks: '500', challenge_blocks: '1200'
  });
  const settings = await view('settings');
  const initialStorage = (await master.getState()).storageUsage;
  assert.deepEqual(settings.deployment, fixtures[0].config.deployment);
  const storage = BigInt(settings.storage_deposit);
  const stageDeposit = BigInt(settings.stage_deposit);
  const args = (fixture) => ({ config: fixture.config, accounts: members });
  const proof = (fixture, epoch = String(fixture.config.epoch)) => ({ epoch, proof_json: JSON.stringify(fixture.proof) });
  const first = fixtures[0];
  const second = fixtures[1];
  const dense = fixtures[2];
  const expiring = fixtures[3];
  const slot = (member) => ({ epoch: '1', member });

  await rejects('non-governance proposal', 'governance only', challenger, 'propose', args(first), storage);
  const duplicate = [...members];
  duplicate[1] = duplicate[0];
  await rejects('duplicate custody account', 'duplicate bond owner', governance, 'propose', { config: first.config, accounts: duplicate }, storage);
  assert.equal(result(await call(governance, 'propose', args(first), storage)), first.fingerprint);
  await rejects('activate unfunded roster', 'unfunded slots', governance, 'activate', { epoch: '1' });
  await rejects('unauthorized bond deposit', 'unauthorized bond owner', operators[1], 'deposit', slot(1), bond);
  await rejects('incorrect bond amount', 'wrong bond amount', operators[0], 'deposit', slot(1), bond - 1n);
  await rejects('challenge an unactivated roster', 'challenge window closed', challenger, 'challenge', proof(first));
  for (const [i, operator] of operators.entries()) {
    await call(operator, 'deposit', slot(i + 1), bond);
  }
  await rejects('duplicate funded deposit', 'slot already funded', operators[0], 'deposit', slot(1), bond);
  await call(governance, 'activate', { epoch: '1' });
  assert.equal((await view('settings')).active, '1');
  const relay = relayBin ? await relayProbe({ sandbox, provider, contractId, wasm, minimumBond: bond, first, relayBin, memberBin }) : null;
  await rejects('withdraw an active bond', 'still locked', operators[1], 'withdraw', { ...slot(2), kind: 'refund' });

  assert.equal(result(await call(governance, 'propose', args(second), storage)), second.fingerprint);
  await rejects('revoked member deposit', 'unauthorized bond owner', operators[4], 'deposit', { epoch: '2', member: 5 }, bond);
  for (const [i, operator] of operators.slice(0, 4).entries()) {
    await call(operator, 'deposit', { epoch: '2', member: i + 1 }, bond);
  }
  await call(governance, 'activate', { epoch: '2' });
  assert.equal((await view('settings')).active, '2');
  relay?.rotated(second);
  assert.equal((await roster('1')).heights.phase, 'dispute');
  await rejects('cross-epoch evidence', 'invalid equivocation', challenger, 'challenge', proof(first, '2'), 0n, '150');
  const exchanged = { first: first.proof.second, second: first.proof.first };
  await rejects('noncanonical evidence', 'invalid equivocation', challenger, 'challenge', { epoch: '1', proof_json: JSON.stringify(exchanged) });
  const corrupt = structuredClone(first.proof);
  const wire = corrupt.second.vote.envelope;
  corrupt.second.vote.envelope = wire.slice(0, -1) + (wire.endsWith('0') ? '1' : '0');
  await rejects('modified signed evidence', 'invalid equivocation', challenger, 'challenge', { epoch: '1', proof_json: JSON.stringify(corrupt) }, 0n, '300');
  assert.equal((await roster('1')).slots[0].deposit.amount, bond.toString());

  async function stagedChallenge(fixture, epoch) {
    const stageArgs = { epoch, signed_json: JSON.stringify(fixture.proof.first) };
    const finishArgs = { epoch, first_decision: fixture.first_decision, signed_json: JSON.stringify(fixture.proof.second) };
    const oldStorage = Number((await master.getState()).storageUsage);
    const stage = await call(challenger, 'stage_vote', stageArgs, stageDeposit, '300');
    assert.equal(result(stage), fixture.first_decision);
    const stageStorage = Number((await master.getState()).storageUsage) - oldStorage;
    assert.ok(stageStorage > 0 && stageStorage <= 256);
    assert.equal((await roster(epoch)).slots[fixture.member - 1].deposit.amount, bond.toString());
    await rejects('restage verified vote', 'vote already staged', challenger, 'stage_vote', stageArgs, stageDeposit, '300');
    await rejects('claim another challenger stage', 'no matching staged vote', treasuryAccount, 'finish_challenge', finishArgs, 0n, '300');
    await rejects('reuse first staged decision', 'invalid equivocation', challenger, 'finish_challenge', { ...finishArgs, signed_json: stageArgs.signed_json }, 0n, '300');
    const bad = structuredClone(fixture.proof.second);
    const signature = bad.vote.envelope;
    bad.vote.envelope = signature.slice(0, -1) + (signature.endsWith('0') ? '1' : '0');
    await rejects('invalid second vote after staging', 'invalid vote signature', challenger, 'finish_challenge', { ...finishArgs, signed_json: JSON.stringify(bad) }, 0n, '300');
    assert.equal((await roster(epoch)).slots[fixture.member - 1].deposit.amount, bond.toString());
    const finish = await call(challenger, 'finish_challenge', finishArgs, 0n, '300');
    const cleared = await call(challenger, 'clear_staged_vote', {
      epoch, member: fixture.member, decision: fixture.first_decision, challenger: challenger.accountId
    });
    assert.equal(result(cleared), false);
    const steps = [stage, finish].map(receiptGas);
    return {
      outcome: finish,
      mode: 'staged',
      call_args_bytes: Buffer.byteLength(JSON.stringify(stageArgs)) + Buffer.byteLength(JSON.stringify(finishArgs)),
      receipt_gas_by_transaction: steps.map(String),
      staged_storage_bytes: stageStorage,
    };
  }

  const cases = [
    [first, 'SLH-DSA-SHAKE-128f', 'event attestation'],
    [second, 'SLH-DSA-SHAKE-256s', '60 KiB mark with a long string'],
    [dense, 'SLH-DSA-SHAKE-128f', '60 KiB mark with a dense array']
  ];
  for (const [fixture, algorithm, statement] of cases) {
    const epoch = String(fixture.config.epoch);
    const input = proof(fixture);
    if (fixture === dense) {
      await rejects('dense mark proof exceeds single-transaction gas', 'Exceeded the prepaid gas', challenger, 'challenge', input, 0n, '300');
    }
    const verified = fixture === dense
      ? await stagedChallenge(fixture, epoch)
      : { outcome: await call(challenger, 'challenge', input, 0n, '300'), mode: 'single' };
    const { outcome, ...details } = verified;
    assert.equal(result(outcome), fixture.evidence_id);
    const current = await roster(epoch);
    const value = current.slots[fixture.member - 1];
    assert.equal(value.deposit.amount, '0');
    assert.equal(value.slash.challenger, genesis[5].accountId);
    assert.equal(value.slash.evidence, fixture.evidence_id);
    assert.equal(BigInt(value.slash.reward.amount), bond / 2n);
    assert.equal(BigInt(value.slash.treasury.amount), bond / 2n + 1n);
    const gas = details.receipt_gas_by_transaction?.reduce((sum, step) => sum + BigInt(step), 0n) ?? receiptGas(outcome);
    receipt.challenge.push({
      epoch, member: fixture.member, algorithm, statement, phase: current.heights.phase, evidence_id: fixture.evidence_id,
      proof_json_bytes: Buffer.byteLength(input.proof_json),
      call_args_bytes: Buffer.byteLength(JSON.stringify(input)),
      receipt_gas: gas.toString(), receipt_tgas: Number(gas) / 1e12, ...details
    });
    if (fixture === second && relay) receipt.bonded_relay = relay.slashed(second);
  }
  await rejects('repeat paid evidence', 'no slashable bond', challenger, 'challenge', proof(first));
  const expiringKey = { ...slot(2), decision: expiring.first_decision, challenger: challenger.accountId };
  assert.equal(result(await call(challenger, 'stage_vote', { epoch: '1', signed_json: JSON.stringify(expiring.proof.first) }, stageDeposit, '300')), expiring.first_decision);
  await rejects('erase another challenger’s live stage', 'staged vote still owned', governance, 'clear_staged_vote', expiringKey);

  async function withdraw(signer, member, kind, amount) {
    const before = await signer.getBalance();
    assert.equal(result(await call(signer, 'withdraw', { ...slot(member), kind })), true);
    const delta = await signer.getBalance() - before;
    assert.ok(delta > amount - near / 100n && delta <= amount, `${kind}: unexpected transfer ${delta}`);
  }

  await rejects('divert challenger credit', 'unauthorized payout', operators[0], 'withdraw', { ...slot(1), kind: 'reward' });
  await rejects('invoke private payout callback', 'private', challenger, 'settle_payout', { ...slot(1), kind: 'reward' });
  await withdraw(challenger, 1, 'reward', bond / 2n);
  await withdraw(treasuryAccount, 1, 'treasury', bond / 2n + 1n);
  await rejects('repeat challenger payout', 'no available payout', challenger, 'withdraw', { ...slot(1), kind: 'reward' });
  const paid = (await roster('1')).slots[0].slash;
  assert.deepEqual(paid.reward, { amount: '0', pending: false });
  assert.deepEqual(paid.treasury, { amount: '0', pending: false });

  const cutoff = Number((await roster('1')).heights.challenge_until);
  const now = (await provider.viewBlock({ finality: 'optimistic' })).header.height;
  const forward = await fetch(sandbox.rpcUrl, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ id: 'deadline', jsonrpc: '2.0', method: 'sandbox_fast_forward', params: { delta_height: Math.max(cutoff - now + 2, 1) } })
  }).then((response) => response.json());
  assert.equal(forward.error, undefined, JSON.stringify(forward));
  assert.equal((await roster('1')).heights.phase, 'expired');
  await rejects('proof after the dispute window', 'challenge window closed', challenger, 'challenge', proof(first));
  await rejects('finish staged proof after the dispute window', 'challenge window closed', challenger, 'finish_challenge', {
    epoch: '1', first_decision: expiring.first_decision, signed_json: JSON.stringify(expiring.proof.second)
  });
  assert.equal(result(await call(governance, 'clear_staged_vote', expiringKey)), true);
  await withdraw(operators[1], 2, 'refund', bond);
  assert.deepEqual((await roster('1')).slots[1].deposit, { amount: '0', pending: false });
  receipt.payouts_verified = ['challenger', 'treasury', 'expired innocent bond'];
  receipt.escrow_storage_bytes = Number((await master.getState()).storageUsage) - Number(initialStorage);
  assert.ok(receipt.escrow_storage_bytes > 0 && receipt.escrow_storage_bytes <= 2 * 4096);
  writeFileSync(outputPath, JSON.stringify(receipt, null, 2) + '\n');
  console.log(JSON.stringify(receipt, null, 2));
} catch (error) {
  console.error(error.stack);
  process.exitCode = 1;
} finally {
  await sandbox.tearDown();
}
