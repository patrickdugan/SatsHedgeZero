import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';
import test from 'node:test';
import { hex, unhex } from '../crypto.js';
import { createBackup, describePublicKey, orderAuthorization, restoreSigner, selectPolicy, settlementAuthorization, SHAKE_128F } from '../pq_signer.js';

function fixture() {
  const owner = '2a'.repeat(32);
  const template = {
    scope: { network: '11'.repeat(32), epoch: 1, policy: '12'.repeat(32) },
    router: 1, tariff_version: 1, execution_policy: '13'.repeat(32),
  };
  const order = {
    owner, channel: { txid: 'a1'.repeat(32), vout: 0 }, sequence: 2, expires_us: 4,
    action: 'post', side: 'long', tier: 'standard', quantity: 3, limit_usd: 100_000,
    leverage_bps: 10_000, max_fee_ppm: 1, max_fee_sats: 10, max_mark_age_us: 1000,
  };
  return { order, template };
}

test('restoration recovers the same public record and can authorize a cancellation', async () => {
  const backup = createBackup(SHAKE_128F, 9n);
  let first, second;
  try {
    first = await restoreSigner(backup);
    second = await restoreSigner(backup);
    assert.equal(first.publicKey, second.publicKey);
    assert.equal(describePublicKey(first.publicKey).epoch, 9n);
    assert.equal(describePublicKey(first.publicKey).algorithm, SHAKE_128F);
    assert.equal(backup.length, 62);
    const { order, template } = fixture();
    const policy = { deployment: 'a2'.repeat(32), public_key: first.publicKey };
    const proof = await first.signOrder({ ...order, action: 'cancel' }, template, policy);
    assert.equal(proof.length / 2, 17_103);
    assert.ok(proof.startsWith('53485a530100000000000000090111'));
    const wrongKey = first.publicKey.slice(0, -2) + (first.publicKey.endsWith('00') ? '01' : '00');
    await assert.rejects(first.signOrder(order, template, { ...policy, public_key: wrongKey }), /Unlock/);
    first.close();
    await assert.rejects(first.signOrder(order, template, policy), /Unlock/);
    const independentlyRestored = await second.signOrder({ ...order, sequence: 5 }, template, policy);
    assert.notEqual(independentlyRestored, proof);
  } finally {
    first?.close();
    second?.close();
    backup.fill(0);
  }
});

test('the public policy pin refuses rollback, missing enrollment and deployment substitution', () => {
  const record = (epoch, tail = '77') => '53485a4b01' + epoch.toString(16).padStart(16, '0') + '11' + tail.repeat(32);
  const first = { deployment: '11'.repeat(32), public_key: record(2) };
  const rotated = { ...first, public_key: record(3) };
  assert.deepEqual(selectPolicy(rotated, first), rotated);
  assert.throws(() => selectPolicy(null, first), /pinned/);
  assert.throws(() => selectPolicy(first, rotated), /conflicts/);
  assert.throws(() => selectPolicy({ ...first, deployment: '22'.repeat(32) }, first), /conflicts/);
  assert.throws(() => selectPolicy({ ...first, public_key: record(2, '66') }, first), /conflicts/);
  assert.throws(() => selectPolicy(rotated, { ...first, settlement: true }), /conflicts/);
  assert.throws(() => selectPolicy(rotated, { ...first, desk_orders: true }), /conflicts/);
});

test('the WASM signer authorizes option and spot posts, takes, and cancels with distinct canonical payloads', async () => {
  const backup = createBackup(SHAKE_128F, 13n);
  const signer = await restoreSigner(backup);
  try {
    const policy = { deployment: 'a2'.repeat(32), public_key: signer.publicKey, desk_orders: true };
    for (const [market, file] of [['option', 'options_vector.json'], ['spot', 'spot_vector.json']]) {
      const template = JSON.parse(await readFile(new URL(file, import.meta.url), 'utf8'));
      for (const { id, intent } of template.intents) {
        const context = await orderAuthorization(intent, template, policy, market);
        assert.equal(context.request_id, id);
        assert.equal(context.principal, intent.owner);
        assert.equal(context.action, intent.action === 'cancel' ? 2 : 1);
        assert.ok(new TextDecoder().decode(unhex(context.payload_hex)).startsWith(`Lightninger HFT-06 ${market} intent v1\0`));
        const proof = await signer.signOrder(intent, template, policy, market);
        assert.equal(proof.length, 34_206);
      }
      await assert.rejects(signer.signOrder(template.intents[0].intent, template, { ...policy, desk_orders: false }, market), /No active/);
    }
  } finally {
    signer.close();
    backup.fill(0);
  }
});

test('the real WASM signer authorizes the exact pending approval and ack digests', async () => {
  const backup = createBackup(SHAKE_128F, 12n);
  const signer = await restoreSigner(backup);
  try {
    const { order } = fixture();
    const policy = { deployment: 'a2'.repeat(32), public_key: signer.publicKey, settlement: true };
    const message = '2b'.repeat(32);
    const approval = { kind: 'batch_approval', message };
    const ack = { kind: 'channel_ack', message };
    const option = { kind: 'option_ack', message };
    assert.deepEqual(settlementAuthorization(approval, order.owner, policy), {
      deployment: policy.deployment, public_key: policy.public_key, principal: order.owner,
      request_id: message, payload_hex: message, action: 3,
    });
    assert.equal(settlementAuthorization(ack, order.owner, policy).action, 4);
    assert.equal(settlementAuthorization(option, order.owner, policy).action, 4);
    for (const pending of [approval, ack, option]) {
      assert.equal(signer.signSettlement(pending, order.owner, policy).length, 34_206);
    }
    assert.throws(() => signer.signSettlement(approval, order.owner, { ...policy, settlement: false }), /no hybrid/);
    assert.throws(() => signer.signSettlement({ kind: 'unsupported', message }, order.owner, policy), /Unsupported/);
  } finally {
    signer.close();
    backup.fill(0);
  }
});

test('the WASM exchange erases input on rejection and clears the loaded key', async () => {
  const bytes = await readFile(new URL('../sign-pq.wasm', import.meta.url));
  const { instance } = await WebAssembly.instantiate(bytes, {});
  const wasm = instance.exports;
  const io = () => new Uint8Array(wasm.memory.buffer, wasm.shz_pq_buf(), wasm.shz_pq_capacity());
  const backup = createBackup(SHAKE_128F, 1n);
  try {
    io().set(backup);
    const length = wasm.shz_pq_restore(backup.length);
    assert.equal(length, 46);
    assert.equal(describePublicKey(hex(io().subarray(0, length))).epoch, 1n);
    assert.ok(io().subarray(length).every((value) => value === 0));
    io().fill(77, 0, 128);
    assert.equal(wasm.shz_pq_sign(128), 0);
    assert.ok(io().every((value) => value === 0));
    io().fill(4, 0, 129);
    assert.equal(wasm.shz_pq_sign(129), 0);
    assert.ok(io().every((value) => value === 0));
    wasm.shz_pq_clear();
    io().fill(1, 0, 129);
    assert.equal(wasm.shz_pq_sign(129), 0);
    assert.ok(io().every((value) => value === 0));
  } finally {
    wasm.shz_pq_clear();
    backup.fill(0);
  }
});
