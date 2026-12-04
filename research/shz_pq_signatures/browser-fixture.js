import { bip340Sign, hex, pubkey, randomKey, signIntent, taggedHash, unhex } from '/ui/crypto.js';
import { createBackup, orderAuthorization, restoreSigner, SHAKE_128F } from '/ui/pq_signer.js';

const encoder = new TextEncoder();
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const profiles = [
  ['slh-dsa-shake-128s', 0x10, 7856], ['slh-dsa-shake-128f', 0x11, 17088],
  ['slh-dsa-shake-192s', 0x12, 16224], ['slh-dsa-shake-256s', 0x13, 29792],
];

function demand(value, message) {
  if (!value) throw new Error(message);
}

async function call(path, body) {
  const response = await fetch(path, body === undefined ? {} : {
    method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body),
  });
  return { status: response.status, body: await response.json() };
}

async function api(path, body) {
  const result = await call(path, body);
  if (result.status !== 200) throw new Error(path + ': ' + JSON.stringify(result));
  return result.body;
}

async function eventually(attempt, message) {
  for (let retry = 0; retry < 60; retry++) {
    const result = await attempt();
    if (result) return result;
    await sleep(50);
  }
  throw new Error(message);
}

async function exerciseVenueUi(owner, classical, backup) {
  const frame = document.createElement('iframe');
  localStorage.setItem('shz.venue.key', hex(classical));
  frame.src = '/venue/';
  document.body.append(frame);
  const view = frame.contentWindow;
  const element = (id) => view.document.getElementById(id);
  const account = () => api('/api/account/' + owner);
  try {
    await eventually(() => element('pq-status')?.textContent.includes('enrolled order key'), 'The UI did not show the enrolled policy');
    element('pq-wallet').open = true;
    element('price').value = '100000';
    element('price').dispatchEvent(new view.Event('input'));
    element('go').click();
    await eventually(() => element('omsg').textContent.includes('Unlock the enrolled'), 'The UI did not require an unlocked PQ key');

    const files = new view.DataTransfer();
    files.items.add(new view.File([backup], 'synthetic.shzb'));
    element('pq-backup').files = files.files;
    element('pq-backup').dispatchEvent(new view.Event('change'));
    await eventually(() => element('pq-status').textContent === 'Active order key unlocked', 'UI backup did not unlock the enrolled key');
    element('go').click();
    const post = await eventually(async () => (await account()).open_orders.find((o) => o.status === 'resting'),
      'The UI order did not reach the book');
    view.document.querySelector('#btabs [data-t="orders"]').click();
    const button = await eventually(() => view.document.querySelector(`#bpane [data-cancel="${post.id}"]`),
      'UI cancel control did not appear');
    button.click();
    await eventually(async () => !(await account()).open_orders.some((o) => o.id === post.id), 'UI cancellation did not remove the order');
    element('pq-lock').click();
    demand(element('pq-status').textContent.includes('Unlock the enrolled'), 'Lock left the signer active');
    return { ui_post_id: post.id, ui_cancel_removed_order: true, ui_required_key: true, ui_lock_verified: true };
  } finally {
    frame.remove();
    localStorage.removeItem('shz.venue.key');
    localStorage.removeItem('shz.venue.pq-policy.' + owner);
  }
}

async function placement() {
  const classical = randomKey();
  const oracle = randomKey();
  const backup = createBackup(SHAKE_128F, 1n);
  let signer;
  try {
    signer = await restoreSigner(backup);
    const owner = hex(pubkey(classical));
    const group = hex(pubkey(oracle));
    // Insertion order matches the relay's canonical sorted JSON keys.
    const body = { median_e8: 100_000 * 100_000_000, seq: 1, slot_us: Date.now() * 1000, status: 'VALID' };
    const digest = await taggedHash('SHZ/PUBLIC-RELAY-PACKET/V1', encoder.encode(JSON.stringify(body)));
    const packet = { body, digest: hex(digest), signature: hex(await bip340Sign(digest, oracle)), frost_signers: [] };
    await api('/fixture/start', { owner, public_key: signer.publicKey, group, packet });
    await eventually(async () => (await api('/api/status')).mark, 'Fixture mark did not reach the venue');

    const template = await api('/api/template');
    const draft = await api('/api/register/draft', { owner, kind: 'demo' });
    const ownerSignature = await bip340Sign(unhex(draft.allocation_digest, 32), classical);
    const { account } = await api('/api/register', { draft_id: draft.draft_id, owner_signature: hex(ownerSignature) });
    const policy = account.pq_order;
    demand(policy.public_key === signer.publicKey, 'Venue policy mismatches the restored WASM key');

    const base = {
      owner, channel: account.outpoint, sequence: 1, expires_us: (Date.now() + 20_000) * 1000,
      action: 'post', side: 'short', tier: 'standard', quantity: 100, limit_usd: 100_000,
      leverage_bps: 10000, max_fee_ppm: 0, max_fee_sats: 100, max_mark_age_us: 15_000_000,
    };
    const post = await signIntent(base, template, classical);
    const local = await orderAuthorization(post.intent, template, policy);
    const venue = await api('/api/intent-id', { intent: post.intent });
    demand(venue.id === post.id && venue.pq.request_id === local.request_id &&
      venue.pq.payload_hex === local.payload_hex && venue.pq.deployment === local.deployment &&
      venue.pq.principal === local.principal && venue.pq.action === local.action, 'Order encoding mismatch');
    const bare = await call('/api/intents', { intent: post.intent });
    demand(bare.status === 409, 'Enrolled account accepted a classical-only order');
    const authorization = await signer.signOrder(post.intent, template, policy);
    const admitted = await api('/api/intents', { intent: post.intent, authorization });
    demand(admitted.id === post.id, 'Post receipt identity mismatch');
    const snapshot = () => api('/api/account/' + owner);
    await eventually(async () => (await snapshot()).open_orders.some((o) => o.id === post.id && o.status === 'resting'),
      'The accepted post did not reach the book');
    const cancel = await signIntent({
      ...base, sequence: 2, action: 'cancel', cancel_target: post.id, quantity: 0,
      limit_usd: 0, leverage_bps: 0, max_fee_sats: 0, max_mark_age_us: 0,
    }, template, classical);
    const swapped = await call('/api/intents', { intent: cancel.intent, authorization });
    demand(swapped.status === 409, 'Venue accepted a posting envelope for a cancellation');
    const cancellation = await signer.signOrder(cancel.intent, template, policy);
    const cancelled = await api('/api/intents', { intent: cancel.intent, authorization: cancellation });
    demand(cancelled.id === cancel.id, 'Cancel receipt identity mismatch');
    await eventually(async () => !(await snapshot()).open_orders.some((o) => o.id === post.id),
      'The accepted cancellation did not remove the order');
    const replay = await call('/api/intents', { intent: cancel.intent, authorization: cancellation });
    demand(replay.status === 409, 'Venue accepted an exact cancellation replay');
    const ui = await exerciseVenueUi(owner, classical, backup);
    return {
      base, template, deployment: policy.deployment,
      qualification: {
        profile: 'slh-dsa-shake-128f', post_id: post.id, cancel_id: cancel.id,
        canonical_input_matches: true, post_rested: true, cancellation_removed_order: true,
        classical_only_rejected: bare.status, substituted_envelope_rejected: swapped.status, replay_rejected: replay.status,
        ...ui,
      },
    };
  } finally { signer?.close(); backup.fill(0); classical.fill(0); oracle.fill(0); }
}

async function measure(fixture, samples) {
  const results = [];
  for (const [name, algorithm, signatureBytes] of profiles) {
    const restoreMs = [], signMs = [];
    let linearMemory = 0;
    for (let sample = 0; sample < samples; sample++) {
      const backup = createBackup(algorithm, 1n);
      let signer, recovered;
      try {
        const start = performance.now();
        signer = await restoreSigner(backup);
        restoreMs.push(performance.now() - start);
        const policy = { deployment: fixture.deployment, public_key: signer.publicKey };
        const signing = performance.now();
        const proof = await signer.signOrder({ ...fixture.base, sequence: sample + 20 }, fixture.template, policy);
        signMs.push(performance.now() - signing);
        demand(proof.length / 2 === signatureBytes + 15, 'Wrong authorization envelope size');
        linearMemory = Math.max(linearMemory, signer.linearMemoryBytes);
        if (sample === 0) {
          recovered = await restoreSigner(backup);
          demand(recovered.publicKey === signer.publicKey, 'Backup recovered a different key');
        }
      } finally { signer?.close(); recovered?.close(); backup.fill(0); }
    }
    results.push({
      algorithm: name, samples, restore_ms: restoreMs, sign_and_encode_ms: signMs,
      signature_bytes: signatureBytes, envelope_bytes: signatureBytes + 15,
      peak_wasm_linear_memory_bytes: linearMemory, backup_identity_recovered: true,
    });
  }
  return results;
}

async function measureLegacy(fixture, samples) {
  const keygenMs = [], signMs = [];
  for (let sample = 0; sample < samples; sample++) {
    const generating = performance.now();
    const key = randomKey();
    const owner = hex(pubkey(key));
    keygenMs.push(performance.now() - generating);
    try {
      const signing = performance.now();
      const { intent } = await signIntent({ ...fixture.base, owner, sequence: sample + 20 }, fixture.template, key);
      signMs.push(performance.now() - signing);
      demand(intent.signature.length === 128, 'Wrong BIP340 signature size');
    } finally { key.fill(0); }
  }
  return { algorithm: 'bip340', samples, keygen_ms: keygenMs, sign_intent_and_check_ms: signMs, signature_bytes: 64 };
}

try {
  const { samples } = await api('/fixture/config');
  const fixture = await placement();
  const legacy = await measureLegacy(fixture, samples);
  const profiles = await measure(fixture, samples);
  await api('/fixture/result', { user_agent: navigator.userAgent, qualification: fixture.qualification, legacy, profiles });
} catch (error) {
  await call('/fixture/result', { error: error.stack || error.message });
}
