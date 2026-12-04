// Experimental order and settlement signer. The backup is owned by the caller;
// the loaded signing key remains in a separate, unshared WASM instance.
import {
  concat, hex, intentId, intentPreimageParts, intentV7Id, intentV7PreimageParts,
  spotIntentId, spotIntentPreimageParts, unhex,
} from './crypto.js';

const BACKUP_MAGIC = Uint8Array.of(0x53, 0x48, 0x5a, 0x42, 1); // SHZB
const PUBLIC_MAGIC = '53485a4b01'; // SHZK
const HEADER_BYTES = 14;
const ORDER_ENCODERS = new Map([
  ['perpetual', [intentId, intentPreimageParts]],
  ['option', [intentV7Id, intentV7PreimageParts]],
  ['spot', [spotIntentId, spotIntentPreimageParts]],
]);
const PART_BYTES = new Map([[0x10, 16], [0x11, 16], [0x12, 24], [0x13, 32]]);
export const SHAKE_128F = 0x11;
export const MAX_BACKUP_BYTES = HEADER_BYTES + 3 * 32;

export function createBackup(algorithm, epoch) {
  const n = PART_BYTES.get(algorithm);
  if (!n || typeof epoch !== 'bigint' || epoch < 0n || epoch > 0xffff_ffff_ffff_ffffn) {
    throw new Error('Invalid SLH-DSA profile or epoch');
  }
  const backup = new Uint8Array(HEADER_BYTES + 3 * n);
  backup.set(BACKUP_MAGIC);
  backup[5] = algorithm;
  new DataView(backup.buffer).setBigUint64(6, epoch, false);
  globalThis.crypto.getRandomValues(backup.subarray(HEADER_BYTES));
  return backup;
}

export function describePublicKey(record) {
  if (typeof record !== 'string' || !record.startsWith(PUBLIC_MAGIC) ||
      record.length < 2 * HEADER_BYTES || record.length > 2 * (HEADER_BYTES + 64)) {
    throw new Error('Invalid SLH-DSA public key record');
  }
  const bytes = unhex(record);
  const algorithm = bytes[13];
  const n = PART_BYTES.get(algorithm);
  if (!n || bytes.length !== HEADER_BYTES + 2 * n) throw new Error('Invalid SLH-DSA public key size');
  return { algorithm, epoch: new DataView(bytes.buffer).getBigUint64(5, false), record: hex(bytes) };
}

function policyRecord(policy) {
  return {
    deployment: hex(unhex(policy.deployment, 32)),
    public_key: describePublicKey(policy.public_key).record,
    ...(policy.settlement === true ? { settlement: true } : {}),
    ...(policy.desk_orders === true ? { desk_orders: true } : {}),
  };
}

// A previously observed enrollment is public state. A browser that has seen
// it refuses a missing policy, an older epoch, or a different deployment.
export function selectPolicy(current, pinned) {
  if (!current) {
    if (pinned) throw new Error('The venue no longer reports the pinned SLH-DSA policy');
    return null;
  }
  const live = policyRecord(current);
  if (pinned) {
    const prior = policyRecord(pinned);
    const before = describePublicKey(prior.public_key);
    const after = describePublicKey(live.public_key);
    if (live.deployment !== prior.deployment || after.epoch < before.epoch ||
        (prior.settlement && !live.settlement) ||
        (prior.desk_orders && !live.desk_orders) ||
        (after.epoch === before.epoch && live.public_key !== prior.public_key)) {
      throw new Error('The SLH-DSA policy conflicts with the browser pin');
    }
  }
  return live;
}

let pendingModule;

async function loadModule() {
  const url = new URL('./sign-pq.wasm', import.meta.url);
  if (url.protocol === 'file:') {
    const { readFile } = await import('node:fs/promises');
    return WebAssembly.compile(await readFile(url));
  }
  const response = await fetch(url);
  if (!response.ok) throw new Error('SLH-DSA signer: HTTP ' + response.status);
  return WebAssembly.compile(await response.arrayBuffer());
}

function io(wasm, operation, input) {
  const capacity = wasm.shz_pq_capacity();
  const view = () => new Uint8Array(wasm.memory.buffer, wasm.shz_pq_buf(), capacity);
  try {
    if (input.length > capacity) throw new Error('SLH-DSA input is too large');
    view().set(input);
    const size = wasm[operation](input.length);
    if (size <= 0 || size > capacity) throw new Error('SLH-DSA operation rejected');
    return view().slice(0, size);
  } finally {
    wasm.shz_pq_wipe();
  }
}

export async function orderAuthorization(order, template, policy, market = 'perpetual') {
  const live = policyRecord(policy);
  const encoder = ORDER_ENCODERS.get(market);
  if (!encoder || (market !== 'perpetual' && !live.desk_orders)) throw new Error('No active SLH-DSA policy for this market');
  const [orderId, preimageParts] = encoder;
  const id = await orderId(order, template);
  const domain = new TextEncoder().encode(`Lightninger HFT-06 ${market} intent v1\0`);
  const payload = concat(domain, ...preimageParts(order, template));
  return {
    public_key: live.public_key, deployment: live.deployment, principal: hex(unhex(order.owner, 32)),
    request_id: hex(id), action: order.action === 'cancel' ? 2 : 1, payload_hex: hex(payload),
  };
}

export function settlementAuthorization(pending, owner, policy) {
  const live = policyRecord(policy);
  if (!live.settlement) throw new Error('The active policy has no hybrid settlement');
  const action = { batch_approval: 3, channel_ack: 4, option_ack: 4 }[pending.kind];
  if (action !== 3 && action !== 4) throw new Error('Unsupported settlement signature');
  const message = hex(unhex(pending.message, 32));
  return {
    public_key: live.public_key, deployment: live.deployment, principal: hex(unhex(owner, 32)),
    request_id: message, action, payload_hex: message,
  };
}

class Signer {
  #wasm;
  #publicKey;

  constructor(wasm, publicKey) {
    this.#wasm = wasm;
    this.#publicKey = publicKey;
  }

  get publicKey() { return this.#publicKey; }
  get linearMemoryBytes() { return this.#wasm?.memory.buffer.byteLength ?? 0; }

  close() {
    const wasm = this.#wasm;
    this.#wasm = null;
    if (wasm) wasm.shz_pq_clear();
  }

  async signOrder(order, template, policy, market) {
    return this.#sign(await orderAuthorization(order, template, policy, market));
  }

  signSettlement(pending, owner, policy) {
    return this.#sign(settlementAuthorization(pending, owner, policy));
  }

  signWalletLink(message, owner, policy) {
    const live = policyRecord(policy);
    const digest = hex(unhex(message, 32));
    return this.#sign({
      public_key: live.public_key, deployment: live.deployment, principal: hex(unhex(owner, 32)),
      request_id: digest, action: 5, payload_hex: digest,
    });
  }

  #sign(context) {
    if (!this.#wasm || context.public_key !== this.#publicKey) {
      throw new Error('Unlock the SLH-DSA backup for the active policy');
    }
    const input = concat(
      new Uint8Array(32), unhex(context.deployment, 32), unhex(context.principal, 32),
      unhex(context.request_id, 32), Uint8Array.of(context.action), unhex(context.payload_hex)
    );
    try {
      globalThis.crypto.getRandomValues(input.subarray(0, 32));
      return hex(io(this.#wasm, 'shz_pq_sign', input));
    } finally {
      input.fill(0);
    }
  }
}

export async function restoreSigner(backup) {
  if (!(backup instanceof Uint8Array) || backup.length > MAX_BACKUP_BYTES) {
    throw new Error('Invalid SLH-DSA backup');
  }
  pendingModule ??= loadModule().catch((error) => { pendingModule = undefined; throw error; });
  const wasm = (await WebAssembly.instantiate(await pendingModule, {})).exports;
  try {
    const record = describePublicKey(hex(io(wasm, 'shz_pq_restore', backup))).record;
    return new Signer(wasm, record);
  } catch (error) {
    wasm.shz_pq_clear();
    throw error;
  }
}
