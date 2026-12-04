import { strict as assert } from 'node:assert';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { copyFileSync, existsSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { baseEncode } from 'near-api-js';

export async function relayProbe({ sandbox, provider, contractId, wasm, minimumBond, first, relayBin, memberBin }) {
  const dir = mkdtempSync(join(sandbox.homeDir, 'relay-probe-'));
  function write(name, value) {
    const path = join(dir, name);
    writeFileSync(path, JSON.stringify(value));
    return path;
  }
  function run(bin, args, expected) {
    const process = spawnSync(bin, args, { encoding: 'utf8', timeout: 40_000, maxBuffer: 1024 * 1024 });
    assert.ifError(process.error);
    if (expected) {
      assert.equal(process.status, 1, args[0]);
      assert.ok(process.stderr.includes(expected), `${args[0]}: ${process.stderr.trim()}`);
      return;
    }
    assert.equal(process.status, 0, `${args[0]}: ${process.stderr.trim()}`);
    return process.stdout ? JSON.parse(process.stdout) : null;
  }
  const relay = (args, expected) => run(relayBin, args, expected);
  const member = (args, expected) => run(memberBin, args, expected);
  const head = (await provider.viewBlock({ finality: 'final' })).header;
  const config = {
    rpc_url: sandbox.rpcUrl,
    account: contractId,
    code_hash: baseEncode(createHash('sha256').update(wasm).digest()),
    deployment: first.config.deployment,
    minimum_block: { height: head.height, hash: head.hash },
    max_final_age_us: 30_000_000,
    minimum_bond_yocto: minimumBond.toString(),
  };
  const pin = write('near-pin.json', config);
  const journal = join(dir, 'relay.wal');
  const checkpoint = write('cursor.json', { seq: 0, slot_us: 0, digest: Array(32).fill(0) });
  const receipt = { accepted: [], rejected: [] };
  function reject(label, bin, args, expected) {
    run(bin, args, expected);
    receipt.rejected.push(label);
  }
  function voterPaths(fixture, slot) {
    const epoch = fixture.config.epoch;
    const journal = join(dir, `member-${slot}.wal`);
    const seeds = join(dir, `seed-${epoch}-${slot}`);
    // The escrow proof generator uses these public seeds for laboratory keys.
    writeFileSync(seeds, Buffer.alloc(epoch === 1 ? 48 : 96, 10 * epoch + slot - 1), { mode: 0o600 });
    return { journal, seeds };
  }
  function assemble(fixture, statement, slots) {
    const epoch = fixture.config.epoch;
    const statementFile = write(`statement-${statement.body.seq}.json`, statement);
    const roster = write(`roster-${epoch}.json`, fixture.config);
    const votes = slots.map((slot) => {
      const { journal, seeds } = voterPaths(fixture, slot);
      if (!existsSync(journal)) member(['init-bonded', pin, String(slot), journal]);
      const vote = member(['vote-bonded', pin, String(slot), journal, seeds, statementFile]);
      return write(`vote-${epoch}-${statement.body.seq}-${slot}.json`, vote);
    });
    return relay(['assemble', roster, statementFile, ...votes]);
  }
  function statement(seq, previous) {
    return {
      kind: 'mark',
      body: {
        schema: 'shz-public-relay/v1', market: 'BTC/USD', data_class: 'public_delayed',
        seq, slot_us: Date.now() * 1_000, previous, status: 'VALID', median_e8: 100_000_000,
      },
    };
  }
  function accept(packet, minimum) {
    const input = write('incoming.json', packet);
    const observed = relay(['accept-bonded', pin, journal, input, minimum]);
    const tip = write(`tip-${observed.cursor.seq}.json`, observed.tip);
    const recovered = relay(['latest-bonded', pin, journal, tip]);
    assert.deepEqual(recovered.packet, packet);
    assert.deepEqual(recovered.cursor, observed.cursor);
    assert.deepEqual(recovered.tip, observed.tip);
    receipt.accepted.push({
      seq: observed.cursor.seq, roster: packet.quorum.roster,
      members: packet.quorum.votes.map((vote) => vote.member), tip: observed.tip,
    });
    return { cursor: observed.cursor, tip };
  }

  const state = relay(['bonded-roster', pin]);
  assert.equal(state.active.fingerprint, first.fingerprint);
  assert.deepEqual(state.active.bonded, [true, true, true, true, true]);
  const wrongPin = write('wrong-code.json', { ...config, code_hash: baseEncode(Buffer.alloc(32, 12)) });
  reject('substituted escrow code pin', relayBin, ['bonded-roster', wrongPin], 'code hash or deployment differs');
  const initialTip = write('initial-tip.json', relay(['init-bonded', pin, checkpoint, journal, '300000000']));
  const mark1 = statement(1, '00'.repeat(32));
  const opened = accept(assemble(first, mark1, [1, 2, 3]), initialTip);
  const backup = join(dir, 'before-rotation.wal');
  copyFileSync(journal, backup);
  const mark2 = statement(2, Buffer.from(opened.cursor.digest).toString('hex'));
  const retiredPacket = write('retired-epoch.json', assemble(first, mark2, [1, 2, 3]));
  let rotated;
  let mark3;
  let slashPacket;

  return {
    rotated(second) {
      const state = relay(['bonded-roster', pin]);
      assert.equal(state.active.fingerprint, second.fingerprint);
      assert.deepEqual(state.active.bonded, [true, true, true, true, false]);
      reject('retired roster certificate', relayBin,
        ['accept-bonded', pin, journal, retiredPacket, opened.tip], 'different oracle roster');
      const rejected = relay(['latest-bonded', pin, journal, opened.tip]);
      assert.equal(rejected.cursor.seq, 1);
      assert.equal(rejected.observed_roster.epoch, 2);
      const watermark = write('rotated-watermark.json', rejected.tip);
      rotated = accept(assemble(second, mark2, [1, 2, 3]), watermark);
      reject('rolled-back mark journal', relayBin,
        ['latest-bonded', pin, backup, rotated.tip], 'behind the independently retained tip');
      reject('revoked member', memberBin,
        ['init-bonded', pin, '5', join(dir, 'revoked.wal')], 'no active bond');
      mark3 = statement(3, Buffer.from(rotated.cursor.digest).toString('hex'));
      slashPacket = write('before-slash.json', assemble(second, mark3, [1, 2, 3]));
    },
    slashed(second) {
      const state = relay(['bonded-roster', pin]);
      assert.equal(state.active.fingerprint, second.fingerprint);
      assert.deepEqual(state.active.bonded, [false, true, true, true, false]);
      reject('pre-signed mark from a slashed member', relayBin,
        ['accept-bonded', pin, journal, slashPacket, rotated.tip], 'no active bond');
      const firstVoter = voterPaths(second, 1);
      reject('signer refuses another vote after slash', memberBin, [
        'vote-bonded', pin, '1', firstVoter.journal, firstVoter.seeds, write('same-statement.json', mark3)
      ], 'no active bond');
      accept(assemble(second, mark3, [2, 3, 4]), rotated.tip);
      return receipt;
    },
  };
}
