#!/usr/bin/env node
import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const [chrome, venue, receipt, sampleArgument = '3'] = process.argv.slice(2);
const samples = Number(sampleArgument);
if (!chrome || !venue || !receipt || !Number.isInteger(samples) || samples < 1 || samples > 10) {
  throw new Error('Usage: node browser-benchmark.mjs CHROMIUM VENUE RECEIPT [SAMPLES 1..10]');
}

const root = fileURLToPath(new URL('../../', import.meta.url));
const base = resolve(tmpdir());
const scratch = await mkdtemp(join(base, 'shz-pq-browser-'));
const ui = join(root, 'ui', 'venue');
const assets = new Map([
  ['/fixture.js', [fileURLToPath(new URL('./browser-fixture.js', import.meta.url)), 'text/javascript']],
  ['/ui/crypto.js', [join(ui, 'crypto.js'), 'text/javascript']],
  ['/ui/pq_signer.js', [join(ui, 'pq_signer.js'), 'text/javascript']],
  ['/ui/sign.wasm', [join(ui, 'sign.wasm'), 'application/wasm']],
  ['/ui/sign-pq.wasm', [join(ui, 'sign-pq.wasm'), 'application/wasm']],
]);

function respond(response, status, type, content) {
  response.writeHead(status, { 'content-type': type, 'content-length': Buffer.byteLength(content) });
  response.end(content);
}

function json(response, status, content) {
  respond(response, status, 'application/json', JSON.stringify(content));
}

async function requestBytes(request) {
  const chunks = [];
  let size = 0;
  for await (const chunk of request) {
    size += chunk.length;
    if (size > 128 * 1024) throw new Error('Fixture request too large');
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

async function listen(server) {
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return server.address().port;
}

const results = Promise.withResolvers();
let fixture, server, browser, backend;
let backendLog = '';
let timer;

async function startVenue(request) {
  if (fixture) throw new Error('Fixture venue already started');
  const { owner, public_key, group, packet } = JSON.parse(await requestBytes(request));
  if (!/^[0-9a-f]{64}$/.test(owner) || !/^[0-9a-f]{64}$/.test(group) ||
      !/^53485a4b01[0-9a-f]{82}$/.test(public_key) || !packet?.body) {
    throw new Error('Invalid fixture setup');
  }
  const socket = createServer();
  const venuePort = await listen(socket);
  await new Promise((done) => socket.close(done));
  fixture = { group, packet, origin: 'http://127.0.0.1:' + venuePort };
  const policy = join(scratch, 'operator-policy.json');
  await writeFile(policy, JSON.stringify({ owner, public_key }), { flag: 'wx' });
  backend = spawn(venue, [
    '--listen', '127.0.0.1:' + venuePort, '--state', join(scratch, 'venue'),
    '--ui', ui, '--pq-order-policy', policy, '--group-key', group,
    '--relay', 'http://127.0.0.1:' + server.address().port + '/relay',
  ], { windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
  backend.on('error', results.reject);
  backend.stderr.on('data', (data) => { backendLog = (backendLog + data).slice(-4000); });
  for (let retry = 0; retry < 100; retry++) {
    try {
      if ((await fetch(fixture.origin + '/api/template')).ok) return;
    } catch { /* wait for loopback listener */ }
    if (backend.exitCode !== null) break;
    await delay(25);
  }
  throw new Error('Fixture venue did not start: ' + backendLog);
}

const forwarded = /^\/api\/(?:template|status|book|trades|explorer\/batches|register(?:\/draft)?|intent-id|intents|account\/[0-9a-f]{64})$/;
server = createServer(async (request, response) => {
  try {
    const method = request.method;
    const { pathname: path, search } = new URL(request.url, 'http://localhost');
    if (method === 'GET' && path === '/') {
      return respond(response, 200, 'text/html', '<!doctype html><title>SLH-DSA browser qualification</title><script type="module" src="/fixture.js"></script>');
    }
    if (method === 'GET' && assets.has(path)) {
      const [filename, type] = assets.get(path);
      return respond(response, 200, type, await readFile(filename));
    }
    if (method === 'GET' && path === '/fixture/config') return json(response, 200, { samples });
    if (method === 'POST' && path === '/fixture/start') {
      await startVenue(request);
      return json(response, 200, {});
    }
    if (method === 'POST' && path === '/fixture/result') {
      const result = JSON.parse(await requestBytes(request));
      json(response, 200, {});
      if (result.error) results.reject(new Error(result.error));
      else results.resolve(result);
      return;
    }
    if (method === 'GET' && fixture) {
      if (path === '/relay/v1/pubkey') return json(response, 200, { pubkey_bip340: fixture.group });
      if (path === '/relay/v1/latest') return json(response, 200, fixture.packet);
      if (path === '/relay/v1/stream') {
        return respond(response, 200, 'text/event-stream', 'data: ' + JSON.stringify(fixture.packet) + '\n\n');
      }
      if (/^\/venue\/[a-zA-Z0-9_./-]*$/.test(path) && !path.includes('..')) {
        const asset = await fetch(fixture.origin + path.slice('/venue'.length));
        return respond(response, asset.status, asset.headers.get('content-type') || 'application/octet-stream',
          Buffer.from(await asset.arrayBuffer()));
      }
    }
    if (fixture && forwarded.test(path) && (method === 'GET' || method === 'POST')) {
      const upstream = await fetch(fixture.origin + path + search, {
        method, headers: { 'content-type': 'application/json' },
        body: method === 'POST' ? await requestBytes(request) : undefined,
      });
      return respond(response, upstream.status, 'application/json', Buffer.from(await upstream.arrayBuffer()));
    }
    json(response, 404, { error: 'Fixture route not found' });
  } catch (error) { json(response, 500, { error: error.message }); }
});

const hash = async (file) => createHash('sha256').update(await readFile(file)).digest('hex');
const median = (values) => {
  const sorted = [...values].sort((a, b) => a - b);
  const middle = Math.floor(sorted.length / 2);
  return sorted.length % 2 ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2;
};

try {
  const port = await listen(server);
  timer = setTimeout(() => results.reject(new Error('Browser qualification timed out: ' + backendLog)), 360_000);
  browser = spawn(chrome, [
    '--headless=new', '--disable-gpu', '--disable-background-networking', '--disable-sync',
    '--no-first-run', '--no-default-browser-check', '--no-proxy-server',
    '--user-data-dir=' + join(scratch, 'profile'), 'http://127.0.0.1:' + port,
  ], { windowsHide: true, stdio: 'ignore' });
  browser.on('error', results.reject);
  browser.once('exit', (code) => results.reject(new Error('Chromium exited before completing: ' + code)));
  const outcome = await results.promise;
  if (!outcome.qualification?.cancellation_removed_order || !outcome.qualification.ui_cancel_removed_order ||
      outcome.profiles.length !== 4 || outcome.legacy?.sign_intent_and_check_ms.length !== samples ||
      !outcome.profiles.every((item) => item.sign_and_encode_ms.length === samples)) {
    throw new Error('Unexpected qualification coverage');
  }
  const report = {
    ...outcome, platform: process.platform, cpu_only: true, peak_vram_bytes: null,
    timing_scope: 'Chromium performance.now with warm module compilation; includes encoding',
    memory_scope: 'WASM linear memory high-water size per signer instance',
    pq_wasm_sha256: await hash(join(ui, 'sign-pq.wasm')),
    native_venue_sha256: await hash(venue),
  };
  for (const record of report.profiles) {
    record.restore_ms_median = median(record.restore_ms);
    record.sign_and_encode_ms_median = median(record.sign_and_encode_ms);
  }
  report.legacy.keygen_ms_median = median(report.legacy.keygen_ms);
  report.legacy.sign_intent_and_check_ms_median = median(report.legacy.sign_intent_and_check_ms);
  await writeFile(receipt, JSON.stringify(report, null, 2) + '\n', { flag: 'wx' });
  console.log('Chromium verified hybrid post, cancellation and rejection controls; wrote ' + receipt);
} finally {
  clearTimeout(timer);
  const stops = [browser, backend].filter((child) => child?.pid && child.exitCode === null && child.signalCode === null)
    .map((child) => {
      const ended = once(child, 'exit');
      child.kill();
      return Promise.race([ended, delay(2000)]);
    });
  await Promise.all(stops);
  server.close();
  server.closeAllConnections();
  if (dirname(scratch) === base) await rm(scratch, { recursive: true, force: true, maxRetries: 4 });
}
