// Executes native-client.mjs in child processes with mocked HTTP and a temp state file.
import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { spawnSync } from 'node:child_process';

const root = new URL('.', import.meta.url);
const client = new URL('./native-client.mjs', root);
async function verifyClient({ legacy }) {
  const dir = await mkdtemp(join(tmpdir(), 'embedded-idp-native-scan-'));
  const stateFile = join(dir, 'state.json');
  const keyFile = join(dir, legacy ? 'device.jwk' : 'device.pem');
  const publicFile = join(dir, 'public.pem');
  const preload = join(dir, 'mock-fetch.mjs');
  const logFile = join(dir, 'requests.jsonl');
  try {
    const { privateKey, publicKey } = generateKeyPairSync(legacy ? 'ed25519' : 'ml-dsa-44');
    await writeFile(keyFile, legacy ? JSON.stringify(privateKey.export({ format: 'jwk' }))
      : privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
    await writeFile(publicFile, publicKey.export({ format: 'pem', type: 'spki' }));
    await writeFile(stateFile, JSON.stringify({
      flow: 'claim', delivery_secret: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc',
      claim_operation_id: '33333333-3333-4333-8333-333333333333', grant_id: 'old-grant',
      exchange_operation_id: 'old-exchange', ack_operation_id: 'old-ack',
      delivery: { receipt_nonce: 'old-receipt', tokens: { refresh_token: 'old-refresh' } },
    }), { mode: 0o600 });
    await writeFile(preload, String.raw`
import assert from 'node:assert/strict';
import { appendFileSync, readFileSync } from 'node:fs';
import { createHash, createPublicKey, verify } from 'node:crypto';
const publicKey = createPublicKey(readFileSync(process.env.MOCK_PUBLIC_FILE));
const legacy = publicKey.asymmetricKeyType === 'ed25519';
const hash = data => createHash('sha256').update(data).digest('base64url');
const kid = hash(JSON.stringify(legacy
  ? { crv: 'Ed25519', kty: 'OKP', x: publicKey.export({ format: 'jwk' }).x }
  : { alg: 'ML-DSA-44', kty: 'AKP', pub: publicKey.export({ format: 'raw-public' }).toString('base64url') }));
let purpose;

globalThis.fetch = async (url, init) => {
  const path = new URL(url).pathname;
  const body = JSON.parse(init.body);
  appendFileSync(process.env.MOCK_LOG, JSON.stringify({ path, body }) + '\n');
  if (path.endsWith('/proof/challenges')) {
    purpose = body.purpose;
  } else {
    const h = init.headers;
    assert.equal(h['x-device-key-id'], kid);
    const signature = Buffer.from(h['x-device-signature'], 'base64url');
    assert.equal(signature.length, legacy ? 64 : 2420);
    const context = createHash('sha256').update('EMBEDDED-IDP-SCAN-CONTEXT-V1\n');
    for (const part of [purpose, 'desktop-app', process.env.SCAN_ENTRY_ID]) {
      const bytes = Buffer.from(part);
      const size = Buffer.alloc(8); size.writeBigUInt64BE(BigInt(bytes.length));
      context.update(size).update(bytes);
    }
    const canonical = [
      'EMBEDDED-IDP-DEVICE-SCAN-V2', 'tenant-id:' + process.env.SCAN_TENANT_ID,
      'audience:embedded-idp-business', 'method:POST', 'path:' + path, 'body-sha256:' + hash(init.body),
      'challenge:' + h['x-device-challenge'], 'device-id:' + process.env.SCAN_DEVICE_ID, 'key-id:' + kid,
      'signed-at:' + h['x-device-signed-at'], 'scan-context-sha256:' + context.digest('base64url'), '',
    ].join('\n');
    assert(verify(null, Buffer.from(canonical), publicKey, signature));
  }
  const result = path.endsWith('/proof/challenges') ? { challenge: 'AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM' }
    : path.endsWith('/close-origin') ? { outcome: 'closed' }
    : { progress: { grant_id: 'new-grant' } };
  return { ok: true, async json() { return result; } };
};
`);
    const env = { ...process.env, IDP_ORIGIN: 'https://idp.example.test', SCAN_ENTRY_ID: 'terminal-login',
      SCAN_TENANT_ID: 'tenant-a', SCAN_DEVICE_ID: '88888888-8888-4888-8888-888888888888',
      SCAN_STATE_FILE: stateFile, MOCK_LOG: logFile, MOCK_PUBLIC_FILE: publicFile,
      SCAN_TARGET_CLIENT_ID: 'desktop-app', SCAN_PROOF_AUDIENCE: 'embedded-idp-business' };
    delete env.SCAN_DEVICE_PROOF_ALGORITHM;
    delete env.SCAN_DEVICE_PRIVATE_JWK_FILE;
    delete env.SCAN_DEVICE_PRIVATE_PEM_FILE;
    if (legacy) {
      env.SCAN_DEVICE_PRIVATE_JWK_FILE = keyFile;
    } else {
      env.SCAN_DEVICE_PROOF_ALGORITHM = 'ML-DSA-44';
      env.SCAN_DEVICE_PRIVATE_PEM_FILE = keyFile;
    }
    const invalid = { ...env };
    delete invalid.SCAN_DEVICE_PROOF_ALGORITHM;
    if (legacy) invalid.SCAN_DEVICE_PROOF_ALGORITHM = 'unsupported';
    const rejected = spawnSync(process.execPath, ['--import', preload, client.pathname, 'create'], { env: invalid, encoding: 'utf8' });
    assert.notEqual(rejected.status, 0);
    assert.match(rejected.stderr, legacy ? /must be ML-DSA-44 or Ed25519/ : /SCAN_DEVICE_PRIVATE_JWK_FILE is required/);
    await assert.rejects(readFile(logFile), { code: 'ENOENT' });
    if (legacy) {
      const wrongType = join(dir, 'wrong-type.pem');
      await writeFile(wrongType, privateKey.export({ format: 'pem', type: 'pkcs8' }), { mode: 0o600 });
      const mismatched = spawnSync(process.execPath, ['--import', preload, client.pathname, 'create'], {
        env: { ...invalid, SCAN_DEVICE_PROOF_ALGORITHM: 'ML-DSA-44', SCAN_DEVICE_PRIVATE_PEM_FILE: wrongType }, encoding: 'utf8',
      });
      assert.notEqual(mismatched.status, 0);
      assert.match(mismatched.stderr, /device signing key does not match/);
      await assert.rejects(readFile(logFile), { code: 'ENOENT' });
    }
    const run = action => {
      const result = spawnSync(process.execPath, ['--import', preload, client.pathname, action], { env, encoding: 'utf8' });
      assert.equal(result.status, 0, result.stderr);
    };

    run('close-origin');
    let state = JSON.parse(await readFile(stateFile, 'utf8'));
    assert.equal(state.flow, 'closed');
    assert.equal(state.origin_closed.action, 'claim');
    assert.equal(state.origin_closed.operation_id, '33333333-3333-4333-8333-333333333333');
    for (const key of ['delivery', 'grant_id', 'exchange_operation_id', 'ack_operation_id', 'delivery_secret']) {
      assert.equal(key in state, false, `${key} must be removed after closed`);
    }

    run('create');
    state = JSON.parse(await readFile(stateFile, 'utf8'));
    assert.equal(state.flow, 'create');
    assert.equal('origin_closed' in state, false);
    assert.notEqual(state.create_operation_id, '33333333-3333-4333-8333-333333333333');
    // Retrying the same flow executes the original operation and keeps its progress.
    run('create');
    const retried = JSON.parse(await readFile(stateFile, 'utf8'));
    assert.equal(retried.create_operation_id, state.create_operation_id);
    assert.equal(retried.delivery_secret, state.delivery_secret);
    assert.equal(retried.grant_id, 'new-grant');
    run('lookup');
    const requests = (await readFile(logFile, 'utf8')).trim().split('\n').map(JSON.parse);
    const lookup = requests.at(-1);
    assert.equal(lookup.path, '/auth/device-scan/lookup');
    assert.equal(lookup.body.origin_action, 'create');
    assert.equal(lookup.body.origin_operation_id, retried.create_operation_id);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('native scan client keeps Ed25519 without a selector', () => verifyClient({ legacy: true }));
const hasMlDsa = (() => {
  try { return generateKeyPairSync('ml-dsa-44').publicKey.export({ format: 'raw-public' }).length === 1312; }
  catch { return false; }
})();
test('native scan client explicitly enables ML-DSA-44 and produces verifiable proofs', {
  skip: hasMlDsa || process.env.IDP_REQUIRE_ML_DSA === '1'
    ? false : 'requires Node.js with ML-DSA and raw-public support',
}, () => verifyClient({ legacy: false }));
