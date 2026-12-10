const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');

const {
  CredentialsClient,
  AuthenticationError,
  ValidationError,
  deriveKek,
  sealGcm,
  openGcm,
  unwrapVaultKeys,
  decryptItemPayload,
  encryptNewItemPayload,
} = require('../dist/cjs/index.js');

function createTestVaultFixture() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const vaultKey = crypto.randomBytes(32);
  const rawToken = 'sf_pat_' + crypto.randomBytes(32).toString('base64url');
  const localKey = 'sf_kek_' + crypto.randomBytes(32).toString('base64url');
  const kdfSalt = crypto.randomBytes(16).toString('base64');

  const kek = deriveKek(localKey, kdfSalt, 'credentials-api-token-kek-v2');
  const wrappedVault = sealGcm(vaultKey, kek);
  const privateJwk = Buffer.from(JSON.stringify(privateKey.export({ format: 'jwk' })), 'utf8');
  const wrappedPriv = sealGcm(privateJwk, kek);

  const keysBundle = {
    wrappedVaultKey: JSON.stringify({ ciphertext: wrappedVault.encryptedData, iv: wrappedVault.iv }),
    wrappedPrivateKey: JSON.stringify({ ciphertext: wrappedPriv.encryptedData, iv: wrappedPriv.iv }),
    kdfSalt,
    info: 'credentials-api-token-kek-v2',
    keyVersion: 2,
  };

  return { rawToken, localKey, vaultKey, privateKey, publicKey, keysBundle };
}

test('refuses sending sf_kek_ as bearer token', () => {
  assert.throws(
    () =>
      new CredentialsClient({
        baseUrl: 'https://vault.example.com',
        token: 'sf_kek_12345',
      }),
    AuthenticationError
  );
});

test('crypto parity: unwrapVaultKeys + encryptNewItemPayload + decryptItemPayload + mobile fallback', () => {
  const fixture = createTestVaultFixture();
  const unwrapped = unwrapVaultKeys(fixture.localKey, fixture.keysBundle);

  // Web/extension style: per-item AES key wrapped via RSA-OAEP-SHA256
  const payload = { type: 'login', title: 'Prod DB', username: 'postgres', password: 'secret-value', totp: 'otpauth://totp/x' };
  const sealed = encryptNewItemPayload(payload, unwrapped);
  const decrypted = decryptItemPayload(sealed.encryptedData, sealed.iv, sealed.encryptedAccountKey, unwrapped);
  assert.deepEqual(decrypted, payload);

  // Mobile style: encryptedAccountKey is null, uses vaultKey directly
  const mobilePayload = { type: 'login', title: 'Mobile Item', username: 'alice', password: 'mobile-password' };
  const mobileSealed = sealGcm(Buffer.from(JSON.stringify(mobilePayload), 'utf8'), fixture.vaultKey);
  const mobileDecrypted = decryptItemPayload(mobileSealed.encryptedData, mobileSealed.iv, null, unwrapped);
  assert.deepEqual(mobileDecrypted, mobilePayload);
});

test('local-mode end-to-end HTTP CRUD & pagination never sends sf_kek_ on the wire', async () => {
  const fixture = createTestVaultFixture();
  const store = new Map();
  let sawLocalKeyOnWire = false;

  const item1Id = '11111111-1111-4111-8111-111111111111';
  const item1Key = crypto.randomBytes(32);
  const item1Plain = { type: 'login', title: 'GitHub Deploy', username: 'ci-bot', password: 'initial-password', customExtra: 'keep-me' };
  const item1Sealed = sealGcm(Buffer.from(JSON.stringify(item1Plain), 'utf8'), item1Key);
  const item1WrappedKey = crypto
    .publicEncrypt(
      { key: fixture.publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      item1Key
    )
    .toString('base64');

  store.set(item1Id, {
    id: item1Id,
    folderId: null,
    collectionId: null,
    isFavorite: false,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
    isLimitDisabled: false,
    encryptedData: item1Sealed.encryptedData,
    iv: item1Sealed.iv,
    encryptedAccountKey: item1WrappedKey,
  });

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      if (JSON.stringify(req.headers).includes(fixture.localKey) || bodyStr.includes(fixture.localKey)) {
        sawLocalKeyOnWire = true;
      }
      if (req.headers.authorization !== `Bearer ${fixture.rawToken}`) {
        res.writeHead(401, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ success: false, error: 'Unauthorized' }));
        return;
      }
      const url = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/api/v1/items') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ items: Array.from(store.values()), nextCursor: null, keys: fixture.keysBundle }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/items') {
        const body = JSON.parse(bodyStr);
        const newId = '22222222-2222-4222-8222-222222222222';
        const row = {
          id: newId,
          folderId: body.folderId ?? null,
          collectionId: null,
          isFavorite: Boolean(body.isFavorite),
          createdAt: '2026-12-02T00:00:00.000Z',
          updatedAt: '2026-12-02T00:00:00.000Z',
          encryptedData: body.encryptedData,
          iv: body.iv,
          encryptedAccountKey: body.encryptedAccountKey,
        };
        store.set(newId, row);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(row));
        return;
      }
      const pwMatch = /^\/api\/v1\/items\/([^/]+)\/password$/.exec(url.pathname);
      if (pwMatch) {
        const row = store.get(pwMatch[1]);
        if (!row) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Item not found' }));
          return;
        }
        if (req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ...row, keys: fixture.keysBundle }));
          return;
        }
        if (req.method === 'PUT') {
          const body = JSON.parse(bodyStr);
          row.encryptedData = body.encryptedData;
          row.iv = body.iv;
          row.updatedAt = '2026-12-03T00:00:00.000Z';
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(row));
          return;
        }
      }
      const itemMatch = /^\/api\/v1\/items\/([^/]+)$/.exec(url.pathname);
      if (itemMatch) {
        const row = store.get(itemMatch[1]);
        if (!row) {
          res.writeHead(404, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ success: false, error: 'Item not found' }));
          return;
        }
        if (req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ...row, keys: fixture.keysBundle }));
          return;
        }
        if (req.method === 'DELETE') {
          store.delete(itemMatch[1]);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id: itemMatch[1], deleted: true }));
          return;
        }
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/generate') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            type: 'password',
            options: { length: 24 },
            results: [{ value: 'Generated!Pass123', metrics: { entropyBits: 120, strength: { label: 'Strong', score: 4 }, bruteForce: 'Many millennia' } }],
          })
        );
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const addr = server.address();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const client = new CredentialsClient({
      baseUrl,
      token: fixture.rawToken,
      decryptionKey: fixture.localKey,
    });

    const list = await client.listAllItems();
    assert.equal(list.length, 1);
    assert.equal(list[0].data.title, 'GitHub Deploy');
    assert.equal(list[0].data.password, 'initial-password');

    const resolved = await client.resolveItem('GitHub Deploy');
    assert.equal(resolved.id, item1Id);

    await client.updateItemPassword(item1Id, 'rotated-password-999');
    const pwRes = await client.getItemPassword(item1Id);
    assert.equal(pwRes.password, 'rotated-password-999');
    assert.equal(pwRes.data.customExtra, 'keep-me');

    const created = await client.createItem({ title: 'Terraform AWS', username: 'AKIA...', password: 'aws-secret' });
    assert.equal(created.data.title, 'Terraform AWS');

    const fetchedNew = await client.getItemPassword(created.id);
    assert.equal(fetchedNew.password, 'aws-secret');

    const gen = await client.generate({ type: 'password', count: 1 });
    assert.equal(gen.results[0].value, 'Generated!Pass123');

    const del = await client.deleteItem(created.id);
    assert.equal(del.deleted, true);

    assert.equal(sawLocalKeyOnWire, false);
  } finally {
    server.close();
  }
});
test('package exports the same SDK to Node import and require consumers', async () => {
  const cjs = require('@credentials-one/sdk');
  const esm = await import('@credentials-one/sdk');
  assert.deepEqual(Object.keys(esm).sort(), Object.keys(cjs).sort());
  assert.equal(typeof esm.CredentialsClient, 'function');
});
