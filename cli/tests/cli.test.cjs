const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const { deriveKek, sealGcm } = require('../../sdks/javascript/dist/cjs/index.js');
const { runCli } = require('../dist/cli.js');

function createFixture() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const vaultKey = crypto.randomBytes(32);
  const rawToken = 'sf_pat_' + crypto.randomBytes(32).toString('base64url');
  const localKey = 'sf_kek_' + crypto.randomBytes(32).toString('base64url');
  const kdfSalt = crypto.randomBytes(16).toString('base64');
  const kek = deriveKek(localKey, kdfSalt, 'credentials-api-token-kek-v2');

  const wrappedVault = sealGcm(vaultKey, kek);
  const wrappedPriv = sealGcm(Buffer.from(JSON.stringify(privateKey.export({ format: 'jwk' })), 'utf8'), kek);
  const keys = {
    wrappedVaultKey: JSON.stringify({ ciphertext: wrappedVault.encryptedData, iv: wrappedVault.iv }),
    wrappedPrivateKey: JSON.stringify({ ciphertext: wrappedPriv.encryptedData, iv: wrappedPriv.iv }),
    kdfSalt,
    info: 'credentials-api-token-kek-v2',
    keyVersion: 2,
  };

  const itemId = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
  const itemKey = crypto.randomBytes(32);
  const sealed = sealGcm(
    Buffer.from(JSON.stringify({ type: 'login', title: 'Staging Postgres', username: 'pgadmin', password: 'pg-secret-password', url: 'https://db.internal' }), 'utf8'),
    itemKey
  );
  const encryptedAccountKey = crypto
    .publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' }, itemKey)
    .toString('base64');

  const item = {
    id: itemId,
    folderId: null,
    collectionId: null,
    isFavorite: false,
    createdAt: '2026-12-01T00:00:00.000Z',
    updatedAt: '2026-12-01T00:00:00.000Z',
    encryptedData: sealed.encryptedData,
    iv: sealed.iv,
    encryptedAccountKey,
  };

  return { rawToken, localKey, keys, item };
}

test('CLI commands: doctor, list, get, export, rotate, and bundled binary --help', async () => {
  const f = createFixture();
  const store = new Map([[f.item.id, f.item]]);

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      if (req.headers.authorization !== `Bearer ${f.rawToken}`) {
        res.writeHead(401);
        res.end(JSON.stringify({ error: 'Unauthorized' }));
        return;
      }
      const url = new URL(req.url, 'http://127.0.0.1');
      if (req.method === 'GET' && url.pathname === '/api/v1/items') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ items: Array.from(store.values()), nextCursor: null, keys: f.keys }));
        return;
      }
      if (req.method === 'GET' && url.pathname === `/api/v1/items/${f.item.id}`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ...store.get(f.item.id), keys: f.keys }));
        return;
      }
      if (req.method === 'GET' && url.pathname === `/api/v1/items/${f.item.id}/password`) {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ...store.get(f.item.id), keys: f.keys }));
        return;
      }
      if (req.method === 'PUT' && url.pathname === `/api/v1/items/${f.item.id}/password`) {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const row = store.get(f.item.id);
        row.encryptedData = body.encryptedData;
        row.iv = body.iv;
        row.updatedAt = '2026-12-08T00:00:00.000Z';
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(row));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/generate') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ type: 'password', options: {}, results: [{ value: 'RotatedCliPass!99', metrics: {} }] }));
        return;
      }
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const env = { CREDENTIALS_URL: baseUrl, CREDENTIALS_TOKEN: f.rawToken, CREDENTIALS_KEY: f.localKey };

  const capture = async (args) => {
    const out = [];
    const err = [];
    const code = await runCli(args, {
      stdout: (s) => out.push(s),
      stderr: (s) => err.push(s),
      env,
    });
    return { code, out: out.join('\n'), err: err.join('\n') };
  };

  try {
    const doc = await capture(['doctor', '--json']);
    assert.equal(doc.code, 0);
    assert.equal(JSON.parse(doc.out).mode, 'local');

    const getPw = await capture(['get', 'Staging Postgres', '--field', 'password']);
    assert.equal(getPw.code, 0);
    assert.equal(getPw.out, 'pg-secret-password');

    const exp = await capture(['export', '--format', 'k8s-secret', '--name', 'app-db']);
    assert.equal(exp.code, 0);
    const k8s = JSON.parse(exp.out);
    assert.equal(k8s.kind, 'Secret');
    assert.equal(k8s.stringData.STAGING_POSTGRES_PASSWORD, 'pg-secret-password');

    const rot = await capture(['rotate', 'Staging Postgres', '--json']);
    assert.equal(rot.code, 0);
    assert.equal(JSON.parse(rot.out).rotated, true);

    const afterRot = await capture(['get', f.item.id, '--field', 'password']);
    assert.equal(afterRot.code, 0);
    assert.equal(afterRot.out, 'RotatedCliPass!99');

    const expSh = await capture(['export', '--format', 'sh']);
    assert.equal(expSh.code, 0);
    assert.match(expSh.out, /export STAGING_POSTGRES_PASSWORD='RotatedCliPass!99'/);

    const expPs = await capture(['export', '--format', 'powershell']);
    assert.equal(expPs.code, 0);
    assert.match(expPs.out, /\$env:STAGING_POSTGRES_PASSWORD = 'RotatedCliPass!99'/);

    const expCmd = await capture(['export', '--format', 'cmd']);
    assert.equal(expCmd.code, 0);
    assert.match(expCmd.out, /set "STAGING_POSTGRES_PASSWORD=RotatedCliPass!99"/);

    const runRes = await capture(['run', '--map', 'TEST_SECRET=Staging Postgres:password', '--', process.execPath, '-e', 'process.exit(process.env.TEST_SECRET === "RotatedCliPass!99" ? 0 : 1)']);
    assert.equal(runRes.code, 0);

    const binPath = path.join(__dirname, '..', 'dist', 'credentials.cjs');
    const helpOut = execFileSync(process.execPath, [binPath, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /Zero-knowledge vault CLI/);
  } finally {
    server.close();
  }
});
