const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const http = require('node:http');
const { execFileSync } = require('node:child_process');
const path = require('node:path');

const { deriveKek, sealGcm } = require('@credentials-one/sdk');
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
        const all = Array.from(store.values());
        const limit = Number(url.searchParams.get('limit') || '0');
        const cursor = url.searchParams.get('cursor');
        if (limit === 1 && !cursor && all.length > 1) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ items: [all[0]], nextCursor: 'page2', keys: f.keys }));
          return;
        }
        if (cursor === 'page2') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ items: all.slice(1), nextCursor: null, keys: f.keys }));
          return;
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ items: all, nextCursor: null, keys: f.keys }));
        return;
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/items') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const newId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
        const created = {
          id: newId,
          folderId: body.folderId ?? null,
          collectionId: null,
          isFavorite: Boolean(body.isFavorite),
          createdAt: '2026-12-08T00:00:00.000Z',
          updatedAt: '2026-12-08T00:00:00.000Z',
          encryptedData: body.encryptedData,
          iv: body.iv,
          encryptedAccountKey: body.encryptedAccountKey,
        };
        store.set(newId, created);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify(created));
        return;
      }
      const itemMatch = url.pathname.match(/^\/api\/v1\/items\/([^/]+)$/);
      if (itemMatch && store.has(itemMatch[1])) {
        const id = itemMatch[1];
        if (req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ...store.get(id), keys: f.keys }));
          return;
        }
        if (req.method === 'PATCH') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const row = store.get(id);
          if (body.encryptedData) row.encryptedData = body.encryptedData;
          if (body.iv) row.iv = body.iv;
          if ('isFavorite' in body) row.isFavorite = body.isFavorite;
          if ('folderId' in body) row.folderId = body.folderId;
          row.updatedAt = '2026-12-09T00:00:00.000Z';
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(row));
          return;
        }
        if (req.method === 'DELETE') {
          store.delete(id);
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ id, deleted: true }));
          return;
        }
      }
      const pwMatch = url.pathname.match(/^\/api\/v1\/items\/([^/]+)\/password$/);
      if (pwMatch && store.has(pwMatch[1])) {
        const id = pwMatch[1];
        if (req.method === 'GET') {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ ...store.get(id), keys: f.keys }));
          return;
        }
        if (req.method === 'PUT') {
          const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
          const row = store.get(id);
          row.encryptedData = body.encryptedData;
          row.iv = body.iv;
          row.updatedAt = '2026-12-08T00:00:00.000Z';
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(row));
          return;
        }
      }
      if (req.method === 'POST' && url.pathname === '/api/v1/generate') {
        const body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
        const count = body.count || 1;
        const results = Array.from({ length: count }, (_, idx) => ({
          value: body.type === 'passphrase' ? `correct-horse-battery-${idx}` : 'RotatedCliPass!99',
          metrics: { entropyBits: 96, strength: { label: 'Strong', score: 4 }, bruteForce: 'centuries' },
        }));
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ type: body.type || 'password', options: body.options || {}, results }));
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

    // Direct password command (read:password scope)
    const pwDirect = await capture(['password', f.item.id]);
    assert.equal(pwDirect.code, 0);
    assert.equal(pwDirect.out, 'RotatedCliPass!99');

    // Create with folder-id, tags, favorite
    const created = await capture([
      'create', '--title', 'Redis Prod', '--username', 'redis', '--password', 'r3dis!',
      '--tags', 'prod,cache', '--favorite', '--folder-id', '11111111-1111-4111-8111-111111111111', '--json',
    ]);
    assert.equal(created.code, 0);
    const createdObj = JSON.parse(created.out);
    assert.equal(createdObj.folderId, '11111111-1111-4111-8111-111111111111');
    assert.equal(createdObj.isFavorite, true);

    // Find command
    const found = await capture(['find', 'redis', '--json']);
    assert.equal(found.code, 0);
    assert.equal(JSON.parse(found.out).items.length, 1);

    // Paginated list with --limit and --cursor and --no-decrypt
    const page1 = await capture(['list', '--limit', '1', '--no-decrypt', '--json']);
    assert.equal(page1.code, 0);
    const page1Obj = JSON.parse(page1.out);
    assert.equal(page1Obj.nextCursor, 'page2');
    assert.equal(page1Obj.items[0].data, null);

    const page2 = await capture(['list', '--limit', '1', '--cursor', 'page2', '--json']);
    assert.equal(page2.code, 0);
    assert.equal(JSON.parse(page2.out).items.length, 1);

    // Update with tags, folder-id, custom --field
    const updated = await capture([
      'update', 'Redis Prod', '--tags', 'prod,updated', '--folder-id', '22222222-2222-4222-8222-222222222222', '--field', 'region=us-east-1', '--json',
    ]);
    assert.equal(updated.code, 0);
    const updatedObj = JSON.parse(updated.out);
    assert.equal(updatedObj.folderId, '22222222-2222-4222-8222-222222222222');
    assert.equal(updatedObj.data.region, 'us-east-1');

    // Generate with full password options & passphrase
    const genPw = await capture(['generate', '--length', '28', '--avoid-ambiguous', '--min-digits', '2', '--count', '2', '--json']);
    assert.equal(genPw.code, 0);
    assert.equal(JSON.parse(genPw.out).results.length, 2);

    const genPp = await capture(['generate', '--type', 'passphrase', '--words', '4', '--separator', '-', '--capitalize', '--include-number']);
    assert.equal(genPp.code, 0);
    assert.equal(genPp.out, 'correct-horse-battery-0');

    // Delete command
    const del = await capture(['delete', createdObj.id, '--json']);
    assert.equal(del.code, 0);
    assert.equal(JSON.parse(del.out).deleted, true);

    const binPath = path.join(__dirname, '..', 'dist', 'credentials.cjs');
    const helpOut = execFileSync(process.execPath, [binPath, '--help'], { encoding: 'utf8' });
    assert.match(helpOut, /Zero-knowledge vault CLI/);
  } finally {
    server.close();
  }
});
