const { test } = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const http = require('node:http');
const { execFile } = require('node:child_process');
const path = require('node:path');
const { promisify } = require('node:util');

const execFileAsync = promisify(execFile);

const { deriveKek, sealGcm } = require('@credentials-one/sdk');
const { version } = require('../package.json');

function getCurrentBinaryPath() {
  const platform = process.platform === 'win32' ? 'windows' : process.platform;
  const arch = process.arch === 'arm64' ? 'arm64' : 'x64';
  const ext = platform === 'windows' ? '.exe' : '';
  return path.join(__dirname, '..', 'release', `credentials-${platform}-${arch}${ext}`);
}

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

  const itemId = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
  const itemKey = crypto.randomBytes(32);
  const sealed = sealGcm(
    Buffer.from(
      JSON.stringify({
        type: 'login',
        title: 'Standalone Prod DB',
        username: 'ops',
        password: 'standalone-secret-value',
        url: 'https://db.example.internal',
      }),
      'utf8'
    ),
    itemKey
  );
  const encryptedAccountKey = crypto
    .publicEncrypt(
      { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      itemKey
    )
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

test('install.sh uses LF line endings', () => {
  const shPath = path.join(__dirname, '..', 'install', 'install.sh');
  const content = fs.readFileSync(shPath, 'utf8');
  assert.ok(!content.includes('\r\n'), 'install.sh must use LF line endings for POSIX shells');
  assert.ok(content.startsWith('#!/usr/bin/env sh\n'), 'install.sh must start with #!/usr/bin/env sh');
});

test('standalone native binary works without Node.js (CMD, PowerShell, and Bash)', async (t) => {
  const binPath = getCurrentBinaryPath();
  if (!fs.existsSync(binPath)) {
    if (process.env.REQUIRE_STANDALONE_BINARY === '1') {
      assert.fail(`Expected standalone binary at ${binPath}. Run "npm run build:standalone:current" first.`);
    }
    t.skip(`Standalone binary not built at ${binPath}; run "npm run build:standalone:current" to test.`);
    return;
  }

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
      res.writeHead(404);
      res.end();
    });
  });

  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;

  // Strip PATH down to OS system directories only so Node.js is NOT on PATH.
  const sysRoot = process.env.SystemRoot || 'C:\\Windows';
  const noNodeEnv = {
    ...(process.platform === 'win32'
      ? {
          SystemRoot: sysRoot,
          WINDIR: sysRoot,
          ComSpec: process.env.ComSpec || `${sysRoot}\\System32\\cmd.exe`,
          PATHEXT: process.env.PATHEXT || '.COM;.EXE;.BAT;.CMD',
          USERPROFILE: process.env.USERPROFILE || '',
          TEMP: process.env.TEMP || '',
          TMP: process.env.TMP || '',
          PATH: `${sysRoot}\\System32;${sysRoot}\\System32\\WindowsPowerShell\\v1.0`,
        }
      : {
          PATH: '/usr/bin:/bin',
          HOME: process.env.HOME || '/tmp',
        }),
    CREDENTIALS_URL: baseUrl,
    CREDENTIALS_TOKEN: f.rawToken,
    CREDENTIALS_KEY: f.localKey,
  };

  try {
    const { stdout: verOut } = await execFileAsync(binPath, ['--version'], { encoding: 'utf8', env: noNodeEnv });
    assert.equal(verOut.trim(), `credentials ${version}`);

    const { stdout: docOut } = await execFileAsync(binPath, ['doctor', '--json'], {
      encoding: 'utf8',
      env: noNodeEnv,
    });
    assert.equal(JSON.parse(docOut).mode, 'local');

    const { stdout: pwOut } = await execFileAsync(binPath, ['get', 'Standalone Prod DB', '--field', 'password'], {
      encoding: 'utf8',
      env: noNodeEnv,
    });
    assert.equal(pwOut.trim(), 'standalone-secret-value');

    if (process.platform === 'win32') {
      // Verify directly under Windows CMD (cmd.exe) without Node.js
      const { stdout: cmdOut } = await execFileAsync(
        'cmd.exe',
        [
          '/d',
          '/s',
          '/c',
          `""${binPath}" run --map DB_PASS="Standalone Prod DB":password -- cmd /c echo ^%DB_PASS^%"`,
        ],
        { encoding: 'utf8', env: noNodeEnv, windowsVerbatimArguments: true }
      );
      assert.equal(cmdOut.trim(), 'standalone-secret-value');

      // Verify directly under Windows PowerShell without Node.js
      const { stdout: psOut } = await execFileAsync(
        'powershell.exe',
        [
          '-NoProfile',
          '-Command',
          `& '${binPath.replace(/'/g, "''")}' get 'Standalone Prod DB' --field password`,
        ],
        { encoding: 'utf8', env: noNodeEnv }
      );
      assert.equal(psOut.trim(), 'standalone-secret-value');
    } else {
      // Verify directly under POSIX sh/bash without Node.js
      const { stdout: shOut } = await execFileAsync(
        'sh',
        ['-c', `"${binPath}" run --map DB_PASS="Standalone Prod DB":password -- sh -c 'printf %s "$DB_PASS"'`],
        { encoding: 'utf8', env: noNodeEnv }
      );
      assert.equal(shOut, 'standalone-secret-value');
    }
  } finally {
    server.close();
  }
});
