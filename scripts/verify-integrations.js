const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const LOCAL_NPM_CACHE = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'credentials-npm-'));

function run(cmd, args, cwd = ROOT) {
  return execFileSync(cmd, args, {
    cwd,
    stdio: 'inherit',
    shell: process.platform === 'win32' && cmd === 'npm',
    env: { ...process.env, npm_config_cache: LOCAL_NPM_CACHE },
  });
}

try {
  console.log('1. Testing @credentials-one/sdk (JavaScript/TypeScript)...');
  run('npm', ['test'], path.join(ROOT, 'sdks', 'javascript'));
  run('npm', ['pack', '--dry-run'], path.join(ROOT, 'sdks', 'javascript'));

  console.log('\n2. Testing credentials-one (CLI)...');
  run('npm', ['test'], path.join(ROOT, 'cli'));
  run('npm', ['pack', '--dry-run'], path.join(ROOT, 'cli'));
} finally {
  fs.rmSync(LOCAL_NPM_CACHE, { recursive: true, force: true });
}

console.log('\n3. Testing credentials-one (Python SDK)...');
run('python', ['-m', 'unittest', 'discover', '-s', 'sdks/python/tests', '-v']);

console.log('\n4. Testing credentials_one.vault (Ansible Collection)...');
run('python', ['-m', 'unittest', 'discover', '-s', 'plugins/ansible/tests', '-v']);

console.log('\n5. Cross-language crypto parity check (Node.js <-> Python)...');
const sdk = require(path.join(ROOT, 'sdks', 'javascript', 'dist', 'cjs', 'index.js'));
const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
const vaultKey = crypto.randomBytes(32);
const localKey = 'sf_kek_' + crypto.randomBytes(32).toString('base64url');
const kdfSalt = crypto.randomBytes(16).toString('base64');
const kek = sdk.deriveKek(localKey, kdfSalt, sdk.API_TOKEN_LOCAL_KEK_INFO);
const wv = sdk.sealGcm(vaultKey, kek);
const wp = sdk.sealGcm(Buffer.from(JSON.stringify(privateKey.export({ format: 'jwk' })), 'utf8'), kek);
const keysBundle = {
  wrappedVaultKey: JSON.stringify({ ciphertext: wv.encryptedData, iv: wv.iv }),
  wrappedPrivateKey: JSON.stringify({ ciphertext: wp.encryptedData, iv: wp.iv }),
  kdfSalt,
  info: sdk.API_TOKEN_LOCAL_KEK_INFO,
  keyVersion: 2,
};
const unwrappedNode = sdk.unwrapVaultKeys(localKey, keysBundle);
const nodePayload = { type: 'login', title: 'Parity Check', username: 'cross', password: 'node->python-password' };
const sealedByNode = sdk.encryptNewItemPayload(nodePayload, unwrappedNode);

const pyInput = JSON.stringify({ localKey, keysBundle, sealedByNode });
const pyOutRaw = execFileSync(
  'python',
  [
    '-c',
    `
import json, sys
sys.path.insert(0, r"${path.join(ROOT, 'sdks', 'python', 'src').replace(/\\/g, '\\\\')}")
from credentials_one import unwrap_vault_keys, decrypt_item_payload, encrypt_new_item_payload
inp = json.loads(sys.stdin.read())
v = unwrap_vault_keys(inp["localKey"], inp["keysBundle"])
dec = decrypt_item_payload(inp["sealedByNode"]["encryptedData"], inp["sealedByNode"]["iv"], inp["sealedByNode"]["encryptedAccountKey"], v)
re_sealed = encrypt_new_item_payload({"type": "login", "title": "From Python", "password": "python->node-password"}, v)
print(json.dumps({"decrypted": dec, "sealedByPython": re_sealed}))
`,
  ],
  { input: pyInput, encoding: 'utf8' }
);

const pyResult = JSON.parse(pyOutRaw);
assert.deepEqual(pyResult.decrypted, nodePayload);
const decryptedByNode = sdk.decryptItemPayload(
  pyResult.sealedByPython.encryptedData,
  pyResult.sealedByPython.iv,
  pyResult.sealedByPython.encryptedAccountKey,
  unwrappedNode
);
assert.equal(decryptedByNode.password, 'python->node-password');
console.log('   OK: Node.js <-> Python HKDF-SHA256 / AES-256-GCM / RSA-OAEP-SHA256 byte-compatible!');

console.log('\n6. Verifying manifests, shebangs, and artifacts across all 8 SDKs, CLI, and 7 DevOps plugins...');
const binContent = fs.readFileSync(path.join(ROOT, 'cli', 'dist', 'credentials.cjs'), 'utf8');
assert.ok(binContent.startsWith('#!/usr/bin/env node\n'), 'CLI binary must start with LF shebang #!/usr/bin/env node');

const requiredFiles = [
  'cli/package.json',
  'cli/LICENSE',
  'cli/dist/credentials.cjs',
  'sdks/javascript/package.json',
  'sdks/javascript/LICENSE',
  'sdks/javascript/dist/cjs/index.js',
  'sdks/javascript/dist/esm/index.js',
  'sdks/python/pyproject.toml',
  'sdks/python/LICENSE',
  'sdks/go/go.mod',
  'sdks/java/pom.xml',
  'sdks/java/src/main/java/one/credentials/sdk/CredentialsClient.java',
  'sdks/rust/Cargo.toml',
  'sdks/csharp/Credentials.One.Sdk.csproj',
  'sdks/ruby/credentials-one.gemspec',
  'sdks/ruby/lib/credentials_one.rb',
  'sdks/php/composer.json',
  'plugins/terraform/go.mod',
  'plugins/terraform/terraform-registry-manifest.json',
  'plugins/terraform/.goreleaser.yml',
  'plugins/jenkins/pom.xml',
  'plugins/jenkins/src/main/resources/io/jenkins/plugins/credentialsvault/CredentialsVaultBinding/config.jelly',
  'plugins/ansible/galaxy.yml',
  'plugins/chef/metadata.rb',
  'plugins/puppet/metadata.json',
  'plugins/puppet/lib/puppet/functions/credentials_one/secret.rb',
  'plugins/docker/go.mod',
  'plugins/docker/Dockerfile',
  'plugins/kubernetes/go.mod',
  'plugins/kubernetes/config/crd/credentials.one_credentialssecrets.yaml',
  'plugins/kubernetes/charts/credentials-one/Chart.yaml',
  'plugins/kubernetes/charts/credentials-one/crds/credentials.one_credentialssecrets.yaml',
];

for (const rel of requiredFiles) {
  const full = path.join(ROOT, rel);
  assert.ok(fs.existsSync(full), `Missing expected file: ${rel}`);
  if (rel.endsWith('.json')) {
    JSON.parse(fs.readFileSync(full, 'utf8'));
  }
}
console.log(`   OK: Checked ${requiredFiles.length} paths for presence and parsed JSON manifests. See PUBLISH_GUIDE.md for native tests.`);
