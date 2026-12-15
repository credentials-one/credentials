import crypto from 'node:crypto';
import fs from 'node:fs';

export type McpAuthMethod = 'token' | 'dynamic' | 'oauth';

const TOOL_HEADER = 'mcp-server/1.2.0';

function readSshBytes(buf: Buffer, offset: number): { data: Buffer; next: number } {
  if (offset + 4 > buf.length) throw new Error('Malformed OpenSSH private key.');
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (end > buf.length) throw new Error('Malformed OpenSSH private key.');
  return { data: buf.subarray(start, end), next: end };
}

function loadPrivateKey(filePath: string, passphrase?: string): crypto.KeyObject {
  const raw = fs.readFileSync(filePath, 'utf8');
  if (raw.includes('BEGIN OPENSSH PRIVATE KEY')) {
    if (passphrase) {
      throw new Error('Encrypted OpenSSH private keys are not supported in Node.js; convert to PKCS#8 PEM.');
    }
    const match = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/.exec(raw);
    if (!match) throw new Error('Malformed OpenSSH private key.');
    const buf = Buffer.from(match[1].replace(/\s+/g, ''), 'base64');
    const magic = 'openssh-key-v1\0';
    if (buf.length < magic.length || buf.subarray(0, magic.length).toString('binary') !== magic) {
      throw new Error('Unsupported OpenSSH private key header.');
    }
    let offset = magic.length;
    const cipher = readSshBytes(buf, offset); offset = cipher.next;
    const kdf = readSshBytes(buf, offset); offset = kdf.next;
    const kdfOpts = readSshBytes(buf, offset); offset = kdfOpts.next;
    if (cipher.data.toString('utf8') !== 'none' || kdf.data.toString('utf8') !== 'none') {
      throw new Error('Encrypted OpenSSH private keys are not supported in Node.js; convert to PKCS#8 PEM.');
    }
    const numKeys = buf.readUInt32BE(offset); offset += 4;
    for (let i = 0; i < numKeys; i++) offset = readSshBytes(buf, offset).next;
    const priv = readSshBytes(buf, offset).data;
    if (priv.length < 8 || priv.readUInt32BE(0) !== priv.readUInt32BE(4)) {
      throw new Error('Malformed OpenSSH private key section.');
    }
    let p = 8;
    const keyType = readSshBytes(priv, p); p = keyType.next;
    if (keyType.data.toString('utf8') !== 'ssh-ed25519') {
      throw new Error('Only unencrypted ssh-ed25519 OpenSSH keys or PEM keys are supported in Node.js.');
    }
    const pub = readSshBytes(priv, p); p = pub.next;
    const sec = readSshBytes(priv, p);
    return crypto.createPrivateKey({
      key: {
        kty: 'OKP',
        crv: 'Ed25519',
        x: pub.data.toString('base64url'),
        d: sec.data.subarray(0, 32).toString('base64url'),
      },
      format: 'jwk',
    });
  }
  return crypto.createPrivateKey({ key: raw, format: 'pem', ...(passphrase ? { passphrase } : {}) });
}

function loadLeafCertDerBase64(filePath: string): string {
  const raw = fs.readFileSync(filePath);
  const text = raw.toString('utf8');
  const x509 = new crypto.X509Certificate(text.includes('BEGIN CERTIFICATE') ? text : raw);
  return x509.raw.toString('base64');
}

function signCanonical(key: crypto.KeyObject, canonical: string): string {
  const alg = key.asymmetricKeyType === 'ed25519' ? null : 'sha256';
  return crypto.sign(alg, Buffer.from(canonical, 'utf8'), key).toString('base64');
}

export class McpAuthClient {
  private readonly apiRoot: string;
  private readonly token: string;
  private readonly requestSecret?: string;
  private readonly clientId?: string;
  private readonly clientSecret?: string;
  private readonly authMethod: McpAuthMethod;
  private readonly certKey?: crypto.KeyObject;
  private readonly certLeafDerB64?: string;
  private readonly sshKey?: crypto.KeyObject;
  private cachedAccessToken: string | null = null;
  private cachedExpiresAtMs = 0;

  constructor(apiRoot: string, env: Record<string, string | undefined> = process.env) {
    this.apiRoot = apiRoot;
    const rawAuth = (env.CREDENTIALS_AUTH_METHOD || 'token').trim().toLowerCase();
    this.authMethod = rawAuth === 'oauth' || rawAuth === 'dynamic' ? rawAuth : 'token';
    this.token = env.CREDENTIALS_TOKEN?.trim() || '';
    this.requestSecret = env.CREDENTIALS_REQUEST_SECRET?.trim() || undefined;
    this.clientId = env.CREDENTIALS_CLIENT_ID?.trim() || undefined;
    this.clientSecret = env.CREDENTIALS_CLIENT_SECRET?.trim() || undefined;

    if (this.authMethod === 'oauth') {
      if (!this.clientId || !this.clientSecret) {
        throw new Error('CREDENTIALS_CLIENT_ID and CREDENTIALS_CLIENT_SECRET are required for oauth authMethod.');
      }
    } else if (!this.token) {
      throw new Error('CREDENTIALS_TOKEN is required.');
    }

    if (env.CREDENTIALS_CERT_KEY_FILE?.trim()) {
      this.certKey = loadPrivateKey(env.CREDENTIALS_CERT_KEY_FILE.trim(), env.CREDENTIALS_CERT_KEY_PASSPHRASE);
    }
    if (env.CREDENTIALS_CERT_FILE?.trim()) {
      this.certLeafDerB64 = loadLeafCertDerBase64(env.CREDENTIALS_CERT_FILE.trim());
    }
    if (env.CREDENTIALS_SSH_KEY_FILE?.trim()) {
      this.sshKey = loadPrivateKey(env.CREDENTIALS_SSH_KEY_FILE.trim(), env.CREDENTIALS_SSH_KEY_PASSPHRASE);
    }
  }

  private signHeaders(method: string, url: string, rawBody: string, bindingValue: string): Record<string, string> {
    if (!this.certKey && !this.sshKey) return {};
    const parsed = new URL(url);
    const pathWithQuery = `${parsed.pathname}${parsed.search}`;
    const ts = String(Math.floor(Date.now() / 1000));
    const nonce = crypto.randomBytes(16).toString('base64url');
    const bodyHash = crypto.createHash('sha256').update(rawBody, 'utf8').digest('hex');
    const bindHash = crypto.createHash('sha256').update(bindingValue, 'utf8').digest('hex');
    const canonical = [
      'credentials-request-v1',
      method.toUpperCase(),
      pathWithQuery,
      ts,
      nonce,
      bodyHash,
      bindHash,
    ].join('\n');

    const headers: Record<string, string> = {
      'X-Credentials-Timestamp': ts,
      'X-Credentials-Nonce': nonce,
    };
    if (this.certKey) {
      headers['X-Credentials-Cert-Signature'] = signCanonical(this.certKey, canonical);
      if (this.certLeafDerB64) {
        headers['X-Credentials-Certificate'] = this.certLeafDerB64;
      }
    }
    if (this.sshKey) {
      headers['X-Credentials-Ssh-Signature'] = signCanonical(this.sshKey, canonical);
    }
    return headers;
  }

  private async exchangeShortLivedToken(): Promise<string> {
    if (this.authMethod === 'oauth') {
      const url = `${this.apiRoot}/oauth/token`;
      const rawBody = new URLSearchParams({ grant_type: 'client_credentials' }).toString();
      const headers: Record<string, string> = {
        Authorization: `Basic ${Buffer.from(`${this.clientId}:${this.clientSecret}`, 'utf8').toString('base64')}`,
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
        'X-Credentials-Tool': TOOL_HEADER,
        ...(this.requestSecret ? { 'X-Credentials-Secret': this.requestSecret } : {}),
        ...this.signHeaders('POST', url, rawBody, this.clientId!),
      };
      const res = await fetch(url, { method: 'POST', headers, cache: 'no-store', body: rawBody });
      const data = await res.json().catch(() => ({})) as Record<string, any>;
      if (!res.ok || typeof data.access_token !== 'string') {
        throw new Error(data.error_description || data.error || `OAuth token exchange failed (${res.status}).`);
      }
      this.cachedAccessToken = data.access_token;
      this.cachedExpiresAtMs = Date.now() + Math.max(1, Number(data.expires_in) || 60) * 1000;
      return data.access_token;
    }

    const url = `${this.apiRoot}/auth/token`;
    const rawBody = '{}';
    const headers: Record<string, string> = {
      Authorization: `Bearer ${this.token}`,
      Accept: 'application/json',
      'Content-Type': 'application/json',
      'X-Credentials-Tool': TOOL_HEADER,
      ...(this.requestSecret ? { 'X-Credentials-Secret': this.requestSecret } : {}),
      ...(this.clientId && this.clientSecret ? { 'X-Client-Id': this.clientId, 'X-Client-Secret': this.clientSecret } : {}),
      ...this.signHeaders('POST', url, rawBody, this.token),
    };
    const res = await fetch(url, { method: 'POST', headers, cache: 'no-store', body: rawBody });
    const data = await res.json().catch(() => ({})) as Record<string, any>;
    if (!res.ok || typeof data.access_token !== 'string') {
      throw new Error(data.error || `Dynamic token exchange failed (${res.status}).`);
    }
    this.cachedAccessToken = data.access_token;
    this.cachedExpiresAtMs = Date.now() + Math.max(1, Number(data.expires_in) || 60) * 1000;
    return data.access_token;
  }

  async requestJson(method: string, path: string, body?: unknown, retried401 = false): Promise<Record<string, any>> {
    const url = `${this.apiRoot}${path}`;
    const rawBody = body !== undefined ? JSON.stringify(body) : '';
    let bearer = this.token;
    let isStaticPat = true;
    if (this.authMethod !== 'token') {
      isStaticPat = false;
      if (this.cachedAccessToken && Date.now() < this.cachedExpiresAtMs - 30_000) {
        bearer = this.cachedAccessToken;
      } else {
        bearer = await this.exchangeShortLivedToken();
      }
    }

    const headers: Record<string, string> = {
      Authorization: `Bearer ${bearer}`,
      Accept: 'application/json',
      'X-Credentials-Tool': TOOL_HEADER,
      ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
      ...(this.requestSecret ? { 'X-Credentials-Secret': this.requestSecret } : {}),
      ...(isStaticPat && this.clientId && this.clientSecret
        ? { 'X-Client-Id': this.clientId, 'X-Client-Secret': this.clientSecret }
        : {}),
      ...this.signHeaders(method, url, rawBody, bearer),
    };

    const response = await fetch(url, {
      method,
      headers,
      cache: 'no-store',
      ...(body !== undefined ? { body: rawBody } : {}),
    });

    if (response.status === 401 && this.authMethod !== 'token' && !retried401) {
      this.cachedAccessToken = null;
      this.cachedExpiresAtMs = 0;
      return this.requestJson(method, path, body, true);
    }

    const payload = await response.json().catch(() => ({})) as Record<string, any>;
    if (!response.ok) {
      throw new Error(typeof payload.error === 'string' ? payload.error : `Credentials.one returned HTTP ${response.status}.`);
    }
    return payload;
  }
}
