import crypto from 'node:crypto';
import fs from 'node:fs';
import { AuthenticationError, ValidationError } from './errors.js';

export const SDK_VERSION = '1.2.0';
export const DEFAULT_TOOL_ID = 'sdk-javascript';

function readSshBytes(buf: Buffer, offset: number): { data: Buffer; next: number } {
  if (offset + 4 > buf.length) {
    throw new ValidationError('Malformed OpenSSH private key.');
  }
  const len = buf.readUInt32BE(offset);
  const start = offset + 4;
  const end = start + len;
  if (end > buf.length) {
    throw new ValidationError('Malformed OpenSSH private key.');
  }
  return { data: buf.subarray(start, end), next: end };
}

function readSshString(buf: Buffer, offset: number): { text: string; next: number } {
  const { data, next } = readSshBytes(buf, offset);
  return { text: data.toString('utf8'), next };
}

function parseOpenSshEd25519PrivateKey(pem: string): crypto.KeyObject {
  const match = /-----BEGIN OPENSSH PRIVATE KEY-----([\s\S]+?)-----END OPENSSH PRIVATE KEY-----/.exec(pem);
  if (!match) {
    throw new ValidationError('Malformed OpenSSH private key block.');
  }
  const b64 = match[1].replace(/\s+/g, '');
  const buf = Buffer.from(b64, 'base64');
  const magic = 'openssh-key-v1\0';
  if (buf.length < magic.length || buf.subarray(0, magic.length).toString('binary') !== magic) {
    throw new ValidationError('Unsupported OpenSSH private key magic header.');
  }

  let offset = magic.length;
  const cipher = readSshString(buf, offset);
  offset = cipher.next;
  const kdf = readSshString(buf, offset);
  offset = kdf.next;
  const kdfOpts = readSshBytes(buf, offset);
  offset = kdfOpts.next;

  if (cipher.text !== 'none' || kdf.text !== 'none') {
    throw new ValidationError(
      'Encrypted OpenSSH private keys are not supported in Node.js; convert to PKCS#8 PEM (e.g. ssh-keygen -p -m PEM) or use an unencrypted Ed25519 key.'
    );
  }
  if (offset + 4 > buf.length) {
    throw new ValidationError('Malformed OpenSSH private key.');
  }
  const numKeys = buf.readUInt32BE(offset);
  offset += 4;
  if (numKeys < 1) {
    throw new ValidationError('OpenSSH private key contains no keys.');
  }
  for (let i = 0; i < numKeys; i++) {
    const pub = readSshBytes(buf, offset);
    offset = pub.next;
  }
  const privSection = readSshBytes(buf, offset).data;
  if (privSection.length < 8) {
    throw new ValidationError('Malformed OpenSSH private key section.');
  }
  const check1 = privSection.readUInt32BE(0);
  const check2 = privSection.readUInt32BE(4);
  if (check1 !== check2) {
    throw new ValidationError('OpenSSH private key check integers do not match.');
  }
  let p = 8;
  const keyType = readSshString(privSection, p);
  p = keyType.next;
  if (keyType.text !== 'ssh-ed25519') {
    throw new ValidationError(
      `Unsupported unencrypted OpenSSH key type "${keyType.text}" in Node.js. Only ssh-ed25519 OpenSSH keys or PEM-formatted RSA/EC/Ed25519 keys are supported.`
    );
  }
  const pubBytes = readSshBytes(privSection, p);
  p = pubBytes.next;
  const privBytes = readSshBytes(privSection, p);
  if (pubBytes.data.length !== 32 || privBytes.data.length < 32) {
    throw new ValidationError('Invalid OpenSSH Ed25519 key lengths.');
  }

  return crypto.createPrivateKey({
    key: {
      kty: 'OKP',
      crv: 'Ed25519',
      x: pubBytes.data.toString('base64url'),
      d: privBytes.data.subarray(0, 32).toString('base64url'),
    },
    format: 'jwk',
  });
}

export function loadPrivateKeyFromFile(filePath: string, passphrase?: string): crypto.KeyObject {
  const raw = fs.readFileSync(filePath, 'utf8');
  if (raw.includes('BEGIN OPENSSH PRIVATE KEY')) {
    if (passphrase) {
      throw new ValidationError(
        'Encrypted OpenSSH private keys are not supported in Node.js; convert to PKCS#8 PEM.'
      );
    }
    return parseOpenSshEd25519PrivateKey(raw);
  }
  return crypto.createPrivateKey({
    key: raw,
    format: 'pem',
    ...(passphrase ? { passphrase } : {}),
  });
}

export function extractLeafCertDerBase64(filePath: string): string {
  const raw = fs.readFileSync(filePath);
  const text = raw.toString('utf8');
  if (text.includes('BEGIN CERTIFICATE')) {
    const x509 = new crypto.X509Certificate(text);
    return x509.raw.toString('base64');
  }
  const x509 = new crypto.X509Certificate(raw);
  return x509.raw.toString('base64');
}

export function canonicalRequestString(params: {
  method: string;
  pathWithQuery: string;
  timestamp: string;
  nonce: string;
  rawBody: Buffer | string;
  bindingValue: string;
}): string {
  const bodyBuf = typeof params.rawBody === 'string' ? Buffer.from(params.rawBody, 'utf8') : params.rawBody;
  const bodyHash = crypto.createHash('sha256').update(bodyBuf).digest('hex');
  const bindingHash = crypto.createHash('sha256').update(params.bindingValue, 'utf8').digest('hex');
  return [
    'credentials-request-v1',
    params.method.toUpperCase(),
    params.pathWithQuery,
    params.timestamp,
    params.nonce,
    bodyHash,
    bindingHash,
  ].join('\n');
}

export function signCanonical(privateKey: crypto.KeyObject, canonical: string): string {
  const payload = Buffer.from(canonical, 'utf8');
  const alg = privateKey.asymmetricKeyType === 'ed25519' ? null : 'sha256';
  return crypto.sign(alg, payload, privateKey).toString('base64');
}

export interface BuildAuthHeadersOptions {
  method: string;
  url: string;
  rawBody?: Buffer | string;
  bearerToken?: string;
  tool?: string;
  toolVersion?: string;
  requestSecret?: string;
  clientId?: string;
  clientSecret?: string;
  includeClientCredentials?: boolean;
  bindingValue?: string;
  certPrivateKey?: crypto.KeyObject;
  certLeafDerBase64?: string;
  sshPrivateKey?: crypto.KeyObject;
}

export function signRequest(params: {
  method: string;
  url: string;
  rawBody?: Buffer | string;
  bindingValue: string;
  certPrivateKey?: crypto.KeyObject;
  certLeafDerBase64?: string;
  sshPrivateKey?: crypto.KeyObject;
}): Record<string, string> {
  if (!params.certPrivateKey && !params.sshPrivateKey) {
    return {};
  }
  const parsed = new URL(params.url);
  const pathWithQuery = `${parsed.pathname}${parsed.search}`;
  const timestamp = String(Math.floor(Date.now() / 1000));
  const nonce = crypto.randomBytes(16).toString('base64url');
  const canonical = canonicalRequestString({
    method: params.method,
    pathWithQuery,
    timestamp,
    nonce,
    rawBody: params.rawBody ?? Buffer.alloc(0),
    bindingValue: params.bindingValue,
  });

  const headers: Record<string, string> = {
    'X-Credentials-Timestamp': timestamp,
    'X-Credentials-Nonce': nonce,
  };
  if (params.certPrivateKey) {
    headers['X-Credentials-Cert-Signature'] = signCanonical(params.certPrivateKey, canonical);
    if (params.certLeafDerBase64) {
      headers['X-Credentials-Certificate'] = params.certLeafDerBase64;
    }
  }
  if (params.sshPrivateKey) {
    headers['X-Credentials-Ssh-Signature'] = signCanonical(params.sshPrivateKey, canonical);
  }
  return headers;
}

export function buildAuthHeaders(opts: BuildAuthHeadersOptions): Record<string, string> {
  const toolId = (opts.tool || DEFAULT_TOOL_ID).trim();
  const toolVer = (opts.toolVersion || SDK_VERSION).trim();
  const headers: Record<string, string> = {
    Accept: 'application/json',
    'X-Credentials-Tool': toolVer ? `${toolId}/${toolVer}` : toolId,
  };

  if (opts.bearerToken) {
    headers.Authorization = `Bearer ${opts.bearerToken}`;
  }
  if (opts.requestSecret) {
    headers['X-Credentials-Secret'] = opts.requestSecret;
  }
  if (opts.includeClientCredentials && opts.clientId && opts.clientSecret) {
    headers['X-Client-Id'] = opts.clientId;
    headers['X-Client-Secret'] = opts.clientSecret;
  }

  const bindingValue = opts.bindingValue ?? opts.bearerToken ?? '';
  if ((opts.certPrivateKey || opts.sshPrivateKey) && !bindingValue) {
    throw new AuthenticationError('Cannot sign request without a bearer token or client_id binding.');
  }

  Object.assign(
    headers,
    signRequest({
      method: opts.method,
      url: opts.url,
      rawBody: opts.rawBody,
      bindingValue,
      certPrivateKey: opts.certPrivateKey,
      certLeafDerBase64: opts.certLeafDerBase64,
      sshPrivateKey: opts.sshPrivateKey,
    })
  );

  return headers;
}
