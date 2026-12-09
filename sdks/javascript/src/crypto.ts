import crypto from 'node:crypto';
import { DecryptionError } from './errors.js';
import { ItemPayload, LocalKeysBundle } from './types.js';

export const API_TOKEN_PREFIX = 'sf_pat_';
export const API_TOKEN_LOCAL_KEY_PREFIX = 'sf_kek_';
export const API_TOKEN_LOCAL_KEK_INFO = 'credentials-api-token-kek-v2';
export const API_TOKEN_KEK_INFO = 'credentials-api-token-v1';

const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;

export interface UnwrappedVaultKeys {
  vaultKey: Buffer;
  privateKey: crypto.KeyObject;
  publicKey: crypto.KeyObject;
}

/**
 * Derives the 32-byte AES-256-GCM key-encryption key from the consumer's local
 * decryption key (`sf_kek_...`) and the salt returned in `keys.kdfSalt`.
 *
 * Contract: HKDF-SHA256(ikm=utf8(decryptionKey), salt=base64Decode(kdfSalt),
 * info=utf8(info || 'credentials-api-token-kek-v2'), len=32).
 */
export function deriveKek(
  decryptionKey: string,
  kdfSaltB64: string,
  info: string = API_TOKEN_LOCAL_KEK_INFO
): Buffer {
  if (!decryptionKey) {
    throw new DecryptionError('Local decryption key (sf_kek_...) is required to unwrap local-mode keys.', 401);
  }
  const ikm = Buffer.from(decryptionKey, 'utf8');
  const salt = Buffer.from(kdfSaltB64, 'base64');
  const infoBytes = Buffer.from(info || API_TOKEN_LOCAL_KEK_INFO, 'utf8');
  return Buffer.from(crypto.hkdfSync('sha256', ikm, salt, infoBytes, 32));
}

/**
 * Decrypts AES-256-GCM where the 16-byte authentication tag is appended to the
 * ciphertext (WebCrypto standard layout).
 */
export function openGcm(ciphertextB64: string, ivB64: string, key: Buffer): Buffer {
  let actualCiphertext = ciphertextB64;
  let actualIv = ivB64;

  // Tolerate legacy extension JSON envelope inside encryptedData.
  if (typeof actualCiphertext === 'string' && actualCiphertext.startsWith('{"')) {
    try {
      const parsed = JSON.parse(actualCiphertext) as { ciphertext?: string; iv?: string };
      if (parsed.ciphertext) {
        actualCiphertext = parsed.ciphertext;
        if (parsed.iv && !actualIv) actualIv = parsed.iv;
      }
    } catch {
      // Not legacy envelope
    }
  }

  const buf = Buffer.from(actualCiphertext, 'base64');
  if (buf.length <= GCM_TAG_BYTES) {
    throw new DecryptionError('Ciphertext is too short to contain a 16-byte AES-GCM auth tag.');
  }
  const iv = Buffer.from(actualIv, 'base64');
  if (iv.length !== GCM_IV_BYTES) {
    throw new DecryptionError(`Invalid AES-GCM IV length: expected ${GCM_IV_BYTES} bytes, got ${iv.length}.`);
  }

  try {
    const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv);
    decipher.setAuthTag(buf.subarray(buf.length - GCM_TAG_BYTES));
    return Buffer.concat([decipher.update(buf.subarray(0, buf.length - GCM_TAG_BYTES)), decipher.final()]);
  } catch (err) {
    throw new DecryptionError(
      `AES-256-GCM decryption failed: ${err instanceof Error ? err.message : 'authentication mismatch'}`
    );
  }
}

/**
 * Encrypts plaintext bytes with AES-256-GCM using a fresh 12-byte random IV,
 * returning `{ encryptedData, iv }` with the 16-byte tag appended.
 */
export function sealGcm(plaintext: Buffer, key: Buffer): { encryptedData: string; iv: string } {
  const iv = crypto.randomBytes(GCM_IV_BYTES);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  return {
    encryptedData: Buffer.concat([body, cipher.getAuthTag()]).toString('base64'),
    iv: iv.toString('base64'),
  };
}

/** Unwraps a `{"ciphertext":"...","iv":"..."}` key blob using `kek`. */
export function unwrapKeyBlob(blobJson: string, kek: Buffer): Buffer {
  let parsed: { ciphertext?: string; iv?: string };
  try {
    parsed = JSON.parse(blobJson) as { ciphertext?: string; iv?: string };
  } catch {
    throw new DecryptionError('Wrapped key blob is not valid JSON.');
  }
  if (!parsed?.ciphertext || !parsed?.iv) {
    throw new DecryptionError('Wrapped key blob is missing ciphertext or iv.');
  }
  return openGcm(parsed.ciphertext, parsed.iv, kek);
}

/** Unwraps `wrappedVaultKey` and `wrappedPrivateKey` from a `/api/v1` `keys` object. */
export function unwrapVaultKeys(decryptionKey: string, keys: LocalKeysBundle): UnwrappedVaultKeys {
  const info = keys.info || (keys.keyVersion && keys.keyVersion < 2 ? API_TOKEN_KEK_INFO : API_TOKEN_LOCAL_KEK_INFO);
  const kek = deriveKek(decryptionKey, keys.kdfSalt, info);
  const vaultKey = unwrapKeyBlob(keys.wrappedVaultKey, kek);

  const privateKeyJson = unwrapKeyBlob(keys.wrappedPrivateKey, kek).toString('utf8');
  let privateJwk: Record<string, unknown>;
  try {
    privateJwk = JSON.parse(privateKeyJson) as Record<string, unknown>;
  } catch {
    throw new DecryptionError('Unwrapped private key is not valid JWK JSON.');
  }

  const privateKey = crypto.createPrivateKey({ key: privateJwk as crypto.JsonWebKeyInput['key'], format: 'jwk' });
  const publicKey = crypto.createPublicKey(privateKey);
  return { vaultKey, privateKey, publicKey };
}

/** Resolves the per-item AES-256 key using either `encryptedAccountKey` (RSA-OAEP) or `vaultKey`. */
export function resolveItemKey(
  encryptedAccountKey: string | null | undefined,
  vault: UnwrappedVaultKeys
): Buffer {
  if (encryptedAccountKey) {
    try {
      return crypto.privateDecrypt(
        {
          key: vault.privateKey,
          padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: 'sha256',
        },
        Buffer.from(encryptedAccountKey, 'base64')
      );
    } catch (err) {
      throw new DecryptionError(
        `Failed to unwrap per-item key with RSA-OAEP-SHA256: ${err instanceof Error ? err.message : 'decrypt failed'}`
      );
    }
  }
  return vault.vaultKey;
}

/** Decrypts an item's `encryptedData` + `iv` into its JSON payload object. */
export function decryptItemPayload(
  encryptedData: string,
  iv: string,
  encryptedAccountKey: string | null | undefined,
  vault: UnwrappedVaultKeys
): ItemPayload {
  const itemKey = resolveItemKey(encryptedAccountKey, vault);
  const plaintext = openGcm(encryptedData, iv, itemKey).toString('utf8');
  try {
    return JSON.parse(plaintext) as ItemPayload;
  } catch {
    throw new DecryptionError('Decrypted item payload is not valid JSON.');
  }
}

/** Re-encrypts an updated payload using the item's existing key strategy. */
export function encryptExistingItemPayload(
  payload: ItemPayload,
  encryptedAccountKey: string | null | undefined,
  vault: UnwrappedVaultKeys
): { encryptedData: string; iv: string } {
  const itemKey = resolveItemKey(encryptedAccountKey, vault);
  return sealGcm(Buffer.from(JSON.stringify(payload), 'utf8'), itemKey);
}

/**
 * Encrypts a brand-new item with a fresh 32-byte AES key wrapped via
 * RSA-OAEP-SHA256 to the account's own public key (derived from `privateKey`).
 */
export function encryptNewItemPayload(
  payload: ItemPayload,
  vault: UnwrappedVaultKeys
): { encryptedData: string; iv: string; encryptedAccountKey: string } {
  const itemKey = crypto.randomBytes(32);
  const { encryptedData, iv } = sealGcm(Buffer.from(JSON.stringify(payload), 'utf8'), itemKey);
  const encryptedAccountKey = crypto
    .publicEncrypt(
      {
        key: vault.publicKey,
        padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
      },
      itemKey
    )
    .toString('base64');

  return { encryptedData, iv, encryptedAccountKey };
}
