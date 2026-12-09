import crypto from 'node:crypto';
import { ItemPayload, LocalKeysBundle } from './types.js';
export declare const API_TOKEN_PREFIX = "sf_pat_";
export declare const API_TOKEN_LOCAL_KEY_PREFIX = "sf_kek_";
export declare const API_TOKEN_LOCAL_KEK_INFO = "credentials-api-token-kek-v2";
export declare const API_TOKEN_KEK_INFO = "credentials-api-token-v1";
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
export declare function deriveKek(decryptionKey: string, kdfSaltB64: string, info?: string): Buffer;
/**
 * Decrypts AES-256-GCM where the 16-byte authentication tag is appended to the
 * ciphertext (WebCrypto standard layout).
 */
export declare function openGcm(ciphertextB64: string, ivB64: string, key: Buffer): Buffer;
/**
 * Encrypts plaintext bytes with AES-256-GCM using a fresh 12-byte random IV,
 * returning `{ encryptedData, iv }` with the 16-byte tag appended.
 */
export declare function sealGcm(plaintext: Buffer, key: Buffer): {
    encryptedData: string;
    iv: string;
};
/** Unwraps a `{"ciphertext":"...","iv":"..."}` key blob using `kek`. */
export declare function unwrapKeyBlob(blobJson: string, kek: Buffer): Buffer;
/** Unwraps `wrappedVaultKey` and `wrappedPrivateKey` from a `/api/v1` `keys` object. */
export declare function unwrapVaultKeys(decryptionKey: string, keys: LocalKeysBundle): UnwrappedVaultKeys;
/** Resolves the per-item AES-256 key using either `encryptedAccountKey` (RSA-OAEP) or `vaultKey`. */
export declare function resolveItemKey(encryptedAccountKey: string | null | undefined, vault: UnwrappedVaultKeys): Buffer;
/** Decrypts an item's `encryptedData` + `iv` into its JSON payload object. */
export declare function decryptItemPayload(encryptedData: string, iv: string, encryptedAccountKey: string | null | undefined, vault: UnwrappedVaultKeys): ItemPayload;
/** Re-encrypts an updated payload using the item's existing key strategy. */
export declare function encryptExistingItemPayload(payload: ItemPayload, encryptedAccountKey: string | null | undefined, vault: UnwrappedVaultKeys): {
    encryptedData: string;
    iv: string;
};
/**
 * Encrypts a brand-new item with a fresh 32-byte AES key wrapped via
 * RSA-OAEP-SHA256 to the account's own public key (derived from `privateKey`).
 */
export declare function encryptNewItemPayload(payload: ItemPayload, vault: UnwrappedVaultKeys): {
    encryptedData: string;
    iv: string;
    encryptedAccountKey: string;
};
