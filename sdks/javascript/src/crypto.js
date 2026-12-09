"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
exports.API_TOKEN_KEK_INFO = exports.API_TOKEN_LOCAL_KEK_INFO = exports.API_TOKEN_LOCAL_KEY_PREFIX = exports.API_TOKEN_PREFIX = void 0;
exports.deriveKek = deriveKek;
exports.openGcm = openGcm;
exports.sealGcm = sealGcm;
exports.unwrapKeyBlob = unwrapKeyBlob;
exports.unwrapVaultKeys = unwrapVaultKeys;
exports.resolveItemKey = resolveItemKey;
exports.decryptItemPayload = decryptItemPayload;
exports.encryptExistingItemPayload = encryptExistingItemPayload;
exports.encryptNewItemPayload = encryptNewItemPayload;
const node_crypto_1 = __importDefault(require("node:crypto"));
const errors_js_1 = require("./errors.js");
exports.API_TOKEN_PREFIX = 'sf_pat_';
exports.API_TOKEN_LOCAL_KEY_PREFIX = 'sf_kek_';
exports.API_TOKEN_LOCAL_KEK_INFO = 'credentials-api-token-kek-v2';
exports.API_TOKEN_KEK_INFO = 'credentials-api-token-v1';
const GCM_IV_BYTES = 12;
const GCM_TAG_BYTES = 16;
/**
 * Derives the 32-byte AES-256-GCM key-encryption key from the consumer's local
 * decryption key (`sf_kek_...`) and the salt returned in `keys.kdfSalt`.
 *
 * Contract: HKDF-SHA256(ikm=utf8(decryptionKey), salt=base64Decode(kdfSalt),
 * info=utf8(info || 'credentials-api-token-kek-v2'), len=32).
 */
function deriveKek(decryptionKey, kdfSaltB64, info = exports.API_TOKEN_LOCAL_KEK_INFO) {
    if (!decryptionKey) {
        throw new errors_js_1.DecryptionError('Local decryption key (sf_kek_...) is required to unwrap local-mode keys.', 401);
    }
    const ikm = Buffer.from(decryptionKey, 'utf8');
    const salt = Buffer.from(kdfSaltB64, 'base64');
    const infoBytes = Buffer.from(info || exports.API_TOKEN_LOCAL_KEK_INFO, 'utf8');
    return Buffer.from(node_crypto_1.default.hkdfSync('sha256', ikm, salt, infoBytes, 32));
}
/**
 * Decrypts AES-256-GCM where the 16-byte authentication tag is appended to the
 * ciphertext (WebCrypto standard layout).
 */
function openGcm(ciphertextB64, ivB64, key) {
    let actualCiphertext = ciphertextB64;
    let actualIv = ivB64;
    // Tolerate legacy extension JSON envelope inside encryptedData.
    if (typeof actualCiphertext === 'string' && actualCiphertext.startsWith('{"')) {
        try {
            const parsed = JSON.parse(actualCiphertext);
            if (parsed.ciphertext) {
                actualCiphertext = parsed.ciphertext;
                if (parsed.iv && !actualIv)
                    actualIv = parsed.iv;
            }
        }
        catch {
            // Not legacy envelope
        }
    }
    const buf = Buffer.from(actualCiphertext, 'base64');
    if (buf.length <= GCM_TAG_BYTES) {
        throw new errors_js_1.DecryptionError('Ciphertext is too short to contain a 16-byte AES-GCM auth tag.');
    }
    const iv = Buffer.from(actualIv, 'base64');
    if (iv.length !== GCM_IV_BYTES) {
        throw new errors_js_1.DecryptionError(`Invalid AES-GCM IV length: expected ${GCM_IV_BYTES} bytes, got ${iv.length}.`);
    }
    try {
        const decipher = node_crypto_1.default.createDecipheriv('aes-256-gcm', key, iv);
        decipher.setAuthTag(buf.subarray(buf.length - GCM_TAG_BYTES));
        return Buffer.concat([decipher.update(buf.subarray(0, buf.length - GCM_TAG_BYTES)), decipher.final()]);
    }
    catch (err) {
        throw new errors_js_1.DecryptionError(`AES-256-GCM decryption failed: ${err instanceof Error ? err.message : 'authentication mismatch'}`);
    }
}
/**
 * Encrypts plaintext bytes with AES-256-GCM using a fresh 12-byte random IV,
 * returning `{ encryptedData, iv }` with the 16-byte tag appended.
 */
function sealGcm(plaintext, key) {
    const iv = node_crypto_1.default.randomBytes(GCM_IV_BYTES);
    const cipher = node_crypto_1.default.createCipheriv('aes-256-gcm', key, iv);
    const body = Buffer.concat([cipher.update(plaintext), cipher.final()]);
    return {
        encryptedData: Buffer.concat([body, cipher.getAuthTag()]).toString('base64'),
        iv: iv.toString('base64'),
    };
}
/** Unwraps a `{"ciphertext":"...","iv":"..."}` key blob using `kek`. */
function unwrapKeyBlob(blobJson, kek) {
    let parsed;
    try {
        parsed = JSON.parse(blobJson);
    }
    catch {
        throw new errors_js_1.DecryptionError('Wrapped key blob is not valid JSON.');
    }
    if (!parsed?.ciphertext || !parsed?.iv) {
        throw new errors_js_1.DecryptionError('Wrapped key blob is missing ciphertext or iv.');
    }
    return openGcm(parsed.ciphertext, parsed.iv, kek);
}
/** Unwraps `wrappedVaultKey` and `wrappedPrivateKey` from a `/api/v1` `keys` object. */
function unwrapVaultKeys(decryptionKey, keys) {
    const info = keys.info || (keys.keyVersion && keys.keyVersion < 2 ? exports.API_TOKEN_KEK_INFO : exports.API_TOKEN_LOCAL_KEK_INFO);
    const kek = deriveKek(decryptionKey, keys.kdfSalt, info);
    const vaultKey = unwrapKeyBlob(keys.wrappedVaultKey, kek);
    const privateKeyJson = unwrapKeyBlob(keys.wrappedPrivateKey, kek).toString('utf8');
    let privateJwk;
    try {
        privateJwk = JSON.parse(privateKeyJson);
    }
    catch {
        throw new errors_js_1.DecryptionError('Unwrapped private key is not valid JWK JSON.');
    }
    const privateKey = node_crypto_1.default.createPrivateKey({ key: privateJwk, format: 'jwk' });
    const publicKey = node_crypto_1.default.createPublicKey(privateKey);
    return { vaultKey, privateKey, publicKey };
}
/** Resolves the per-item AES-256 key using either `encryptedAccountKey` (RSA-OAEP) or `vaultKey`. */
function resolveItemKey(encryptedAccountKey, vault) {
    if (encryptedAccountKey) {
        try {
            return node_crypto_1.default.privateDecrypt({
                key: vault.privateKey,
                padding: node_crypto_1.default.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: 'sha256',
            }, Buffer.from(encryptedAccountKey, 'base64'));
        }
        catch (err) {
            throw new errors_js_1.DecryptionError(`Failed to unwrap per-item key with RSA-OAEP-SHA256: ${err instanceof Error ? err.message : 'decrypt failed'}`);
        }
    }
    return vault.vaultKey;
}
/** Decrypts an item's `encryptedData` + `iv` into its JSON payload object. */
function decryptItemPayload(encryptedData, iv, encryptedAccountKey, vault) {
    const itemKey = resolveItemKey(encryptedAccountKey, vault);
    const plaintext = openGcm(encryptedData, iv, itemKey).toString('utf8');
    try {
        return JSON.parse(plaintext);
    }
    catch {
        throw new errors_js_1.DecryptionError('Decrypted item payload is not valid JSON.');
    }
}
/** Re-encrypts an updated payload using the item's existing key strategy. */
function encryptExistingItemPayload(payload, encryptedAccountKey, vault) {
    const itemKey = resolveItemKey(encryptedAccountKey, vault);
    return sealGcm(Buffer.from(JSON.stringify(payload), 'utf8'), itemKey);
}
/**
 * Encrypts a brand-new item with a fresh 32-byte AES key wrapped via
 * RSA-OAEP-SHA256 to the account's own public key (derived from `privateKey`).
 */
function encryptNewItemPayload(payload, vault) {
    const itemKey = node_crypto_1.default.randomBytes(32);
    const { encryptedData, iv } = sealGcm(Buffer.from(JSON.stringify(payload), 'utf8'), itemKey);
    const encryptedAccountKey = node_crypto_1.default
        .publicEncrypt({
        key: vault.publicKey,
        padding: node_crypto_1.default.constants.RSA_PKCS1_OAEP_PADDING,
        oaepHash: 'sha256',
    }, itemKey)
        .toString('base64');
    return { encryptedData, iv, encryptedAccountKey };
}
//# sourceMappingURL=crypto.js.map