export type ItemType = 'login' | 'note' | 'card' | 'identity' | 'totp' | string;
export interface ItemPayload {
    type?: ItemType;
    title?: string;
    username?: string;
    password?: string;
    url?: string;
    notes?: string;
    totp?: string;
    tags?: string[];
    [key: string]: unknown;
}
export interface LocalKeysBundle {
    wrappedVaultKey: string;
    wrappedPrivateKey: string;
    kdfSalt: string;
    info?: string;
    keyVersion?: number;
}
export interface VaultItemMetadata {
    id: string;
    folderId: string | null;
    collectionId: string | null;
    isFavorite: boolean;
    createdAt: string;
    updatedAt: string;
    isLimitDisabled?: boolean;
}
export interface RawVaultItem extends VaultItemMetadata {
    data?: ItemPayload | null;
    encryptedData?: string;
    iv?: string;
    encryptedAccountKey?: string | null;
    keys?: LocalKeysBundle;
}
export interface DecryptedVaultItem extends VaultItemMetadata {
    data: ItemPayload | null;
    /** Raw ciphertext fields preserved for debugging or low-level inspection. */
    encryptedData?: string;
    iv?: string;
    encryptedAccountKey?: string | null;
}
export interface ListItemsOptions {
    limit?: number;
    cursor?: string | null;
    /** Decrypt items client-side when local key material is available (default: true). */
    decrypt?: boolean;
}
export interface ListItemsResponse {
    items: DecryptedVaultItem[];
    nextCursor?: string | null;
    keys?: LocalKeysBundle;
}
export interface CreateItemInput {
    type?: 'login' | 'note' | 'card' | 'identity' | 'totp';
    title: string;
    username?: string;
    password?: string;
    url?: string;
    notes?: string;
    totp?: string;
    tags?: string[];
    isFavorite?: boolean;
    folderId?: string | null;
}
export interface UpdateItemInput {
    type?: ItemType;
    title?: string;
    username?: string;
    password?: string;
    url?: string;
    notes?: string;
    totp?: string;
    tags?: string[];
    isFavorite?: boolean;
    folderId?: string | null;
    [key: string]: unknown;
}
export type GeneratorPreset = 'strong' | 'paranoid' | 'alphanumeric' | 'easy_type' | 'pin';
export type PassphraseSeparator = '-' | '.' | '_' | ' ';
export interface PasswordGeneratorOptions {
    length?: number;
    upper?: boolean;
    lower?: boolean;
    digits?: boolean;
    symbols?: boolean;
    avoidAmbiguous?: boolean;
    excludeChars?: string;
    minDigits?: number;
    minSymbols?: number;
    customSymbols?: string;
}
export interface PassphraseGeneratorOptions {
    words?: number;
    separator?: PassphraseSeparator;
    capitalize?: boolean;
    includeNumber?: boolean;
}
export type GenerateRequest = {
    type?: 'password';
    preset?: GeneratorPreset;
    options?: PasswordGeneratorOptions;
    count?: number;
} | {
    type: 'passphrase';
    options?: PassphraseGeneratorOptions;
    count?: number;
};
export interface GeneratedValue {
    value: string;
    metrics: {
        entropyBits: number;
        strength: {
            label: string;
            score: number;
        };
        bruteForce: string;
        length?: number;
        words?: number;
        composition?: Record<string, number>;
    };
}
export interface GenerateResponse {
    type: 'password' | 'passphrase';
    options: Record<string, unknown>;
    wordlistSize?: number;
    results: GeneratedValue[];
}
export interface DeleteResponse {
    id: string;
    deleted: boolean;
}
export interface CredentialsClientConfig {
    /** Base URL of the Credentials instance or `/api/v1` endpoint (e.g. https://vault.example.com). */
    baseUrl: string;
    /** Personal access token (`sf_pat_...`). */
    token: string;
    /** Local-mode decryption key (`sf_kek_...`). Never sent to the server. */
    decryptionKey?: string;
    /** Request timeout in milliseconds (default: 30000). */
    timeoutMs?: number;
    /** Maximum automatic retries on 429/5xx transient responses (default: 1). */
    maxRetries?: number;
    /** Custom fetch implementation (defaults to globalThis.fetch). */
    fetchFn?: typeof fetch;
}
