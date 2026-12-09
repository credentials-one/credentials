import { CreateItemInput, CredentialsClientConfig, DecryptedVaultItem, DeleteResponse, GenerateRequest, GenerateResponse, ItemPayload, ListItemsOptions, ListItemsResponse, UpdateItemInput } from './types.js';
export declare class CredentialsClient {
    readonly apiRoot: string;
    private readonly token;
    private readonly decryptionKey?;
    private readonly timeoutMs;
    private readonly maxRetries;
    private readonly fetchFn;
    private cachedVaultKeys;
    constructor(config: CredentialsClientConfig);
    /**
     * Builds a client from standard environment variables:
     * - `CREDENTIALS_URL` or `CREDENTIALS_BASE_URL`
     * - `CREDENTIALS_TOKEN` (`sf_pat_...`)
     * - `CREDENTIALS_KEY` (`sf_kek_...`, optional for server-mode tokens)
     */
    static fromEnv(env?: Record<string, string | undefined>): CredentialsClient;
    /** Returns true when a local-mode `sf_kek_...` decryption key is configured. */
    get isLocalMode(): boolean;
    /** Clears cached unwrapped vault keys from process memory. */
    clearCache(): void;
    private ensureVaultKeys;
    private request;
    private normalizeRawItem;
    /** Lists items (optionally paginated with `limit` and `cursor`). */
    listItems(options?: ListItemsOptions): Promise<ListItemsResponse>;
    /** Iterates all cursor pages and returns every accessible item. */
    listAllItems(pageSize?: number, decrypt?: boolean): Promise<DecryptedVaultItem[]>;
    /** Gets a single item by UUID. */
    getItem(id: string, decrypt?: boolean): Promise<DecryptedVaultItem>;
    /**
     * Reads an item's password (server mode) or decrypts the full item payload and
     * returns `{ password, data, item }` (local mode).
     */
    getItemPassword(id: string): Promise<{
        password: string | null;
        data?: ItemPayload;
        item?: DecryptedVaultItem;
    }>;
    /** Finds decrypted items matching a title, URL, or username substring (case-insensitive). */
    findItems(query: string): Promise<DecryptedVaultItem[]>;
    /** Resolves an item by UUID or exact title (falling back to unique case-insensitive match). */
    resolveItem(idOrTitle: string): Promise<DecryptedVaultItem>;
    /** Creates a new item in the token owner's personal vault. */
    createItem(input: CreateItemInput): Promise<DecryptedVaultItem>;
    /** Replaces an item's password, preserving all other fields in local mode. */
    updateItemPassword(id: string, newPassword: string): Promise<DecryptedVaultItem>;
    /** Partially updates item metadata and/or payload fields. */
    updateItem(id: string, patch: UpdateItemInput): Promise<DecryptedVaultItem>;
    /** Soft-deletes an item (moves to trash). */
    deleteItem(id: string): Promise<DeleteResponse>;
    /** Generates one or more passwords or passphrases via POST /api/v1/generate. */
    generate(options?: GenerateRequest): Promise<GenerateResponse>;
}
