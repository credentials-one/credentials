import {
  API_TOKEN_LOCAL_KEY_PREFIX,
  API_TOKEN_PREFIX,
  UnwrappedVaultKeys,
  decryptItemPayload,
  encryptExistingItemPayload,
  encryptNewItemPayload,
  unwrapVaultKeys,
} from './crypto.js';
import {
  AuthenticationError,
  CredentialsError,
  DecryptionError,
  ForbiddenError,
  NotFoundError,
  RateLimitError,
  ValidationError,
} from './errors.js';
import {
  CreateItemInput,
  CredentialsClientConfig,
  DecryptedVaultItem,
  DeleteResponse,
  GenerateRequest,
  GenerateResponse,
  ItemPayload,
  ListItemsOptions,
  ListItemsResponse,
  LocalKeysBundle,
  RawVaultItem,
  UpdateItemInput,
} from './types.js';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const METADATA_PATCH_KEYS = new Set(['isFavorite', 'folderId']);

function normalizeApiRoot(baseUrl?: string): string {
  const trimmed = (baseUrl || 'https://credentials.one').trim().replace(/\/+$/, '');
  if (trimmed.endsWith('/api/v1')) return trimmed;
  if (trimmed.endsWith('/api')) return `${trimmed}/v1`;
  return `${trimmed}/api/v1`;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class CredentialsClient {
  public readonly apiRoot: string;
  private readonly token: string;
  private readonly decryptionKey?: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly fetchFn: typeof fetch;
  private cachedVaultKeys: UnwrappedVaultKeys | null = null;

  constructor(config: CredentialsClientConfig) {
    const token = (config.token || '').trim();
    if (!token) {
      throw new AuthenticationError('API token (sf_pat_...) is required.');
    }
    if (token.startsWith(API_TOKEN_LOCAL_KEY_PREFIX)) {
      throw new AuthenticationError(
        'Refusing to send decryption key (sf_kek_...) as bearer token. Pass sf_pat_... as token and sf_kek_... as decryptionKey.'
      );
    }
    if (!token.startsWith(API_TOKEN_PREFIX)) {
      throw new AuthenticationError(`API token must start with ${API_TOKEN_PREFIX}.`);
    }

    const decryptionKey = config.decryptionKey?.trim() || undefined;
    if (decryptionKey && !decryptionKey.startsWith(API_TOKEN_LOCAL_KEY_PREFIX)) {
      throw new ValidationError(`decryptionKey must start with ${API_TOKEN_LOCAL_KEY_PREFIX}.`);
    }

    this.apiRoot = normalizeApiRoot(config.baseUrl);
    this.token = token;
    this.decryptionKey = decryptionKey;
    this.timeoutMs = config.timeoutMs ?? 30_000;
    this.maxRetries = Math.max(0, config.maxRetries ?? 1);
    this.fetchFn = config.fetchFn ?? globalThis.fetch;

    if (typeof this.fetchFn !== 'function') {
      throw new CredentialsError('globalThis.fetch is unavailable; pass fetchFn in CredentialsClientConfig.');
    }
  }

  /**
   * Builds a client from standard environment variables (defaults to `https://credentials.one`):
   * - `CREDENTIALS_TOKEN` (`sf_pat_...`)
   * - `CREDENTIALS_KEY` (`sf_kek_...`, optional for server-mode tokens)
   * - `CREDENTIALS_URL` (optional override; defaults to `https://credentials.one`)
   */
  static fromEnv(env: Record<string, string | undefined> = process.env): CredentialsClient {
    const baseUrl = env.CREDENTIALS_URL || env.CREDENTIALS_BASE_URL || 'https://credentials.one';
    const token = env.CREDENTIALS_TOKEN || '';
    const decryptionKey = env.CREDENTIALS_KEY || undefined;
    return new CredentialsClient({ baseUrl, token, decryptionKey });
  }

  /** Returns true when a local-mode `sf_kek_...` decryption key is configured. */
  get isLocalMode(): boolean {
    return Boolean(this.decryptionKey);
  }

  /** Clears cached unwrapped vault keys from process memory. */
  clearCache(): void {
    this.cachedVaultKeys = null;
  }

  private ensureVaultKeys(bundle?: LocalKeysBundle): UnwrappedVaultKeys {
    if (this.cachedVaultKeys) return this.cachedVaultKeys;
    if (!this.decryptionKey) {
      throw new AuthenticationError(
        'This operation received local-mode ciphertext, but no decryptionKey (CREDENTIALS_KEY / sf_kek_...) was provided.'
      );
    }
    if (!bundle) {
      throw new DecryptionError('Server response did not include local key wrap material (`keys`).');
    }
    this.cachedVaultKeys = unwrapVaultKeys(this.decryptionKey, bundle);
    return this.cachedVaultKeys;
  }

  private async request<T>(method: string, path: string, body?: unknown): Promise<T> {
    const url = `${this.apiRoot}${path}`;
    let attempt = 0;

    while (true) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const headers: Record<string, string> = {
          Authorization: `Bearer ${this.token}`,
          Accept: 'application/json',
        };
        const init: RequestInit = {
          method,
          headers,
          signal: controller.signal,
        };
        if (body !== undefined) {
          headers['Content-Type'] = 'application/json';
          init.body = JSON.stringify(body);
        }

        const res = await this.fetchFn(url, init);
        const text = await res.text();
        let parsed: any = null;
        if (text) {
          try {
            parsed = JSON.parse(text);
          } catch {
            parsed = { error: text };
          }
        }

        if (res.ok) {
          return parsed as T;
        }

        const message = parsed?.error || parsed?.message || `HTTP ${res.status}`;
        if ((res.status === 429 || res.status >= 500) && attempt < this.maxRetries) {
          const retryAfter = Number(res.headers.get('retry-after') || '0');
          const waitMs = retryAfter > 0 ? Math.min(retryAfter * 1000, 10_000) : 500 * (attempt + 1);
          attempt++;
          await sleep(waitMs);
          continue;
        }

        switch (res.status) {
          case 400:
            throw new ValidationError(message);
          case 401:
            throw new AuthenticationError(message);
          case 403:
            throw new ForbiddenError(message);
          case 404:
            throw new NotFoundError(message);
          case 422:
            throw new DecryptionError(message);
          case 429: {
            const retryAfter = Number(res.headers.get('retry-after') || '0') || undefined;
            throw new RateLimitError(message, retryAfter);
          }
          default:
            throw new CredentialsError(message, res.status);
        }
      } catch (err) {
        if (err instanceof CredentialsError) throw err;
        if (err instanceof Error && err.name === 'AbortError') {
          throw new CredentialsError(`Request timed out after ${this.timeoutMs}ms`, 0, 'TIMEOUT');
        }
        throw new CredentialsError(
          `Network error calling ${method} ${path}: ${err instanceof Error ? err.message : String(err)}`,
          0,
          'NETWORK_ERROR'
        );
      } finally {
        clearTimeout(timer);
      }
    }
  }

  private normalizeRawItem(
    raw: RawVaultItem,
    keysBundle: LocalKeysBundle | undefined,
    decrypt: boolean
  ): DecryptedVaultItem {
    const base: DecryptedVaultItem = {
      id: raw.id,
      folderId: raw.folderId ?? null,
      collectionId: raw.collectionId ?? null,
      isFavorite: Boolean(raw.isFavorite),
      createdAt: raw.createdAt,
      updatedAt: raw.updatedAt,
      isLimitDisabled: raw.isLimitDisabled,
      data: raw.data ?? null,
    };

    if (raw.encryptedData !== undefined) {
      base.encryptedData = raw.encryptedData;
      base.iv = raw.iv;
      base.encryptedAccountKey = raw.encryptedAccountKey ?? null;

      if (decrypt && raw.iv && (this.decryptionKey || this.cachedVaultKeys)) {
        try {
          const vault = this.ensureVaultKeys(raw.keys ?? keysBundle);
          base.data = decryptItemPayload(raw.encryptedData, raw.iv, raw.encryptedAccountKey, vault);
        } catch {
          base.data = null;
        }
      }
    }

    return base;
  }

  /** Lists items (optionally paginated with `limit` and `cursor`). */
  async listItems(options: ListItemsOptions = {}): Promise<ListItemsResponse> {
    const params = new URLSearchParams();
    if (options.limit !== undefined) params.set('limit', String(options.limit));
    if (options.cursor) params.set('cursor', options.cursor);
    const qs = params.toString();
    const res = await this.request<{
      items: RawVaultItem[];
      nextCursor?: string | null;
      keys?: LocalKeysBundle;
    }>('GET', `/items${qs ? `?${qs}` : ''}`);

    const decrypt = options.decrypt ?? true;
    if (res.keys && decrypt && this.decryptionKey && !this.cachedVaultKeys) {
      this.cachedVaultKeys = unwrapVaultKeys(this.decryptionKey, res.keys);
    }

    return {
      items: res.items.map((row) => this.normalizeRawItem(row, res.keys, decrypt)),
      ...(res.nextCursor !== undefined ? { nextCursor: res.nextCursor } : {}),
      ...(res.keys ? { keys: res.keys } : {}),
    };
  }

  /** Iterates all cursor pages and returns every accessible item. */
  async listAllItems(pageSize = 200, decrypt = true): Promise<DecryptedVaultItem[]> {
    const clampedLimit = Math.min(500, Math.max(1, Math.floor(pageSize)));
    const all: DecryptedVaultItem[] = [];
    let cursor: string | null | undefined = undefined;
    do {
      const page = await this.listItems({ limit: clampedLimit, cursor, decrypt });
      all.push(...page.items);
      cursor = page.nextCursor;
    } while (cursor);
    return all;
  }

  /** Gets a single item by UUID. */
  async getItem(id: string, decrypt = true): Promise<DecryptedVaultItem> {
    const res = await this.request<RawVaultItem>('GET', `/items/${encodeURIComponent(id)}`);
    return this.normalizeRawItem(res, res.keys, decrypt);
  }

  /**
   * Reads an item's password (server mode) or decrypts the full item payload and
   * returns `{ password, data, item }` (local mode).
   */
  async getItemPassword(id: string): Promise<{ password: string | null; data?: ItemPayload; item?: DecryptedVaultItem }> {
    const res = await this.request<RawVaultItem & { password?: string | null }>(
      'GET',
      `/items/${encodeURIComponent(id)}/password`
    );

    if (res.encryptedData && res.iv) {
      const vault = this.ensureVaultKeys(res.keys);
      const data = decryptItemPayload(res.encryptedData, res.iv, res.encryptedAccountKey, vault);
      const item = this.normalizeRawItem(res, res.keys, false);
      item.data = data;
      return {
        password: typeof data.password === 'string' ? data.password : null,
        data,
        item,
      };
    }

    return { password: typeof res.password === 'string' ? res.password : null };
  }

  /**
   * Reads one selected field through the reason-required AI access endpoint.
   * The reason is sent in the JSON body (never in a URL) and is written to the
   * product audit log before the API releases data.
   */
  async getItemField(id: string, field: keyof ItemPayload, reason: string): Promise<unknown> {
    const res = await this.request<RawVaultItem & { value?: unknown }>(
      'POST',
      `/items/${encodeURIComponent(id)}/access`,
      { field, reason }
    );
    if (typeof res.value !== 'undefined') return res.value;
    if (!res.encryptedData || !res.iv || !res.keys) {
      throw new DecryptionError('The field access response did not include usable encrypted data.');
    }
    const vault = this.ensureVaultKeys(res.keys);
    const data = decryptItemPayload(res.encryptedData, res.iv, res.encryptedAccountKey, vault);
    return data[field] ?? null;
  }

  /** Finds decrypted items matching a title, URL, or username substring (case-insensitive). */
  async findItems(query: string): Promise<DecryptedVaultItem[]> {
    const needle = query.trim().toLowerCase();
    const items = await this.listAllItems(200, true);
    if (!needle) return items;
    return items.filter((item) => {
      const title = String(item.data?.title ?? '').toLowerCase();
      const url = String(item.data?.url ?? '').toLowerCase();
      const username = String(item.data?.username ?? '').toLowerCase();
      return title.includes(needle) || url.includes(needle) || username.includes(needle);
    });
  }

  /** Resolves an item by UUID or exact title (falling back to unique case-insensitive match). */
  async resolveItem(idOrTitle: string): Promise<DecryptedVaultItem> {
    if (UUID_REGEX.test(idOrTitle)) {
      return this.getItem(idOrTitle, true);
    }
    const items = await this.listAllItems(200, true);
    const exact = items.filter((i) => i.data?.title === idOrTitle);
    if (exact.length === 1) return exact[0];
    if (exact.length > 1) {
      throw new ValidationError(`Multiple items share the exact title "${idOrTitle}". Specify the item UUID instead.`);
    }
    const ci = items.filter((i) => String(i.data?.title ?? '').toLowerCase() === idOrTitle.toLowerCase());
    if (ci.length === 1) return ci[0];
    if (ci.length > 1) {
      throw new ValidationError(`Multiple items match "${idOrTitle}". Specify the item UUID instead.`);
    }
    throw new NotFoundError(`No item found with id or title "${idOrTitle}".`);
  }

  /** Creates a new item in the token owner's personal vault. */
  async createItem(input: CreateItemInput): Promise<DecryptedVaultItem> {
    if (!input.title || !input.title.trim()) {
      throw new ValidationError('title is required.');
    }

    if (this.decryptionKey) {
      // Ensure we have the account's public key derived from wrappedPrivateKey.
      if (!this.cachedVaultKeys) {
        const listed = await this.listItems({ limit: 1, decrypt: false });
        if (listed.keys) {
          this.cachedVaultKeys = unwrapVaultKeys(this.decryptionKey, listed.keys);
        } else {
          throw new AuthenticationError(
            'Cannot encrypt a new local-mode item without account keys (requires read:account + read:password to fetch wrapped keys).'
          );
        }
      }

      const { isFavorite, folderId, ...fields } = input;
      const payload: ItemPayload = { type: 'login', ...fields };
      const sealed = encryptNewItemPayload(payload, this.cachedVaultKeys);

      const created = await this.request<RawVaultItem>('POST', '/items', {
        ...sealed,
        ...(isFavorite !== undefined ? { isFavorite } : {}),
        ...(folderId !== undefined ? { folderId } : {}),
      });
      return { ...this.normalizeRawItem(created, undefined, false), data: payload };
    }

    const created = await this.request<RawVaultItem>('POST', '/items', input);
    return this.normalizeRawItem(created, undefined, false);
  }

  /** Replaces an item's password, preserving all other fields in local mode. */
  async updateItemPassword(id: string, newPassword: string): Promise<DecryptedVaultItem> {
    if (typeof newPassword !== 'string') {
      throw new ValidationError('newPassword must be a string.');
    }

    if (this.decryptionKey) {
      const current = await this.request<RawVaultItem>('GET', `/items/${encodeURIComponent(id)}/password`);
      if (!current.encryptedData || !current.iv) {
        throw new DecryptionError('Expected local-mode encryptedData/iv from GET /items/:id/password.');
      }
      const vault = this.ensureVaultKeys(current.keys);
      const existingData = decryptItemPayload(current.encryptedData, current.iv, current.encryptedAccountKey, vault);
      const merged: ItemPayload = { ...existingData, password: newPassword };
      const sealed = encryptExistingItemPayload(merged, current.encryptedAccountKey, vault);
      const updated = await this.request<RawVaultItem>('PUT', `/items/${encodeURIComponent(id)}/password`, sealed);
      return { ...this.normalizeRawItem(updated, undefined, false), data: merged };
    }

    const updated = await this.request<RawVaultItem>('PUT', `/items/${encodeURIComponent(id)}/password`, {
      password: newPassword,
    });
    return this.normalizeRawItem(updated, undefined, false);
  }

  /** Partially updates item metadata and/or payload fields. */
  async updateItem(id: string, patch: UpdateItemInput): Promise<DecryptedVaultItem> {
    if (this.decryptionKey) {
      const metadataOnly: Record<string, unknown> = {};
      const fieldPatch: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(patch)) {
        if (value === undefined) continue;
        if (METADATA_PATCH_KEYS.has(key)) metadataOnly[key] = value;
        else fieldPatch[key] = value;
      }

      if (Object.keys(fieldPatch).length === 0) {
        const updated = await this.request<RawVaultItem>('PATCH', `/items/${encodeURIComponent(id)}`, metadataOnly);
        return this.normalizeRawItem(updated, undefined, false);
      }

      const current = await this.request<RawVaultItem>('GET', `/items/${encodeURIComponent(id)}/password`);
      if (!current.encryptedData || !current.iv) {
        throw new DecryptionError('Expected local-mode encryptedData/iv before patching.');
      }
      const vault = this.ensureVaultKeys(current.keys);
      const existingData = decryptItemPayload(current.encryptedData, current.iv, current.encryptedAccountKey, vault);
      const merged: ItemPayload = { ...existingData, ...fieldPatch };
      const sealed = encryptExistingItemPayload(merged, current.encryptedAccountKey, vault);
      const updated = await this.request<RawVaultItem>('PATCH', `/items/${encodeURIComponent(id)}`, {
        ...metadataOnly,
        ...sealed,
      });
      return { ...this.normalizeRawItem(updated, undefined, false), data: merged };
    }

    const updated = await this.request<RawVaultItem>('PATCH', `/items/${encodeURIComponent(id)}`, patch);
    return this.normalizeRawItem(updated, undefined, false);
  }

  /** Soft-deletes an item (moves to trash). */
  async deleteItem(id: string): Promise<DeleteResponse> {
    return this.request<DeleteResponse>('DELETE', `/items/${encodeURIComponent(id)}`);
  }

  /** Generates one or more passwords or passphrases via POST /api/v1/generate. */
  async generate(options: GenerateRequest = { type: 'password' }): Promise<GenerateResponse> {
    const body = options.type ? options : { type: 'password' as const, ...options };
    return this.request<GenerateResponse>('POST', '/generate', body);
  }
}
