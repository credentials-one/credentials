import crypto from 'node:crypto';
import {
  DEFAULT_TOOL_ID,
  SDK_VERSION,
  buildAuthHeaders,
  extractLeafCertDerBase64,
  loadPrivateKeyFromFile,
} from './auth.js';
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
  AccessTokenResponse,
  AuthMethod,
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
  WhoamiResponse,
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
  private readonly tool: string;
  private readonly requestSecret?: string;
  private readonly clientId?: string;
  private readonly clientSecret?: string;
  private readonly authMethod: AuthMethod;
  private readonly accessTokenTtlMinutes?: number;
  private readonly certPrivateKey?: crypto.KeyObject;
  private readonly certLeafDerBase64?: string;
  private readonly sshPrivateKey?: crypto.KeyObject;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly fetchFn: typeof fetch;
  private cachedVaultKeys: UnwrappedVaultKeys | null = null;
  private cachedAccessToken: string | null = null;
  private cachedAccessTokenExpiresAtMs = 0;

  constructor(config: CredentialsClientConfig) {
    const authMethod: AuthMethod = (config.authMethod || 'token') as AuthMethod;
    if (authMethod !== 'token' && authMethod !== 'dynamic' && authMethod !== 'oauth') {
      throw new ValidationError(`Unsupported authMethod: ${String(config.authMethod)}. Use 'token', 'dynamic', or 'oauth'.`);
    }

    const token = (config.token || '').trim();
    if (token.startsWith(API_TOKEN_LOCAL_KEY_PREFIX)) {
      throw new AuthenticationError(
        'Refusing to send decryption key (sf_kek_...) as bearer token. Pass sf_pat_... as token and sf_kek_... as decryptionKey.'
      );
    }
    if (authMethod !== 'oauth') {
      if (!token) {
        throw new AuthenticationError('API token (sf_pat_...) is required.');
      }
      if (!token.startsWith(API_TOKEN_PREFIX)) {
        throw new AuthenticationError(`API token must start with ${API_TOKEN_PREFIX}.`);
      }
    } else if (token && !token.startsWith(API_TOKEN_PREFIX)) {
      throw new AuthenticationError(`API token must start with ${API_TOKEN_PREFIX}.`);
    }

    const clientId = config.clientId?.trim() || undefined;
    const clientSecret = config.clientSecret?.trim() || undefined;
    if (authMethod === 'oauth' && (!clientId || !clientSecret)) {
      throw new AuthenticationError('OAuth authMethod requires both clientId and clientSecret.');
    }

    const decryptionKey = config.decryptionKey?.trim() || undefined;
    if (decryptionKey && !decryptionKey.startsWith(API_TOKEN_LOCAL_KEY_PREFIX)) {
      throw new ValidationError(`decryptionKey must start with ${API_TOKEN_LOCAL_KEY_PREFIX}.`);
    }

    this.apiRoot = normalizeApiRoot(config.baseUrl);
    this.token = token;
    this.decryptionKey = decryptionKey;
    this.tool = (config.tool || DEFAULT_TOOL_ID).trim() || DEFAULT_TOOL_ID;
    this.requestSecret = config.requestSecret?.trim() || undefined;
    this.clientId = clientId;
    this.clientSecret = clientSecret;
    this.authMethod = authMethod;
    this.accessTokenTtlMinutes = config.accessTokenTtlMinutes;
    this.certPrivateKey = config.certKeyFile
      ? loadPrivateKeyFromFile(config.certKeyFile, config.certKeyPassphrase)
      : undefined;
    this.certLeafDerBase64 = config.certFile
      ? extractLeafCertDerBase64(config.certFile)
      : undefined;
    this.sshPrivateKey = config.sshKeyFile
      ? loadPrivateKeyFromFile(config.sshKeyFile, config.sshKeyPassphrase)
      : undefined;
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
   * - `CREDENTIALS_REQUEST_SECRET`, `CREDENTIALS_CLIENT_ID`, `CREDENTIALS_CLIENT_SECRET`
   * - `CREDENTIALS_AUTH_METHOD` (`token` | `dynamic` | `oauth`)
   * - `CREDENTIALS_CERT_KEY_FILE`, `CREDENTIALS_CERT_FILE`, `CREDENTIALS_CERT_KEY_PASSPHRASE`
   * - `CREDENTIALS_SSH_KEY_FILE`, `CREDENTIALS_SSH_KEY_PASSPHRASE`
   */
  static fromEnv(
    env: Record<string, string | undefined> = process.env,
    overrides: Partial<CredentialsClientConfig> = {}
  ): CredentialsClient {
    const baseUrl = overrides.baseUrl || env.CREDENTIALS_URL || env.CREDENTIALS_BASE_URL || 'https://credentials.one';
    const token = overrides.token ?? env.CREDENTIALS_TOKEN ?? '';
    const decryptionKey = overrides.decryptionKey ?? (env.CREDENTIALS_KEY || undefined);
    const rawAuth = (overrides.authMethod || env.CREDENTIALS_AUTH_METHOD || 'token').trim().toLowerCase();
    const authMethod: AuthMethod = rawAuth === 'oauth' || rawAuth === 'dynamic' ? rawAuth : 'token';
    const ttlEnv = env.CREDENTIALS_ACCESS_TOKEN_TTL ? Number(env.CREDENTIALS_ACCESS_TOKEN_TTL) : undefined;
    return new CredentialsClient({
      baseUrl,
      token,
      decryptionKey,
      tool: overrides.tool,
      requestSecret: overrides.requestSecret ?? (env.CREDENTIALS_REQUEST_SECRET || undefined),
      clientId: overrides.clientId ?? (env.CREDENTIALS_CLIENT_ID || undefined),
      clientSecret: overrides.clientSecret ?? (env.CREDENTIALS_CLIENT_SECRET || undefined),
      authMethod,
      accessTokenTtlMinutes: overrides.accessTokenTtlMinutes ?? (Number.isFinite(ttlEnv) ? ttlEnv : undefined),
      certKeyFile: overrides.certKeyFile ?? (env.CREDENTIALS_CERT_KEY_FILE || undefined),
      certFile: overrides.certFile ?? (env.CREDENTIALS_CERT_FILE || undefined),
      certKeyPassphrase: overrides.certKeyPassphrase ?? (env.CREDENTIALS_CERT_KEY_PASSPHRASE || undefined),
      sshKeyFile: overrides.sshKeyFile ?? (env.CREDENTIALS_SSH_KEY_FILE || undefined),
      sshKeyPassphrase: overrides.sshKeyPassphrase ?? (env.CREDENTIALS_SSH_KEY_PASSPHRASE || undefined),
      timeoutMs: overrides.timeoutMs,
      maxRetries: overrides.maxRetries,
      fetchFn: overrides.fetchFn,
    });
  }

  /** Returns true when a local-mode `sf_kek_...` decryption key is configured. */
  get isLocalMode(): boolean {
    return Boolean(this.decryptionKey);
  }

  /** Clears cached unwrapped vault keys and any cached short-lived access token. */
  clearCache(): void {
    this.cachedVaultKeys = null;
    this.cachedAccessToken = null;
    this.cachedAccessTokenExpiresAtMs = 0;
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

  /** Explicitly exchanges client credentials or static PAT for a short-lived token. */
  async exchangeToken(options?: { scopes?: string[]; ttlMinutes?: number }): Promise<AccessTokenResponse> {
    if (this.authMethod === 'oauth') {
      if (!this.clientId || !this.clientSecret) {
        throw new AuthenticationError('OAuth token exchange requires clientId and clientSecret.');
      }
      const form = new URLSearchParams({ grant_type: 'client_credentials' });
      if (options?.scopes?.length) {
        form.set('scope', options.scopes.join(' '));
      }
      const rawBody = form.toString();
      const url = `${this.apiRoot}/oauth/token`;
      const headers = buildAuthHeaders({
        method: 'POST',
        url,
        rawBody,
        tool: this.tool,
        toolVersion: SDK_VERSION,
        requestSecret: this.requestSecret,
        bindingValue: this.clientId,
        certPrivateKey: this.certPrivateKey,
        certLeafDerBase64: this.certLeafDerBase64,
        sshPrivateKey: this.sshPrivateKey,
      });
      headers.Authorization = `Basic ${Buffer.from(`${this.clientId}:${this.clientSecret}`, 'utf8').toString('base64')}`;
      headers['Content-Type'] = 'application/x-www-form-urlencoded';

      const data = await this.sendRaw<AccessTokenResponse>('POST', '/oauth/token', url, headers, rawBody, false);
      this.cachedAccessToken = data.access_token;
      this.cachedAccessTokenExpiresAtMs = Date.now() + Math.max(1, Number(data.expires_in) || 60) * 1000;
      return data;
    }

    const payload: Record<string, unknown> = {};
    if (options?.scopes?.length) payload.scopes = options.scopes;
    const ttl = options?.ttlMinutes ?? this.accessTokenTtlMinutes;
    if (ttl !== undefined) payload.ttlMinutes = ttl;
    const rawBody = JSON.stringify(payload);
    const url = `${this.apiRoot}/auth/token`;
    const headers = buildAuthHeaders({
      method: 'POST',
      url,
      rawBody,
      bearerToken: this.token,
      tool: this.tool,
      toolVersion: SDK_VERSION,
      requestSecret: this.requestSecret,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      includeClientCredentials: true,
      bindingValue: this.token,
      certPrivateKey: this.certPrivateKey,
      certLeafDerBase64: this.certLeafDerBase64,
      sshPrivateKey: this.sshPrivateKey,
    });
    headers['Content-Type'] = 'application/json';

    const data = await this.sendRaw<AccessTokenResponse>('POST', '/auth/token', url, headers, rawBody, false);
    this.cachedAccessToken = data.access_token;
    this.cachedAccessTokenExpiresAtMs = Date.now() + Math.max(1, Number(data.expires_in) || 60) * 1000;
    return data;
  }

  private async resolveBearerToken(): Promise<{ bearer: string; isStaticPat: boolean }> {
    if (this.authMethod === 'token') {
      return { bearer: this.token, isStaticPat: true };
    }
    if (this.cachedAccessToken && Date.now() < this.cachedAccessTokenExpiresAtMs - 30_000) {
      return { bearer: this.cachedAccessToken, isStaticPat: false };
    }
    const issued = await this.exchangeToken();
    return { bearer: issued.access_token, isStaticPat: false };
  }

  private async request<T>(method: string, path: string, body?: unknown, retried401 = false): Promise<T> {
    const url = `${this.apiRoot}${path}`;
    const rawBody = body !== undefined ? JSON.stringify(body) : undefined;
    const { bearer, isStaticPat } = await this.resolveBearerToken();
    const headers = buildAuthHeaders({
      method,
      url,
      rawBody: rawBody ?? '',
      bearerToken: bearer,
      tool: this.tool,
      toolVersion: SDK_VERSION,
      requestSecret: this.requestSecret,
      clientId: this.clientId,
      clientSecret: this.clientSecret,
      includeClientCredentials: isStaticPat,
      bindingValue: bearer,
      certPrivateKey: this.certPrivateKey,
      certLeafDerBase64: this.certLeafDerBase64,
      sshPrivateKey: this.sshPrivateKey,
    });
    if (rawBody !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    try {
      return await this.sendRaw<T>(method, path, url, headers, rawBody, true);
    } catch (err) {
      if (err instanceof AuthenticationError && this.authMethod !== 'token' && !retried401) {
        this.cachedAccessToken = null;
        this.cachedAccessTokenExpiresAtMs = 0;
        return this.request<T>(method, path, body, true);
      }
      throw err;
    }
  }

  private async sendRaw<T>(
    method: string,
    path: string,
    url: string,
    headers: Record<string, string>,
    rawBody: string | undefined,
    allowRetry: boolean
  ): Promise<T> {
    let attempt = 0;

    while (true) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      try {
        const init: RequestInit = {
          method,
          headers,
          signal: controller.signal,
        };
        if (rawBody !== undefined) {
          init.body = rawBody;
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

        const message = parsed?.error_description || parsed?.error || parsed?.message || `HTTP ${res.status}`;
        if (allowRetry && (res.status === 429 || res.status >= 500) && attempt < this.maxRetries) {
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

  /** Returns metadata about the authenticated token and detected tool via GET /api/v1/auth/whoami. */
  async whoami(): Promise<WhoamiResponse> {
    return this.request<WhoamiResponse>('GET', '/auth/whoami');
  }
}
