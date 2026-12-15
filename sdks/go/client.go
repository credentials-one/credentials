package credentials

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var uuidRegex = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// Config configures a Credentials Client. BaseURL is optional and defaults to https://credentials.one.
type Config struct {
	BaseURL       string
	Token         string
	DecryptionKey string
	Tool          string
	RequestSecret string
	ClientID      string
	ClientSecret  string
	Timeout       time.Duration
	MaxRetries    int
	HTTPClient    *http.Client
}

// Client interacts with the Credentials /api/v1 public API.
type Client struct {
	apiRoot       string
	token         string
	decryptionKey string
	tool          string
	requestSecret string
	clientID      string
	clientSecret  string
	maxRetries    int
	httpClient    *http.Client

	mu          sync.Mutex
	cachedVault *UnwrappedVaultKeys
}

func normalizeAPIRoot(baseURL string) (string, error) {
	trimmed := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if trimmed == "" {
		trimmed = "https://credentials.one"
	}
	if strings.HasSuffix(trimmed, "/api/v1") {
		return trimmed, nil
	}
	if strings.HasSuffix(trimmed, "/api") {
		return trimmed + "/v1", nil
	}
	return trimmed + "/api/v1", nil
}

// NewClient constructs a validated Credentials API client.
func NewClient(cfg Config) (*Client, error) {
	token := strings.TrimSpace(cfg.Token)
	if token == "" {
		return nil, &APIError{StatusCode: 401, Code: "AUTHENTICATION_ERROR", Message: "API token (sf_pat_...) is required"}
	}
	if strings.HasPrefix(token, APITokenLocalKeyPrefix) {
		return nil, &APIError{
			StatusCode: 401,
			Code:       "AUTHENTICATION_ERROR",
			Message:    "refusing to send decryption key (sf_kek_...) as bearer token",
		}
	}
	if !strings.HasPrefix(token, APITokenPrefix) {
		return nil, &APIError{StatusCode: 401, Code: "AUTHENTICATION_ERROR", Message: "API token must start with sf_pat_"}
	}

	dek := strings.TrimSpace(cfg.DecryptionKey)
	if dek != "" && !strings.HasPrefix(dek, APITokenLocalKeyPrefix) {
		return nil, &APIError{Code: "VALIDATION_ERROR", Message: "DecryptionKey must start with sf_kek_"}
	}

	apiRoot, err := normalizeAPIRoot(cfg.BaseURL)
	if err != nil {
		return nil, err
	}

	httpClient := cfg.HTTPClient
	if httpClient == nil {
		timeout := cfg.Timeout
		if timeout == 0 {
			timeout = 30 * time.Second
		}
		httpClient = &http.Client{Timeout: timeout}
	}

	retries := cfg.MaxRetries
	if retries < 0 {
		retries = 0
	}

	tool := strings.TrimSpace(cfg.Tool)
	if tool == "" {
		tool = "sdk-go"
	}

	return &Client{
		apiRoot:       apiRoot,
		token:         token,
		decryptionKey: dek,
		tool:          tool,
		requestSecret: strings.TrimSpace(cfg.RequestSecret),
		clientID:      strings.TrimSpace(cfg.ClientID),
		clientSecret:  strings.TrimSpace(cfg.ClientSecret),
		maxRetries:    retries,
		httpClient:    httpClient,
	}, nil
}

// NewClientFromEnv constructs a client from CREDENTIALS_* environment variables.
func NewClientFromEnv() (*Client, error) {
	return NewClientFromEnvForTool("sdk-go")
}

// NewClientFromEnvForTool constructs a client from CREDENTIALS_* env vars with a specific tool id.
func NewClientFromEnvForTool(tool string) (*Client, error) {
	baseURL := os.Getenv("CREDENTIALS_URL")
	if baseURL == "" {
		baseURL = os.Getenv("CREDENTIALS_BASE_URL")
	}
	if baseURL == "" {
		baseURL = "https://credentials.one"
	}
	return NewClient(Config{
		BaseURL:       baseURL,
		Token:         os.Getenv("CREDENTIALS_TOKEN"),
		DecryptionKey: os.Getenv("CREDENTIALS_KEY"),
		Tool:          tool,
		RequestSecret: os.Getenv("CREDENTIALS_REQUEST_SECRET"),
		ClientID:      os.Getenv("CREDENTIALS_CLIENT_ID"),
		ClientSecret:  os.Getenv("CREDENTIALS_CLIENT_SECRET"),
	})
}

func (c *Client) IsLocalMode() bool {
	return c.decryptionKey != ""
}

func (c *Client) APIRoot() string {
	return c.apiRoot
}

func (c *Client) ClearCache() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cachedVault = nil
}

func (c *Client) ensureVaultKeys(bundle *LocalKeysBundle) (*UnwrappedVaultKeys, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.cachedVault != nil {
		return c.cachedVault, nil
	}
	if c.decryptionKey == "" {
		return nil, &APIError{StatusCode: 401, Code: "AUTHENTICATION_ERROR", Message: "local decryption key (sf_kek_...) is required"}
	}
	vault, err := UnwrapVaultKeys(c.decryptionKey, bundle)
	if err != nil {
		return nil, err
	}
	c.cachedVault = vault
	return vault, nil
}

func (c *Client) doRequest(ctx context.Context, method, path string, body any, out any) error {
	endpoint := c.apiRoot + path
	var bodyBytes []byte
	if body != nil {
		var err error
		bodyBytes, err = json.Marshal(body)
		if err != nil {
			return err
		}
	}

	for attempt := 0; ; attempt++ {
		var reader io.Reader
		if bodyBytes != nil {
			reader = bytes.NewReader(bodyBytes)
		}
		req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("X-Credentials-Tool", c.tool)
		if c.requestSecret != "" {
			req.Header.Set("X-Credentials-Secret", c.requestSecret)
		}
		if c.clientID != "" && c.clientSecret != "" {
			req.Header.Set("X-Client-Id", c.clientID)
			req.Header.Set("X-Client-Secret", c.clientSecret)
		}
		if bodyBytes != nil {
			req.Header.Set("Content-Type", "application/json")
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			return &APIError{Code: "NETWORK_ERROR", Message: err.Error()}
		}
		rawResp, readErr := io.ReadAll(resp.Body)
		resp.Body.Close()
		if readErr != nil {
			return &APIError{Code: "NETWORK_ERROR", Message: readErr.Error()}
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(rawResp) > 0 {
				return json.Unmarshal(rawResp, out)
			}
			return nil
		}

		var errBody struct {
			Error   string `json:"error"`
			Message string `json:"message"`
		}
		_ = json.Unmarshal(rawResp, &errBody)
		msg := errBody.Error
		if msg == "" {
			msg = errBody.Message
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}

		retryAfter, _ := strconv.Atoi(resp.Header.Get("Retry-After"))
		if (resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500) && attempt < c.maxRetries {
			wait := time.Duration(attempt+1) * 500 * time.Millisecond
			if retryAfter > 0 && retryAfter <= 10 {
				wait = time.Duration(retryAfter) * time.Second
			}
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(wait):
			}
			continue
		}

		return &APIError{
			StatusCode: resp.StatusCode,
			Code:       fmt.Sprintf("HTTP_%d", resp.StatusCode),
			Message:    msg,
			RetryAfter: retryAfter,
		}
	}
}

// ListItems lists vault items with optional cursor pagination.
func (c *Client) ListItems(ctx context.Context, opts *ListItemsOptions) (*ListItemsResponse, error) {
	q := url.Values{}
	decrypt := true
	if opts != nil {
		if opts.Limit > 0 {
			q.Set("limit", strconv.Itoa(opts.Limit))
		}
		if opts.Cursor != "" {
			q.Set("cursor", opts.Cursor)
		}
		if opts.Decrypt != nil {
			decrypt = *opts.Decrypt
		}
	}
	path := "/items"
	if encoded := q.Encode(); encoded != "" {
		path += "?" + encoded
	}

	var res ListItemsResponse
	if err := c.doRequest(ctx, http.MethodGet, path, nil, &res); err != nil {
		return nil, err
	}
	if decrypt && c.decryptionKey != "" && res.Keys != nil {
		vault, err := c.ensureVaultKeys(res.Keys)
		if err == nil {
			for i := range res.Items {
				if res.Items[i].EncryptedData != "" && res.Items[i].IV != "" {
					if data, decErr := DecryptItemPayload(res.Items[i].EncryptedData, res.Items[i].IV, res.Items[i].EncryptedAccountKey, vault); decErr == nil {
						res.Items[i].Data = data
					}
				}
			}
		}
	}
	return &res, nil
}

// ListAllItems fetches every page of items and decrypts them when a local key is configured.
func (c *Client) ListAllItems(ctx context.Context, pageSize int) ([]VaultItem, error) {
	return c.ListAllItemsWithOptions(ctx, pageSize, true)
}

// ListAllItemsWithOptions fetches every page of items with explicit decryption control.
func (c *Client) ListAllItemsWithOptions(ctx context.Context, pageSize int, decrypt bool) ([]VaultItem, error) {
	if pageSize <= 0 {
		pageSize = 200
	} else if pageSize > 500 {
		pageSize = 500
	}
	var all []VaultItem
	cursor := ""
	for {
		dec := decrypt
		page, err := c.ListItems(ctx, &ListItemsOptions{Limit: pageSize, Cursor: cursor, Decrypt: &dec})
		if err != nil {
			return nil, err
		}
		all = append(all, page.Items...)
		if page.NextCursor == nil || *page.NextCursor == "" {
			break
		}
		cursor = *page.NextCursor
	}
	return all, nil
}

// FindItems searches decrypted items whose title, URL, or username contains query (case-insensitive).
func (c *Client) FindItems(ctx context.Context, query string) ([]VaultItem, error) {
	needle := strings.ToLower(strings.TrimSpace(query))
	items, err := c.ListAllItems(ctx, 200)
	if err != nil {
		return nil, err
	}
	if needle == "" {
		return items, nil
	}
	var matched []VaultItem
	for _, item := range items {
		title, _ := item.Data["title"].(string)
		itemURL, _ := item.Data["url"].(string)
		username, _ := item.Data["username"].(string)
		haystack := strings.ToLower(title + " " + itemURL + " " + username)
		if strings.Contains(haystack, needle) {
			matched = append(matched, item)
		}
	}
	return matched, nil
}

// GetItem fetches a single item by UUID and decrypts it when a local key is configured.
func (c *Client) GetItem(ctx context.Context, id string) (*VaultItem, error) {
	return c.GetItemWithOptions(ctx, id, true)
}

// GetItemWithOptions fetches a single item by UUID with explicit decryption control.
func (c *Client) GetItemWithOptions(ctx context.Context, id string, decrypt bool) (*VaultItem, error) {
	var item VaultItem
	if err := c.doRequest(ctx, http.MethodGet, "/items/"+url.PathEscape(id), nil, &item); err != nil {
		return nil, err
	}
	if decrypt && c.decryptionKey != "" && item.EncryptedData != "" && item.IV != "" {
		vault, err := c.ensureVaultKeys(item.Keys)
		if err == nil {
			if data, decErr := DecryptItemPayload(item.EncryptedData, item.IV, item.EncryptedAccountKey, vault); decErr == nil {
				item.Data = data
			}
		}
	}
	return &item, nil
}

// GetItemPassword fetches and decrypts an item's password (and full payload in local mode).
func (c *Client) GetItemPassword(ctx context.Context, id string) (string, map[string]any, error) {
	var res struct {
		VaultItem
		Password *string `json:"password"`
	}
	if err := c.doRequest(ctx, http.MethodGet, "/items/"+url.PathEscape(id)+"/password", nil, &res); err != nil {
		return "", nil, err
	}
	if res.EncryptedData != "" && res.IV != "" {
		vault, err := c.ensureVaultKeys(res.Keys)
		if err != nil {
			return "", nil, err
		}
		data, err := DecryptItemPayload(res.EncryptedData, res.IV, res.EncryptedAccountKey, vault)
		if err != nil {
			return "", nil, err
		}
		pw, _ := data["password"].(string)
		return pw, data, nil
	}
	if res.Password != nil {
		return *res.Password, nil, nil
	}
	return "", nil, nil
}

// ResolveItem resolves an item by UUID or exact title.
func (c *Client) ResolveItem(ctx context.Context, idOrTitle string) (*VaultItem, error) {
	if uuidRegex.MatchString(idOrTitle) {
		return c.GetItem(ctx, idOrTitle)
	}
	items, err := c.ListAllItems(ctx, 200)
	if err != nil {
		return nil, err
	}
	var exact []VaultItem
	var ci []VaultItem
	for _, it := range items {
		title, _ := it.Data["title"].(string)
		if title == idOrTitle {
			exact = append(exact, it)
		}
		if strings.EqualFold(title, idOrTitle) {
			ci = append(ci, it)
		}
	}
	if len(exact) == 1 {
		return &exact[0], nil
	}
	if len(exact) > 1 {
		return nil, &APIError{StatusCode: 400, Code: "VALIDATION_ERROR", Message: "multiple items share that exact title; use UUID"}
	}
	if len(ci) == 1 {
		return &ci[0], nil
	}
	if len(ci) > 1 {
		return nil, &APIError{StatusCode: 400, Code: "VALIDATION_ERROR", Message: "multiple items match that title; use UUID"}
	}
	return nil, &APIError{StatusCode: 404, Code: "NOT_FOUND", Message: fmt.Sprintf("item not found: %s", idOrTitle)}
}

// CreateItem creates a new item in the personal vault.
func (c *Client) CreateItem(ctx context.Context, input CreateItemInput) (*VaultItem, error) {
	if strings.TrimSpace(input.Title) == "" {
		return nil, &APIError{StatusCode: 400, Code: "VALIDATION_ERROR", Message: "title is required"}
	}
	if c.decryptionKey != "" {
		c.mu.Lock()
		hasVault := c.cachedVault != nil
		c.mu.Unlock()
		if !hasVault {
			f := false
			listed, err := c.ListItems(ctx, &ListItemsOptions{Limit: 1, Decrypt: &f})
			if err != nil {
				return nil, err
			}
			if _, err := c.ensureVaultKeys(listed.Keys); err != nil {
				return nil, err
			}
		}
		c.mu.Lock()
		vault := c.cachedVault
		c.mu.Unlock()

		payload := map[string]any{"type": "login", "title": input.Title}
		if input.Type != "" {
			payload["type"] = input.Type
		}
		if input.Username != "" {
			payload["username"] = input.Username
		}
		if input.Password != "" {
			payload["password"] = input.Password
		}
		if input.URL != "" {
			payload["url"] = input.URL
		}
		if input.Notes != "" {
			payload["notes"] = input.Notes
		}
		if input.TOTP != "" {
			payload["totp"] = input.TOTP
		}
		if len(input.Tags) > 0 {
			payload["tags"] = input.Tags
		}

		encData, iv, encKey, err := EncryptNewItemPayload(payload, vault)
		if err != nil {
			return nil, err
		}
		body := map[string]any{
			"encryptedData":       encData,
			"iv":                  iv,
			"encryptedAccountKey": encKey,
		}
		if input.IsFavorite != nil {
			body["isFavorite"] = *input.IsFavorite
		}
		if input.FolderID != nil {
			body["folderId"] = *input.FolderID
		}
		var created VaultItem
		if err := c.doRequest(ctx, http.MethodPost, "/items", body, &created); err != nil {
			return nil, err
		}
		created.Data = payload
		return &created, nil
	}

	var created VaultItem
	if err := c.doRequest(ctx, http.MethodPost, "/items", input, &created); err != nil {
		return nil, err
	}
	return &created, nil
}

// UpdateItemPassword replaces an item's password while preserving all other fields.
func (c *Client) UpdateItemPassword(ctx context.Context, id, newPassword string) (*VaultItem, error) {
	if c.decryptionKey != "" {
		var current VaultItem
		if err := c.doRequest(ctx, http.MethodGet, "/items/"+url.PathEscape(id)+"/password", nil, &current); err != nil {
			return nil, err
		}
		vault, err := c.ensureVaultKeys(current.Keys)
		if err != nil {
			return nil, err
		}
		existing, err := DecryptItemPayload(current.EncryptedData, current.IV, current.EncryptedAccountKey, vault)
		if err != nil {
			return nil, err
		}
		existing["password"] = newPassword
		encData, iv, err := EncryptExistingItemPayload(existing, current.EncryptedAccountKey, vault)
		if err != nil {
			return nil, err
		}
		var updated VaultItem
		if err := c.doRequest(ctx, http.MethodPut, "/items/"+url.PathEscape(id)+"/password", map[string]any{
			"encryptedData": encData,
			"iv":            iv,
		}, &updated); err != nil {
			return nil, err
		}
		updated.Data = existing
		return &updated, nil
	}

	var updated VaultItem
	if err := c.doRequest(ctx, http.MethodPut, "/items/"+url.PathEscape(id)+"/password", map[string]string{
		"password": newPassword,
	}, &updated); err != nil {
		return nil, err
	}
	return &updated, nil
}

// UpdateItem patches item metadata and/or encrypted payload fields.
func (c *Client) UpdateItem(ctx context.Context, id string, patch map[string]any) (*VaultItem, error) {
	if c.decryptionKey != "" {
		meta := map[string]any{}
		fields := map[string]any{}
		for k, v := range patch {
			if k == "isFavorite" || k == "folderId" {
				meta[k] = v
			} else {
				fields[k] = v
			}
		}
		if len(fields) == 0 {
			var updated VaultItem
			if err := c.doRequest(ctx, http.MethodPatch, "/items/"+url.PathEscape(id), meta, &updated); err != nil {
				return nil, err
			}
			return &updated, nil
		}
		var current VaultItem
		if err := c.doRequest(ctx, http.MethodGet, "/items/"+url.PathEscape(id)+"/password", nil, &current); err != nil {
			return nil, err
		}
		vault, err := c.ensureVaultKeys(current.Keys)
		if err != nil {
			return nil, err
		}
		existing, err := DecryptItemPayload(current.EncryptedData, current.IV, current.EncryptedAccountKey, vault)
		if err != nil {
			return nil, err
		}
		for k, v := range fields {
			existing[k] = v
		}
		encData, iv, err := EncryptExistingItemPayload(existing, current.EncryptedAccountKey, vault)
		if err != nil {
			return nil, err
		}
		body := map[string]any{"encryptedData": encData, "iv": iv}
		for k, v := range meta {
			body[k] = v
		}
		var updated VaultItem
		if err := c.doRequest(ctx, http.MethodPatch, "/items/"+url.PathEscape(id), body, &updated); err != nil {
			return nil, err
		}
		updated.Data = existing
		return &updated, nil
	}

	var updated VaultItem
	if err := c.doRequest(ctx, http.MethodPatch, "/items/"+url.PathEscape(id), patch, &updated); err != nil {
		return nil, err
	}
	return &updated, nil
}

// DeleteItem moves an item to trash.
func (c *Client) DeleteItem(ctx context.Context, id string) (*DeleteResponse, error) {
	var res DeleteResponse
	if err := c.doRequest(ctx, http.MethodDelete, "/items/"+url.PathEscape(id), nil, &res); err != nil {
		return nil, err
	}
	return &res, nil
}

// Generate calls POST /api/v1/generate.
func (c *Client) Generate(ctx context.Context, req GenerateRequest) (*GenerateResponse, error) {
	if req.Type == "" {
		req.Type = "password"
	}
	var res GenerateResponse
	if err := c.doRequest(ctx, http.MethodPost, "/generate", req, &res); err != nil {
		return nil, err
	}
	return &res, nil
}
