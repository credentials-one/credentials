package credentials

// LocalKeysBundle holds the wrapped vault and RSA private keys emitted by /api/v1 in local mode.
type LocalKeysBundle struct {
	WrappedVaultKey   string `json:"wrappedVaultKey"`
	WrappedPrivateKey string `json:"wrappedPrivateKey"`
	KdfSalt           string `json:"kdfSalt"`
	Info              string `json:"info,omitempty"`
	KeyVersion        int    `json:"keyVersion,omitempty"`
}

// ItemPayload represents the decrypted JSON payload of a vault item.
// Extra preserves unknown fields so re-encryption never drops card, TOTP, or custom fields.
type ItemPayload struct {
	Type     string         `json:"type,omitempty"`
	Title    string         `json:"title,omitempty"`
	Username string         `json:"username,omitempty"`
	Password string         `json:"password,omitempty"`
	URL      string         `json:"url,omitempty"`
	Notes    string         `json:"notes,omitempty"`
	TOTP     string         `json:"totp,omitempty"`
	Tags     []string       `json:"tags,omitempty"`
	Extra    map[string]any `json:"-"`
}

// VaultItem represents an item returned by GET /api/v1/items or /items/:id.
type VaultItem struct {
	ID                  string           `json:"id"`
	FolderID            *string          `json:"folderId"`
	CollectionID        *string          `json:"collectionId"`
	IsFavorite          bool             `json:"isFavorite"`
	CreatedAt           string           `json:"createdAt"`
	UpdatedAt           string           `json:"updatedAt"`
	IsLimitDisabled     bool             `json:"isLimitDisabled,omitempty"`
	Data                map[string]any   `json:"data,omitempty"`
	EncryptedData       string           `json:"encryptedData,omitempty"`
	IV                  string           `json:"iv,omitempty"`
	EncryptedAccountKey *string          `json:"encryptedAccountKey,omitempty"`
	Keys                *LocalKeysBundle `json:"keys,omitempty"`
}

// ListItemsOptions configures pagination and decryption behavior.
type ListItemsOptions struct {
	Limit   int
	Cursor  string
	Decrypt *bool
}

// ListItemsResponse represents GET /api/v1/items output.
type ListItemsResponse struct {
	Items      []VaultItem      `json:"items"`
	NextCursor *string          `json:"nextCursor,omitempty"`
	Keys       *LocalKeysBundle `json:"keys,omitempty"`
}

// CreateItemInput defines fields for creating a new personal vault item.
type CreateItemInput struct {
	Type       string   `json:"type,omitempty"`
	Title      string   `json:"title"`
	Username   string   `json:"username,omitempty"`
	Password   string   `json:"password,omitempty"`
	URL        string   `json:"url,omitempty"`
	Notes      string   `json:"notes,omitempty"`
	TOTP       string   `json:"totp,omitempty"`
	Tags       []string `json:"tags,omitempty"`
	IsFavorite *bool    `json:"isFavorite,omitempty"`
	FolderID   *string  `json:"folderId,omitempty"`
}

// DeleteResponse represents DELETE /api/v1/items/:id output.
type DeleteResponse struct {
	ID      string `json:"id"`
	Deleted bool   `json:"deleted"`
}

// GenerateRequest configures POST /api/v1/generate.
type GenerateRequest struct {
	Type    string         `json:"type"`
	Preset  string         `json:"preset,omitempty"`
	Options map[string]any `json:"options,omitempty"`
	Count   int            `json:"count,omitempty"`
}

// GeneratedValue is one generated password or passphrase with strength metrics.
type GeneratedValue struct {
	Value   string         `json:"value"`
	Metrics map[string]any `json:"metrics"`
}

// GenerateResponse represents POST /api/v1/generate output.
type GenerateResponse struct {
	Type         string           `json:"type"`
	Options      map[string]any   `json:"options"`
	WordlistSize int              `json:"wordlistSize,omitempty"`
	Results      []GeneratedValue `json:"results"`
}
