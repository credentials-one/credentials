package credentials

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"strings"
)

const (
	APITokenPrefix         = "sf_pat_"
	APITokenLocalKeyPrefix = "sf_kek_"
	APITokenLocalKEKInfo   = "credentials-api-token-kek-v2"
	APITokenKEKInfo        = "credentials-api-token-v1"

	gcmIVBytes  = 12
	gcmTagBytes = 16
)

// UnwrappedVaultKeys holds the unwrapped symmetric vault key and RSA keypair in memory.
type UnwrappedVaultKeys struct {
	VaultKey   []byte
	PrivateKey *rsa.PrivateKey
	PublicKey  *rsa.PublicKey
}

type keyBlob struct {
	Ciphertext string `json:"ciphertext"`
	IV         string `json:"iv"`
}

type rsaPrivateJWK struct {
	Kty string `json:"kty"`
	N   string `json:"n"`
	E   string `json:"e"`
	D   string `json:"d"`
	P   string `json:"p"`
	Q   string `json:"q"`
	Dp  string `json:"dp"`
	Dq  string `json:"dq"`
	Qi  string `json:"qi"`
}

// hkdfSHA256 implements RFC 5869 HKDF-SHA256 using only Go standard library primitives.
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	extractor := hmac.New(sha256.New, salt)
	extractor.Write(ikm)
	prk := extractor.Sum(nil)

	okm := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(okm) < length; counter++ {
		expander := hmac.New(sha256.New, prk)
		expander.Write(prev)
		expander.Write(info)
		expander.Write([]byte{counter})
		prev = expander.Sum(nil)
		okm = append(okm, prev...)
	}
	return okm[:length]
}

// DeriveKEK derives the 32-byte AES-256-GCM key-encryption key from sf_kek_... and base64 kdfSalt.
func DeriveKEK(decryptionKey, kdfSaltB64, info string) ([]byte, error) {
	if decryptionKey == "" {
		return nil, &APIError{StatusCode: 401, Code: "AUTHENTICATION_ERROR", Message: "local decryption key (sf_kek_...) is required"}
	}
	salt, err := base64.StdEncoding.DecodeString(strings.TrimSpace(kdfSaltB64))
	if err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: fmt.Sprintf("invalid kdfSalt base64: %v", err)}
	}
	if info == "" {
		info = APITokenLocalKEKInfo
	}
	return hkdfSHA256([]byte(decryptionKey), salt, []byte(info), 32), nil
}

// OpenGCM decrypts AES-256-GCM ciphertext with appended 16-byte tag.
func OpenGCM(ciphertextB64, ivB64 string, key []byte) ([]byte, error) {
	actualCT := ciphertextB64
	actualIV := ivB64

	if strings.HasPrefix(actualCT, "{\"") {
		var legacy keyBlob
		if err := json.Unmarshal([]byte(actualCT), &legacy); err == nil && legacy.Ciphertext != "" {
			actualCT = legacy.Ciphertext
			if legacy.IV != "" && actualIV == "" {
				actualIV = legacy.IV
			}
		}
	}

	rawCT, err := base64.StdEncoding.DecodeString(actualCT)
	if err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: fmt.Sprintf("invalid ciphertext base64: %v", err)}
	}
	if len(rawCT) <= gcmTagBytes {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: "ciphertext too short for 16-byte GCM auth tag"}
	}
	iv, err := base64.StdEncoding.DecodeString(actualIV)
	if err != nil || len(iv) != gcmIVBytes {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: "invalid AES-GCM IV"}
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: err.Error()}
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: err.Error()}
	}
	plain, err := aead.Open(nil, iv, rawCT, nil)
	if err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: fmt.Sprintf("AES-GCM authentication failed: %v", err)}
	}
	return plain, nil
}

// SealGCM encrypts plaintext with AES-256-GCM using a fresh 12-byte random IV.
func SealGCM(plaintext, key []byte) (string, string, error) {
	iv := make([]byte, gcmIVBytes)
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", "", err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", "", err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return "", "", err
	}
	sealed := aead.Seal(nil, iv, plaintext, nil)
	return base64.StdEncoding.EncodeToString(sealed), base64.StdEncoding.EncodeToString(iv), nil
}

func unwrapKeyBlob(blobJSON string, kek []byte) ([]byte, error) {
	var blob keyBlob
	if err := json.Unmarshal([]byte(blobJSON), &blob); err != nil || blob.Ciphertext == "" || blob.IV == "" {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: "invalid wrapped key blob JSON"}
	}
	return OpenGCM(blob.Ciphertext, blob.IV, kek)
}

func b64urlToBigInt(v string) (*big.Int, error) {
	raw, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(strings.TrimSpace(v), "="))
	if err != nil {
		return nil, err
	}
	return new(big.Int).SetBytes(raw), nil
}

func parseRSAPrivateJWK(raw []byte) (*rsa.PrivateKey, error) {
	var jwk rsaPrivateJWK
	if err := json.Unmarshal(raw, &jwk); err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: "invalid RSA private JWK"}
	}
	n, err := b64urlToBigInt(jwk.N)
	if err != nil {
		return nil, err
	}
	e, err := b64urlToBigInt(jwk.E)
	if err != nil {
		return nil, err
	}
	d, err := b64urlToBigInt(jwk.D)
	if err != nil {
		return nil, err
	}
	p, err := b64urlToBigInt(jwk.P)
	if err != nil {
		return nil, err
	}
	q, err := b64urlToBigInt(jwk.Q)
	if err != nil {
		return nil, err
	}

	priv := &rsa.PrivateKey{
		PublicKey: rsa.PublicKey{
			N: n,
			E: int(e.Int64()),
		},
		D:      d,
		Primes: []*big.Int{p, q},
	}
	priv.Precompute()
	if err := priv.Validate(); err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: fmt.Sprintf("invalid RSA key: %v", err)}
	}
	return priv, nil
}

// UnwrapVaultKeys derives the KEK and unwraps the vault key and RSA private key.
func UnwrapVaultKeys(decryptionKey string, bundle *LocalKeysBundle) (*UnwrappedVaultKeys, error) {
	if bundle == nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: "missing local key bundle"}
	}
	info := bundle.Info
	if info == "" {
		if bundle.KeyVersion > 0 && bundle.KeyVersion < 2 {
			info = APITokenKEKInfo
		} else {
			info = APITokenLocalKEKInfo
		}
	}
	kek, err := DeriveKEK(decryptionKey, bundle.KdfSalt, info)
	if err != nil {
		return nil, err
	}
	vaultKey, err := unwrapKeyBlob(bundle.WrappedVaultKey, kek)
	if err != nil {
		return nil, err
	}
	privBytes, err := unwrapKeyBlob(bundle.WrappedPrivateKey, kek)
	if err != nil {
		return nil, err
	}
	privKey, err := parseRSAPrivateJWK(privBytes)
	if err != nil {
		return nil, err
	}
	return &UnwrappedVaultKeys{
		VaultKey:   vaultKey,
		PrivateKey: privKey,
		PublicKey:  &privKey.PublicKey,
	}, nil
}

// ResolveItemKey returns the AES-256 key for an item (RSA-OAEP-SHA256 unwrapped or vaultKey).
func ResolveItemKey(encryptedAccountKey *string, vault *UnwrappedVaultKeys) ([]byte, error) {
	if encryptedAccountKey != nil && *encryptedAccountKey != "" {
		rawWrap, err := base64.StdEncoding.DecodeString(*encryptedAccountKey)
		if err != nil {
			return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: fmt.Sprintf("invalid encryptedAccountKey base64: %v", err)}
		}
		itemKey, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, vault.PrivateKey, rawWrap, nil)
		if err != nil {
			return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: fmt.Sprintf("RSA-OAEP decrypt failed: %v", err)}
		}
		return itemKey, nil
	}
	return vault.VaultKey, nil
}

// DecryptItemPayload decrypts an item's ciphertext into a JSON map.
func DecryptItemPayload(encryptedData, iv string, encryptedAccountKey *string, vault *UnwrappedVaultKeys) (map[string]any, error) {
	itemKey, err := ResolveItemKey(encryptedAccountKey, vault)
	if err != nil {
		return nil, err
	}
	plain, err := OpenGCM(encryptedData, iv, itemKey)
	if err != nil {
		return nil, err
	}
	var payload map[string]any
	if err := json.Unmarshal(plain, &payload); err != nil {
		return nil, &APIError{StatusCode: 422, Code: "DECRYPTION_ERROR", Message: "decrypted item payload is not valid JSON"}
	}
	return payload, nil
}

// EncryptExistingItemPayload re-encrypts a payload using the item's existing key strategy.
func EncryptExistingItemPayload(payload map[string]any, encryptedAccountKey *string, vault *UnwrappedVaultKeys) (string, string, error) {
	itemKey, err := ResolveItemKey(encryptedAccountKey, vault)
	if err != nil {
		return "", "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", "", err
	}
	return SealGCM(raw, itemKey)
}

// EncryptNewItemPayload generates a fresh 32-byte item key and wraps it with RSA-OAEP-SHA256.
func EncryptNewItemPayload(payload map[string]any, vault *UnwrappedVaultKeys) (encryptedData, iv, encryptedAccountKey string, err error) {
	itemKey := make([]byte, 32)
	if _, err = io.ReadFull(rand.Reader, itemKey); err != nil {
		return "", "", "", err
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", "", "", err
	}
	encryptedData, iv, err = SealGCM(raw, itemKey)
	if err != nil {
		return "", "", "", err
	}
	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, vault.PublicKey, itemKey, nil)
	if err != nil {
		return "", "", "", err
	}
	return encryptedData, iv, base64.StdEncoding.EncodeToString(wrapped), nil
}
