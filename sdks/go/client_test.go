package credentials

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func b64u(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func makeTestFixture(t *testing.T) (token, kekStr string, vaultKey []byte, priv *rsa.PrivateKey, bundle *LocalKeysBundle) {
	t.Helper()
	var err error
	priv, err = rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	vaultKey = make([]byte, 32)
	_, _ = rand.Read(vaultKey)
	tokBytes := make([]byte, 32)
	_, _ = rand.Read(tokBytes)
	kekBytes := make([]byte, 32)
	_, _ = rand.Read(kekBytes)
	salt := make([]byte, 16)
	_, _ = rand.Read(salt)

	token = APITokenPrefix + b64u(tokBytes)
	kekStr = APITokenLocalKeyPrefix + b64u(kekBytes)
	saltB64 := base64.StdEncoding.EncodeToString(salt)

	kek, err := DeriveKEK(kekStr, saltB64, APITokenLocalKEKInfo)
	if err != nil {
		t.Fatal(err)
	}

	wVaultCT, wVaultIV, err := SealGCM(vaultKey, kek)
	if err != nil {
		t.Fatal(err)
	}
	jwkMap := map[string]string{
		"kty": "RSA",
		"n":   b64u(priv.N.Bytes()),
		"e":   b64u([]byte{1, 0, 1}),
		"d":   b64u(priv.D.Bytes()),
		"p":   b64u(priv.Primes[0].Bytes()),
		"q":   b64u(priv.Primes[1].Bytes()),
		"dp":  b64u(priv.Precomputed.Dp.Bytes()),
		"dq":  b64u(priv.Precomputed.Dq.Bytes()),
		"qi":  b64u(priv.Precomputed.Qinv.Bytes()),
	}
	jwkBytes, _ := json.Marshal(jwkMap)
	wPrivCT, wPrivIV, err := SealGCM(jwkBytes, kek)
	if err != nil {
		t.Fatal(err)
	}

	wvJSON, _ := json.Marshal(keyBlob{Ciphertext: wVaultCT, IV: wVaultIV})
	wpJSON, _ := json.Marshal(keyBlob{Ciphertext: wPrivCT, IV: wPrivIV})
	bundle = &LocalKeysBundle{
		WrappedVaultKey:   string(wvJSON),
		WrappedPrivateKey: string(wpJSON),
		KdfSalt:           saltB64,
		Info:              APITokenLocalKEKInfo,
		KeyVersion:        2,
	}
	return
}

func TestRefusesKekAsBearer(t *testing.T) {
	_, err := NewClient(Config{BaseURL: "https://vault.example.com", Token: "sf_kek_abc"})
	if !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication, got %v", err)
	}
}

func TestLocalModeRoundtrip(t *testing.T) {
	token, kekStr, _, priv, bundle := makeTestFixture(t)
	itemID := "11111111-1111-4111-8111-111111111111"
	itemKey := make([]byte, 32)
	_, _ = rand.Read(itemKey)
	plain, _ := json.Marshal(map[string]any{"type": "login", "title": "K8s Secret", "username": "k8s", "password": "pw1"})
	encData, iv, _ := SealGCM(plain, itemKey)
	wrap, _ := rsa.EncryptOAEP(sha256.New(), rand.Reader, &priv.PublicKey, itemKey, nil)
	wrapB64 := base64.StdEncoding.EncodeToString(wrap)

	row := VaultItem{
		ID: itemID, EncryptedData: encData, IV: iv, EncryptedAccountKey: &wrapB64,
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/items":
			_ = json.NewEncoder(w).Encode(ListItemsResponse{Items: []VaultItem{row}, Keys: bundle})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/items/"+itemID+"/password":
			row.Keys = bundle
			_ = json.NewEncoder(w).Encode(row)
		case r.Method == http.MethodPut && r.URL.Path == "/api/v1/items/"+itemID+"/password":
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			row.EncryptedData = body["encryptedData"]
			row.IV = body["iv"]
			_ = json.NewEncoder(w).Encode(row)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	client, err := NewClient(Config{BaseURL: srv.URL, Token: token, DecryptionKey: kekStr})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	item, err := client.ResolveItem(ctx, "K8s Secret")
	if err != nil || item.Data["password"] != "pw1" {
		t.Fatalf("unexpected resolve result: %v, %v", item, err)
	}
	if _, err := client.UpdateItemPassword(ctx, itemID, "pw2"); err != nil {
		t.Fatal(err)
	}
	pw, _, err := client.GetItemPassword(ctx, itemID)
	if err != nil || pw != "pw2" {
		t.Fatalf("expected pw2, got %q (%v)", pw, err)
	}
}
