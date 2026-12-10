package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	credentials "github.com/credentials-one/credentials/sdks/go"
)

func TestSyncSecret(t *testing.T) {
	const item = "11111111-1111-4111-8111-111111111111"
	vaultServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/items/"+item {
			json.NewEncoder(w).Encode(map[string]any{"id": item, "data": map[string]string{"username": "alice"}})
			return
		}
		http.NotFound(w, r)
	}))
	defer vaultServer.Close()
	vault, err := credentials.NewClient(credentials.Config{BaseURL: vaultServer.URL, Token: "sf_pat_fixture"})
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name          string
		status        int
		owner         string
		failedMapping bool
		write         string
	}{
		{"create", 404, "", false, "POST"},
		{"update owned secret", 200, "fixture-owner", false, "PUT"},
		{"preserve unowned secret", 200, "another-controller", false, ""},
		{"failed target read", 403, "", false, ""},
		{"preserve previous values on partial lookup", 200, "fixture-owner", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wrote string
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == "GET" {
					w.WriteHeader(tc.status)
					json.NewEncoder(w).Encode(map[string]any{"metadata": map[string]any{
						"resourceVersion": "37", "ownerReferences": []map[string]any{{"uid": tc.owner, "controller": true}},
					}})
					return
				}
				wrote = r.Method
				var secret struct {
					Metadata map[string]any
					Data     map[string]string
				}
				if err := json.NewDecoder(r.Body).Decode(&secret); err != nil {
					t.Error(err)
				}
				if secret.Data["username"] != "YWxpY2U=" {
					t.Error("wrong mapped username")
				}
				if r.Method == "PUT" && secret.Metadata["resourceVersion"] != "37" {
					t.Error("missing version precondition")
				}
			}))
			defer server.Close()
			var cr CredentialsSecretCR
			cr.Metadata.Name, cr.Metadata.Namespace, cr.Metadata.UID = "db", "apps", "fixture-owner"
			cr.Spec.TargetSecretName = "db-secret"
			cr.Spec.Data = []SecretMapping{{SecretKey: "username", Item: item, Field: "username"}}
			if tc.failedMapping {
				cr.Spec.Data = append(cr.Spec.Data, SecretMapping{SecretKey: "missing", Item: item, Field: "missing"})
			}
			err := syncSecret(context.Background(), &k8sClient{baseURL: server.URL, http: server.Client()}, vault, cr)
			if (err != nil) != (tc.write == "") || wrote != tc.write {
				t.Fatalf("write = %q, want %q, err = %v", wrote, tc.write, err)
			}
		})
	}
}

func TestRefreshInterval(t *testing.T) {
	if got := refreshInterval(nil); got != 5*time.Minute {
		t.Fatalf("default refresh interval = %s", got)
	}
	items := make([]CredentialsSecretCR, 2)
	items[0].Spec.RefreshIntervalSeconds = 600
	items[1].Spec.RefreshIntervalSeconds = 15
	if got := refreshInterval(items); got != 15*time.Second {
		t.Fatalf("shortest requested interval = %s", got)
	}
}
