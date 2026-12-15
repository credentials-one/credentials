package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	credentials "github.com/credentials-one/credentials/sdks/go"
)

type SecretMapping struct {
	SecretKey string `json:"secretKey"`
	Item      string `json:"item"`
	Field     string `json:"field,omitempty"`
}

type CredentialsSecretCR struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		UID       string `json:"uid"`
	} `json:"metadata"`
	Spec struct {
		RefreshIntervalSeconds int             `json:"refreshIntervalSeconds,omitempty"`
		TargetSecretName       string          `json:"targetSecretName"`
		TargetSecretType       string          `json:"targetSecretType,omitempty"`
		Data                   []SecretMapping `json:"data"`
	} `json:"spec"`
}

type k8sClient struct {
	baseURL string
	token   string
	http    *http.Client
}

func newInClusterK8sClient() (*k8sClient, error) {
	host := os.Getenv("KUBERNETES_SERVICE_HOST")
	port := os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, fmt.Errorf("KUBERNETES_SERVICE_HOST/PORT not set")
	}
	tokenBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		return nil, err
	}
	caBytes, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caBytes)
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	return &k8sClient{
		baseURL: "https://" + net.JoinHostPort(host, port),
		token:   strings.TrimSpace(string(tokenBytes)),
		http:    &http.Client{Transport: tr, Timeout: 20 * time.Second},
	}, nil
}

func (k *k8sClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var r io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		r = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, k.baseURL+path, r)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := k.http.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	return resp.StatusCode, data, err
}

func reconcileOnce(ctx context.Context, k8s *k8sClient, vault *credentials.Client) (time.Duration, error) {
	status, raw, err := k8s.do(ctx, http.MethodGet, "/apis/credentials.one/v1alpha1/credentialssecrets", nil)
	if err != nil {
		return 30 * time.Second, err
	}
	if status < 200 || status >= 300 {
		return 30 * time.Second, fmt.Errorf("list CRDs HTTP %d: %s", status, string(raw))
	}

	var list struct {
		Items []CredentialsSecretCR `json:"items"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return 30 * time.Second, err
	}

	interval := refreshInterval(list.Items)
	for _, cr := range list.Items {
		if err := syncSecret(ctx, k8s, vault, cr); err != nil {
			log.Printf("[reconcile] %s/%s: %v", cr.Metadata.Namespace, cr.Metadata.Name, err)
		}
	}
	return interval, nil
}

func refreshInterval(items []CredentialsSecretCR) time.Duration {
	seconds := 300
	for _, item := range items {
		if item.Spec.RefreshIntervalSeconds > 0 && item.Spec.RefreshIntervalSeconds < seconds {
			seconds = item.Spec.RefreshIntervalSeconds
		}
	}
	return time.Duration(seconds) * time.Second
}

func syncSecret(ctx context.Context, k8s *k8sClient, vault *credentials.Client, cr CredentialsSecretCR) error {
	ns := cr.Metadata.Namespace
	if ns == "" {
		ns = "default"
	}
	secretData := map[string]string{}
	for _, m := range cr.Spec.Data {
		item, err := vault.ResolveItem(ctx, m.Item)
		if err != nil {
			return fmt.Errorf("resolve mapping %q: %w", m.SecretKey, err)
		}
		field := m.Field
		if field == "" {
			field = "password"
		}
		var val string
		if field == "password" {
			pw, _, err := vault.GetItemPassword(ctx, item.ID)
			if err != nil {
				return fmt.Errorf("read password for mapping %q: %w", m.SecretKey, err)
			}
			val = pw
		} else if rawVal, ok := item.Data[field].(string); ok {
			val = rawVal
		} else {
			return fmt.Errorf("missing string field %q for mapping %q", field, m.SecretKey)
		}
		secretData[m.SecretKey] = base64.StdEncoding.EncodeToString([]byte(val))
	}

	secretType := cr.Spec.TargetSecretType
	if secretType == "" {
		secretType = "Opaque"
	}
	secretObj := map[string]any{
		"apiVersion": "v1",
		"kind":       "Secret",
		"metadata": map[string]any{
			"name":      cr.Spec.TargetSecretName,
			"namespace": ns,
			"ownerReferences": []map[string]any{
				{
					"apiVersion": "credentials.one/v1alpha1",
					"kind":       "CredentialsSecret",
					"name":       cr.Metadata.Name,
					"uid":        cr.Metadata.UID,
					"controller": true,
				},
			},
			"annotations": map[string]string{
				"credentials.one/synced-at": time.Now().UTC().Format(time.RFC3339),
			},
		},
		"type": secretType,
		"data": secretData,
	}

	getPath := fmt.Sprintf("/api/v1/namespaces/%s/secrets/%s", ns, cr.Spec.TargetSecretName)
	code, existing, err := k8s.do(ctx, http.MethodGet, getPath, nil)
	if err != nil {
		return err
	}
	method, endpoint := http.MethodPost, fmt.Sprintf("/api/v1/namespaces/%s/secrets", ns)
	switch code {
	case http.StatusNotFound:
	case http.StatusOK:
		var current struct {
			Metadata struct {
				ResourceVersion string `json:"resourceVersion"`
				Owners          []struct {
					UID        string `json:"uid"`
					Controller bool   `json:"controller"`
				} `json:"ownerReferences"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(existing, &current); err != nil {
			return err
		}
		owned := false
		for _, owner := range current.Metadata.Owners {
			if owner.Controller && cr.Metadata.UID != "" && owner.UID == cr.Metadata.UID {
				owned = true
			}
		}
		if !owned || current.Metadata.ResourceVersion == "" {
			return fmt.Errorf("target %s already exists without matching ownership or version", getPath)
		}
		secretObj["metadata"].(map[string]any)["resourceVersion"] = current.Metadata.ResourceVersion
		method, endpoint = http.MethodPut, getPath
	default:
		return fmt.Errorf("read target Secret HTTP %d", code)
	}
	code, _, err = k8s.do(ctx, method, endpoint, secretObj)
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("write target Secret HTTP %d", code)
	}
	return nil
}

func main() {
	vault, err := credentials.NewClientFromEnvForTool("kubernetes")
	if err != nil {
		log.Fatalf("vault client init failed: %v", err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	})
	go func() {
		log.Println("[operator] health probe server listening on :8081")
		_ = http.ListenAndServe(":8081", mux)
	}()

	k8s, err := newInClusterK8sClient()
	if err != nil {
		log.Fatalf("in-cluster k8s config unavailable: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	for {
		interval, err := reconcileOnce(ctx, k8s, vault)
		if err != nil {
			log.Printf("[operator] reconcile error: %v", err)
		}
		timer := time.NewTimer(interval)
		select {
		case <-ctx.Done():
			timer.Stop()
			log.Println("[operator] shutting down")
			return
		case <-timer.C:
		}
	}
}
