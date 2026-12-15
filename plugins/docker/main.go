package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/url"
	"os"
	"strings"

	credentials "github.com/credentials-one/credentials/sdks/go"
)

var version = "1.2.0"

// Docker Credential Helper protocol structs
type dockerCred struct {
	ServerURL string `json:"ServerURL"`
	Username  string `json:"Username"`
	Secret    string `json:"Secret"`
}

func normalizeRegistryHost(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if !strings.Contains(s, "://") {
		s = "https://" + s
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return strings.ToLower(strings.TrimSpace(raw))
	}
	return strings.ToLower(u.Host)
}

func matchesRegistry(itemURL, serverURL string) bool {
	if itemURL == "" || serverURL == "" {
		return false
	}
	return normalizeRegistryHost(itemURL) == normalizeRegistryHost(serverURL)
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "Usage: docker-credential-credentials-one <get|store|erase|list|version>")
		os.Exit(1)
	}

	cmd := os.Args[1]
	if cmd == "version" {
		fmt.Printf("docker-credential-credentials-one v%s\n", version)
		return
	}

	stdinBytes, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed reading stdin: %v\n", err)
		os.Exit(1)
	}
	arg := strings.TrimSpace(string(stdinBytes))

	client, err := credentials.NewClientFromEnvForTool("docker")
	if err != nil {
		fmt.Fprintf(os.Stderr, "credentials client error: %v\n", err)
		os.Exit(1)
	}
	ctx := context.Background()

	switch cmd {
	case "get":
		if arg == "" {
			fmt.Fprintln(os.Stderr, "server URL required on stdin")
			os.Exit(1)
		}
		items, err := client.ListAllItems(ctx, 200)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list error: %v\n", err)
			os.Exit(1)
		}
		for _, item := range items {
			u, _ := item.Data["url"].(string)
			title, _ := item.Data["title"].(string)
			if matchesRegistry(u, arg) || strings.EqualFold(title, arg) {
				username, _ := item.Data["username"].(string)
				pw, _, err := client.GetItemPassword(ctx, item.ID)
				if err != nil {
					fmt.Fprintf(os.Stderr, "password read error: %v\n", err)
					os.Exit(1)
				}
				_ = json.NewEncoder(os.Stdout).Encode(dockerCred{
					ServerURL: arg,
					Username:  username,
					Secret:    pw,
				})
				return
			}
		}
		fmt.Fprintln(os.Stderr, "credentials not found in vault")
		os.Exit(1)

	case "store":
		var payload dockerCred
		if err := json.Unmarshal(stdinBytes, &payload); err != nil {
			fmt.Fprintf(os.Stderr, "invalid JSON on stdin: %v\n", err)
			os.Exit(1)
		}
		host := normalizeRegistryHost(payload.ServerURL)
		items, err := client.ListAllItems(ctx, 200)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list error: %v\n", err)
			os.Exit(1)
		}
		for _, item := range items {
			u, _ := item.Data["url"].(string)
			if matchesRegistry(u, payload.ServerURL) {
				if _, err := client.UpdateItem(ctx, item.ID, map[string]any{
					"username": payload.Username,
					"password": payload.Secret,
				}); err != nil {
					fmt.Fprintf(os.Stderr, "update error: %v\n", err)
					os.Exit(1)
				}
				return
			}
		}
		if _, err := client.CreateItem(ctx, credentials.CreateItemInput{
			Type:     "login",
			Title:    "Docker: " + host,
			Username: payload.Username,
			Password: payload.Secret,
			URL:      payload.ServerURL,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "create error: %v\n", err)
			os.Exit(1)
		}

	case "erase":
		items, err := client.ListAllItems(ctx, 200)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list error: %v\n", err)
			os.Exit(1)
		}
		for _, item := range items {
			u, _ := item.Data["url"].(string)
			if matchesRegistry(u, arg) {
				if _, err := client.DeleteItem(ctx, item.ID); err != nil {
					fmt.Fprintf(os.Stderr, "delete error: %v\n", err)
					os.Exit(1)
				}
				return
			}
		}

	case "list":
		items, err := client.ListAllItems(ctx, 200)
		if err != nil {
			fmt.Fprintf(os.Stderr, "list error: %v\n", err)
			os.Exit(1)
		}
		out := map[string]string{}
		for _, item := range items {
			u, _ := item.Data["url"].(string)
			user, _ := item.Data["username"].(string)
			if u != "" && user != "" {
				out[u] = user
			}
		}
		_ = json.NewEncoder(os.Stdout).Encode(out)

	default:
		fmt.Fprintf(os.Stderr, "unknown command: %s\n", cmd)
		os.Exit(1)
	}
}
