# `github.com/credentials-one/credentials/sdks/go` (Go SDK)

Official zero-knowledge Go SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

Zero external dependencies — uses only the Go standard library (`crypto/aes`, `crypto/cipher`, `crypto/rsa`, `crypto/hmac`, `crypto/sha256`, `net/http`).

## Installation

```bash
go get github.com/credentials-one/credentials/sdks/go@v1.0.9
```

## Quick Start

```go
client, err := credentials.NewClientFromEnv()
if err != nil {
    log.Fatal(err)
}
pw, _, err := client.GetItemPassword(ctx, "11111111-1111-4111-8111-111111111111")
```

For constants instead of environment variables, call `credentials.NewClient(credentials.Config{Token: "sf_pat_..."})`. No base URL is needed — the SDK connects to `https://credentials.one` by default.
