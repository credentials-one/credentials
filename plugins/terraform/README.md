# `terraform-provider-credentials-one`

Official zero-knowledge Terraform Provider for [Credentials.one](https://credentials.one) (`/api/v1`), ready for Terraform Registry publishing (`credentials-one/credentials-one`).

## Resources & Data Sources

- `data.credentials-one_item` — Read & decrypt vault items by `id` or `title`
- `resource.credentials-one_item` — Manage personal vault items with client-side encryption
- `resource.credentials-one_generated_password` — Generate CSPRNG passwords via `/api/v1/generate`

## Local Build & Publishing

```bash
go mod tidy
go build -o terraform-provider-credentials-one .
goreleaser release --clean
```
