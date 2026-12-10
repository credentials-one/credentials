# `terraform-provider-credentials-one`

Official zero-knowledge Terraform Provider for [Credentials.one](https://credentials.one) (`/api/v1`), ready for Terraform Registry publishing (`credentials-one/credentials-one`).

## Resources & Data Sources

- `data.credentials-one_item` — Read & decrypt vault items by `id` or `title`
- `resource.credentials-one_item` — Manage personal vault items with client-side encryption
- `resource.credentials-one_generated_password` — Generate CSPRNG passwords via `/api/v1/generate`

## Build

```bash
go mod tidy
go build -o terraform-provider-credentials-one .
```

## Terraform Registry release

The standalone public repository is `credentials-one/terraform-provider-credentials-one`. Its `v*` tag workflow builds provider ZIPs and a SHA-256 checksum file, then signs the checksum file with GPG. The Terraform Registry requires signed releases, so configure both signing locations before creating a new tag:

1. Create or select an RSA or DSA GPG signing key. The Terraform Registry does not accept ECC signing keys.
2. Add the ASCII-armored **public** key under Terraform Registry **User Settings → Signing Keys**. Export it with `gpg --armor --export <KEY_ID>`.
3. In the standalone GitHub repository, add `GPG_PRIVATE_KEY` with the ASCII-armored private key (`gpg --armor --export-secret-keys <KEY_ID>`) and `PASSPHRASE` with that key's passphrase. Keep the private key and passphrase out of Git.
4. Commit changes and push a new semantic version tag such as `v1.0.1`. Never replace an existing release tag.
5. Confirm the GitHub release contains the provider ZIPs, registry manifest, `SHA256SUMS`, and `SHA256SUMS.sig`. For the first Registry listing, select **Publish → Provider** in Terraform Registry after the signed release is ready.

The repository's release workflow fails if signing secrets are absent; it does not publish unsigned releases. See [HashiCorp's provider publishing guide](https://developer.hashicorp.com/terraform/registry/providers/publishing) for the current Registry requirements.
