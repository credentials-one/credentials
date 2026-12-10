# `terraform-provider-credentials-one`

The official Credentials.one provider lets Terraform read existing vault items, manage personal vault items, and generate passwords through the Credentials.one API. Install it from the [Terraform Registry](https://registry.terraform.io/providers/credentials-one/credentials-one/latest).

## Getting started

Follow the [provider setup guide](docs/index.md) to create a scoped API token, supply the runner environment, and look up your first item. The base URL defaults to `https://credentials.one`; set it only for a self-hosted instance. With a Local token, the provider decrypts vault fields on the runner. Terraform can retain plaintext values in state and saved plans, so restrict access to both.

| Terraform block | Use |
| --- | --- |
| [`data "credentials-one_item"`](docs/data-sources/item.md) | Look up an existing item by UUID or title. |
| [`resource "credentials-one_item"`](docs/resources/item.md) | Create and update a personal vault item, or move it to Trash on destroy. |
| [`resource "credentials-one_generated_password"`](docs/resources/generated_password.md) | Generate a password and reference its sensitive `result`. |

The [example configuration](examples/main.tf) shows how to save a generated password in a service account item.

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
4. Commit changes and push a new semantic version tag such as `v1.0.8`. Never replace an existing release tag.
5. Confirm the GitHub release contains the provider ZIPs, registry manifest, `SHA256SUMS`, and `SHA256SUMS.sig`. For the first Registry listing, select **Publish → Provider** in Terraform Registry after the signed release is ready.

The repository's release workflow fails if signing secrets are absent; it does not publish unsigned releases. See [HashiCorp's provider publishing guide](https://developer.hashicorp.com/terraform/registry/providers/publishing) for the current Registry requirements.
