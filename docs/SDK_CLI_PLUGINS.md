# Credentials.one SDKs, CLI, and DevOps Plugins

Official zero-knowledge SDKs, standalone CLI, and seven publish-ready DevOps integrations built against the `/api/v1` public API (`https://credentials.one`).

For full step-by-step publishing instructions across every registry, see [PUBLISH_GUIDE.md](../PUBLISH_GUIDE.md).

## Environment Variables (Shared Across All Tools)

| Variable | Purpose | Notes |
|---|---|---|
| `CREDENTIALS_URL` (or `CREDENTIALS_BASE_URL`) | Vault base URL (e.g. `https://credentials.one`) | Automatically normalized to `/api/v1` |
| `CREDENTIALS_TOKEN` | Personal Access Token (`sf_pat_...`) | Sent in `Authorization: Bearer ...` |
| `CREDENTIALS_KEY` | Local-mode decryption key (`sf_kek_...`) | **Never transmitted**; used locally for HKDF-SHA256 |

## Package Index

| Surface | Package / Identifier | Path | Registry |
|---|---|---|---|
| CLI | `credentials-one` (bins: `credentials-one`, `credentials`) | `cli/` | npm |
| JavaScript / TS SDK | `@credentials-one/sdk` | `sdks/javascript/` | npm |
| Python SDK | `credentials-one` (`import credentials_one`) | `sdks/python/` | PyPI |
| Go SDK | `github.com/credentials-one/credentials/sdks/go` | `sdks/go/` | Go Modules |
| Java SDK | `one.credentials:credentials-one` | `sdks/java/` | Maven Central |
| Rust SDK | `credentials-one` (`credentials_one`) | `sdks/rust/` | crates.io |
| C# / .NET SDK | `Credentials.One.Sdk` | `sdks/csharp/` | NuGet |
| Ruby SDK | `credentials-one` (`require 'credentials_one'`) | `sdks/ruby/` | RubyGems |
| PHP SDK | `credentials-one/sdk` (`CredentialsOne\Sdk`) | `sdks/php/` | Packagist |
| Terraform | `credentials-one/credentials-one` (`credentials-one_*`) | `plugins/terraform/` | Terraform Registry |
| Jenkins | `io.jenkins.plugins:credentials-one` (`@Symbol("credentialsOne")`) | `plugins/jenkins/` | Jenkins Update Center |
| Ansible | `credentials_one.vault` (Ansible forbids `-`) | `plugins/ansible/` | Ansible Galaxy |
| Chef | `credentials-one` | `plugins/chef/` | Chef Supermarket |
| Puppet | `credentialsone-credentials_one` (Forge forbids `-` in module name) | `plugins/puppet/` | Puppet Forge |
| Docker | `docker-credential-credentials-one` | `plugins/docker/` | GitHub Releases / GHCR |
| Kubernetes | `credentials-one` (`credentialssecrets.credentials.one`) | `plugins/kubernetes/` | GHCR OCI / Artifact Hub |
