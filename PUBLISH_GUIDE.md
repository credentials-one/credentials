# Step-by-Step Publishing Guide — `credentials-one` SDKs, CLI & DevOps Plugins

All packages use **`credentials-one`** (or **`credentials_one`** where a registry strictly forbids hyphens, such as Ansible Galaxy, Puppet Forge, Python imports, and Rust crates), aligned with **`https://credentials.one`**, **`support@credentials.one`**, and **`https://github.com/credentials-one/credentials`**.

---

## 0. Pre-Publish Verification Checklist

Run the local verification suite before tagging or publishing:

```bash
node scripts/verify-integrations.js
```

> **Note:** All installs and builds stay inside this workspace; never commit `.env` files, `sf_pat_...` tokens, or `sf_kek_...` keys.

---

## 1. CLI & JavaScript/TypeScript SDK (npm)

### Prerequisites
1. Create an npm account with **`support@credentials.one`** and create the `@credentials-one` npm organization (free for public packages at https://www.npmjs.com/org/create).
2. Log in locally:
   ```bash
   npm login
   ```

### Publish `@credentials-one/sdk`
```bash
cd sdks/javascript
npm run build
npm test
npm pack --dry-run
npm publish --access public
```

### Publish `credentials-one` (CLI)
```bash
cd cli
npm run build
npm test
npm pack --dry-run
npm publish --access public
```

### Verify Install
```bash
npx credentials-one --help
```

---

## 2. Python SDK (`credentials-one` on PyPI)

1. Register at https://pypi.org/ with **`support@credentials.one`** and create an API token (`Account settings → API tokens`).
2. Install build tools in a local virtualenv inside `sdks/python/.venv`:
   ```bash
   cd sdks/python
   python -m venv .venv
   # Windows PowerShell: .venv\Scripts\Activate.ps1
   # Linux/macOS:        source .venv/bin/activate
   pip install build twine cryptography
   ```
3. Build, test, and upload:
   ```bash
   python -m unittest discover -s tests -v
   python -m build
   twine check dist/*
   twine upload dist/*
   ```

---

## 3. Go SDK (`github.com/credentials-one/credentials/sdks/go`)

```bash
cd sdks/go
go test ./...
git tag sdks/go/v1.0.0
git push origin sdks/go/v1.0.0
GOPROXY=proxy.golang.org go list -m github.com/credentials-one/credentials/sdks/go@v1.0.0
```

---

## 4. Java SDK (`one.credentials:credentials-one` on Maven Central)

1. Register at https://central.sonatype.com/ with **`support@credentials.one`** and verify domain `credentials.one` via DNS TXT record.
2. Generate & publish your GPG key (`gpg --full-generate-key` and `gpg --keyserver keyserver.ubuntu.com --send-keys <KEY_ID>`), and configure Sonatype token in `~/.m2/settings.xml`.
3. Test, install locally (for Jenkins plugin), and deploy:
   ```bash
   cd sdks/java
   mvn test
   mvn clean install
   mvn clean deploy -P release
   ```

---

## 5. Rust SDK (`credentials-one` on crates.io)

```bash
cd sdks/rust
cargo test
cargo login <CRATES_IO_TOKEN>
cargo publish --dry-run
cargo publish
```

---

## 6. C# / .NET SDK (`Credentials.One.Sdk` on NuGet)

```bash
cd sdks/csharp
dotnet build -c Release
dotnet pack -c Release -o ./nupkg
dotnet nuget push ./nupkg/Credentials.One.Sdk.1.0.0.nupkg --api-key <NUGET_API_KEY> --source https://api.nuget.org/v3/index.json
```

---

## 7. Ruby SDK (`credentials-one` on RubyGems)

```bash
cd sdks/ruby
gem build credentials-one.gemspec
gem signin
gem push credentials-one-1.0.0.gem
```

---

## 8. PHP SDK (`credentials-one/sdk` on Packagist)

1. Tag a release in GitHub (`v1.0.0`) or mirror `sdks/php/`.
2. Sign in at https://packagist.org/ with **`support@credentials.one`**, click **Submit**, and enter the repository URL.

---

## 9. DevOps Tool Plugins (`plugins/`)

### 9.1 Terraform Provider (`credentials-one/credentials-one`)
1. Host `plugins/terraform/` in GitHub repo `github.com/credentials-one/terraform-provider-credentials-one` (removing the local `replace` in `go.mod` once `sdks/go/v1.0.0` is tagged).
2. Export `GPG_FINGERPRINT` and `GITHUB_TOKEN`:
   ```bash
   cd plugins/terraform
   go mod tidy
   go test ./...
   git tag v1.0.0 && git push origin v1.0.0
   goreleaser release --clean
   ```
3. On https://registry.terraform.io/, click **Publish → Provider** → select `terraform-provider-credentials-one`.

### 9.2 Jenkins Plugin (`credentials-one.hpi`)
```bash
cd sdks/java && mvn install
cd ../../plugins/jenkins && mvn clean package
# Output: target/credentials-one.hpi
```
Submit a Jenkins hosting request for `jenkinsci/credentials-one-plugin` at https://www.jenkins.io/doc/developer/publishing/requesting-hosting/.

### 9.3 Ansible Collection (`credentials_one.vault`)
```bash
cd plugins/ansible
python -m unittest discover -s tests -v
ansible-galaxy collection build
ansible-galaxy collection publish credentials_one-vault-1.0.0.tar.gz --token "<GALAXY_API_TOKEN>"
```

### 9.4 Chef Cookbook (`credentials-one`)
```bash
cd plugins
knife supermarket share credentials-one "Secrets Management" -o . --user <CHEF_USERNAME> --key <PATH_TO_PEM>
```

### 9.5 Puppet Module (`credentialsone-credentials_one`)
```bash
cd plugins/puppet
pdk validate
pdk build
# Upload pkg/credentialsone-credentials_one-1.0.0.tar.gz at https://forge.puppet.com/upload
```

### 9.6 Docker Credential Helper (`docker-credential-credentials-one`)
```bash
# Local Go binary
cd plugins/docker
go mod tidy
go build -o docker-credential-credentials-one .

# Multi-stage distroless container (from repo root)
docker build -f plugins/docker/Dockerfile -t ghcr.io/credentials-one/docker-credential-credentials-one:1.0.0 .
echo "$CR_PAT" | docker login ghcr.io -u credentials-one --password-stdin
docker push ghcr.io/credentials-one/docker-credential-credentials-one:1.0.0
```

### 9.7 Kubernetes Operator & Helm Chart (`credentials-one`)
```bash
# Build & push operator image from repo root
docker build -f plugins/kubernetes/Dockerfile -t ghcr.io/credentials-one/credentials-one:1.0.0 .
docker push ghcr.io/credentials-one/credentials-one:1.0.0

# Package & push Helm chart
cd plugins/kubernetes/charts
helm lint credentials-one
helm package credentials-one
echo "$CR_PAT" | helm registry login ghcr.io -u credentials-one --password-stdin
helm push credentials-one-1.0.0.tgz oci://ghcr.io/credentials-one/charts
```
Register `oci://ghcr.io/credentials-one/charts/credentials-one` on https://artifacthub.io/ under **Control Panel → Add Repository → Helm charts**.
