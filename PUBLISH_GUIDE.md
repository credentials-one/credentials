# Publish the Credentials.one integrations

This runbook covers the CLI, eight SDKs and seven DevOps integrations. Use Bash on Linux or macOS for the commands below. Start each numbered section at the root of the checkout named in that section. These steps describe the coordinated `1.0.8` release. Choose the intended version once and keep it exported in the shell.

## 1. Check the release candidate locally

Use Node 24 with npm, Git and Python 3.11 or later. From the product repository:

```bash
export VERSION=1.0.8
export ARTIFACTS="$(mktemp -d)"
python3 -m venv "$ARTIFACTS/venv"
source "$ARTIFACTS/venv/bin/activate"
python -m pip install cryptography build twine
npm ci
python scripts/check-integration-version.py "$VERSION"
node scripts/verify-integrations.js
```

The verifier builds both npm packages, tests the CLI, JavaScript SDK, Python SDK and Ansible client against local fixtures, and checks Node/Python encryption compatibility. Its final count is a file-presence check. The native builds run in step 3. For a version mismatch, update the listed package manifests and dependency pins, refresh the npm lockfile, and rerun both checks.

## 2. Prepare the public source

1. Review the release changes in Git. Add any new SDK or plugin sources and tests to the index so the exporter includes them.
2. Run `node scripts/prepare-standalone-repos.js` in the product repository. Each run prints a new directory under `.release-repos/stage-*`. It creates source trees and sends nothing to GitHub.
3. Inspect the printed directory. Its `credentials/` tree is the source for the public `credentials-one/credentials` repository. The other trees are for standalone tool repositories such as `php/`, `docker/` and `terraform-provider-credentials-one/`. Review the public file list, including the workflow, before syncing it into the corresponding public checkout.
4. In the public ecosystem checkout, run `npm install` to create its own lockfile on first setup. Commit the reviewed sources and that lockfile there. On subsequent releases use `npm ci` after updating the lockfile for any dependency changes. Verify `git remote get-url origin` points to **credentials-one/credentials** before tagging. All remaining ecosystem commands use this public checkout.

## 3. Rehearse the release without uploading

1. In the public repository, open **Actions → Release SDKs, CLI & DevOps Plugins → Run workflow**. Select the reviewed ref and enter `VERSION` without a leading `v`. A manual run only verifies.
2. Check the **verify** job. It validates versions, runs the integration suite, builds the Python archives, Go modules, Java SDK, Jenkins HPI, Rust crate, NuGet package, Ruby gem and both images. It also checks Composer autoloading, Ruby syntax, Ansible collection discovery and rendering of the packaged Helm chart.
3. Smoke-test the integrations you distribute in their target hosts with a disposable vault item. Resolve it by ID and title, read the expected field and exercise the supported update path. For Jenkins, check the Pipeline binding and log masking. For Chef and Puppet, converge a test node. For Kubernetes, check initial sync, a subsequent update and a failed lookup against an existing Secret. For Docker, check store, get, list and erase against a disposable registry entry.

## 4. Publish the Go SDK dependency first

The Go SDK module is a **subdirectory of the public ecosystem repository**. From that checkout:

```bash
go -C sdks/go test ./...
git tag "sdks/go/v$VERSION"
git push origin "sdks/go/v$VERSION"
(cd "$ARTIFACTS" && GOPROXY=https://proxy.golang.org go list -m "github.com/credentials-one/credentials/sdks/go@v$VERSION")
```

Wait for the last command to return the requested version before preparing standalone Go tools. This tag releases the Go module only.

## 5. Publish npm, PyPI, crates.io, NuGet, RubyGems, GHCR and Helm

1. Confirm ownership of the names in the table. In **Settings → Secrets and variables → Actions**, set the publish credentials for each external registry you intend to use. The workflow logs a skip for an absent token. GHCR uses the repository's `GITHUB_TOKEN` with package write access. For an existing GHCR package, grant the public repository Actions write access on that package.

   | Destination | Package | Workflow secret |
   | --- | --- | --- |
   | npm | `@credentials-one/sdk`, then `credentials-one` | `NPM_TOKEN` authorized for both names and unattended publishing |
   | PyPI | `credentials-one` | `PYPI_API_TOKEN` |
   | crates.io | `credentials-one` | `CRATES_IO_TOKEN` |
   | NuGet | `Credentials.One.Sdk` | `NUGET_API_KEY` |
   | RubyGems | `credentials-one` | `RUBYGEMS_API_KEY` |
   | GHCR | Docker helper image, operator image and OCI chart | Automatic `GITHUB_TOKEN` |

2. From the reviewed, clean public ecosystem checkout, push the integration tag. **This starts the public uploads.**

   ```bash
   git tag "integrations-v$VERSION"
   git push origin "integrations-v$VERSION"
   ```

3. Inspect **publish-external-registries** and **publish-ghcr-and-helm**. Record which steps uploaded the version. If a later step fails, first check the registry for each completed package. Resume only the missing uploads from the same source revision using the commands below. A version already accepted by a registry may be immutable.

   | Missing upload | Command from the public ecosystem root |
   | --- | --- |
   | npm SDK or CLI | Run `npm ci`, then `npm run build -w @credentials-one/sdk` and `npm run build -w credentials-one`. Run `npm login`, then `npm publish -w @credentials-one/sdk --access public` or `npm publish -w credentials-one --access public` for the missing package. |
   | Python | Use a fresh output directory. Run `python -m build sdks/python -o "$ARTIFACTS/python"`, then `python -m twine check "$ARTIFACTS"/python/*` and `python -m twine upload "$ARTIFACTS"/python/*` with the PyPI token. |
   | Rust | Run `(cd sdks/rust && cargo publish --dry-run)`. Set `CARGO_REGISTRY_TOKEN`, then run `(cd sdks/rust && cargo publish)`. |
   | NuGet | Run `dotnet pack sdks/csharp -c Release -o "$ARTIFACTS/nuget"`, then `dotnet nuget push "$ARTIFACTS/nuget/Credentials.One.Sdk.$VERSION.nupkg" --api-key "$NUGET_API_KEY" --source https://api.nuget.org/v3/index.json`. |
   | RubyGems | Set `GEM_HOST_API_KEY`. Run `(cd sdks/ruby && gem build credentials-one.gemspec -o "$ARTIFACTS/credentials-one-$VERSION.gem")`, then `gem push "$ARTIFACTS/credentials-one-$VERSION.gem"`. |

4. For a missing GHCR artifact, sign in using the GitHub **user** that owns the package-writing token. Run only the missing build and upload from the repository root.

   ```bash
   printf '%s' "$GHCR_TOKEN" | docker login ghcr.io -u "$GITHUB_USER" --password-stdin
   export GHCR=ghcr.io/credentials-one
   docker build --build-arg VERSION="$VERSION" -f plugins/docker/Dockerfile -t "$GHCR/docker-credential-credentials-one:$VERSION" .
   docker push "$GHCR/docker-credential-credentials-one:$VERSION"
   docker build -f plugins/kubernetes/Dockerfile -t "$GHCR/credentials-one:$VERSION" .
   docker push "$GHCR/credentials-one:$VERSION"

   printf '%s' "$GHCR_TOKEN" | helm registry login ghcr.io -u "$GITHUB_USER" --password-stdin
   helm lint plugins/kubernetes/charts/credentials-one
   helm package plugins/kubernetes/charts/credentials-one -d "$ARTIFACTS"
   helm push "$ARTIFACTS/credentials-one-$VERSION.tgz" oci://ghcr.io/credentials-one/charts
   ```

5. Verify the exact versions from a clean consumer directory. Check both npm package records with `npm view "@credentials-one/sdk@$VERSION" version` and `npm view "credentials-one@$VERSION" version`. Run `npx --yes "credentials-one@$VERSION" --help`. In a fresh virtual environment install `credentials-one==$VERSION` and import `CredentialsClient` from `credentials_one`. Resolve the crate, gem and NuGet package at the same version in their respective registries. Run `docker run --rm "$GHCR/docker-credential-credentials-one:$VERSION" version` after setting `GHCR=ghcr.io/credentials-one`. Check the operator image with `docker manifest inspect "$GHCR/credentials-one:$VERSION"` and the chart with `helm show chart oci://ghcr.io/credentials-one/charts/credentials-one --version "$VERSION"`. If listing the chart on Artifact Hub, register that OCI chart URL.

## 6. Publish Java to Maven Central, then release Jenkins

1. Verify the `one.credentials` namespace in Central Portal. Configure your Central user token in Maven's `settings.xml` under server ID `central`. Configure a GPG signing key and publish its public key. The SDK's `release` profile signs the artifacts and submits the deployment for review. [Central Portal Maven publishing](https://central.sonatype.org/publish/publish-portal-maven/)
2. With JDK 17 and Maven, run these from the public ecosystem root:

   ```bash
   mvn -f sdks/java/pom.xml clean install
   mvn -f plugins/jenkins/pom.xml clean package
   mvn -f sdks/java/pom.xml -Prelease clean deploy
   ```

3. Publish the validated deployment in Central Portal. Verify from a fresh Maven cache with `mvn -Dmaven.repo.local="$ARTIFACTS/central-check" dependency:get -Dartifact="one.credentials:credentials-one:$VERSION"`.
4. Test `plugins/jenkins/target/credentials-one.hpi` on a disposable supported Jenkins controller. Configure the vault URL and token and exercise the `credentialsOne` Pipeline binding.
5. For Jenkins Update Center, submit the standalone plugin source for hosting and obtain release permissions. Release from the approved `jenkinsci` repository using its configured Jenkins release process. Verify the version on the plugin site and install it from a fresh controller's update center. [Jenkins hosting](https://www.jenkins.io/doc/developer/publishing/requesting-hosting/) · [Jenkins release process](https://www.jenkins.io/doc/developer/publishing/releasing/)

## 7. Publish PHP on Packagist

1. Use the public standalone `credentials-one/php` checkout. Confirm `composer.json` is at its root, run `composer validate --strict` and `composer install`, and check that `CredentialsOne\Sdk\Client` autoloads.
2. Tag and push `v$VERSION` in **that checkout**. Submit its GitHub URL to Packagist for `credentials-one/sdk` and enable the repository update hook. [Packagist submission](https://packagist.org/about)
3. From a fresh Composer project, run `composer require "credentials-one/sdk:$VERSION"`.

## 8. Publish Terraform and the Docker helper binaries

1. Use the separate public checkouts `credentials-one/terraform-provider-credentials-one` and `credentials-one/docker`. In each, run `go mod tidy` after step 4, commit the module checksums, run `go test -mod=readonly ./...`, and confirm `git status --porcelain` is empty.
2. **Terraform.** Add the signing key's ASCII-armored public part to the Terraform Registry namespace. Set `GPG_PRIVATE_KEY` and `PASSPHRASE` in the standalone GitHub repo. Push its `v$VERSION` tag. Its workflow builds archives and signs the checksum file. Inspect the GitHub release for the provider ZIPs, registry manifest, SHA256SUMS and matching signature. Select **Publish → Provider** in the Registry, then run `terraform init` on a fresh configuration pinned to the released version. [Terraform provider publishing](https://developer.hashicorp.com/terraform/registry/providers/publishing)
3. **Docker helper.** For Homebrew distribution, prepare the public `credentials-one/homebrew-tap` repository and set `HOMEBREW_TAP_GITHUB_TOKEN` in the Docker repository with write access to the tap. Push the standalone Docker repository's `v$VERSION` tag. Without the tap token the job releases the binaries only. Download the matching OS/architecture archive, verify its checksum, place the binary on the Docker client's `PATH`, and run `docker-credential-credentials-one version`. If the tap was published, check `brew install credentials-one/tap/docker-credential-credentials-one` on a supported host.

## 9. Publish Ansible, Chef and Puppet

1. **Ansible Galaxy.** On a supported Ansible control node, authenticate with an account that can publish to namespace `credentials_one`. From the public ecosystem root:

   ```bash
   python -m unittest discover -s plugins/ansible/tests -v
   ansible-galaxy collection build plugins/ansible --output-path "$ARTIFACTS"
   ansible-galaxy collection install "$ARTIFACTS/credentials_one-vault-$VERSION.tar.gz" -p "$ARTIFACTS/collections"
   ANSIBLE_COLLECTIONS_PATH="$ARTIFACTS/collections" ansible-doc -t lookup credentials_one.vault.secret
   ansible-galaxy collection publish "$ARTIFACTS/credentials_one-vault-$VERSION.tar.gz" --token "$GALAXY_API_TOKEN"
   ```

   Verify by installing `credentials_one.vault:==$VERSION` in a fresh collection path and resolving a disposable item with the lookup.

2. **Chef Supermarket.** Configure knife in Chef Workstation for the cookbook owner. From the public ecosystem root create a cookbook directory matching its metadata name, then submit it:

   ```bash
   mkdir -p "$ARTIFACTS/cookbooks"
   cp -R plugins/chef "$ARTIFACTS/cookbooks/credentials-one"
   knife cookbook test credentials-one -o "$ARTIFACTS/cookbooks"
   knife supermarket share credentials-one Other -o "$ARTIFACTS/cookbooks"
   knife supermarket show credentials-one "$VERSION"
   ```

   Verify a test node can converge the downloaded cookbook. [Chef Supermarket publishing](https://docs.chef.io/supermarket/supermarket_share_cookbook/)

3. **Puppet Forge.** From the public ecosystem root run `(cd plugins/puppet && pdk build)`. Inspect the generated `plugins/puppet/pkg/credentialsone-credentials_one-$VERSION.tar.gz` and upload it while signed in as the Forge owner `credentialsone`. Install the exact version with `puppet module install credentialsone-credentials_one --version "$VERSION"` and resolve the `credentials_one::secret` function on a test agent. [Puppet Forge upload](https://forge.puppet.com/upload)

## 10. Publish the MCP server for AI clients

The MCP package is versioned with the coordinated release and depends on the published JavaScript SDK. From the public ecosystem checkout:

```bash
npm ci --no-audit --no-fund
npm install --prefix integrations/mcp --workspaces=false --install-links=true --no-audit --no-fund
npm run build --prefix integrations/mcp
npm pack --dry-run --prefix integrations/mcp
npm publish --prefix integrations/mcp --access public
```

Verify `npm view @credentials-one/mcp-server@$VERSION version` and `npx --yes @credentials-one/mcp-server@$VERSION`. The package README contains MCP client configuration for narrowly scoped AI agent access.
