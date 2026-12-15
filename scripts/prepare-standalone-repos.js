/**
 * Stages clean public Git repositories under `.release-repos/` for publishing
 * under `https://github.com/credentials-one/`:
 *   - credentials (public ecosystem index + all tools, NO private product code)
 *   - cli, javascript, python, go, java, rust, csharp, ruby, php
 *   - terraform-provider-credentials-one, docker, homebrew-tap, jenkins, ansible, chef, puppet, kubernetes
 */
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.resolve(__dirname, '..');
const { execFileSync } = require('node:child_process');
const stagingRoot = path.join(ROOT, '.release-repos');
fs.mkdirSync(stagingRoot, { recursive: true });
const OUT = fs.mkdtempSync(path.join(stagingRoot, 'stage-'));

// Only copy repository sources. Local settings, keys and previous packages may
// exist beside the source when a maintainer builds on their workstation.
const tracked = new Set(execFileSync('git', ['ls-files', '-z', '--', 'cli', 'sdks', 'plugins', 'integrations'], {
  cwd: ROOT, encoding: 'utf8',
}).split('\0'));
for (const rel of [
  'cli/scripts/build.js',
  'cli/scripts/build-standalone.js',
  'cli/install/install.ps1',
  'cli/install/install.cmd',
  'cli/install/install.sh',
  'cli/tests/standalone.test.cjs',
  'plugins/docker/.goreleaser.yml',
  'plugins/jenkins/src/main/resources/index.jelly',
  'plugins/terraform/go.sum',
  'plugins/kubernetes/cmd/operator/main_test.go',
  'sdks/rust/Cargo.lock',
]) tracked.add(rel);

function copyDir(src, dest) {
  fs.mkdirSync(dest, { recursive: true });
  const prefix = path.relative(ROOT, src).split(path.sep).join('/') + '/';
  for (const rel of tracked) {
    if (!rel.startsWith(prefix) || rel.includes('/__pycache__/')) continue;
    const source = path.join(ROOT, rel);
    if (!fs.lstatSync(source).isFile()) throw new Error('Expected a regular source file: ' + rel);
    const target = path.join(dest, rel.slice(prefix.length));
    fs.mkdirSync(path.dirname(target), { recursive: true });
    fs.copyFileSync(source, target);
  }
}

function stripLocalGoReplace(goModPath) {
  const txt = fs.readFileSync(goModPath, 'utf8');
  const cleaned = txt
    .split(/\r?\n/)
    .filter((line) => !line.trim().startsWith('replace github.com/credentials-one/'))
    .join('\n');
  fs.writeFileSync(goModPath, cleaned.trimEnd() + '\n', 'utf8');
}


// 0. Public ecosystem repo: credentials-one/credentials (SDKs, CLI, plugins, docs, workflows)
const ecoDest = path.join(OUT, 'credentials');
fs.mkdirSync(ecoDest, { recursive: true });
copyDir(path.join(ROOT, 'cli'), path.join(ecoDest, 'cli'));
copyDir(path.join(ROOT, 'sdks'), path.join(ecoDest, 'sdks'));
copyDir(path.join(ROOT, 'plugins'), path.join(ecoDest, 'plugins'));
copyDir(path.join(ROOT, 'integrations'), path.join(ecoDest, 'integrations'));
fs.mkdirSync(path.join(ecoDest, 'docs'), { recursive: true });
fs.copyFileSync(path.join(ROOT, 'docs', 'SDK_CLI_PLUGINS.md'), path.join(ecoDest, 'docs', 'SDK_CLI_PLUGINS.md'));
fs.mkdirSync(path.join(ecoDest, 'scripts'), { recursive: true });
fs.copyFileSync(path.join(ROOT, 'scripts', 'check-integration-version.py'), path.join(ecoDest, 'scripts', 'check-integration-version.py'));
fs.copyFileSync(path.join(ROOT, 'scripts', 'verify-integrations.js'), path.join(ecoDest, 'scripts', 'verify-integrations.js'));
fs.copyFileSync(path.join(ROOT, 'scripts', 'prepare-standalone-repos.js'), path.join(ecoDest, 'scripts', 'prepare-standalone-repos.js'));
fs.copyFileSync(path.join(ROOT, 'PUBLISH_GUIDE.md'), path.join(ecoDest, 'PUBLISH_GUIDE.md'));
fs.copyFileSync(path.join(ROOT, 'LICENSE'), path.join(ecoDest, 'LICENSE'));
fs.mkdirSync(path.join(ecoDest, '.github', 'workflows'), { recursive: true });
fs.copyFileSync(
  path.join(ROOT, '.github', 'workflows', 'release-integrations.yml'),
  path.join(ecoDest, '.github', 'workflows', 'release-integrations.yml')
);
fs.writeFileSync(
  path.join(ecoDest, 'package.json'),
  JSON.stringify(
    {
      name: 'credentials-one-ecosystem',
      version: '1.0.0',
      private: true,
      license: 'Apache-2.0',
      scripts: { verify: 'node scripts/verify-integrations.js' },
      allowScripts: { 'esbuild@0.28.2': true },
      workspaces: ['sdks/javascript', 'cli'],
    },
    null,
    2
  ) + '\n',
  'utf8'
);
fs.writeFileSync(
  path.join(ecoDest, '.gitignore'),
  'node_modules/\ndist/\ncli/release/\n.venv/\n__pycache__/\n*.tgz\n.tmp-npm-cache/\n.release-repos/\ntarget/\nbin/\nobj/\n',
  'utf8'
);
fs.writeFileSync(
  path.join(ecoDest, 'README.md'),
  `# Credentials.one SDKs, CLI & DevOps Plugins

Official zero-knowledge CLI, 8 language SDKs, and 7 DevOps tool integrations for [Credentials.one](https://credentials.one).

- Package index: [docs/SDK_CLI_PLUGINS.md](docs/SDK_CLI_PLUGINS.md)
- Publishing guide: [PUBLISH_GUIDE.md](PUBLISH_GUIDE.md)
`,
  'utf8'
);

// 1. CLI (standalone repo: credentials-one/cli)
const cliDest = path.join(OUT, 'cli');
copyDir(path.join(ROOT, 'cli'), cliDest);

// 2. SDKs (standalone repos: javascript, python, go, java, rust, csharp, ruby, php)
for (const sdkName of ['javascript', 'python', 'go', 'java', 'rust', 'csharp', 'ruby', 'php']) {
  copyDir(path.join(ROOT, 'sdks', sdkName), path.join(OUT, sdkName));
}

// 3. terraform-provider-credentials-one (Terraform Registry requires terraform-provider-* repo name)
const tfDest = path.join(OUT, 'terraform-provider-credentials-one');
copyDir(path.join(ROOT, 'plugins', 'terraform'), tfDest);
stripLocalGoReplace(path.join(tfDest, 'go.mod'));
fs.mkdirSync(path.join(tfDest, '.github', 'workflows'), { recursive: true });
fs.writeFileSync(
  path.join(tfDest, '.github', 'workflows', 'release.yml'),
  `name: Release Terraform Provider
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
jobs:
  goreleaser:
    runs-on: ubuntu-latest
    steps:
      - name: Configure Git for SHA-256 repositories
        run: git config --global init.defaultObjectFormat sha256
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@41dfa10bad2bb2ae585af6ee5bb4d7d973ad74ed # v5
        with:
          go-version: "1.22"
      - run: go test -mod=readonly ./...
      - uses: crazy-max/ghaction-import-gpg@e89d40939c28e39f97cf32126055eeae86ba74ec # v6
        id: import_gpg
        with:
          gpg_private_key: \${{ secrets.GPG_PRIVATE_KEY }}
          passphrase: \${{ secrets.PASSPHRASE }}
      - name: Run GoReleaser (signed)
        uses: goreleaser/goreleaser-action@e435ccd777264be153ace6237001ef4d979d3a7a # v6
        with:
          version: v2.20.5
          args: release --clean
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          GPG_FINGERPRINT: \${{ steps.import_gpg.outputs.fingerprint }}

`,
  'utf8'
);

// 4. docker (credentials-one/docker)
const dockerDest = path.join(OUT, 'docker');
copyDir(path.join(ROOT, 'plugins', 'docker'), dockerDest);
stripLocalGoReplace(path.join(dockerDest, 'go.mod'));
fs.writeFileSync(
  path.join(dockerDest, 'Dockerfile'),
  `FROM golang:1.22-alpine AS builder
WORKDIR /src
ARG VERSION=1.0.0
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=\${VERSION}" -o /out/docker-credential-credentials-one .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/docker-credential-credentials-one /usr/local/bin/docker-credential-credentials-one
ENTRYPOINT ["/usr/local/bin/docker-credential-credentials-one"]
`,
  'utf8'
);
fs.mkdirSync(path.join(dockerDest, '.github', 'workflows'), { recursive: true });
fs.writeFileSync(
  path.join(dockerDest, '.github', 'workflows', 'release.yml'),
  `name: Release Docker Credential Helper
on:
  push:
    tags: ["v*"]
permissions:
  contents: write
  packages: write
jobs:
  goreleaser:
    runs-on: ubuntu-latest
    env:
      HAS_TAP_TOKEN: \${{ secrets.HOMEBREW_TAP_GITHUB_TOKEN != '' }}
    steps:
      - name: Configure Git for SHA-256 repositories
        run: git config --global init.defaultObjectFormat sha256
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@41dfa10bad2bb2ae585af6ee5bb4d7d973ad74ed # v5
        with:
          go-version: "1.22"
      - run: go test -mod=readonly ./...
      - name: Release with Homebrew tap
        if: env.HAS_TAP_TOKEN == 'true'
        uses: goreleaser/goreleaser-action@e435ccd777264be153ace6237001ef4d979d3a7a # v6
        with:
          version: v2.20.5
          args: release --clean
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          HOMEBREW_TAP_GITHUB_TOKEN: \${{ secrets.HOMEBREW_TAP_GITHUB_TOKEN }}
      - name: Release binaries (skip Homebrew tap until HOMEBREW_TAP_GITHUB_TOKEN is set)
        if: env.HAS_TAP_TOKEN != 'true'
        uses: goreleaser/goreleaser-action@e435ccd777264be153ace6237001ef4d979d3a7a # v6
        with:
          version: v2.20.5
          args: release --clean --skip=homebrew
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
`,
  'utf8'
);

// 5. homebrew-tap (Homebrew requires homebrew-* repo name)
const tapDest = path.join(OUT, 'homebrew-tap');
fs.mkdirSync(path.join(tapDest, 'Formula'), { recursive: true });
fs.copyFileSync(path.join(ROOT, 'LICENSE'), path.join(tapDest, 'LICENSE'));
fs.writeFileSync(
  path.join(tapDest, 'README.md'),
  '# Homebrew Tap for Credentials.one\n\n```bash\nbrew tap credentials-one/tap\nbrew install docker-credential-credentials-one\n```\n',
  'utf8'
);

// 6..10 Remaining DevOps tools: jenkins, ansible, chef, puppet, kubernetes
for (const pluginName of ['jenkins', 'ansible', 'chef', 'puppet']) {
  copyDir(path.join(ROOT, 'plugins', pluginName), path.join(OUT, pluginName));
}

const k8sDest = path.join(OUT, 'kubernetes');
copyDir(path.join(ROOT, 'plugins', 'kubernetes'), k8sDest);
stripLocalGoReplace(path.join(k8sDest, 'go.mod'));
fs.writeFileSync(
  path.join(k8sDest, 'Dockerfile'),
  `FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/credentials-one-operator ./cmd/operator

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/credentials-one-operator /usr/local/bin/credentials-one-operator
ENTRYPOINT ["/usr/local/bin/credentials-one-operator"]
`,
  'utf8'
);

console.log('Staged repositories under ' + OUT);
for (const name of fs.readdirSync(OUT)) {
  console.log(' -', name);
}
