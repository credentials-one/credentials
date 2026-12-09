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
const OUT = path.join(ROOT, '.release-repos');

function copyDir(
  src,
  dest,
  exclude = new Set(['node_modules', 'dist', '.venv', '__pycache__', 'target', 'bin', 'obj'])
) {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    if (exclude.has(entry.name)) continue;
    const s = path.join(src, entry.name);
    const d = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDir(s, d, exclude);
    } else {
      fs.copyFileSync(s, d);
    }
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

fs.rmSync(OUT, { recursive: true, force: true });
fs.mkdirSync(OUT, { recursive: true });

// 0. Public ecosystem repo: credentials-one/credentials (SDKs, CLI, plugins, docs, workflows)
const ecoDest = path.join(OUT, 'credentials');
fs.mkdirSync(ecoDest, { recursive: true });
copyDir(path.join(ROOT, 'cli'), path.join(ecoDest, 'cli'));
copyDir(path.join(ROOT, 'sdks'), path.join(ecoDest, 'sdks'));
copyDir(path.join(ROOT, 'plugins'), path.join(ecoDest, 'plugins'));
fs.mkdirSync(path.join(ecoDest, 'docs'), { recursive: true });
fs.copyFileSync(path.join(ROOT, 'docs', 'SDK_CLI_PLUGINS.md'), path.join(ecoDest, 'docs', 'SDK_CLI_PLUGINS.md'));
fs.mkdirSync(path.join(ecoDest, 'scripts'), { recursive: true });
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
      devDependencies: {
        '@types/node': '^22.9.0',
        esbuild: '^0.21.5',
        typescript: '^5.7.2',
      },
    },
    null,
    2
  ) + '\n',
  'utf8'
);
fs.writeFileSync(
  path.join(ecoDest, '.gitignore'),
  'node_modules/\ndist/\n.venv/\n__pycache__/\n*.tgz\n.tmp-npm-cache/\n.release-repos/\ntarget/\nbin/\nobj/\n',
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
// Keep bundled runtime output in standalone cli repo or build via CI
copyDir(path.join(ROOT, 'cli', 'dist'), path.join(cliDest, 'dist'));

// 2. SDKs (standalone repos: javascript, python, go, java, rust, csharp, ruby, php)
for (const sdkName of ['javascript', 'python', 'go', 'java', 'rust', 'csharp', 'ruby', 'php']) {
  copyDir(path.join(ROOT, 'sdks', sdkName), path.join(OUT, sdkName));
}
// Include compiled JS dist in standalone javascript repo too or let CI build
copyDir(path.join(ROOT, 'sdks', 'javascript', 'dist'), path.join(OUT, 'javascript', 'dist'));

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
    env:
      HAS_GPG_KEY: \${{ secrets.GPG_PRIVATE_KEY != '' }}
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@41dfa10bad2bb2ae585af6ee5bb4d7d973ad74ed # v5
        with:
          go-version: "1.22"
      - run: go mod tidy
      - uses: crazy-max/ghaction-import-gpg@e89d40939c28e39f97cf32126055eeae86ba74ec # v6
        if: env.HAS_GPG_KEY == 'true'
        id: import_gpg
        with:
          gpg_private_key: \${{ secrets.GPG_PRIVATE_KEY }}
          passphrase: \${{ secrets.PASSPHRASE }}
      - name: Run GoReleaser (signed)
        if: env.HAS_GPG_KEY == 'true'
        uses: goreleaser/goreleaser-action@9c156ee8a17a598857849441385a2041ef570552 # v6
        with:
          version: "~> v2"
          args: release --clean --skip=validate
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          GPG_FINGERPRINT: \${{ steps.import_gpg.outputs.fingerprint }}
      - name: Run GoReleaser (unsigned — add GPG_PRIVATE_KEY secret for Terraform Registry)
        if: env.HAS_GPG_KEY != 'true'
        uses: goreleaser/goreleaser-action@9c156ee8a17a598857849441385a2041ef570552 # v6
        with:
          version: "~> v2"
          args: release --clean --skip=validate,sign
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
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
COPY . .
RUN go mod tidy && CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/docker-credential-credentials-one .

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
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4
        with:
          fetch-depth: 0
      - uses: actions/setup-go@41dfa10bad2bb2ae585af6ee5bb4d7d973ad74ed # v5
        with:
          go-version: "1.22"
      - run: go mod tidy
      - name: Release with Homebrew tap
        if: env.HAS_TAP_TOKEN == 'true'
        uses: goreleaser/goreleaser-action@9c156ee8a17a598857849441385a2041ef570552 # v6
        with:
          version: "~> v2"
          args: release --clean --skip=validate
        env:
          GITHUB_TOKEN: \${{ secrets.GITHUB_TOKEN }}
          HOMEBREW_TAP_GITHUB_TOKEN: \${{ secrets.HOMEBREW_TAP_GITHUB_TOKEN }}
      - name: Release binaries (skip Homebrew tap until HOMEBREW_TAP_GITHUB_TOKEN is set)
        if: env.HAS_TAP_TOKEN != 'true'
        uses: goreleaser/goreleaser-action@9c156ee8a17a598857849441385a2041ef570552 # v6
        with:
          version: "~> v2"
          args: release --clean --skip=validate,homebrew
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

console.log('Staged repositories under .release-repos/:');
for (const name of fs.readdirSync(OUT)) {
  console.log(' -', name);
}
