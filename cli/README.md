# `credentials-one` (CLI)

Official zero-knowledge CLI for [Credentials.one](https://credentials.one) (`/api/v1`).

## Installation

```bash
npm install -g credentials-one
# or run without global install:
npx credentials-one --help
```

## Configuration

```bash
# Optional: defaults to https://credentials.one. Set only for self-hosted instances.
# export CREDENTIALS_URL="https://vault.example.com"
export CREDENTIALS_TOKEN="sf_pat_..."
export CREDENTIALS_KEY="sf_kek_..." # Local tokens only (never sent to server)
```

## Supported Platforms & Shells

Works cross-platform on **Linux**, **macOS**, **WSL**, **Git Bash**, **Windows PowerShell**, and **Windows CMD** (Node.js 18+; `dist/credentials.cjs` uses LF line endings and a standard `#!/usr/bin/env node` shebang).

## Commands

- `credentials doctor` — Verify connectivity and token mode
- `credentials list [--search TEXT] [--limit N] [--json]` — List items
- `credentials get <id-or-title> --field password` — Decrypt and print a field
- `credentials create --title "Prod DB" --username ops --generate` — Create encrypted item
- `credentials rotate <id-or-title> --length 32` — Rotate password cleanly
- `credentials export --format env|sh|powershell|cmd|json|k8s-secret|docker-env` — Export secrets for any shell or DevOps tool
- `credentials run --map DB_PASS="Prod DB":password -- node app.js` — Inject secrets into process env
