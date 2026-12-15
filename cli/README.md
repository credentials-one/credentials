# `credentials-one` (CLI)

Official zero-knowledge CLI for [Credentials.one](https://credentials.one) (`/api/v1`).

## Installation

### Standalone Native Binary (No Node.js Required)

Works directly in **Windows CMD**, **Windows PowerShell**, **Linux Bash/sh**, **macOS Bash/zsh**, **WSL**, and **Git Bash** with zero runtime dependencies.

**Windows PowerShell:**
```powershell
irm https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.ps1 | iex
```

**Windows CMD:**
```cmd
curl -fsSL https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.cmd -o "%TEMP%\credentials-install.cmd" && "%TEMP%\credentials-install.cmd"
```

**Linux / macOS / WSL / Git Bash:**
```bash
curl -fsSL https://raw.githubusercontent.com/credentials-one/credentials/main/cli/install/install.sh | sh
```

You can also download prebuilt binaries (`credentials-windows-x64.exe`, `credentials-linux-x64`, `credentials-linux-arm64`, `credentials-darwin-x64`, `credentials-darwin-arm64`) and `SHA256SUMS.txt` directly from GitHub Releases.

### npm (Node.js 18+)

```bash
npm install -g credentials-one
# or run without global install:
npx credentials-one --help
```

### Building Standalone Binaries Locally

Requires [Bun](https://bun.sh):

```bash
# Build all targets (Windows x64, Linux x64/arm64, macOS x64/arm64) into cli/release/
npm run build:standalone

# Build only for the current OS/arch and run Node-free tests
npm run test:standalone
```

## Configuration

**Linux / macOS / Bash:**
```bash
export CREDENTIALS_TOKEN="sf_pat_..."
export CREDENTIALS_KEY="sf_kek_..." # Local tokens only (never sent to server)
```

No base URL is needed — the CLI connects to `https://credentials.one` by default.

**Windows PowerShell:**
```powershell
$env:CREDENTIALS_TOKEN = "sf_pat_..."
$env:CREDENTIALS_KEY   = "sf_kek_..." # Local tokens only (never sent to server)
```

**Windows CMD:**
```cmd
set CREDENTIALS_TOKEN=sf_pat_...
set CREDENTIALS_KEY=sf_kek_...
```

## Supported Platforms & Shells

- **Standalone native binaries (no Node.js required)**: Windows (`x64` — CMD & PowerShell), Linux (`x64`, `arm64` — Bash/sh), macOS (`x64`, `arm64` — Bash/zsh).
- **npm package (Node.js 18+)**: Cross-platform (`dist/credentials.cjs` uses LF line endings and a standard `#!/usr/bin/env node` shebang).

## Commands

- `credentials doctor` — Verify connectivity and token mode
- `credentials list [--search TEXT] [--limit N] [--cursor TOKEN] [--page-size N] [--no-decrypt] [--json]` — List items (single page or all pages)
- `credentials find <query> [--json]` — Search items by title, URL, or username
- `credentials get <id-or-title> [--field password|username|url|totp|notes|tags|type|folderId|isFavorite|all] [--no-decrypt] [--raw]` — Decrypt and print an item or field
- `credentials password <id-or-title>` — Read an item's password directly via `/items/:id/password` (`read:password` scope)
- `credentials create --title "Prod DB" [--type login] [--username ops] [--password ...|--generate] [--url ...] [--notes ...] [--totp ...] [--tags a,b] [--favorite] [--folder-id UUID]` — Create encrypted item
- `credentials update <id-or-title> [--title ...] [--type ...] [--username ...] [--password ...] [--url ...] [--notes ...] [--totp ...] [--tags a,b] [--favorite] [--folder-id UUID] [--field key=val]` — Update encrypted fields or metadata
- `credentials rotate <id-or-title> [--password ...] [--type password|passphrase] [--length 32] [--preset strong]` — Rotate or set password cleanly (alias: `set-password`)
- `credentials delete <id-or-title>` — Move an item to trash
- `credentials generate [--type password|passphrase] [--preset strong] [--length 24] [--upper] [--lower] [--digits] [--symbols] [--avoid-ambiguous] [--exclude-chars ...] [--min-digits N] [--min-symbols N] [--custom-symbols ...] [--words 4] [--separator -] [--capitalize] [--include-number] [--count 1]` — Generate passwords or passphrases
- `credentials export --format env|sh|powershell|cmd|json|k8s-secret|docker-env` — Export secrets for any shell or DevOps tool
- `credentials run --map DB_PASS="Prod DB":password -- node app.js` — Inject secrets into process env
