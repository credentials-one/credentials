# `@credentials-one/sdk`

Official zero-knowledge JavaScript/TypeScript SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

## Installation

```bash
npm install @credentials-one/sdk
```

Zero external runtime dependencies (uses Node.js built-in `node:crypto` and `fetch`, Node 18+).

## Quick Start (Local Mode — Zero-Knowledge, Recommended)

```ts
import { CredentialsClient } from '@credentials-one/sdk';

const client = new CredentialsClient({
  token: process.env.CREDENTIALS_TOKEN!,       // sf_pat_...
  decryptionKey: process.env.CREDENTIALS_KEY!, // sf_kek_... (never sent to server)
});

const { items } = await client.listItems({ limit: 50 });
for (const item of items) {
  console.log(item.id, item.data?.title, item.data?.username);
}

const { password } = await client.getItemPassword(items[0].id);
```

No base URL is needed — the SDK connects to `https://credentials.one` by default. Or use `fromEnv()` with `CREDENTIALS_TOKEN` and `CREDENTIALS_KEY`:

```ts
const client = CredentialsClient.fromEnv();
```

## Features

- Full `/api/v1` coverage (`items`, `items/:id`, `items/:id/password`, `generate`)
- Client-side HKDF-SHA256 + AES-256-GCM + RSA-OAEP-SHA256 decryption & re-encryption
- Supports both `local` (zero-knowledge) and `server` API token modes
- Cursor pagination (`listAllItems`) and title/UUID resolution (`resolveItem`, `findItems`)
- Typed error hierarchy (`AuthenticationError`, `ForbiddenError`, `NotFoundError`, `DecryptionError`, `RateLimitError`, `ValidationError`)
- ESM, CommonJS, and TypeScript `.d.ts` declarations
- Full tool attribution (`X-Credentials-Tool`), OAuth 2.0 `client_credentials` (`sf_oat_...`), dynamic auth token exchange (`sf_dat_...`), request secrets (`X-Credentials-Secret`), client credentials, and certificate / SSH request signing

## Authentication, Tool Assignment & Request Verification

All requests send `X-Credentials-Tool: sdk-javascript/<version>` by default (overridable via `tool` or `CREDENTIALS_TOOL`) so audit logs attribute usage and tool-restricted tokens only accept permitted clients.

### Constructor & `fromEnv()` Options

| Option / Env Var | Description |
| --- | --- |
| `authMethod` / `CREDENTIALS_AUTH_METHOD` | `'token'` (default), `'dynamic'` (`sf_dat_...`), or `'oauth'` (`sf_oat_...`) |
| `requestSecret` / `CREDENTIALS_REQUEST_SECRET` | Optional shared request secret sent in `X-Credentials-Secret` |
| `clientId` / `CREDENTIALS_CLIENT_ID` | Optional `sf_cid_...` (`X-Client-Id` or OAuth `client_id`) |
| `clientSecret` / `CREDENTIALS_CLIENT_SECRET` | Optional `sf_cs_...` (`X-Client-Secret` or OAuth `client_secret`) |
| `certKeyFile` / `CREDENTIALS_CERT_KEY_FILE` | PEM private key for certificate request signing |
| `certFile` / `CREDENTIALS_CERT_FILE` | Leaf certificate PEM (required for CA-chain mode; sent as `X-Credentials-Cert`) |
| `sshKeyFile` / `CREDENTIALS_SSH_KEY_FILE` | Private key (PEM or unencrypted OpenSSH Ed25519) for SSH request signing |
| `tool` / `CREDENTIALS_TOOL` | Custom `X-Credentials-Tool` header (defaults to `sdk-javascript/<version>`) |

> **Note:** Node's `node:crypto` reads PKCS#8 / SEC1 / PKCS#1 PEM keys and unencrypted OpenSSH Ed25519 keys cleanly; convert encrypted OpenSSH private keys (`ssh-keygen -p -m PEM` or `openssl pkcs8`) to PEM before passing them to `certKeyFile` / `sshKeyFile`.

```ts
const who = await client.whoami();
console.log(who.authMethod, who.tool, who.allowedTools);
```
