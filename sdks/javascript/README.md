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
  // baseUrl is optional; defaults to https://credentials.one.
  token: process.env.CREDENTIALS_TOKEN!,       // sf_pat_...
  decryptionKey: process.env.CREDENTIALS_KEY!, // sf_kek_... (never sent to server)
});

const { items } = await client.listItems({ limit: 50 });
for (const item of items) {
  console.log(item.id, item.data?.title, item.data?.username);
}

const { password } = await client.getItemPassword(items[0].id);
```

For a self-hosted instance, set `baseUrl`. Or use `fromEnv()` with `CREDENTIALS_URL` / `CREDENTIALS_BASE_URL`, `CREDENTIALS_TOKEN`, and `CREDENTIALS_KEY`:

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
