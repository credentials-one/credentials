# Credentials.one MCP Server

Connect an MCP-compatible AI client to a scoped Credentials.one vault token. The server exposes two tools:

- `list_allowed_credentials` returns only the item IDs and fields explicitly allowlisted in this process.
- `get_credential_field` releases one allowed field and requires a reason. Credentials.one stores that reason in the audit event before returning the value.

The server cannot expand the token's product permissions. The API still enforces the token's `read:account` or `read:password` scope, token expiry/revocation, account status, and `ownItemsOnly` restriction. The local allowlists provide an additional narrower boundary.

## Install for an AI client

The published npm package is `@credentials-one/mcp-server`. Configure an MCP-compatible client to launch it with Node.js 20 or later. This example uses `npx` and pins the published release:

```json
{
  "mcpServers": {
    "credentials-one": {
      "command": "npx",
      "args": ["--yes", "@credentials-one/mcp-server@1.2.0"],
      "env": {
        "CREDENTIALS_TOKEN": "sf_pat_REPLACE_ME",
        "CREDENTIALS_KEY": "sf_kek_REPLACE_ME",
        "CREDENTIALS_MCP_ALLOWED_ITEM_IDS": "ITEM_UUID_1,ITEM_UUID_2",
        "CREDENTIALS_MCP_ALLOWED_FIELDS": "username,password"
      }
    }
  }
}
```

`CREDENTIALS_KEY` is required only for Local-mode tokens. For Server-mode tokens, omit it. No base URL is needed — the server connects to `https://credentials.one` by default. Store the token and key in the AI client's protected environment or OS secret manager, not in a committed project file.

The server offers two tools: `list_allowed_credentials` and `get_credential_field`. Every field read requires a reason, which is written to the Credentials.one audit trail. Start with the narrowest token scopes, item IDs, and fields the agent needs.

## Configure

Create a dedicated Credentials.one API token in **Settings → Developer → API tokens**. Grant only the scopes needed:

- `read:account` for title, username, and URL.
- `read:password` for password, TOTP, notes, and tags.

For Local mode, keep both the token and decryption key on the machine running this MCP server. The decryption key is used locally and is never sent to Credentials.one. Server mode is also supported and is decrypted by Credentials.one in request memory.

Set these environment variables in the MCP client's server configuration:

| Variable | Required | Example |
| --- | --- | --- |
| `CREDENTIALS_TOKEN` | Yes (unless `oauth`) | `sf_pat_…` |
| `CREDENTIALS_KEY` | Local mode only | `sf_kek_…` |
| `CREDENTIALS_MCP_ALLOWED_ITEM_IDS` | Yes | comma-separated UUIDs |
| `CREDENTIALS_MCP_ALLOWED_FIELDS` | Yes | `username,password` |
| `CREDENTIALS_AUTH_METHOD` | No | `token` (default), `dynamic`, or `oauth` |
| `CREDENTIALS_REQUEST_SECRET` | No | `sf_rs_…` (or custom shared secret) |
| `CREDENTIALS_CLIENT_ID` | No / `oauth` | `sf_cid_…` |
| `CREDENTIALS_CLIENT_SECRET` | No / `oauth` | `sf_cs_…` |
| `CREDENTIALS_CERT_KEY_FILE` | No | Path to PEM key for certificate request signing |
| `CREDENTIALS_CERT_FILE` | No | Path to leaf certificate PEM (for CA mode) |
| `CREDENTIALS_SSH_KEY_FILE` | No | Path to private key (PEM or unencrypted OpenSSH Ed25519; convert encrypted OpenSSH keys to PEM) |

Every upstream call from this MCP server sends `X-Credentials-Tool: mcp-server/<version>` so tokens assigned to `mcp-server` succeed and audit logs record MCP usage separately.

From the repository root, install the monorepo dependencies and build the JavaScript SDK package first. Its compiled crypto helpers are used for Local-mode decryption. Then install the MCP dependencies from this directory, disabling parent workspace linking so npm packages the local SDK dependency (including on Windows):

```sh
npm install
npm run build --workspace=@credentials-one/sdk
cd integrations/mcp
npm install --workspaces=false --install-links=true
npm run build
```

Point the AI client to `node` running `dist/index.js`, with the required variables above in its MCP server environment. No base URL is needed (`https://credentials.one` is the default). For local development before installation, run `npm start` after building.

The allowlists are enforced by this MCP server process. The product API independently checks the token scopes and access rules. In Local mode, the API must return the encrypted item and token key wraps to the MCP process so it can decrypt locally; therefore the product audit records the selected field and reason, while the API token itself remains the authoritative product-side scope boundary.

## Example MCP client configuration

```json
{
  "mcpServers": {
    "credentials-one": {
      "command": "node",
      "args": ["C:/path/to/credentials/integrations/mcp/dist/index.js"],
      "env": {
        "CREDENTIALS_TOKEN": "sf_pat_REPLACE_ME",
        "CREDENTIALS_KEY": "sf_kek_REPLACE_ME",
        "CREDENTIALS_MCP_ALLOWED_ITEM_IDS": "ITEM_UUID_1,ITEM_UUID_2",
        "CREDENTIALS_MCP_ALLOWED_FIELDS": "username,password"
      }
    }
  }
}
```

Configure secrets through the AI client's protected environment or OS secret manager rather than committing them to a project file. The model receives any value it requests successfully; the reason is audit context, not proof of intent or a guarantee that the model will handle the value safely.
