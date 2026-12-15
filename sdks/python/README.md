# `credentials-one` (Python SDK)

Official zero-knowledge Python SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

## Installation

```bash
pip install credentials-one
```

## Quick Start

```python
from credentials_one import CredentialsClient

client = CredentialsClient(token="sf_pat_...")
# In local mode, also pass decryption_key="sf_kek_...".
items = client.list_all_items()
secret = client.get_item_password(items[0]["id"])
print(secret["password"])
```

No base URL is needed — the SDK connects to `https://credentials.one` by default. Keep real tokens and decryption keys out of source control.

## Authentication, Tool Assignment & Request Verification

All requests send `X-Credentials-Tool: sdk-python/<version>` by default (overridable via `tool` or `CREDENTIALS_TOOL`) so audit logs attribute usage to Python and tokens restricted to `sdk-python` succeed while other tools are rejected.

### Environment Variables (`CredentialsClient.from_env()`)

| Variable | Description |
| --- | --- |
| `CREDENTIALS_TOKEN` | Static Personal Access Token (`sf_pat_...`) for `token` / `dynamic` auth or signing modes |
| `CREDENTIALS_KEY` | Local-mode wrapping key (`sf_kek_...`, never sent to server) |
| `CREDENTIALS_AUTH_METHOD` | `token` (default), `dynamic` (`POST /api/v1/auth/token`), or `oauth` (`POST /api/v1/oauth/token`) |
| `CREDENTIALS_REQUEST_SECRET` | Optional shared request secret sent in `X-Credentials-Secret` |
| `CREDENTIALS_CLIENT_ID` | Optional `sf_cid_...` client identifier (`X-Client-Id` or OAuth form) |
| `CREDENTIALS_CLIENT_SECRET` | Optional `sf_cs_...` client secret (`X-Client-Secret` or OAuth form) |
| `CREDENTIALS_CERT_KEY_FILE` | PEM private key for pinned or CA-signed certificate request signing |
| `CREDENTIALS_CERT_FILE` | Client leaf certificate PEM (required when token uses CA validation) |
| `CREDENTIALS_SSH_KEY_FILE` | Private key (PEM or OpenSSH) for SSH key request signing |
| `CREDENTIALS_KEY_PASSPHRASE` | Optional passphrase for encrypted private key files |
| `CREDENTIALS_TOOL` | Optional `X-Credentials-Tool` header override (default `sdk-python/<version>`) |

```python
from credentials_one import CredentialsClient

# Exchange static PAT or OAuth client credentials for short-lived sf_dat_ / sf_oat_ tokens
client = CredentialsClient.from_env()
identity = client.whoami()
print(identity["authMethod"], identity["tool"])
```
