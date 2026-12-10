# `credentials-one` (Python SDK)

Official zero-knowledge Python SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

## Installation

```bash
pip install credentials-one
```

## Quick Start

```python
from credentials_one import CredentialsClient

client = CredentialsClient(token="sf_pat_...")  # base_url defaults to https://credentials.one
# In local mode, also pass decryption_key="sf_kek_...".
items = client.list_all_items()
secret = client.get_item_password(items[0]["id"])
print(secret["password"])
```

For a self-hosted instance, pass `base_url="https://your-instance"`. Keep real tokens and decryption keys out of source control.
