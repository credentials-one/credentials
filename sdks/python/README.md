# `credentials-one` (Python SDK)

Official zero-knowledge Python SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

## Installation

```bash
pip install credentials-one
```

## Quick Start

```python
from credentials_one import CredentialsClient

client = CredentialsClient.from_env()  # CREDENTIALS_URL, CREDENTIALS_TOKEN, CREDENTIALS_KEY
items = client.list_all_items()
secret = client.get_item_password(items[0]["id"])
print(secret["password"])
```
