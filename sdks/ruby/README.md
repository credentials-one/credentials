# `credentials-one` (Ruby SDK)

Official zero-knowledge Ruby SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

```ruby
require 'credentials_one'

client = CredentialsOne::Client.from_env
secret = client.get_item_password('11111111-1111-4111-8111-111111111111')
```

For constants, use `CredentialsOne::Client.new(token: 'sf_pat_...')`. Add `decryption_key: 'sf_kek_...'` for Local mode. The default server is `https://credentials.one`.
