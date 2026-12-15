# `credentials-one/sdk` (PHP SDK)

Official zero-knowledge PHP 8.1+ SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

```bash
composer require credentials-one/sdk
```

```php
use CredentialsOne\Sdk\Client;

$client = Client::forCredentialsOne('sf_pat_...');
// For Local mode: Client::forCredentialsOne('sf_pat_...', 'sf_kek_...')
```

No base URL is needed — `forCredentialsOne(...)` and `fromEnv()` connect to `https://credentials.one` by default.
