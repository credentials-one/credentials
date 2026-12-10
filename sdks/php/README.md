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

Pass a custom base URL to the constructor only for a self-hosted instance.
