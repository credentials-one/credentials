# `credentialsone-credentials_one` Puppet Module

Official zero-knowledge Puppet Forge module for [Credentials.one](https://credentials.one) (`/api/v1`) with agent-side `Deferred()` + `Sensitive[String]` decryption.

## Usage

```puppet
$db_pass = Deferred('credentials_one::secret', ['Production Postgres', 'password'])

file { '/etc/app/db_password':
  ensure  => file,
  mode    => '0600',
  content => $db_pass,
}
```

## Build & Publish to Puppet Forge

```bash
pdk build
# Output: pkg/credentialsone-credentials_one-1.0.9.tar.gz
```

No base URL is needed — the module connects to `https://credentials.one` by default.
