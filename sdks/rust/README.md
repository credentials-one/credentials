# `credentials-one` (Rust SDK)

Official zero-knowledge Rust SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

```toml
[dependencies]
credentials-one = "1.0.8"
```

Use `CredentialsClient::for_credentials_one(token, decryption_key)` to connect to `https://credentials.one` without passing a URL. Use `CredentialsClient::new(base_url, token, decryption_key)` only for a self-hosted instance.
