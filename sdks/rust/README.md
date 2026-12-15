# `credentials-one` (Rust SDK)

Official zero-knowledge Rust SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

```toml
[dependencies]
credentials-one = "1.0.9"
```

Use `CredentialsClient::for_credentials_one(token, decryption_key)` or `CredentialsClient::from_env()` — no base URL is needed (`https://credentials.one` is the default).
