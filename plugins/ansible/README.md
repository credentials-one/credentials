# `credentials_one.vault` Ansible Collection

Official zero-knowledge Ansible Galaxy collection for [Credentials.one](https://credentials.one) (`/api/v1`).

No base URL is needed — the collection connects to `https://credentials.one` by default.

## Included Plugins

### Modules
- `credentials_one.vault.secret` — Create, update, rotate, set password (`state=password`), or delete (`state=absent`) vault items with full field & metadata support (`id`, `title`, `type`, `username`, `password`, `url`, `notes`, `totp`, `tags`, `is_favorite`, `folder_id`, `extra_fields`, `generate_password`).
- `credentials_one.vault.secret_info` — Read single items by `id` or `title`, read password-only (`password_only: true`), search (`query`), or list paginated / all items (`limit`, `cursor`, `page_size`, `decrypt`).
- `credentials_one.vault.generate` — Generate passwords or passphrases via `POST /api/v1/generate` with full preset, option, and count controls.

### Lookups
- `credentials_one.vault.secret` — Look up a decrypted field (or `field=all`, metadata fields, or `password_only=true`) by UUID or title.
- `credentials_one.vault.items` — Search (`query`) or list (`limit`, `cursor`, `page_size`, `decrypt`) vault items inline.
- `credentials_one.vault.generate` — Generate passwords or passphrases inline in Jinja2 expressions.

## Build & Publish to Ansible Galaxy

```bash
ansible-galaxy collection build
ansible-galaxy collection publish credentials_one-vault-1.1.0.tar.gz --token "$GALAXY_TOKEN"
```
