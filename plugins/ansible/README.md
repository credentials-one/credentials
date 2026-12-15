# `credentials_one.vault` Ansible Collection

Official zero-knowledge Ansible Galaxy collection for [Credentials.one](https://credentials.one) (`/api/v1`).

## Build & Publish to Ansible Galaxy

```bash
ansible-galaxy collection build
ansible-galaxy collection publish credentials_one-vault-1.0.9.tar.gz --token "$GALAXY_TOKEN"
```

No base URL is needed — the collection connects to `https://credentials.one` by default.
