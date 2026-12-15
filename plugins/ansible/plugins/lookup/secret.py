from __future__ import annotations

DOCUMENTATION = r"""
---
name: secret
author: Credentials Contributors
version_added: "1.0.0"
short_description: Look up and decrypt secrets from a Credentials zero-knowledge vault
description:
  - Retrieves an item by UUID or exact title from Credentials (/api/v1) and decrypts it locally when a local key (sf_kek_...) is provided.
options:
  _terms:
    description: Item UUID or exact item title.
    required: true
    type: list
    elements: str
  field:
    description: Specific field to return (password, username, url, notes, totp, tags, type, title, folderId, isFavorite, id, or all).
    default: password
    type: str
  password_only:
    description: When true and the term is a UUID, call GET /items/:id/password directly (supports read:password-only tokens).
    default: false
    type: bool
  decrypt:
    description: Decrypt local-mode ciphertext when a decryption key is provided.
    default: true
    type: bool
  base_url:
    description: Optional vault URL override (defaults to https://credentials.one; also reads CREDENTIALS_URL).
    type: str
  token:
    description: Personal access token sf_pat_... (falls back to CREDENTIALS_TOKEN).
    type: str
  decryption_key:
    description: Local decryption key sf_kek_... (falls back to CREDENTIALS_KEY). Never transmitted.
    type: str
  request_secret:
    description: Optional shared request secret sent via X-Credentials-Secret (falls back to CREDENTIALS_REQUEST_SECRET).
    type: str
  client_id:
    description: Optional client ID (falls back to CREDENTIALS_CLIENT_ID).
    type: str
  client_secret:
    description: Optional client secret (falls back to CREDENTIALS_CLIENT_SECRET).
    type: str
  auth_method:
    description: Authentication method (token, dynamic, or oauth; falls back to CREDENTIALS_AUTH_METHOD).
    type: str
  cert_key_file:
    description: Path to PEM private key for certificate request signing (falls back to CREDENTIALS_CERT_KEY_FILE).
    type: str
  cert_file:
    description: Path to PEM/DER leaf certificate for CA mode (falls back to CREDENTIALS_CERT_FILE).
    type: str
  cert_key_passphrase:
    description: Passphrase for encrypted certificate private key (falls back to CREDENTIALS_CERT_KEY_PASSPHRASE).
    type: str
  ssh_key_file:
    description: Path to SSH private key for SSH request signing (falls back to CREDENTIALS_SSH_KEY_FILE).
    type: str
  ssh_key_passphrase:
    description: Passphrase for encrypted SSH private key (falls back to CREDENTIALS_SSH_KEY_PASSPHRASE).
    type: str
"""

EXAMPLES = r"""
- name: Fetch production database username
  ansible.builtin.debug:
    msg: "{{ lookup('credentials_one.vault.secret', 'Production Postgres', field='username') }}"

- name: Inject DB password safely
  ansible.builtin.command: /usr/local/bin/migrate
  environment:
    DB_PASSWORD: "{{ lookup('credentials_one.vault.secret', 'Production Postgres', field='password') }}"
  no_log: true
"""

RETURN = r"""
_raw:
  description: Decrypted field value(s) or full payload dict when field=all.
  type: list
"""

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible_collections.credentials_one.vault.plugins.module_utils.credentials_client import (
    UUID_RE,
    client_from_options,
)

META_FIELDS = {"id", "folderId", "collectionId", "isFavorite", "createdAt", "updatedAt"}


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        self.set_options(var_options=variables, direct=kwargs)
        field = self.get_option("field") or "password"
        password_only = bool(self.get_option("password_only"))
        decrypt = True if self.get_option("decrypt") is None else bool(self.get_option("decrypt"))

        try:
            client = client_from_options(self.get_option)
            results = []
            for term in terms:
                ref = str(term)
                if password_only and UUID_RE.match(ref):
                    pw = client.get_item_password(ref)
                    results.append(pw.get("password") or "")
                    continue
                if not decrypt and UUID_RE.match(ref):
                    item = client.get_item(ref, decrypt=False)
                else:
                    item = client.resolve_and_get(ref)
                data = item.get("data") or {}
                if field == "all":
                    results.append({
                        "id": item["id"],
                        "folderId": item.get("folderId"),
                        "collectionId": item.get("collectionId"),
                        "isFavorite": item.get("isFavorite", False),
                        "createdAt": item.get("createdAt"),
                        "updatedAt": item.get("updatedAt"),
                        **data,
                    })
                elif field in META_FIELDS:
                    results.append(item.get(field))
                else:
                    results.append(data.get(field, ""))
            return results
        except Exception as exc:
            raise AnsibleError(f"credentials_one.vault.secret lookup failed: {exc}") from exc
