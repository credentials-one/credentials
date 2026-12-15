from __future__ import annotations

DOCUMENTATION = r"""
---
name: items
author: Credentials Contributors
version_added: "1.1.0"
short_description: List or search items from a Credentials zero-knowledge vault
description:
  - Lists vault items (paginated or all pages) or searches items by title, URL, or username via Credentials /api/v1.
options:
  _terms:
    description: Optional search query string(s). Omit to list items.
    required: false
    type: list
    elements: str
  query:
    description: Optional case-insensitive substring query across title, URL, and username.
    type: str
  limit:
    description: Optional maximum items for a single page (list_items).
    type: int
  cursor:
    description: Optional pagination cursor for list_items.
    type: str
  page_size:
    description: Page size when listing all items (default 200).
    default: 200
    type: int
  decrypt:
    description: Decrypt local-mode ciphertext when a decryption key is available.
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
- name: Search for postgres items
  ansible.builtin.debug:
    msg: "{{ lookup('credentials_one.vault.items', 'postgres', wantlist=True) }}"

- name: List first 20 vault items
  ansible.builtin.debug:
    msg: "{{ lookup('credentials_one.vault.items', limit=20, wantlist=True) }}"
"""

RETURN = r"""
_raw:
  description: Matching or listed vault item dictionaries.
  type: list
  elements: dict
"""

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible_collections.credentials_one.vault.plugins.module_utils.credentials_client import client_from_options


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        self.set_options(var_options=variables, direct=kwargs)
        query = self.get_option("query")
        limit = self.get_option("limit")
        cursor = self.get_option("cursor")
        page_size = self.get_option("page_size") or 200
        decrypt = True if self.get_option("decrypt") is None else bool(self.get_option("decrypt"))

        try:
            client = client_from_options(self.get_option)
            if terms:
                results = []
                for term in terms:
                    results.extend(client.find_items(str(term)))
                return results
            if query is not None:
                return client.find_items(str(query))
            if limit is not None or cursor is not None:
                page = client.list_items(limit=limit, cursor=cursor, decrypt=decrypt)
                return page.get("items", [])
            return client.list_all_items(page_size=int(page_size), decrypt=decrypt)
        except Exception as exc:
            raise AnsibleError(f"credentials_one.vault.items lookup failed: {exc}") from exc
