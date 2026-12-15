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

import os
from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible_collections.credentials_one.vault.plugins.module_utils.credentials_client import VaultClient


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        self.set_options(var_options=variables, direct=kwargs)
        base_url = self.get_option("base_url") or os.environ.get("CREDENTIALS_URL") or os.environ.get("CREDENTIALS_BASE_URL") or "https://credentials.one"
        token = self.get_option("token") or os.environ.get("CREDENTIALS_TOKEN") or ""
        dek = self.get_option("decryption_key") or os.environ.get("CREDENTIALS_KEY")
        query = self.get_option("query")
        limit = self.get_option("limit")
        cursor = self.get_option("cursor")
        page_size = self.get_option("page_size") or 200
        decrypt = True if self.get_option("decrypt") is None else bool(self.get_option("decrypt"))

        try:
            client = VaultClient(base_url=base_url, token=token, decryption_key=dek)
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
