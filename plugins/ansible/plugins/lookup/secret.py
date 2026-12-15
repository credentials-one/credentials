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
    description: Specific field to return (password, username, url, notes, totp, or all).
    default: password
    type: str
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
- name: Fetch production database password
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
        field = self.get_option("field") or "password"

        try:
            client = VaultClient(base_url=base_url, token=token, decryption_key=dek)
            results = []
            for term in terms:
                item = client.resolve_and_get(str(term))
                data = item.get("data") or {}
                if field == "all":
                    results.append({"id": item["id"], **data})
                else:
                    results.append(data.get(field, ""))
            return results
        except Exception as exc:
            raise AnsibleError(f"credentials.vault.secret lookup failed: {exc}") from exc
