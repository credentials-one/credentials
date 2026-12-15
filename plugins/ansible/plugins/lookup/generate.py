from __future__ import annotations

DOCUMENTATION = r"""
---
name: generate
author: Credentials Contributors
version_added: "1.1.0"
short_description: Generate passwords or passphrases via Credentials /api/v1/generate
description:
  - Calls POST /api/v1/generate on Credentials to generate cryptographically strong passwords or passphrases inline.
options:
  type:
    description: Generation mode (password or passphrase).
    default: password
    type: str
  preset:
    description: Optional password preset (strong, paranoid, alphanumeric, easy_type, pin).
    type: str
  options:
    description: Optional generator options dictionary.
    type: dict
  count:
    description: Number of values to generate.
    default: 1
    type: int
  base_url:
    description: Optional vault URL override (defaults to https://credentials.one; also reads CREDENTIALS_URL).
    type: str
  token:
    description: Personal access token sf_pat_... (falls back to CREDENTIALS_TOKEN).
    type: str
  decryption_key:
    description: Optional local decryption key sf_kek_... (falls back to CREDENTIALS_KEY).
    type: str
"""

EXAMPLES = r"""
- name: Generate a strong password inline
  ansible.builtin.set_fact:
    new_password: "{{ lookup('credentials_one.vault.generate', preset='strong', options={'length': 32}) }}"
  no_log: true

- name: Generate a 4-word passphrase
  ansible.builtin.set_fact:
    new_passphrase: "{{ lookup('credentials_one.vault.generate', type='passphrase', options={'words': 4, 'separator': '-'}) }}"
  no_log: true
"""

RETURN = r"""
_raw:
  description: List of generated password or passphrase strings.
  type: list
  elements: str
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
        gen_type = self.get_option("type") or "password"
        preset = self.get_option("preset")
        options = self.get_option("options")
        count = self.get_option("count") or 1

        try:
            client = VaultClient(base_url=base_url, token=token, decryption_key=dek)
            res = client.generate(gen_type=gen_type, preset=preset, options=options, count=int(count))
            return [entry["value"] for entry in res.get("results", [])]
        except Exception as exc:
            raise AnsibleError(f"credentials_one.vault.generate lookup failed: {exc}") from exc
