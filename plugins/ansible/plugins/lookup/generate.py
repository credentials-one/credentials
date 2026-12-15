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

from ansible.errors import AnsibleError
from ansible.plugins.lookup import LookupBase
from ansible_collections.credentials_one.vault.plugins.module_utils.credentials_client import client_from_options


class LookupModule(LookupBase):
    def run(self, terms, variables=None, **kwargs):
        self.set_options(var_options=variables, direct=kwargs)
        gen_type = self.get_option("type") or "password"
        preset = self.get_option("preset")
        options = self.get_option("options")
        count = self.get_option("count") or 1

        try:
            client = client_from_options(self.get_option)
            res = client.generate(gen_type=gen_type, preset=preset, options=options, count=int(count))
            return [entry["value"] for entry in res.get("results", [])]
        except Exception as exc:
            raise AnsibleError(f"credentials_one.vault.generate lookup failed: {exc}") from exc
