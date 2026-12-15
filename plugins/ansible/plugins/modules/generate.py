from __future__ import annotations

DOCUMENTATION = r"""
---
module: generate
short_description: Generate passwords or passphrases via Credentials /api/v1/generate
version_added: "1.1.0"
description:
  - Calls POST /api/v1/generate on Credentials to produce cryptographically strong passwords or passphrases along with strength metrics.
options:
  type:
    description: Generation mode.
    choices: [password, passphrase]
    default: password
    type: str
  preset:
    description: Optional password preset (strong, paranoid, alphanumeric, easy_type, pin). Only used when type=password.
    type: str
  options:
    description: Optional generator settings (e.g. length, upper, lower, digits, symbols, avoidAmbiguous, words, separator, capitalize, includeNumber).
    type: dict
  count:
    description: Number of values to generate.
    default: 1
    type: int
  base_url:
    description: Optional vault URL override (defaults to https://credentials.one; also reads CREDENTIALS_URL).
    type: str
  token:
    description: Personal access token sf_pat_... (marked no_log).
    type: str
  decryption_key:
    description: Optional local decryption key sf_kek_... (marked no_log, never transmitted).
    type: str
  request_secret:
    description: Optional shared request secret sent via X-Credentials-Secret (marked no_log).
    type: str
  client_id:
    description: Optional client ID (sf_cid_...) for static PAT verification or OAuth exchange.
    type: str
  client_secret:
    description: Optional client secret (sf_cs_..., marked no_log).
    type: str
  auth_method:
    description: Authentication method (token, dynamic, or oauth).
    choices: [token, dynamic, oauth]
    type: str
  cert_key_file:
    description: Path to PEM private key for certificate request signing.
    type: str
  cert_file:
    description: Path to PEM/DER leaf certificate (required when token uses CA certificate mode).
    type: str
  cert_key_passphrase:
    description: Passphrase for encrypted certificate private key (marked no_log).
    type: str
  ssh_key_file:
    description: Path to SSH private key for SSH request signing.
    type: str
  ssh_key_passphrase:
    description: Passphrase for encrypted SSH private key (marked no_log).
    type: str
"""

EXAMPLES = r"""
- name: Generate a strong 32-character password
  credentials_one.vault.generate:
    type: password
    preset: strong
    options:
      length: 32
      avoidAmbiguous: true
  register: generated
  no_log: true

- name: Generate 3 passphrases
  credentials_one.vault.generate:
    type: passphrase
    count: 3
    options:
      words: 4
      separator: "-"
      capitalize: true
      includeNumber: true
  register: passphrases
  no_log: true
"""

RETURN = r"""
value:
  description: First generated password or passphrase.
  returned: always
  type: str
results:
  description: Full list of generated values and strength metrics.
  returned: always
  type: list
  elements: dict
type:
  description: Generator type used.
  returned: always
  type: str
options:
  description: Effective generator options returned by the API.
  returned: always
  type: dict
"""

from ansible.module_utils.basic import AnsibleModule
from ansible_collections.credentials_one.vault.plugins.module_utils.credentials_client import (
    AUTH_ARGUMENT_SPEC,
    client_from_options,
)


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            type=dict(type="str", default="password", choices=["password", "passphrase"]),
            preset=dict(type="str", required=False),
            options=dict(type="dict", required=False),
            count=dict(type="int", default=1),
            **AUTH_ARGUMENT_SPEC,
        ),
        supports_check_mode=True,
    )

    p = module.params

    try:
        client = client_from_options(p.get)
        res = client.generate(
            gen_type=p["type"],
            preset=p.get("preset"),
            options=p.get("options"),
            count=p.get("count"),
        )
        results = res.get("results", [])
        module.exit_json(
            changed=False,
            value=results[0]["value"] if results else "",
            results=results,
            type=res.get("type", p["type"]),
            options=res.get("options", {}),
            wordlist_size=res.get("wordlistSize"),
        )
    except Exception as exc:
        module.fail_json(msg=str(exc))


if __name__ == "__main__":
    main()
