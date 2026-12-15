from __future__ import annotations

DOCUMENTATION = r"""
---
module: secret
short_description: Create, update, rotate, or delete Credentials vault items
version_added: "1.0.0"
description:
  - Manages items in a Credentials personal vault via /api/v1 using local zero-knowledge encryption or server mode.
options:
  title:
    description: Item title.
    required: true
    type: str
  username:
    description: Account username.
    type: str
  password:
    description: Secret password (marked no_log).
    type: str
  url:
    description: Associated URL.
    type: str
  notes:
    description: Notes (marked no_log).
    type: str
  state:
    description: Desired state of the vault item.
    choices: [present, absent, rotate]
    default: present
    type: str
  base_url:
    description: Optional vault URL override (defaults to https://credentials.one; also reads CREDENTIALS_URL).
    type: str
  token:
    description: Personal access token sf_pat_... (marked no_log).
    type: str
  decryption_key:
    description: Local decryption key sf_kek_... (marked no_log, never transmitted).
    type: str
"""

import os
from ansible.module_utils.basic import AnsibleModule
from ansible_collections.credentials_one.vault.plugins.module_utils.credentials_client import VaultClient


def main() -> None:
    module = AnsibleModule(
        argument_spec=dict(
            title=dict(type="str", required=True),
            username=dict(type="str", required=False),
            password=dict(type="str", required=False, no_log=True),
            url=dict(type="str", required=False),
            notes=dict(type="str", required=False, no_log=True),
            state=dict(type="str", default="present", choices=["present", "absent", "rotate"]),
            base_url=dict(type="str", required=False),
            token=dict(type="str", required=False, no_log=True),
            decryption_key=dict(type="str", required=False, no_log=True),
        ),
        supports_check_mode=False,
    )

    p = module.params
    base_url = p["base_url"] or os.environ.get("CREDENTIALS_URL") or os.environ.get("CREDENTIALS_BASE_URL") or "https://credentials.one"
    token = p["token"] or os.environ.get("CREDENTIALS_TOKEN") or ""
    dek = p["decryption_key"] or os.environ.get("CREDENTIALS_KEY")

    try:
        client = VaultClient(base_url=base_url, token=token, decryption_key=dek)
        fields = {k: p[k] for k in ("username", "password", "url", "notes") if p.get(k) is not None}
        res = client.upsert_secret(p["title"], fields, state=p["state"])
        module.exit_json(**res)
    except Exception as exc:
        module.fail_json(msg=str(exc))


if __name__ == "__main__":
    main()
