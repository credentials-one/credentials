from __future__ import annotations

DOCUMENTATION = r"""
---
module: secret
short_description: Create, update, rotate, set password, or delete Credentials vault items
version_added: "1.0.0"
description:
  - Manages items in a Credentials personal vault via /api/v1 using local zero-knowledge encryption or server mode.
  - Supports full item fields (type, title, username, password, url, notes, totp, tags, extra_fields) and metadata (is_favorite, folder_id).
options:
  id:
    description: Optional item UUID to target directly instead of resolving by title.
    type: str
  title:
    description: Item title (required when creating a new item or when id is omitted).
    type: str
  type:
    description: Item category (such as login, note, card, identity, or totp). Defaults to login on create.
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
  totp:
    description: TOTP secret or otpauth:// URI (marked no_log).
    type: str
  tags:
    description: List of tags for the item.
    type: list
    elements: str
  is_favorite:
    description: Mark or unmark the item as a favorite.
    type: bool
  folder_id:
    description: Destination folder UUID.
    type: str
  extra_fields:
    description: Additional encrypted payload fields to merge onto the item.
    type: dict
  state:
    description:
      - Desired state of the vault item.
      - C(present) creates or updates the item.
      - C(absent) moves the item to trash.
      - C(rotate) generates (or sets) a new password via PUT /items/:id/password.
      - C(password) updates only the password via PUT /items/:id/password using the provided C(password).
    choices: [present, absent, rotate, password]
    default: present
    type: str
  generate_password:
    description: When creating a new item with state=present and no password provided, generate one via /api/v1/generate.
    default: false
    type: bool
  gen_type:
    description: Generator type used when generating a password during create or rotate.
    choices: [password, passphrase]
    default: password
    type: str
  preset:
    description: Optional password generator preset (strong, paranoid, alphanumeric, easy_type, pin).
    type: str
  options:
    description: Optional generator options dictionary passed to /api/v1/generate.
    type: dict
  base_url:
    description: Optional vault URL override (defaults to https://credentials.one; also reads CREDENTIALS_URL).
    type: str
  token:
    description: Personal access token sf_pat_... (marked no_log).
    type: str
  decryption_key:
    description: Local decryption key sf_kek_... (marked no_log, never transmitted).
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
- name: Create or update a database credential
  credentials_one.vault.secret:
    title: Production Postgres
    type: login
    username: pgadmin
    generate_password: true
    preset: strong
    tags: [prod, db]
    is_favorite: true
    state: present

- name: Rotate password with a passphrase
  credentials_one.vault.secret:
    title: Production Postgres
    state: rotate
    gen_type: passphrase
    options:
      words: 5
      separator: "-"

- name: Update only the password by item UUID
  credentials_one.vault.secret:
    id: "33333333-3333-4333-8333-333333333333"
    password: "{{ new_db_password }}"
    state: password
  no_log: true

- name: Move item to trash
  credentials_one.vault.secret:
    title: Old Service
    state: absent
"""

RETURN = r"""
changed:
  description: Whether the vault item was created, updated, rotated, or deleted.
  returned: always
  type: bool
id:
  description: UUID of the affected vault item.
  returned: when item exists or was created
  type: str
deleted:
  description: True when state=absent moved the item to trash.
  returned: when state=absent
  type: bool
rotated:
  description: True when state=rotate updated the password.
  returned: when state=rotate
  type: bool
item:
  description: Normalized item metadata and decrypted data (when available).
  returned: when created, updated, or rotated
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
            id=dict(type="str", required=False),
            title=dict(type="str", required=False),
            type=dict(type="str", required=False),
            username=dict(type="str", required=False),
            password=dict(type="str", required=False, no_log=True),
            url=dict(type="str", required=False),
            notes=dict(type="str", required=False, no_log=True),
            totp=dict(type="str", required=False, no_log=True),
            tags=dict(type="list", elements="str", required=False),
            is_favorite=dict(type="bool", required=False),
            folder_id=dict(type="str", required=False),
            extra_fields=dict(type="dict", required=False),
            state=dict(type="str", default="present", choices=["present", "absent", "rotate", "password"]),
            generate_password=dict(type="bool", default=False),
            gen_type=dict(type="str", default="password", choices=["password", "passphrase"]),
            preset=dict(type="str", required=False),
            options=dict(type="dict", required=False),
            **AUTH_ARGUMENT_SPEC,
        ),
        required_one_of=[("id", "title")],
        supports_check_mode=False,
    )

    p = module.params

    try:
        client = client_from_options(p.get)
        fields = {k: p[k] for k in ("username", "password", "url", "notes", "totp", "tags") if p.get(k) is not None}
        res = client.upsert_secret(
            p.get("title"),
            fields,
            state=p["state"],
            item_id=p.get("id"),
            item_type=p.get("type"),
            is_favorite=p.get("is_favorite"),
            folder_id=p.get("folder_id"),
            extra_fields=p.get("extra_fields"),
            generate_password=bool(p.get("generate_password")),
            gen_type=p.get("gen_type") or "password",
            preset=p.get("preset"),
            gen_options=p.get("options"),
        )
        module.exit_json(**res)
    except Exception as exc:
        module.fail_json(msg=str(exc))


if __name__ == "__main__":
    main()
