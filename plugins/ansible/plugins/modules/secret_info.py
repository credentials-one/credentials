from __future__ import annotations

DOCUMENTATION = r"""
---
module: secret_info
short_description: Read, list, search, or fetch passwords for Credentials vault items
version_added: "1.1.0"
description:
  - Queries items in a Credentials zero-knowledge vault via /api/v1.
  - Supports fetching a single item by UUID or title, reading only an item's password (read:password scope), searching by query, or listing paginated/all items.
options:
  id:
    description: Item UUID to fetch directly.
    type: str
  title:
    description: Item title to resolve.
    type: str
  query:
    description: Case-insensitive substring search across title, URL, and username (find_items).
    type: str
  limit:
    description: Maximum items to return for a single page (list_items).
    type: int
  cursor:
    description: Pagination cursor returned as next_cursor by a previous list call.
    type: str
  page_size:
    description: Page size used when listing all items (1-500).
    default: 200
    type: int
  decrypt:
    description: Decrypt local-mode items when a decryption key is available.
    default: true
    type: bool
  include_password:
    description: For single-item lookup, also call /items/:id/password if password is not already present.
    default: true
    type: bool
  password_only:
    description: Read only the password via GET /items/:id/password (works with read:password-only tokens when id is a UUID).
    default: false
    type: bool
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
- name: Search vault items matching postgres
  credentials_one.vault.secret_info:
    query: postgres
  register: pg_items

- name: List first page of items
  credentials_one.vault.secret_info:
    limit: 50
  register: first_page

- name: Fetch a single item by title with password
  credentials_one.vault.secret_info:
    title: Production Postgres
  register: prod_db
  no_log: true

- name: Fetch only password using read:password scope
  credentials_one.vault.secret_info:
    id: "33333333-3333-4333-8333-333333333333"
    password_only: true
  register: db_pw
  no_log: true
"""

RETURN = r"""
item:
  description: Single matched item (when id or title is specified).
  returned: when id or title is given
  type: dict
password:
  description: Item password (when password_only or single-item lookup with include_password is used).
  returned: when available
  type: str
items:
  description: List of vault items (when listing or searching).
  returned: when listing or searching
  type: list
  elements: dict
next_cursor:
  description: Next pagination cursor (when limit or cursor is specified).
  returned: when paginated
  type: str
count:
  description: Number of items returned.
  returned: always
  type: int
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
            query=dict(type="str", required=False),
            limit=dict(type="int", required=False),
            cursor=dict(type="str", required=False),
            page_size=dict(type="int", default=200),
            decrypt=dict(type="bool", default=True),
            include_password=dict(type="bool", default=True),
            password_only=dict(type="bool", default=False),
            **AUTH_ARGUMENT_SPEC,
        ),
        supports_check_mode=True,
    )

    p = module.params

    try:
        client = client_from_options(p.get)

        if p.get("password_only"):
            ref = p.get("id") or p.get("title")
            if not ref:
                module.fail_json(msg="id or title is required when password_only=true")
            item_id = p["id"] if p.get("id") else client.resolve_item(ref)["id"]
            pw = client.get_item_password(item_id)
            module.exit_json(
                changed=False,
                id=item_id,
                password=pw.get("password"),
                item=pw.get("item"),
                count=1,
            )

        if p.get("id") or p.get("title"):
            if p.get("id"):
                item = client.get_item(p["id"], decrypt=p["decrypt"])
            else:
                item = client.resolve_item(p["title"])
            password = (item.get("data") or {}).get("password")
            if p["include_password"] and p["decrypt"] and password is None:
                pw = client.get_item_password(item["id"])
                if pw.get("data"):
                    item["data"] = pw["data"]
                password = pw.get("password")
                if password is not None and isinstance(item.get("data"), dict) and "password" not in item["data"]:
                    item["data"] = {**item["data"], "password": password}
            module.exit_json(changed=False, item=item, password=password, count=1)

        if p.get("query") is not None:
            items = client.find_items(p["query"])
            module.exit_json(changed=False, items=items, count=len(items))

        if p.get("limit") is not None or p.get("cursor") is not None:
            page = client.list_items(limit=p.get("limit"), cursor=p.get("cursor"), decrypt=p["decrypt"])
            items = page.get("items", [])
            module.exit_json(
                changed=False,
                items=items,
                next_cursor=page.get("nextCursor"),
                count=len(items),
            )

        items = client.list_all_items(page_size=p["page_size"], decrypt=p["decrypt"])
        module.exit_json(changed=False, items=items, count=len(items))
    except Exception as exc:
        module.fail_json(msg=str(exc))


if __name__ == "__main__":
    main()
