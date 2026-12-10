---
page_title: "credentials-one_item Resource"
description: |-
  Manage an item in your Credentials.one personal vault.
---

# credentials-one_item (Resource)

Create and update a personal vault item. For Local-mode lifecycle management, grant `read:account` and `read:password` for reads and refresh, plus `write:account` and `write:password` for writes. Destroying this resource moves the item to Trash.

```hcl
resource "credentials-one_generated_password" "service" {
  length = 32
}

resource "credentials-one_item" "service" {
  title    = "Deployment service account"
  username = "svc-deploy"
  password = credentials-one_generated_password.service.result
}
```

## Attributes

| Attribute | Requirement | Value |
| --- | --- | --- |
| `title` | Required | Item title. |
| `type` | Optional | Item type. New items default to `login`. |
| `username`, `url` | Optional | Username and website. |
| `password`, `notes`, `totp` | Optional, sensitive | Password, notes and TOTP secret. |
| `id` | Read-only | Assigned vault item UUID. |

The token's Local mode encrypts item fields on the runner before a vault write. Terraform state and saved plans can still contain the plaintext.
