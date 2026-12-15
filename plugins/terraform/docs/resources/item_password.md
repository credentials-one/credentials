---
page_title: "credentials-one_item_password Resource"
description: |-
  Rotate or manage only the password of an existing Credentials.one vault item.
---

# `credentials-one_item_password` (Resource)

Updates only the password of an existing vault item via `PUT /api/v1/items/{id}/password` while preserving all other fields. Destroying this resource removes password management from Terraform state without deleting the underlying vault item.

## Example Usage

```hcl
resource "credentials-one_generated_password" "rotated" {
  preset = "strong"
  length = 32
  keepers = {
    rotation = "2026-q4"
  }
}

resource "credentials-one_item_password" "db" {
  item_id  = var.db_item_id
  password = credentials-one_generated_password.rotated.result
}
```

## Schema

### Required

- `item_id` (String) UUID of the existing vault item. Changing this forces replacement.
- `password` (String, Sensitive) New password value.

### Read-Only

- `id` (String) Matches `item_id`.
- `updated_at` (String) Last update timestamp returned by the API.
