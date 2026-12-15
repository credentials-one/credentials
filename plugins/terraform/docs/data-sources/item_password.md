---
page_title: "credentials-one_item_password Data Source"
description: |-
  Read an item's password directly using the read:password scope.
---

# `credentials-one_item_password` (Data Source)

Reads a single vault item's password directly via `GET /api/v1/items/{id}/password`. Requires only the `read:password` scope.

## Example Usage

```hcl
data "credentials-one_item_password" "db" {
  item_id = var.db_item_id
}
```

## Schema

### Required

- `item_id` (String) UUID of the vault item.

### Read-Only

- `password` (String, Sensitive) Decrypted password value.
