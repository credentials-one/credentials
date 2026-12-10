---
page_title: "credentials-one_item Data Source"
description: |-
  Look up an existing Credentials.one vault item by UUID or title.
---

# credentials-one_item (Data Source)

Read an existing item without taking ownership of its lifecycle. Grant the token both `read:account` and `read:password`. The provider reads the password even if the configuration references only the username.

```hcl
data "credentials-one_item" "database" {
  title = "Reporting database"
}
```

## Arguments

Provide either `id` (the item UUID) or `title`. Use the UUID when titles are duplicated or the item may be renamed.

## Returned attributes

| Attribute | Value |
| --- | --- |
| `id`, `title` | UUID and resolved title of the item. |
| `username`, `url` | Saved username and website, when available. |
| `password`, `notes`, `totp` | Password, notes and TOTP secret, when available. Terraform marks these fields sensitive. |

Lookups can place the decrypted fields in Terraform state and saved plans. Restrict access to both.
