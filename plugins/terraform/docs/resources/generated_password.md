---
page_title: "credentials-one_generated_password Resource"
description: |-
  Generate a password using the Credentials.one generator API.
---

# credentials-one_generated_password (Resource)

Generate a password using `POST /api/v1/generate`. Any valid API token can call the generator. To save the result in your personal vault, assign it to the `password` argument of a `credentials-one_item` resource.

```hcl
resource "credentials-one_generated_password" "service" {
  preset = "strong"
  length = 32
}
```

## Attributes

| Attribute | Requirement | Value |
| --- | --- | --- |
| `preset` | Optional | Password generator preset. Defaults to `strong`. |
| `length` | Optional | Password length. Defaults to 24. |
| `result` | Read-only, sensitive | Generated password. Reference it as `credentials-one_generated_password.service.result`. |
| `id` | Read-only | Provider-assigned identifier. |

Terraform keeps the generated value in state across runs. Changing `preset` or `length` replaces the resource and generates a new value on apply. Protect the state and any saved plans as secrets.
