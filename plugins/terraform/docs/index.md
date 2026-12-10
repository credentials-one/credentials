---
page_title: "Credentials.one Provider"
description: |-
  Read personal vault items, manage service credentials, and generate passwords with Credentials.one.
---

# Credentials.one Provider

Use the provider to read an existing login, keep a service account in your personal vault, or generate a password with the Credentials.one API.

## Connect to your vault

In the Credentials.one web app, open **Settings → Developer → API tokens** and create a **Local** token. Copy the token and its decryption key when they appear. Set the following environment variables on the machine or CI runner that runs Terraform.

| Provider argument | Environment variable | Value |
| --- | --- | --- |
| `base_url` | `CREDENTIALS_URL` (or `CREDENTIALS_BASE_URL`) | Optional. Defaults to `https://credentials.one`; set for a self-hosted instance. |
| `token` | `CREDENTIALS_TOKEN` | Required. Supply the `sf_pat_…` token from your secret store. |
| `decryption_key` | `CREDENTIALS_KEY` | Supply the matching `sf_kek_…` key for Local-mode item operations. The provider uses it on the runner. |

An explicit provider argument takes precedence over its environment variable. With a Server-mode token, omit the decryption key. In that mode Credentials.one decrypts vault data on the server.

## Read your first item

Give the token the `read:account` and `read:password` scopes. Save the following as `main.tf` and run `terraform init`, then `terraform plan`. When prompted, enter the UUID of a vault item the token can read.

```hcl
terraform {
  required_providers {
    credentials-one = {
      source  = "credentials-one/credentials-one"
      version = "~> 1.0.3"
    }
  }
}

provider "credentials-one" {}

variable "item_id" {
  type = string
}

data "credentials-one_item" "service" {
  id = var.item_id
}
```

Use `data.credentials-one_item.service.password` where another resource expects the password. For the full lifecycle of a managed Local-mode item, also grant `write:account` and `write:password`. Password generation alone accepts any valid API token.

## Protect plans and state

Terraform can store decrypted item fields and generated passwords in state and saved plans. Marking a value sensitive redacts normal CLI output. Use an encrypted state backend with restricted access, protect saved plan files, and keep both out of version control.
