---
page_title: "credentials-one_items Data Source"
description: |-
  List or search Credentials.one vault items with pagination or substring filtering.
---

# `credentials-one_items` (Data Source)

Lists or searches personal vault items via `/api/v1/items`. Supports full listing (`list_all_items`), cursor pagination (`list_items`), and case-insensitive substring search across title, URL, and username (`find_items`).

## Example Usage

```hcl
data "credentials-one_items" "postgres" {
  query = "postgres"
}

data "credentials-one_items" "page_one" {
  limit = 25
}
```

## Schema

### Optional

- `query` (String) Case-insensitive substring search across `title`, `url`, and `username`.
- `limit` (Number) Maximum items to return in a single page.
- `cursor` (String) Pagination cursor returned as `next_cursor` by a previous page.
- `page_size` (Number) Page size when fetching all pages (1–500, default `200`).
- `decrypt` (Boolean) Decrypt local-mode ciphertext when a decryption key is configured (default `true`).

### Read-Only

- `next_cursor` (String) Next pagination cursor when `limit` or `cursor` is specified.
- `items` (List of Object) Matching or listed vault items with `id`, `type`, `title`, `username`, `url`, `notes` (sensitive), `totp` (sensitive), `tags`, `is_favorite`, `folder_id`, `collection_id`, `created_at`, and `updated_at`.
