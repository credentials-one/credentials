# `credentials-one` Chef Cookbook

Official zero-knowledge Chef cookbook for [Credentials.one](https://credentials.one) (`/api/v1`), ready for Chef Supermarket.

No base URL is needed — the cookbook connects to `https://credentials.one` by default.

## Usage in Recipes

```ruby
db_pass = credentials_one_secret('Production Postgres', field: 'password')

credentials_one_secret 'Production Postgres' do
  field 'password'
  destination_path '/etc/myapp/db.secret'
  mode '0600'
end
```

For packaging, use the Chef Supermarket steps in the ecosystem [publishing guide](https://github.com/credentials-one/credentials/blob/main/PUBLISH_GUIDE.md).
