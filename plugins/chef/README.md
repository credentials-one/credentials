# `credentials-one` Chef Cookbook

Official zero-knowledge Chef cookbook for [Credentials.one](https://credentials.one) (`/api/v1`), ready for Chef Supermarket.

## Usage in Recipes

```ruby
db_pass = credentials_one_secret('Production Postgres', field: 'password')

credentials_one_secret 'Production Postgres' do
  field 'password'
  destination_path '/etc/myapp/db.secret'
  mode '0600'
end
```

## Publish to Chef Supermarket

```bash
knife supermarket share credentials-one "Secrets Management" -o ..
```
