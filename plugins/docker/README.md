# `docker-credential-credentials-one`

Official zero-knowledge Docker Credential Helper (`credsStore: "credentials-one"`) for [Credentials.one](https://credentials.one) (`/api/v1`).

## `~/.docker/config.json`

```json
{
  "credsStore": "credentials-one"
}
```

## Build & Publish

```bash
# Binary
cd plugins/docker && go build -o docker-credential-credentials-one .

# Container image (from repo root)
docker build -f plugins/docker/Dockerfile -t ghcr.io/credentials-one/docker-credential-credentials-one:1.0.0 .
```
