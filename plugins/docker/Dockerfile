# Build from repo root:
#   docker build -f plugins/docker/Dockerfile -t ghcr.io/credentials-one/docker-credential-credentials-one:1.0.0 .
FROM golang:1.22-alpine AS builder
WORKDIR /src
ARG VERSION=1.0.0
COPY sdks/go ./sdks/go
COPY plugins/docker ./plugins/docker
WORKDIR /src/plugins/docker
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/docker-credential-credentials-one .

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/docker-credential-credentials-one /usr/local/bin/docker-credential-credentials-one
ENTRYPOINT ["/usr/local/bin/docker-credential-credentials-one"]
