# Build from repo root:
#   docker build -f plugins/kubernetes/Dockerfile -t ghcr.io/credentials-one/credentials-one:1.0.0 .
FROM golang:1.22-alpine AS builder
WORKDIR /src
COPY sdks/go ./sdks/go
COPY plugins/kubernetes ./plugins/kubernetes
WORKDIR /src/plugins/kubernetes
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/credentials-one-operator ./cmd/operator

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=builder /out/credentials-one-operator /usr/local/bin/credentials-one-operator
ENTRYPOINT ["/usr/local/bin/credentials-one-operator"]
