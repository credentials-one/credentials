# `credentials-one` Kubernetes Operator & Helm Chart

Official zero-knowledge Kubernetes Operator (`CredentialsSecret` CRD, `credentials.one/v1alpha1`) + Helm chart for [Credentials.one](https://credentials.one) (`/api/v1`).

## Quick Install

```bash
kubectl apply -f config/crd/credentials.one_credentialssecrets.yaml
helm install credentials-one ./charts/credentials-one
```

No base URL is needed — the operator connects to `https://credentials.one` by default.
