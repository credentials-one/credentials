# `Credentials.One.Sdk` (.NET / C#)

Official zero-knowledge .NET 8+ SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

```bash
dotnet add package Credentials.One.Sdk
```

```csharp
using Credentials.One.Sdk;

using var client = CredentialsClient.ForCredentialsOne("sf_pat_...");
// For Local mode, pass the key: ForCredentialsOne("sf_pat_...", "sf_kek_...")
```

No base URL is needed — `ForCredentialsOne(...)` and `FromEnv()` connect to `https://credentials.one` by default.
