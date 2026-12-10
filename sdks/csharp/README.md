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

Use the regular constructor with an explicit URL only for a self-hosted instance.
