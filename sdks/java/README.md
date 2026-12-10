# `one.credentials:credentials-one` (Java SDK)

Official zero-knowledge Java 17+ SDK for [Credentials.one](https://credentials.one) (`/api/v1`).

## Maven

```xml
<dependency>
  <groupId>one.credentials</groupId>
  <artifactId>credentials-one</artifactId>
  <version>1.0.0</version>
</dependency>
```

## Quick Start

```java
import one.credentials.sdk.CredentialsClient;

CredentialsClient client = CredentialsClient.fromEnv();
String password = client.getItemPassword("11111111-1111-4111-8111-111111111111");
```

For constants instead of environment variables, use `new CredentialsClient("sf_pat_...")`; pass the local key as the second argument when using Local mode. The default server is `https://credentials.one`.
