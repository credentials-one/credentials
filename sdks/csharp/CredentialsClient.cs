using System.Net.Http.Headers;
using System.Text;
using System.Text.Json.Nodes;

namespace Credentials.One.Sdk;

public class CredentialsException : Exception
{
    public int StatusCode { get; }
    public CredentialsException(string message, int statusCode = 0) : base(message)
    {
        StatusCode = statusCode;
    }
}

public sealed class CredentialsClient : IDisposable
{
    private readonly string _apiRoot;
    private readonly string _token;
    private readonly string? _decryptionKey;
    private readonly string _tool;
    private readonly string? _requestSecret;
    private readonly string? _clientId;
    private readonly string? _clientSecret;
    private readonly HttpClient _http;
    private UnwrappedVaultKeys? _cachedVault;

    public static CredentialsClient ForCredentialsOne(string token, string? decryptionKey = null, HttpClient? httpClient = null)
        => new("https://credentials.one", token, decryptionKey, httpClient);

    public CredentialsClient(
        string baseUrl,
        string token,
        string? decryptionKey = null,
        HttpClient? httpClient = null,
        string? tool = null,
        string? requestSecret = null,
        string? clientId = null,
        string? clientSecret = null)
    {
        if (string.IsNullOrWhiteSpace(token))
            throw new CredentialsException("API token (sf_pat_...) is required.", 401);
        var cleanToken = token.Trim();
        if (cleanToken.StartsWith(VaultCrypto.ApiTokenLocalKeyPrefix, StringComparison.Ordinal))
            throw new CredentialsException("Refusing to send sf_kek_... decryption key as bearer token.", 401);
        if (!cleanToken.StartsWith(VaultCrypto.ApiTokenPrefix, StringComparison.Ordinal))
            throw new CredentialsException("API token must start with sf_pat_.", 401);

        var cleanKey = string.IsNullOrWhiteSpace(decryptionKey) ? null : decryptionKey.Trim();
        if (cleanKey is not null && !cleanKey.StartsWith(VaultCrypto.ApiTokenLocalKeyPrefix, StringComparison.Ordinal))
            throw new CredentialsException("Decryption key must start with sf_kek_.", 400);

        _apiRoot = NormalizeApiRoot(baseUrl);
        _token = cleanToken;
        _decryptionKey = cleanKey;
        _tool = string.IsNullOrWhiteSpace(tool) ? "sdk-csharp" : tool.Trim();
        _requestSecret = string.IsNullOrWhiteSpace(requestSecret) ? Environment.GetEnvironmentVariable("CREDENTIALS_REQUEST_SECRET")?.Trim() : requestSecret.Trim();
        _clientId = string.IsNullOrWhiteSpace(clientId) ? Environment.GetEnvironmentVariable("CREDENTIALS_CLIENT_ID")?.Trim() : clientId.Trim();
        _clientSecret = string.IsNullOrWhiteSpace(clientSecret) ? Environment.GetEnvironmentVariable("CREDENTIALS_CLIENT_SECRET")?.Trim() : clientSecret.Trim();
        _http = httpClient ?? new HttpClient { Timeout = TimeSpan.FromSeconds(30) };
    }

    public static CredentialsClient FromEnv()
    {
        var url = Environment.GetEnvironmentVariable("CREDENTIALS_URL")
            ?? Environment.GetEnvironmentVariable("CREDENTIALS_BASE_URL")
            ?? "https://credentials.one";
        var token = Environment.GetEnvironmentVariable("CREDENTIALS_TOKEN") ?? "";
        var key = Environment.GetEnvironmentVariable("CREDENTIALS_KEY");
        return new CredentialsClient(url, token, key);
    }

    private static string NormalizeApiRoot(string baseUrl)
    {
        var trimmed = (string.IsNullOrWhiteSpace(baseUrl) ? "https://credentials.one" : baseUrl).Trim().TrimEnd('/');
        if (trimmed.EndsWith("/api/v1", StringComparison.Ordinal)) return trimmed;
        if (trimmed.EndsWith("/api", StringComparison.Ordinal)) return trimmed + "/v1";
        return trimmed + "/api/v1";
    }

    private UnwrappedVaultKeys EnsureVault(JsonObject? keys)
    {
        if (_cachedVault is not null) return _cachedVault;
        if (_decryptionKey is null)
            throw new CredentialsException("CREDENTIALS_KEY (sf_kek_...) is required.", 401);
        if (keys is null)
            throw new CredentialsException("Missing local key bundle.", 422);
        _cachedVault = VaultCrypto.UnwrapVaultKeys(_decryptionKey, keys);
        return _cachedVault;
    }

    private async Task<JsonObject> RequestAsync(HttpMethod method, string path, JsonObject? body, CancellationToken ct)
    {
        using var req = new HttpRequestMessage(method, _apiRoot + path);
        req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", _token);
        req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        req.Headers.TryAddWithoutValidation("X-Credentials-Tool", _tool);
        if (!string.IsNullOrEmpty(_requestSecret))
            req.Headers.TryAddWithoutValidation("X-Credentials-Secret", _requestSecret);
        if (!string.IsNullOrEmpty(_clientId) && !string.IsNullOrEmpty(_clientSecret))
        {
            req.Headers.TryAddWithoutValidation("X-Client-Id", _clientId);
            req.Headers.TryAddWithoutValidation("X-Client-Secret", _clientSecret);
        }
        if (body is not null)
            req.Content = new StringContent(body.ToJsonString(), Encoding.UTF8, "application/json");

        using var resp = await _http.SendAsync(req, ct);
        var text = await resp.Content.ReadAsStringAsync(ct);
        var json = string.IsNullOrWhiteSpace(text) ? new JsonObject() : JsonNode.Parse(text)!.AsObject();
        if (!resp.IsSuccessStatusCode)
        {
            var msg = json["error"]?.GetValue<string>() ?? $"HTTP {(int)resp.StatusCode}";
            throw new CredentialsException(msg, (int)resp.StatusCode);
        }
        return json;
    }

    public async Task<JsonObject> ListItemsAsync(int? limit = null, string? cursor = null, CancellationToken ct = default)
    {
        var qs = new List<string>();
        if (limit.HasValue) qs.Add($"limit={limit.Value}");
        if (!string.IsNullOrEmpty(cursor)) qs.Add($"cursor={Uri.EscapeDataString(cursor)}");
        var path = qs.Count > 0 ? "/items?" + string.Join("&", qs) : "/items";
        var res = await RequestAsync(HttpMethod.Get, path, null, ct);

        if (_decryptionKey is not null && res["keys"] is JsonObject keys && res["items"] is JsonArray items)
        {
            var vault = EnsureVault(keys);
            foreach (var node in items)
            {
                if (node is not JsonObject row) continue;
                var ed = row["encryptedData"]?.GetValue<string>();
                var iv = row["iv"]?.GetValue<string>();
                var ek = row["encryptedAccountKey"]?.GetValue<string>();
                if (!string.IsNullOrEmpty(ed) && !string.IsNullOrEmpty(iv))
                    row["data"] = VaultCrypto.DecryptItemPayload(ed, iv, ek, vault);
            }
        }
        return res;
    }

    public async Task<string?> GetItemPasswordAsync(string id, CancellationToken ct = default)
    {
        var res = await RequestAsync(HttpMethod.Get, $"/items/{Uri.EscapeDataString(id)}/password", null, ct);
        if (res["encryptedData"] is JsonNode && res["iv"] is JsonNode)
        {
            var vault = EnsureVault(res["keys"]?.AsObject());
            var data = VaultCrypto.DecryptItemPayload(
                res["encryptedData"]!.GetValue<string>(),
                res["iv"]!.GetValue<string>(),
                res["encryptedAccountKey"]?.GetValue<string>(),
                vault
            );
            return data["password"]?.GetValue<string>();
        }
        return res["password"]?.GetValue<string>();
    }

    public async Task<JsonObject> CreateItemAsync(JsonObject fields, CancellationToken ct = default)
    {
        if (_decryptionKey is not null)
        {
            if (_cachedVault is null)
            {
                var listed = await RequestAsync(HttpMethod.Get, "/items?limit=1", null, ct);
                EnsureVault(listed["keys"]?.AsObject());
            }
            var payload = (JsonObject)fields.DeepClone();
            payload["type"] ??= "login";
            var (ed, iv, ek) = VaultCrypto.EncryptNewItemPayload(payload, _cachedVault!);
            return await RequestAsync(HttpMethod.Post, "/items", new JsonObject
            {
                ["encryptedData"] = ed,
                ["iv"] = iv,
                ["encryptedAccountKey"] = ek,
            }, ct);
        }
        return await RequestAsync(HttpMethod.Post, "/items", fields, ct);
    }

    public async Task UpdateItemPasswordAsync(string id, string newPassword, CancellationToken ct = default)
    {
        var path = $"/items/{Uri.EscapeDataString(id)}/password";
        if (_decryptionKey is not null)
        {
            var cur = await RequestAsync(HttpMethod.Get, path, null, ct);
            var vault = EnsureVault(cur["keys"]?.AsObject());
            var ek = cur["encryptedAccountKey"]?.GetValue<string>();
            var data = VaultCrypto.DecryptItemPayload(cur["encryptedData"]!.GetValue<string>(), cur["iv"]!.GetValue<string>(), ek, vault);
            data["password"] = newPassword;
            var itemKey = VaultCrypto.ResolveItemKey(ek, vault);
            var (ed, iv) = VaultCrypto.SealGcm(Encoding.UTF8.GetBytes(data.ToJsonString()), itemKey);
            await RequestAsync(HttpMethod.Put, path, new JsonObject { ["encryptedData"] = ed, ["iv"] = iv }, ct);
            return;
        }
        await RequestAsync(HttpMethod.Put, path, new JsonObject { ["password"] = newPassword }, ct);
    }

    public async Task<JsonObject> DeleteItemAsync(string id, CancellationToken ct = default)
        => await RequestAsync(HttpMethod.Delete, $"/items/{Uri.EscapeDataString(id)}", null, ct);

    public async Task<JsonObject> GenerateAsync(JsonObject options, CancellationToken ct = default)
        => await RequestAsync(HttpMethod.Post, "/generate", options, ct);

    public void Dispose() => _http.Dispose();
}
