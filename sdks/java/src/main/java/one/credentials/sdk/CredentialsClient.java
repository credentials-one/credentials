package one.credentials.sdk;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

public class CredentialsClient {
    private static final Pattern UUID_RE = Pattern.compile("^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Gson GSON = new Gson();

    private final String apiRoot;
    private final String token;
    private final String decryptionKey;
    private final String tool;
    private final String requestSecret;
    private final String clientId;
    private final String clientSecret;
    private final HttpClient http;
    private final Duration timeout;
    private volatile VaultCrypto.UnwrappedVaultKeys cachedVault;

    public CredentialsClient(String token) {
        this("https://credentials.one", token, null);
    }

    public CredentialsClient(String token, String decryptionKey) {
        this("https://credentials.one", token, decryptionKey);
    }

    public CredentialsClient(String baseUrl, String token, String decryptionKey) {
        this(baseUrl, token, decryptionKey, Duration.ofSeconds(30));
    }

    public CredentialsClient(String baseUrl, String token, String decryptionKey, Duration timeout) {
        this(baseUrl, token, decryptionKey, timeout, "sdk-java",
                System.getenv("CREDENTIALS_REQUEST_SECRET"),
                System.getenv("CREDENTIALS_CLIENT_ID"),
                System.getenv("CREDENTIALS_CLIENT_SECRET"));
    }

    public CredentialsClient(String baseUrl, String token, String decryptionKey, Duration timeout,
                             String tool, String requestSecret, String clientId, String clientSecret) {
        if (token == null || token.trim().isEmpty()) {
            throw new CredentialsException("API token (sf_pat_...) is required", 401, "AUTHENTICATION_ERROR");
        }
        String cleanToken = token.trim();
        if (cleanToken.startsWith(VaultCrypto.API_TOKEN_LOCAL_KEY_PREFIX)) {
            throw new CredentialsException("Refusing to send sf_kek_... as bearer token", 401, "AUTHENTICATION_ERROR");
        }
        if (!cleanToken.startsWith(VaultCrypto.API_TOKEN_PREFIX)) {
            throw new CredentialsException("API token must start with sf_pat_", 401, "AUTHENTICATION_ERROR");
        }
        String cleanKey = (decryptionKey != null && !decryptionKey.trim().isEmpty()) ? decryptionKey.trim() : null;
        if (cleanKey != null && !cleanKey.startsWith(VaultCrypto.API_TOKEN_LOCAL_KEY_PREFIX)) {
            throw new CredentialsException("Decryption key must start with sf_kek_", 400, "VALIDATION_ERROR");
        }

        this.apiRoot = normalizeApiRoot(baseUrl);
        this.token = cleanToken;
        this.decryptionKey = cleanKey;
        this.tool = (tool != null && !tool.trim().isEmpty()) ? tool.trim() : "sdk-java";
        this.requestSecret = (requestSecret != null && !requestSecret.trim().isEmpty()) ? requestSecret.trim() : null;
        this.clientId = (clientId != null && !clientId.trim().isEmpty()) ? clientId.trim() : null;
        this.clientSecret = (clientSecret != null && !clientSecret.trim().isEmpty()) ? clientSecret.trim() : null;
        this.timeout = timeout;
        this.http = HttpClient.newBuilder().connectTimeout(timeout).build();
    }

    public static CredentialsClient fromEnv() {
        return fromEnvForTool("sdk-java");
    }

    public static CredentialsClient fromEnvForTool(String tool) {
        String url = System.getenv("CREDENTIALS_URL");
        if (url == null || url.isEmpty()) url = System.getenv("CREDENTIALS_BASE_URL");
        if (url == null || url.isEmpty()) url = "https://credentials.one";
        return new CredentialsClient(
                url,
                System.getenv("CREDENTIALS_TOKEN"),
                System.getenv("CREDENTIALS_KEY"),
                Duration.ofSeconds(30),
                tool,
                System.getenv("CREDENTIALS_REQUEST_SECRET"),
                System.getenv("CREDENTIALS_CLIENT_ID"),
                System.getenv("CREDENTIALS_CLIENT_SECRET")
        );
    }

    private static String normalizeApiRoot(String baseUrl) {
        String t = (baseUrl == null || baseUrl.trim().isEmpty() ? "https://credentials.one" : baseUrl.trim()).replaceAll("/+$", "");
        if (t.endsWith("/api/v1")) return t;
        if (t.endsWith("/api")) return t + "/v1";
        return t + "/api/v1";
    }

    public boolean isLocalMode() {
        return decryptionKey != null;
    }

    public void clearCache() {
        cachedVault = null;
    }

    private VaultCrypto.UnwrappedVaultKeys ensureVaultKeys(JsonObject keys) {
        if (cachedVault != null) return cachedVault;
        if (decryptionKey == null) {
            throw new CredentialsException("Local decryption key (sf_kek_...) is required", 401, "AUTHENTICATION_ERROR");
        }
        if (keys == null) {
            throw new CredentialsException("Missing local keys bundle", 422, "DECRYPTION_ERROR");
        }
        cachedVault = VaultCrypto.unwrapVaultKeys(decryptionKey, keys);
        return cachedVault;
    }

    private JsonObject request(String method, String path, Object body) {
        try {
            HttpRequest.Builder builder = HttpRequest.newBuilder()
                    .uri(URI.create(apiRoot + path))
                    .timeout(timeout)
                    .header("Authorization", "Bearer " + token)
                    .header("Accept", "application/json")
                    .header("X-Credentials-Tool", tool);
            if (requestSecret != null) {
                builder.header("X-Credentials-Secret", requestSecret);
            }
            if (clientId != null && clientSecret != null) {
                builder.header("X-Client-Id", clientId);
                builder.header("X-Client-Secret", clientSecret);
            }
            if (body != null) {
                builder.header("Content-Type", "application/json");
                builder.method(method, HttpRequest.BodyPublishers.ofString(GSON.toJson(body), StandardCharsets.UTF_8));
            } else {
                builder.method(method, HttpRequest.BodyPublishers.noBody());
            }

            HttpResponse<String> resp = http.send(builder.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            JsonObject json = (resp.body() != null && !resp.body().isEmpty())
                    ? GSON.fromJson(resp.body(), JsonObject.class)
                    : new JsonObject();
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                return json;
            }
            String msg = json != null && json.has("error") ? json.get("error").getAsString() : "HTTP " + resp.statusCode();
            throw new CredentialsException(msg, resp.statusCode(), "HTTP_" + resp.statusCode());
        } catch (CredentialsException e) {
            throw e;
        } catch (Exception e) {
            throw new CredentialsException("HTTP request failed: " + e.getMessage(), 0, "NETWORK_ERROR", e);
        }
    }

    public List<Map<String, Object>> listAllItems(int pageSize) {
        int clamped = Math.min(500, Math.max(1, pageSize));
        List<Map<String, Object>> out = new ArrayList<>();
        String cursor = null;
        do {
            StringBuilder path = new StringBuilder("/items?limit=").append(clamped);
            if (cursor != null) {
                path.append("&cursor=").append(URLEncoder.encode(cursor, StandardCharsets.UTF_8));
            }
            JsonObject res = request("GET", path.toString(), null);
            JsonObject keys = res.has("keys") && res.get("keys").isJsonObject() ? res.getAsJsonObject("keys") : null;
            if (keys != null && decryptionKey != null && cachedVault == null) {
                ensureVaultKeys(keys);
            }
            JsonArray arr = res.getAsJsonArray("items");
            for (JsonElement el : arr) {
                out.add(normalizeItem(el.getAsJsonObject(), keys));
            }
            cursor = (res.has("nextCursor") && !res.get("nextCursor").isJsonNull())
                    ? res.get("nextCursor").getAsString()
                    : null;
        } while (cursor != null && !cursor.isEmpty());
        return out;
    }

    public Map<String, Object> getItem(String id) {
        JsonObject res = request("GET", "/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8), null);
        JsonObject keys = res.has("keys") && res.get("keys").isJsonObject() ? res.getAsJsonObject("keys") : null;
        return normalizeItem(res, keys);
    }

    public String getItemPassword(String id) {
        JsonObject res = request("GET", "/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8) + "/password", null);
        if (res.has("encryptedData") && res.has("iv")) {
            JsonObject keys = res.has("keys") && res.get("keys").isJsonObject() ? res.getAsJsonObject("keys") : null;
            VaultCrypto.UnwrappedVaultKeys vault = ensureVaultKeys(keys);
            String encAcc = res.has("encryptedAccountKey") && !res.get("encryptedAccountKey").isJsonNull()
                    ? res.get("encryptedAccountKey").getAsString()
                    : null;
            Map<String, Object> data = VaultCrypto.decryptItemPayload(
                    res.get("encryptedData").getAsString(),
                    res.get("iv").getAsString(),
                    encAcc,
                    vault
            );
            Object pw = data.get("password");
            return pw != null ? pw.toString() : null;
        }
        return res.has("password") && !res.get("password").isJsonNull() ? res.get("password").getAsString() : null;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> resolveItem(String idOrTitle) {
        if (UUID_RE.matcher(idOrTitle).matches()) {
            return getItem(idOrTitle);
        }
        List<Map<String, Object>> items = listAllItems(200);
        for (Map<String, Object> item : items) {
            Map<String, Object> data = (Map<String, Object>) item.get("data");
            if (data != null && idOrTitle.equals(data.get("title"))) {
                return item;
            }
        }
        for (Map<String, Object> item : items) {
            Map<String, Object> data = (Map<String, Object>) item.get("data");
            Object title = data != null ? data.get("title") : null;
            if (title != null && idOrTitle.equalsIgnoreCase(title.toString())) {
                return item;
            }
        }
        throw new CredentialsException("Item not found: " + idOrTitle, 404, "NOT_FOUND");
    }

    public Map<String, Object> createItem(Map<String, Object> fields) {
        if (decryptionKey != null) {
            if (cachedVault == null) {
                JsonObject res = request("GET", "/items?limit=1", null);
                ensureVaultKeys(res.getAsJsonObject("keys"));
            }
            Map<String, Object> payload = new LinkedHashMap<>(fields);
            Object isFav = payload.remove("isFavorite");
            Object folderId = payload.remove("folderId");
            payload.putIfAbsent("type", "login");
            Map<String, Object> body = new LinkedHashMap<>(VaultCrypto.encryptNewItemPayload(payload, cachedVault));
            if (isFav != null) body.put("isFavorite", isFav);
            if (folderId != null) body.put("folderId", folderId);
            JsonObject created = request("POST", "/items", body);
            Map<String, Object> out = normalizeItem(created, null);
            out.put("data", payload);
            return out;
        }
        JsonObject created = request("POST", "/items", fields);
        return normalizeItem(created, null);
    }

    public void updateItemPassword(String id, String newPassword) {
        if (decryptionKey != null) {
            JsonObject cur = request("GET", "/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8) + "/password", null);
            JsonObject keys = cur.has("keys") && cur.get("keys").isJsonObject() ? cur.getAsJsonObject("keys") : null;
            VaultCrypto.UnwrappedVaultKeys vault = ensureVaultKeys(keys);
            String encAcc = cur.has("encryptedAccountKey") && !cur.get("encryptedAccountKey").isJsonNull()
                    ? cur.get("encryptedAccountKey").getAsString()
                    : null;
            Map<String, Object> existing = VaultCrypto.decryptItemPayload(
                    cur.get("encryptedData").getAsString(),
                    cur.get("iv").getAsString(),
                    encAcc,
                    vault
            );
            existing.put("password", newPassword);
            Map<String, String> sealed = VaultCrypto.encryptExistingItemPayload(existing, encAcc, vault);
            request("PUT", "/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8) + "/password", sealed);
            return;
        }
        request("PUT", "/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8) + "/password", Map.of("password", newPassword));
    }

    public boolean deleteItem(String id) {
        JsonObject res = request("DELETE", "/items/" + URLEncoder.encode(id, StandardCharsets.UTF_8), null);
        return res.has("deleted") && res.get("deleted").getAsBoolean();
    }

    public JsonObject generate(String type, String preset, Map<String, Object> options, int count) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("type", type != null ? type : "password");
        if (preset != null) body.put("preset", preset);
        if (options != null) body.put("options", options);
        if (count > 0) body.put("count", count);
        return request("POST", "/generate", body);
    }

    private Map<String, Object> normalizeItem(JsonObject row, JsonObject keys) {
        Map<String, Object> item = new LinkedHashMap<>();
        item.put("id", row.get("id").getAsString());
        item.put("isFavorite", row.has("isFavorite") && row.get("isFavorite").getAsBoolean());
        if (row.has("encryptedData") && row.has("iv") && decryptionKey != null) {
            try {
                VaultCrypto.UnwrappedVaultKeys vault = ensureVaultKeys(keys);
                String encAcc = row.has("encryptedAccountKey") && !row.get("encryptedAccountKey").isJsonNull()
                        ? row.get("encryptedAccountKey").getAsString()
                        : null;
                item.put("data", VaultCrypto.decryptItemPayload(
                        row.get("encryptedData").getAsString(),
                        row.get("iv").getAsString(),
                        encAcc,
                        vault
                ));
            } catch (Exception ignored) {
                item.put("data", null);
            }
        } else if (row.has("data") && row.get("data").isJsonObject()) {
            item.put("data", GSON.fromJson(row.get("data"), Map.class));
        }
        return item;
    }
}
