<?php

declare(strict_types=1);

namespace CredentialsOne\Sdk;

final class Client
{
    private string $apiRoot;
    private string $token;
    private ?string $decryptionKey;
    private string $tool;
    private ?string $requestSecret;
    private ?string $clientId;
    private ?string $clientSecret;
    /** @var array{vaultKey: string, privateKey: mixed, publicKey: mixed}|null */
    private ?array $cachedVault = null;

    public function __construct(
        string $baseUrl,
        string $token,
        ?string $decryptionKey = null,
        string $tool = 'sdk-php',
        ?string $requestSecret = null,
        ?string $clientId = null,
        ?string $clientSecret = null
    )
    {
        $cleanToken = trim($token);
        if ($cleanToken === '') {
            throw new CredentialsException('API token (sf_pat_...) is required.', 401, 'AUTHENTICATION_ERROR');
        }
        if (str_starts_with($cleanToken, Crypto::API_TOKEN_LOCAL_KEY_PREFIX)) {
            throw new CredentialsException('Refusing to send sf_kek_... as bearer token.', 401, 'AUTHENTICATION_ERROR');
        }
        if (!str_starts_with($cleanToken, Crypto::API_TOKEN_PREFIX)) {
            throw new CredentialsException('API token must start with sf_pat_.', 401, 'AUTHENTICATION_ERROR');
        }
        $cleanKey = ($decryptionKey !== null && trim($decryptionKey) !== '') ? trim($decryptionKey) : null;
        if ($cleanKey !== null && !str_starts_with($cleanKey, Crypto::API_TOKEN_LOCAL_KEY_PREFIX)) {
            throw new CredentialsException('decryptionKey must start with sf_kek_.', 400, 'VALIDATION_ERROR');
        }

        $trimmed = rtrim(trim($baseUrl ?: 'https://credentials.one'), '/');
        $this->apiRoot = str_ends_with($trimmed, '/api/v1')
            ? $trimmed
            : (str_ends_with($trimmed, '/api') ? $trimmed . '/v1' : $trimmed . '/api/v1');
        $this->token = $cleanToken;
        $this->decryptionKey = $cleanKey;
        $this->tool = trim($tool) !== '' ? trim($tool) : 'sdk-php';
        $this->requestSecret = ($requestSecret !== null && trim($requestSecret) !== '') ? trim($requestSecret) : null;
        $this->clientId = ($clientId !== null && trim($clientId) !== '') ? trim($clientId) : null;
        $this->clientSecret = ($clientSecret !== null && trim($clientSecret) !== '') ? trim($clientSecret) : null;
    }

    public static function fromEnv(): self
    {
        $url = getenv('CREDENTIALS_URL') ?: (getenv('CREDENTIALS_BASE_URL') ?: 'https://credentials.one');
        $token = getenv('CREDENTIALS_TOKEN') ?: '';
        $key = getenv('CREDENTIALS_KEY') ?: null;
        $tool = getenv('CREDENTIALS_TOOL') ?: 'sdk-php';
        $requestSecret = getenv('CREDENTIALS_REQUEST_SECRET') ?: null;
        $clientId = getenv('CREDENTIALS_CLIENT_ID') ?: null;
        $clientSecret = getenv('CREDENTIALS_CLIENT_SECRET') ?: null;
        return new self($url, $token, $key, $tool, $requestSecret, $clientId, $clientSecret);
    }

    public static function forCredentialsOne(string $token, ?string $decryptionKey = null): self
    {
        return new self('https://credentials.one', $token, $decryptionKey);
    }

    /** @return array<string, mixed> */
    public function listItems(?int $limit = null, ?string $cursor = null): array
    {
        $query = array_filter(['limit' => $limit, 'cursor' => $cursor], fn($v) => $v !== null);
        $qs = $query !== [] ? '?' . http_build_query($query) : '';
        $res = $this->request('GET', '/items' . $qs);

        if ($this->decryptionKey !== null && isset($res['keys']) && is_array($res['keys'])) {
            $vault = $this->ensureVault($res['keys']);
            foreach ($res['items'] as &$item) {
                if (isset($item['encryptedData'], $item['iv'])) {
                    $item['data'] = Crypto::decryptItemPayload(
                        (string) $item['encryptedData'],
                        (string) $item['iv'],
                        $item['encryptedAccountKey'] ?? null,
                        $vault
                    );
                }
            }
        }
        return $res;
    }

    public function getItemPassword(string $id): ?string
    {
        $res = $this->request('GET', '/items/' . rawurlencode($id) . '/password');
        if (isset($res['encryptedData'], $res['iv'])) {
            $vault = $this->ensureVault($res['keys'] ?? null);
            $data = Crypto::decryptItemPayload(
                (string) $res['encryptedData'],
                (string) $res['iv'],
                $res['encryptedAccountKey'] ?? null,
                $vault
            );
            return isset($data['password']) ? (string) $data['password'] : null;
        }
        return isset($res['password']) ? (string) $res['password'] : null;
    }

    /** @param array<string, mixed> $fields */
    public function createItem(array $fields): array
    {
        if ($this->decryptionKey !== null) {
            if ($this->cachedVault === null) {
                $listed = $this->request('GET', '/items?limit=1');
                $this->ensureVault($listed['keys'] ?? null);
            }
            $payload = array_merge(['type' => 'login'], $fields);
            $sealed = Crypto::encryptNewItemPayload($payload, $this->cachedVault);
            $created = $this->request('POST', '/items', $sealed);
            $created['data'] = $payload;
            return $created;
        }
        return $this->request('POST', '/items', $fields);
    }

    public function updateItemPassword(string $id, string $newPassword): array
    {
        $path = '/items/' . rawurlencode($id) . '/password';
        if ($this->decryptionKey !== null) {
            $cur = $this->request('GET', $path);
            $vault = $this->ensureVault($cur['keys'] ?? null);
            $ek = $cur['encryptedAccountKey'] ?? null;
            $data = Crypto::decryptItemPayload((string) $cur['encryptedData'], (string) $cur['iv'], $ek, $vault);
            $data['password'] = $newPassword;
            $itemKey = Crypto::resolveItemKey($ek, $vault);
            $sealed = Crypto::sealGcm(json_encode($data, JSON_THROW_ON_ERROR), $itemKey);
            return $this->request('PUT', $path, $sealed);
        }
        return $this->request('PUT', $path, ['password' => $newPassword]);
    }

    public function deleteItem(string $id): array
    {
        return $this->request('DELETE', '/items/' . rawurlencode($id));
    }

    /** @param array<string, mixed>|null $keys */
    private function ensureVault(?array $keys): array
    {
        if ($this->cachedVault !== null) {
            return $this->cachedVault;
        }
        if ($this->decryptionKey === null) {
            throw new CredentialsException('CREDENTIALS_KEY (sf_kek_...) is required.', 401, 'AUTHENTICATION_ERROR');
        }
        if ($keys === null) {
            throw new CredentialsException('Missing local keys bundle.', 422, 'DECRYPTION_ERROR');
        }
        $this->cachedVault = Crypto::unwrapVaultKeys($this->decryptionKey, $keys);
        return $this->cachedVault;
    }

    /**
     * @param array<string, mixed>|null $body
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $body = null): array
    {
        $ch = curl_init($this->apiRoot . $path);
        $headers = [
            'Authorization: Bearer ' . $this->token,
            'Accept: application/json',
            'X-Credentials-Tool: ' . $this->tool,
        ];
        if ($this->requestSecret !== null) {
            $headers[] = 'X-Credentials-Secret: ' . $this->requestSecret;
        }
        if ($this->clientId !== null && $this->clientSecret !== null) {
            $headers[] = 'X-Client-Id: ' . $this->clientId;
            $headers[] = 'X-Client-Secret: ' . $this->clientSecret;
        }
        if ($body !== null) {
            $headers[] = 'Content-Type: application/json';
            curl_setopt($ch, CURLOPT_POSTFIELDS, json_encode($body, JSON_THROW_ON_ERROR));
        }
        curl_setopt_array($ch, [
            CURLOPT_CUSTOMREQUEST => $method,
            CURLOPT_HTTPHEADER => $headers,
            CURLOPT_RETURNTRANSFER => true,
            CURLOPT_TIMEOUT => 30,
        ]);
        $raw = curl_exec($ch);
        $status = (int) curl_getinfo($ch, CURLINFO_HTTP_CODE);
        $err = curl_error($ch);
        curl_close($ch);

        if ($raw === false) {
            throw new CredentialsException('Network error: ' . $err, 0, 'NETWORK_ERROR');
        }
        $decoded = $raw !== '' ? (json_decode((string) $raw, true) ?: []) : [];
        if ($status >= 200 && $status < 300) {
            return $decoded;
        }
        $msg = (string) ($decoded['error'] ?? $decoded['message'] ?? "HTTP $status");
        throw new CredentialsException($msg, $status, 'HTTP_' . $status);
    }
}
