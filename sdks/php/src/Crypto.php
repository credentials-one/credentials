<?php

declare(strict_types=1);

namespace CredentialsOne\Sdk;

use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\Crypt\RSA;
use phpseclib3\Crypt\RSA\PrivateKey;
use phpseclib3\Crypt\RSA\PublicKey;

final class Crypto
{
    public const API_TOKEN_PREFIX = 'sf_pat_';
    public const API_TOKEN_LOCAL_KEY_PREFIX = 'sf_kek_';
    public const API_TOKEN_LOCAL_KEK_INFO = 'credentials-api-token-kek-v2';
    public const API_TOKEN_KEK_INFO = 'credentials-api-token-v1';

    private const GCM_IV_BYTES = 12;
    private const GCM_TAG_BYTES = 16;

    public static function deriveKek(string $decryptionKey, string $kdfSaltB64, string $info = self::API_TOKEN_LOCAL_KEK_INFO): string
    {
        if ($decryptionKey === '') {
            throw new CredentialsException('Local decryption key (sf_kek_...) is required.', 401, 'AUTHENTICATION_ERROR');
        }
        $salt = base64_decode(trim($kdfSaltB64), true);
        if ($salt === false) {
            throw new CredentialsException('Invalid kdfSalt base64.', 422, 'DECRYPTION_ERROR');
        }
        $actualInfo = $info !== '' ? $info : self::API_TOKEN_LOCAL_KEK_INFO;
        return hash_hkdf('sha256', $decryptionKey, 32, $actualInfo, $salt);
    }

    public static function openGcm(string $ciphertextB64, string $ivB64, string $key): string
    {
        $actualCt = $ciphertextB64;
        $actualIv = $ivB64;
        if (str_starts_with($actualCt, '{"')) {
            $legacy = json_decode($actualCt, true);
            if (is_array($legacy) && isset($legacy['ciphertext'])) {
                $actualCt = (string) $legacy['ciphertext'];
                if ($actualIv === '' && isset($legacy['iv'])) {
                    $actualIv = (string) $legacy['iv'];
                }
            }
        }

        $raw = base64_decode($actualCt, true);
        $iv = base64_decode($actualIv, true);
        if ($raw === false || strlen($raw) <= self::GCM_TAG_BYTES || $iv === false || strlen($iv) !== self::GCM_IV_BYTES) {
            throw new CredentialsException('Invalid AES-256-GCM ciphertext or IV.', 422, 'DECRYPTION_ERROR');
        }

        $ct = substr($raw, 0, -self::GCM_TAG_BYTES);
        $tag = substr($raw, -self::GCM_TAG_BYTES);
        $plain = openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag);
        if ($plain === false) {
            throw new CredentialsException('AES-256-GCM decryption failed.', 422, 'DECRYPTION_ERROR');
        }
        return $plain;
    }

    /** @return array{encryptedData: string, iv: string} */
    public static function sealGcm(string $plaintext, string $key): array
    {
        $iv = random_bytes(self::GCM_IV_BYTES);
        $tag = '';
        $ct = openssl_encrypt($plaintext, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', self::GCM_TAG_BYTES);
        if ($ct === false) {
            throw new CredentialsException('AES-256-GCM encryption failed.', 500, 'ENCRYPTION_ERROR');
        }
        return [
            'encryptedData' => base64_encode($ct . $tag),
            'iv' => base64_encode($iv),
        ];
    }

    /**
     * @param array<string, mixed> $keys
     * @return array{vaultKey: string, privateKey: PrivateKey, publicKey: PublicKey}
     */
    public static function unwrapVaultKeys(string $decryptionKey, array $keys): array
    {
        $version = (int) ($keys['keyVersion'] ?? 2);
        $info = (string) ($keys['info'] ?? ($version < 2 ? self::API_TOKEN_KEK_INFO : self::API_TOKEN_LOCAL_KEK_INFO));
        $kek = self::deriveKek($decryptionKey, (string) $keys['kdfSalt'], $info);

        $wVault = json_decode((string) $keys['wrappedVaultKey'], true);
        $vaultKey = self::openGcm((string) $wVault['ciphertext'], (string) $wVault['iv'], $kek);

        $wPriv = json_decode((string) $keys['wrappedPrivateKey'], true);
        $privJwkJson = self::openGcm((string) $wPriv['ciphertext'], (string) $wPriv['iv'], $kek);

        $loaded = PublicKeyLoader::load($privJwkJson);
        if (!$loaded instanceof PrivateKey) {
            throw new CredentialsException('Unwrapped key is not an RSA private key.', 422, 'DECRYPTION_ERROR');
        }
        $privateKey = $loaded->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256')->withMGFHash('sha256');
        $publicKey = $privateKey->getPublicKey()->withPadding(RSA::ENCRYPTION_OAEP)->withHash('sha256')->withMGFHash('sha256');

        return [
            'vaultKey' => $vaultKey,
            'privateKey' => $privateKey,
            'publicKey' => $publicKey,
        ];
    }

    /** @param array{vaultKey: string, privateKey: PrivateKey, publicKey: PublicKey} $vault */
    public static function resolveItemKey(?string $encryptedAccountKey, array $vault): string
    {
        if ($encryptedAccountKey !== null && $encryptedAccountKey !== '') {
            $raw = base64_decode($encryptedAccountKey, true);
            if ($raw === false) {
                throw new CredentialsException('Invalid encryptedAccountKey base64.', 422, 'DECRYPTION_ERROR');
            }
            return $vault['privateKey']->decrypt($raw);
        }
        return $vault['vaultKey'];
    }

    /**
     * @param array{vaultKey: string, privateKey: PrivateKey, publicKey: PublicKey} $vault
     * @return array<string, mixed>
     */
    public static function decryptItemPayload(string $encryptedData, string $iv, ?string $encryptedAccountKey, array $vault): array
    {
        $itemKey = self::resolveItemKey($encryptedAccountKey, $vault);
        $plain = self::openGcm($encryptedData, $iv, $itemKey);
        $decoded = json_decode($plain, true);
        if (!is_array($decoded)) {
            throw new CredentialsException('Decrypted item payload is not valid JSON.', 422, 'DECRYPTION_ERROR');
        }
        return $decoded;
    }

    /**
     * @param array<string, mixed> $payload
     * @param array{vaultKey: string, privateKey: PrivateKey, publicKey: PublicKey} $vault
     * @return array{encryptedData: string, iv: string, encryptedAccountKey: string}
     */
    public static function encryptNewItemPayload(array $payload, array $vault): array
    {
        $itemKey = random_bytes(32);
        $sealed = self::sealGcm(json_encode($payload, JSON_THROW_ON_ERROR), $itemKey);
        $wrapped = $vault['publicKey']->encrypt($itemKey);
        return [
            'encryptedData' => $sealed['encryptedData'],
            'iv' => $sealed['iv'],
            'encryptedAccountKey' => base64_encode($wrapped),
        ];
    }
}
