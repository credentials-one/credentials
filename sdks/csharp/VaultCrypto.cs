using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace Credentials.One.Sdk;

public sealed record UnwrappedVaultKeys(byte[] VaultKey, RSA RsaKey);

public static class VaultCrypto
{
    public const string ApiTokenPrefix = "sf_pat_";
    public const string ApiTokenLocalKeyPrefix = "sf_kek_";
    public const string ApiTokenLocalKekInfo = "credentials-api-token-kek-v2";
    public const string ApiTokenKekInfo = "credentials-api-token-v1";

    private const int GcmIvBytes = 12;
    private const int GcmTagBytes = 16;

    public static byte[] DeriveKek(string decryptionKey, string kdfSaltB64, string? info = null)
    {
        if (string.IsNullOrEmpty(decryptionKey))
            throw new CredentialsException("Local decryption key (sf_kek_...) is required.", 401);

        var ikm = Encoding.UTF8.GetBytes(decryptionKey);
        var salt = Convert.FromBase64String(kdfSaltB64.Trim());
        var infoBytes = Encoding.UTF8.GetBytes(string.IsNullOrEmpty(info) ? ApiTokenLocalKekInfo : info);
        return HKDF.DeriveKey(HashAlgorithmName.SHA256, ikm, 32, salt, infoBytes);
    }

    public static byte[] OpenGcm(string ciphertextB64, string ivB64, byte[] key)
    {
        var actualCt = ciphertextB64;
        var actualIv = ivB64;
        if (actualCt.StartsWith("{\""))
        {
            var legacy = JsonNode.Parse(actualCt)?.AsObject();
            if (legacy?["ciphertext"] is JsonNode ctNode)
            {
                actualCt = ctNode.GetValue<string>();
                if (string.IsNullOrEmpty(actualIv) && legacy["iv"] is JsonNode ivNode)
                    actualIv = ivNode.GetValue<string>();
            }
        }

        var buf = Convert.FromBase64String(actualCt);
        if (buf.Length <= GcmTagBytes)
            throw new CredentialsException("Ciphertext too short for 16-byte GCM tag.", 422);

        var iv = Convert.FromBase64String(actualIv);
        if (iv.Length != GcmIvBytes)
            throw new CredentialsException("Invalid AES-GCM IV length.", 422);

        var ct = buf.AsSpan(0, buf.Length - GcmTagBytes);
        var tag = buf.AsSpan(buf.Length - GcmTagBytes, GcmTagBytes);
        var plain = new byte[ct.Length];

        using var aes = new AesGcm(key, GcmTagBytes);
        aes.Decrypt(iv, ct, tag, plain);
        return plain;
    }

    public static (string EncryptedData, string Iv) SealGcm(byte[] plaintext, byte[] key)
    {
        var iv = RandomNumberGenerator.GetBytes(GcmIvBytes);
        var ct = new byte[plaintext.Length];
        var tag = new byte[GcmTagBytes];
        using var aes = new AesGcm(key, GcmTagBytes);
        aes.Encrypt(iv, plaintext, ct, tag);

        var combined = new byte[ct.Length + tag.Length];
        Buffer.BlockCopy(ct, 0, combined, 0, ct.Length);
        Buffer.BlockCopy(tag, 0, combined, ct.Length, tag.Length);
        return (Convert.ToBase64String(combined), Convert.ToBase64String(iv));
    }

    private static byte[] B64Url(string value)
    {
        var s = value.Trim().Replace('-', '+').Replace('_', '/');
        switch (s.Length % 4)
        {
            case 2: s += "=="; break;
            case 3: s += "="; break;
        }
        return Convert.FromBase64String(s);
    }

    public static UnwrappedVaultKeys UnwrapVaultKeys(string decryptionKey, JsonObject keys)
    {
        var version = keys["keyVersion"]?.GetValue<int>() ?? 2;
        var info = keys["info"]?.GetValue<string>() ?? (version < 2 ? ApiTokenKekInfo : ApiTokenLocalKekInfo);
        var kdfSalt = keys["kdfSalt"]!.GetValue<string>();
        var kek = DeriveKek(decryptionKey, kdfSalt, info);

        var wVault = JsonNode.Parse(keys["wrappedVaultKey"]!.GetValue<string>())!.AsObject();
        var vaultKey = OpenGcm(wVault["ciphertext"]!.GetValue<string>(), wVault["iv"]!.GetValue<string>(), kek);

        var wPriv = JsonNode.Parse(keys["wrappedPrivateKey"]!.GetValue<string>())!.AsObject();
        var privJson = Encoding.UTF8.GetString(OpenGcm(wPriv["ciphertext"]!.GetValue<string>(), wPriv["iv"]!.GetValue<string>(), kek));
        var jwk = JsonNode.Parse(privJson)!.AsObject();

        var rsaParams = new RSAParameters
        {
            Modulus = B64Url(jwk["n"]!.GetValue<string>()),
            Exponent = B64Url(jwk["e"]!.GetValue<string>()),
            D = B64Url(jwk["d"]!.GetValue<string>()),
            P = B64Url(jwk["p"]!.GetValue<string>()),
            Q = B64Url(jwk["q"]!.GetValue<string>()),
            DP = B64Url(jwk["dp"]!.GetValue<string>()),
            DQ = B64Url(jwk["dq"]!.GetValue<string>()),
            InverseQ = B64Url(jwk["qi"]!.GetValue<string>()),
        };
        var rsa = RSA.Create(rsaParams);
        return new UnwrappedVaultKeys(vaultKey, rsa);
    }

    public static byte[] ResolveItemKey(string? encryptedAccountKey, UnwrappedVaultKeys vault)
    {
        if (!string.IsNullOrEmpty(encryptedAccountKey))
        {
            var raw = Convert.FromBase64String(encryptedAccountKey);
            return vault.RsaKey.Decrypt(raw, RSAEncryptionPadding.OaepSHA256);
        }
        return vault.VaultKey;
    }

    public static JsonObject DecryptItemPayload(string encryptedData, string iv, string? encryptedAccountKey, UnwrappedVaultKeys vault)
    {
        var itemKey = ResolveItemKey(encryptedAccountKey, vault);
        var plain = OpenGcm(encryptedData, iv, itemKey);
        return JsonNode.Parse(plain)!.AsObject();
    }

    public static (string EncryptedData, string Iv, string EncryptedAccountKey) EncryptNewItemPayload(JsonObject payload, UnwrappedVaultKeys vault)
    {
        var itemKey = RandomNumberGenerator.GetBytes(32);
        var (encData, iv) = SealGcm(Encoding.UTF8.GetBytes(payload.ToJsonString()), itemKey);
        var wrapped = vault.RsaKey.Encrypt(itemKey, RSAEncryptionPadding.OaepSHA256);
        return (encData, iv, Convert.ToBase64String(wrapped));
    }
}
