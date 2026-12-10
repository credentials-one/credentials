package one.credentials.sdk;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.reflect.TypeToken;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.lang.reflect.Type;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

public final class VaultCrypto {
    public static final String API_TOKEN_PREFIX = "sf_pat_";
    public static final String API_TOKEN_LOCAL_KEY_PREFIX = "sf_kek_";
    public static final String API_TOKEN_LOCAL_KEK_INFO = "credentials-api-token-kek-v2";
    public static final String API_TOKEN_KEK_INFO = "credentials-api-token-v1";

    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final SecureRandom RNG = new SecureRandom();
    private static final Gson GSON = new Gson();
    private static final Type MAP_TYPE = new TypeToken<Map<String, Object>>() {}.getType();
    private static final OAEPParameterSpec OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA256,
            PSource.PSpecified.DEFAULT
    );

    private VaultCrypto() {}

    public static final class UnwrappedVaultKeys {
        private final byte[] vaultKey;
        private final PrivateKey privateKey;
        private final PublicKey publicKey;

        public UnwrappedVaultKeys(byte[] vaultKey, PrivateKey privateKey, PublicKey publicKey) {
            this.vaultKey = vaultKey;
            this.privateKey = privateKey;
            this.publicKey = publicKey;
        }

        public byte[] vaultKey() {
            return vaultKey;
        }

        public PrivateKey privateKey() {
            return privateKey;
        }

        public PublicKey publicKey() {
            return publicKey;
        }
    }

    public static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int length) {
        try {
            byte[] actualSalt = (salt == null || salt.length == 0) ? new byte[32] : salt;
            Mac extractor = Mac.getInstance("HmacSHA256");
            extractor.init(new SecretKeySpec(actualSalt, "HmacSHA256"));
            byte[] prk = extractor.doFinal(ikm);

            byte[] okm = new byte[length];
            byte[] prev = new byte[0];
            int offset = 0;
            byte counter = 1;
            while (offset < length) {
                Mac expander = Mac.getInstance("HmacSHA256");
                expander.init(new SecretKeySpec(prk, "HmacSHA256"));
                expander.update(prev);
                expander.update(info);
                expander.update(counter++);
                prev = expander.doFinal();
                int toCopy = Math.min(prev.length, length - offset);
                System.arraycopy(prev, 0, okm, offset, toCopy);
                offset += toCopy;
            }
            return okm;
        } catch (Exception e) {
            throw new CredentialsException("HKDF-SHA256 failed: " + e.getMessage(), 422, "DECRYPTION_ERROR", e);
        }
    }

    public static byte[] deriveKek(String decryptionKey, String kdfSaltB64, String info) {
        if (decryptionKey == null || decryptionKey.isEmpty()) {
            throw new CredentialsException("Local decryption key (sf_kek_...) is required", 401, "AUTHENTICATION_ERROR");
        }
        byte[] salt = Base64.getDecoder().decode(kdfSaltB64.trim());
        String actualInfo = (info == null || info.isEmpty()) ? API_TOKEN_LOCAL_KEK_INFO : info;
        return hkdfSha256(
                decryptionKey.getBytes(StandardCharsets.UTF_8),
                salt,
                actualInfo.getBytes(StandardCharsets.UTF_8),
                32
        );
    }

    public static byte[] openGcm(String ciphertextB64, String ivB64, byte[] keyBytes) {
        try {
            String ct = ciphertextB64;
            String iv = ivB64;
            if (ct != null && ct.startsWith("{\"")) {
                JsonObject legacy = GSON.fromJson(ct, JsonObject.class);
                if (legacy != null && legacy.has("ciphertext")) {
                    ct = legacy.get("ciphertext").getAsString();
                    if ((iv == null || iv.isEmpty()) && legacy.has("iv")) {
                        iv = legacy.get("iv").getAsString();
                    }
                }
            }
            byte[] cipherBytes = Base64.getDecoder().decode(ct);
            byte[] ivBytes = Base64.getDecoder().decode(iv);
            if (ivBytes.length != GCM_IV_BYTES) {
                throw new CredentialsException("Invalid AES-GCM IV length", 422, "DECRYPTION_ERROR");
            }
            SecretKey key = new SecretKeySpec(keyBytes, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, ivBytes));
            return cipher.doFinal(cipherBytes);
        } catch (CredentialsException e) {
            throw e;
        } catch (Exception e) {
            throw new CredentialsException("AES-256-GCM decryption failed: " + e.getMessage(), 422, "DECRYPTION_ERROR", e);
        }
    }

    public static Map<String, String> sealGcm(byte[] plaintext, byte[] keyBytes) {
        try {
            byte[] iv = new byte[GCM_IV_BYTES];
            RNG.nextBytes(iv);
            SecretKey key = new SecretKeySpec(keyBytes, "AES");
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            byte[] ct = cipher.doFinal(plaintext);

            Map<String, String> out = new LinkedHashMap<>();
            out.put("encryptedData", Base64.getEncoder().encodeToString(ct));
            out.put("iv", Base64.getEncoder().encodeToString(iv));
            return out;
        } catch (Exception e) {
            throw new CredentialsException("AES-256-GCM encryption failed: " + e.getMessage(), 500, "ENCRYPTION_ERROR", e);
        }
    }

    public static UnwrappedVaultKeys unwrapVaultKeys(String decryptionKey, JsonObject keys) {
        try {
            int version = keys.has("keyVersion") ? keys.get("keyVersion").getAsInt() : 2;
            String info = keys.has("info") && !keys.get("info").isJsonNull()
                    ? keys.get("info").getAsString()
                    : (version < 2 ? API_TOKEN_KEK_INFO : API_TOKEN_LOCAL_KEK_INFO);
            byte[] kek = deriveKek(decryptionKey, keys.get("kdfSalt").getAsString(), info);

            JsonObject wVault = GSON.fromJson(keys.get("wrappedVaultKey").getAsString(), JsonObject.class);
            byte[] vaultKey = openGcm(wVault.get("ciphertext").getAsString(), wVault.get("iv").getAsString(), kek);

            JsonObject wPriv = GSON.fromJson(keys.get("wrappedPrivateKey").getAsString(), JsonObject.class);
            String privJson = new String(openGcm(wPriv.get("ciphertext").getAsString(), wPriv.get("iv").getAsString(), kek), StandardCharsets.UTF_8);
            JsonObject jwk = GSON.fromJson(privJson, JsonObject.class);

            BigInteger n = b64urlToBigInt(jwk.get("n").getAsString());
            BigInteger e = b64urlToBigInt(jwk.get("e").getAsString());
            BigInteger d = b64urlToBigInt(jwk.get("d").getAsString());
            BigInteger p = b64urlToBigInt(jwk.get("p").getAsString());
            BigInteger q = b64urlToBigInt(jwk.get("q").getAsString());
            BigInteger dp = b64urlToBigInt(jwk.get("dp").getAsString());
            BigInteger dq = b64urlToBigInt(jwk.get("dq").getAsString());
            BigInteger qi = b64urlToBigInt(jwk.get("qi").getAsString());

            KeyFactory kf = KeyFactory.getInstance("RSA");
            PrivateKey privKey = kf.generatePrivate(new RSAPrivateCrtKeySpec(n, e, d, p, q, dp, dq, qi));
            PublicKey pubKey = kf.generatePublic(new RSAPublicKeySpec(n, e));
            return new UnwrappedVaultKeys(vaultKey, privKey, pubKey);
        } catch (CredentialsException e) {
            throw e;
        } catch (Exception e) {
            throw new CredentialsException("Failed to unwrap local vault keys: " + e.getMessage(), 422, "DECRYPTION_ERROR", e);
        }
    }

    public static byte[] resolveItemKey(String encryptedAccountKey, UnwrappedVaultKeys vault) {
        if (encryptedAccountKey == null || encryptedAccountKey.isEmpty()) {
            return vault.vaultKey();
        }
        try {
            Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            rsa.init(Cipher.DECRYPT_MODE, vault.privateKey(), OAEP_SHA256);
            return rsa.doFinal(Base64.getDecoder().decode(encryptedAccountKey));
        } catch (Exception e) {
            throw new CredentialsException("RSA-OAEP item key unwrap failed: " + e.getMessage(), 422, "DECRYPTION_ERROR", e);
        }
    }

    public static Map<String, Object> decryptItemPayload(
            String encryptedData,
            String iv,
            String encryptedAccountKey,
            UnwrappedVaultKeys vault
    ) {
        byte[] itemKey = resolveItemKey(encryptedAccountKey, vault);
        String json = new String(openGcm(encryptedData, iv, itemKey), StandardCharsets.UTF_8);
        return GSON.fromJson(json, MAP_TYPE);
    }

    public static Map<String, String> encryptExistingItemPayload(
            Map<String, Object> payload,
            String encryptedAccountKey,
            UnwrappedVaultKeys vault
    ) {
        byte[] itemKey = resolveItemKey(encryptedAccountKey, vault);
        return sealGcm(GSON.toJson(payload).getBytes(StandardCharsets.UTF_8), itemKey);
    }

    public static Map<String, String> encryptNewItemPayload(
            Map<String, Object> payload,
            UnwrappedVaultKeys vault
    ) {
        try {
            byte[] itemKey = new byte[32];
            RNG.nextBytes(itemKey);
            Map<String, String> sealed = sealGcm(GSON.toJson(payload).getBytes(StandardCharsets.UTF_8), itemKey);
            Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
            rsa.init(Cipher.ENCRYPT_MODE, vault.publicKey(), OAEP_SHA256);
            String wrappedKey = Base64.getEncoder().encodeToString(rsa.doFinal(itemKey));

            Map<String, String> out = new LinkedHashMap<>(sealed);
            out.put("encryptedAccountKey", wrappedKey);
            return out;
        } catch (Exception e) {
            throw new CredentialsException("Failed to encrypt new item: " + e.getMessage(), 500, "ENCRYPTION_ERROR", e);
        }
    }

    private static BigInteger b64urlToBigInt(String b64u) {
        byte[] bytes = Base64.getUrlDecoder().decode(b64u.trim());
        return new BigInteger(1, bytes);
    }
}
