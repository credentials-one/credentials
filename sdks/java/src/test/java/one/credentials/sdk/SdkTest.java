package one.credentials.sdk;

import com.google.gson.Gson;
import com.google.gson.JsonObject;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.interfaces.RSAPrivateCrtKey;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;

public class SdkTest {
    private static String b64u(byte[] b) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    @Test
    void refusesKekAsBearer() {
        CredentialsException ex = assertThrows(CredentialsException.class,
                () -> new CredentialsClient("https://vault.example.com", "sf_kek_bad", null));
        assertEquals(401, ex.getStatusCode());
    }

    @Test
    void localModeCryptoRoundtrip() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
        kpg.initialize(2048);
        KeyPair kp = kpg.generateKeyPair();
        RSAPrivateCrtKey priv = (RSAPrivateCrtKey) kp.getPrivate();

        byte[] vaultKey = new byte[32];
        byte[] salt = new byte[16];
        new SecureRandom().nextBytes(vaultKey);
        new SecureRandom().nextBytes(salt);

        String localKey = "sf_kek_test_key_material_0123456789";
        String saltB64 = Base64.getEncoder().encodeToString(salt);
        byte[] kek = VaultCrypto.deriveKek(localKey, saltB64, VaultCrypto.API_TOKEN_LOCAL_KEK_INFO);

        Map<String, String> wVault = VaultCrypto.sealGcm(vaultKey, kek);
        Map<String, Object> jwk = Map.of(
                "kty", "RSA",
                "n", b64u(priv.getModulus().toByteArray()),
                "e", b64u(priv.getPublicExponent().toByteArray()),
                "d", b64u(priv.getPrivateExponent().toByteArray()),
                "p", b64u(priv.getPrimeP().toByteArray()),
                "q", b64u(priv.getPrimeQ().toByteArray()),
                "dp", b64u(priv.getPrimeExponentP().toByteArray()),
                "dq", b64u(priv.getPrimeExponentQ().toByteArray()),
                "qi", b64u(priv.getCrtCoefficient().toByteArray())
        );
        Gson gson = new Gson();
        Map<String, String> wPriv = VaultCrypto.sealGcm(gson.toJson(jwk).getBytes(StandardCharsets.UTF_8), kek);

        JsonObject bundle = new JsonObject();
        bundle.addProperty("wrappedVaultKey", gson.toJson(Map.of("ciphertext", wVault.get("encryptedData"), "iv", wVault.get("iv"))));
        bundle.addProperty("wrappedPrivateKey", gson.toJson(Map.of("ciphertext", wPriv.get("encryptedData"), "iv", wPriv.get("iv"))));
        bundle.addProperty("kdfSalt", saltB64);
        bundle.addProperty("info", VaultCrypto.API_TOKEN_LOCAL_KEK_INFO);
        bundle.addProperty("keyVersion", 2);

        VaultCrypto.UnwrappedVaultKeys unwrapped = VaultCrypto.unwrapVaultKeys(localKey, bundle);
        Map<String, Object> payload = Map.of("type", "login", "title", "Jenkins Secret", "password", "java-secret");
        Map<String, String> sealed = VaultCrypto.encryptNewItemPayload(payload, unwrapped);
        Map<String, Object> decrypted = VaultCrypto.decryptItemPayload(
                sealed.get("encryptedData"), sealed.get("iv"), sealed.get("encryptedAccountKey"), unwrapped
        );
        assertEquals("java-secret", decrypted.get("password"));
    }
}
