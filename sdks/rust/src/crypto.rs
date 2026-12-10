use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD as B64URL};
use base64::Engine;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use rsa::{BigUint, Oaep, RsaPrivateKey, RsaPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::Sha256;

use crate::error::CredentialsError;

pub const API_TOKEN_PREFIX: &str = "sf_pat_";
pub const API_TOKEN_LOCAL_KEY_PREFIX: &str = "sf_kek_";
pub const API_TOKEN_LOCAL_KEK_INFO: &str = "credentials-api-token-kek-v2";
pub const API_TOKEN_KEK_INFO: &str = "credentials-api-token-v1";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalKeysBundle {
    pub wrapped_vault_key: String,
    pub wrapped_private_key: String,
    pub kdf_salt: String,
    pub info: Option<String>,
    pub key_version: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct UnwrappedVaultKeys {
    pub vault_key: [u8; 32],
    pub private_key: RsaPrivateKey,
    pub public_key: RsaPublicKey,
}

#[derive(Deserialize)]
struct KeyBlob {
    ciphertext: String,
    iv: String,
}

#[derive(Deserialize)]
struct RsaPrivateJwk {
    n: String,
    e: String,
    d: String,
    p: String,
    q: String,
}

pub fn derive_kek(
    decryption_key: &str,
    kdf_salt_b64: &str,
    info: Option<&str>,
) -> Result<[u8; 32], CredentialsError> {
    if decryption_key.is_empty() {
        return Err(CredentialsError::Authentication {
            status: 401,
            message: "local decryption key (sf_kek_...) is required".into(),
        });
    }
    let salt = B64
        .decode(kdf_salt_b64.trim())
        .map_err(|e| CredentialsError::Decryption(format!("invalid kdfSalt base64: {e}")))?;
    let hk = Hkdf::<Sha256>::new(Some(&salt), decryption_key.as_bytes());
    let mut okm = [0u8; 32];
    let info_str = info.unwrap_or(API_TOKEN_LOCAL_KEK_INFO);
    hk.expand(info_str.as_bytes(), &mut okm)
        .map_err(|e| CredentialsError::Decryption(format!("hkdf expand failed: {e}")))?;
    Ok(okm)
}

pub fn open_gcm(
    ciphertext_b64: &str,
    iv_b64: &str,
    key: &[u8; 32],
) -> Result<Vec<u8>, CredentialsError> {
    let mut actual_ct = ciphertext_b64.to_string();
    let mut actual_iv = iv_b64.to_string();
    if actual_ct.starts_with("{\"") {
        if let Ok(legacy) = serde_json::from_str::<KeyBlob>(&actual_ct) {
            actual_ct = legacy.ciphertext;
            if actual_iv.is_empty() {
                actual_iv = legacy.iv;
            }
        }
    }
    let ct = B64
        .decode(actual_ct)
        .map_err(|e| CredentialsError::Decryption(format!("invalid ciphertext base64: {e}")))?;
    let iv = B64
        .decode(actual_iv)
        .map_err(|e| CredentialsError::Decryption(format!("invalid iv base64: {e}")))?;
    if iv.len() != 12 {
        return Err(CredentialsError::Decryption(
            "invalid AES-GCM IV length".into(),
        ));
    }
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CredentialsError::Decryption(format!("invalid AES key: {e}")))?;
    cipher
        .decrypt(Nonce::from_slice(&iv), ct.as_ref())
        .map_err(|e| CredentialsError::Decryption(format!("AES-GCM decrypt failed: {e}")))
}

pub fn seal_gcm(plaintext: &[u8], key: &[u8; 32]) -> Result<(String, String), CredentialsError> {
    let mut iv = [0u8; 12];
    OsRng.fill_bytes(&mut iv);
    let cipher = Aes256Gcm::new_from_slice(key)
        .map_err(|e| CredentialsError::Decryption(format!("invalid AES key: {e}")))?;
    let ct = cipher
        .encrypt(Nonce::from_slice(&iv), plaintext)
        .map_err(|e| CredentialsError::Decryption(format!("AES-GCM encrypt failed: {e}")))?;
    Ok((B64.encode(ct), B64.encode(iv)))
}

fn decode_biguint(b64u: &str) -> Result<BigUint, CredentialsError> {
    let clean = b64u.trim().trim_end_matches('=');
    let bytes = B64URL
        .decode(clean)
        .map_err(|e| CredentialsError::Decryption(format!("invalid JWK base64url: {e}")))?;
    Ok(BigUint::from_bytes_be(&bytes))
}

pub fn unwrap_vault_keys(
    decryption_key: &str,
    bundle: &LocalKeysBundle,
) -> Result<UnwrappedVaultKeys, CredentialsError> {
    let default_info = match bundle.key_version {
        Some(v) if v < 2 => API_TOKEN_KEK_INFO,
        _ => API_TOKEN_LOCAL_KEK_INFO,
    };
    let kek = derive_kek(
        decryption_key,
        &bundle.kdf_salt,
        bundle.info.as_deref().or(Some(default_info)),
    )?;

    let w_vault: KeyBlob = serde_json::from_str(&bundle.wrapped_vault_key)
        .map_err(|e| CredentialsError::Decryption(format!("invalid wrappedVaultKey JSON: {e}")))?;
    let vault_bytes = open_gcm(&w_vault.ciphertext, &w_vault.iv, &kek)?;
    let vault_key: [u8; 32] = vault_bytes
        .try_into()
        .map_err(|_| CredentialsError::Decryption("vaultKey must be 32 bytes".into()))?;

    let w_priv: KeyBlob = serde_json::from_str(&bundle.wrapped_private_key).map_err(|e| {
        CredentialsError::Decryption(format!("invalid wrappedPrivateKey JSON: {e}"))
    })?;
    let priv_bytes = open_gcm(&w_priv.ciphertext, &w_priv.iv, &kek)?;
    let jwk: RsaPrivateJwk = serde_json::from_slice(&priv_bytes)
        .map_err(|e| CredentialsError::Decryption(format!("invalid private JWK: {e}")))?;

    let private_key = RsaPrivateKey::from_components(
        decode_biguint(&jwk.n)?,
        decode_biguint(&jwk.e)?,
        decode_biguint(&jwk.d)?,
        vec![decode_biguint(&jwk.p)?, decode_biguint(&jwk.q)?],
    )
    .map_err(|e| CredentialsError::Decryption(format!("invalid RSA key components: {e}")))?;
    let public_key = RsaPublicKey::from(&private_key);

    Ok(UnwrappedVaultKeys {
        vault_key,
        private_key,
        public_key,
    })
}

pub fn resolve_item_key(
    encrypted_account_key: Option<&str>,
    vault: &UnwrappedVaultKeys,
) -> Result<[u8; 32], CredentialsError> {
    if let Some(wrap_b64) = encrypted_account_key.filter(|s| !s.is_empty()) {
        let wrap = B64.decode(wrap_b64).map_err(|e| {
            CredentialsError::Decryption(format!("invalid encryptedAccountKey base64: {e}"))
        })?;
        let key_bytes = vault
            .private_key
            .decrypt(Oaep::new::<Sha256>(), &wrap)
            .map_err(|e| CredentialsError::Decryption(format!("RSA-OAEP decrypt failed: {e}")))?;
        return key_bytes.try_into().map_err(|_| {
            CredentialsError::Decryption("unwrapped item key must be 32 bytes".into())
        });
    }
    Ok(vault.vault_key)
}

pub fn decrypt_item_payload(
    encrypted_data: &str,
    iv: &str,
    encrypted_account_key: Option<&str>,
    vault: &UnwrappedVaultKeys,
) -> Result<Value, CredentialsError> {
    let item_key = resolve_item_key(encrypted_account_key, vault)?;
    let plain = open_gcm(encrypted_data, iv, &item_key)?;
    serde_json::from_slice(&plain)
        .map_err(|e| CredentialsError::Decryption(format!("invalid item JSON: {e}")))
}

pub fn encrypt_new_item_payload(
    payload: &Value,
    vault: &UnwrappedVaultKeys,
) -> Result<(String, String, String), CredentialsError> {
    let mut item_key = [0u8; 32];
    OsRng.fill_bytes(&mut item_key);
    let plain = serde_json::to_vec(payload)
        .map_err(|e| CredentialsError::Decryption(format!("JSON encode failed: {e}")))?;
    let (encrypted_data, iv) = seal_gcm(&plain, &item_key)?;
    let wrapped = vault
        .public_key
        .encrypt(&mut OsRng, Oaep::new::<Sha256>(), &item_key)
        .map_err(|e| CredentialsError::Decryption(format!("RSA-OAEP encrypt failed: {e}")))?;
    Ok((encrypted_data, iv, B64.encode(wrapped)))
}
