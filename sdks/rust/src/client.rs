use reqwest::blocking::Client as HttpClient;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::sync::Mutex;
use std::time::Duration;

use crate::crypto::{
    decrypt_item_payload, encrypt_new_item_payload, resolve_item_key, seal_gcm, unwrap_vault_keys,
    LocalKeysBundle, UnwrappedVaultKeys, API_TOKEN_LOCAL_KEY_PREFIX, API_TOKEN_PREFIX,
};
use crate::error::CredentialsError;

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VaultItem {
    pub id: String,
    pub folder_id: Option<String>,
    pub collection_id: Option<String>,
    pub is_favorite: bool,
    pub created_at: String,
    pub updated_at: String,
    pub data: Option<Value>,
    pub encrypted_data: Option<String>,
    pub iv: Option<String>,
    pub encrypted_account_key: Option<String>,
    pub keys: Option<LocalKeysBundle>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ListItemsResponse {
    pub items: Vec<VaultItem>,
    pub next_cursor: Option<String>,
    pub keys: Option<LocalKeysBundle>,
}

pub struct CredentialsClient {
    api_root: String,
    token: String,
    decryption_key: Option<String>,
    tool: String,
    request_secret: Option<String>,
    client_id: Option<String>,
    client_secret: Option<String>,
    http: HttpClient,
    cached_vault: Mutex<Option<UnwrappedVaultKeys>>,
}

impl CredentialsClient {
    pub fn for_credentials_one(
        token: &str,
        decryption_key: Option<&str>,
    ) -> Result<Self, CredentialsError> {
        Self::new("https://credentials.one", token, decryption_key)
    }

    pub fn new(
        base_url: &str,
        token: &str,
        decryption_key: Option<&str>,
    ) -> Result<Self, CredentialsError> {
        let clean_token = token.trim();
        if clean_token.is_empty() {
            return Err(CredentialsError::Authentication {
                status: 401,
                message: "API token (sf_pat_...) is required".into(),
            });
        }
        if clean_token.starts_with(API_TOKEN_LOCAL_KEY_PREFIX) {
            return Err(CredentialsError::Authentication {
                status: 401,
                message: "Refusing to send sf_kek_... decryption key as bearer token".into(),
            });
        }
        if !clean_token.starts_with(API_TOKEN_PREFIX) {
            return Err(CredentialsError::Authentication {
                status: 401,
                message: "API token must start with sf_pat_".into(),
            });
        }
        let clean_key = decryption_key
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        if let Some(ref k) = clean_key {
            if !k.starts_with(API_TOKEN_LOCAL_KEY_PREFIX) {
                return Err(CredentialsError::Validation(
                    "decryption_key must start with sf_kek_".into(),
                ));
            }
        }
        let supplied_url = if base_url.trim().is_empty() { "https://credentials.one" } else { base_url };
        let trimmed = supplied_url.trim().trim_end_matches('/');
        let api_root = if trimmed.ends_with("/api/v1") {
            trimmed.to_string()
        } else if trimmed.ends_with("/api") {
            format!("{trimmed}/v1")
        } else {
            format!("{trimmed}/api/v1")
        };

        let clean_opt = |name: &str| {
            std::env::var(name)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let http = HttpClient::builder()
            .timeout(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            api_root,
            token: clean_token.to_string(),
            decryption_key: clean_key,
            tool: clean_opt("CREDENTIALS_TOOL").unwrap_or_else(|| "sdk-rust".to_string()),
            request_secret: clean_opt("CREDENTIALS_REQUEST_SECRET"),
            client_id: clean_opt("CREDENTIALS_CLIENT_ID"),
            client_secret: clean_opt("CREDENTIALS_CLIENT_SECRET"),
            http,
            cached_vault: Mutex::new(None),
        })
    }

    pub fn from_env() -> Result<Self, CredentialsError> {
        let url = std::env::var("CREDENTIALS_URL")
            .or_else(|_| std::env::var("CREDENTIALS_BASE_URL"))
            .unwrap_or_else(|_| "https://credentials.one".to_string());
        let token = std::env::var("CREDENTIALS_TOKEN").unwrap_or_default();
        let key = std::env::var("CREDENTIALS_KEY").ok();
        Self::new(&url, &token, key.as_deref())
    }

    pub fn with_auth_options(
        mut self,
        tool: Option<&str>,
        request_secret: Option<&str>,
        client_id: Option<&str>,
        client_secret: Option<&str>,
    ) -> Self {
        if let Some(t) = tool.map(str::trim).filter(|s| !s.is_empty()) {
            self.tool = t.to_string();
        }
        self.request_secret = request_secret.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        self.client_id = client_id.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        self.client_secret = client_secret.map(str::trim).filter(|s| !s.is_empty()).map(str::to_string);
        self
    }

    fn ensure_vault(
        &self,
        keys: Option<&LocalKeysBundle>,
    ) -> Result<UnwrappedVaultKeys, CredentialsError> {
        let mut guard = self.cached_vault.lock().unwrap();
        if let Some(ref v) = *guard {
            return Ok(v.clone());
        }
        let dek =
            self.decryption_key
                .as_deref()
                .ok_or_else(|| CredentialsError::Authentication {
                    status: 401,
                    message: "CREDENTIALS_KEY (sf_kek_...) is required for local-mode decryption"
                        .into(),
                })?;
        let bundle =
            keys.ok_or_else(|| CredentialsError::Decryption("missing local key bundle".into()))?;
        let unwrapped = unwrap_vault_keys(dek, bundle)?;
        *guard = Some(unwrapped.clone());
        Ok(unwrapped)
    }

    fn request(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Value, CredentialsError> {
        let mut req = self
            .http
            .request(method, format!("{}{}", self.api_root, path))
            .bearer_auth(&self.token)
            .header("Accept", "application/json")
            .header("X-Credentials-Tool", &self.tool);
        if let Some(ref secret) = self.request_secret {
            req = req.header("X-Credentials-Secret", secret);
        }
        if let (Some(ref cid), Some(ref csec)) = (&self.client_id, &self.client_secret) {
            req = req
                .header("X-Client-Id", cid)
                .header("X-Client-Secret", csec);
        }
        if let Some(b) = body {
            req = req.json(b);
        }
        let resp = req.send()?;
        let status = resp.status().as_u16();
        let text = resp.text()?;
        let parsed: Value =
            serde_json::from_str(&text).unwrap_or_else(|_| json!({ "error": text }));
        if (200..300).contains(&status) {
            return Ok(parsed);
        }
        let msg = parsed
            .get("error")
            .or_else(|| parsed.get("message"))
            .and_then(|v| v.as_str())
            .unwrap_or("API error")
            .to_string();
        Err(match status {
            400 => CredentialsError::Validation(msg),
            401 => CredentialsError::Authentication {
                status,
                message: msg,
            },
            403 => CredentialsError::Forbidden {
                status,
                message: msg,
            },
            404 => CredentialsError::NotFound(msg),
            422 => CredentialsError::Decryption(msg),
            429 => CredentialsError::RateLimit {
                retry_after: None,
                message: msg,
            },
            _ => CredentialsError::Http {
                status,
                message: msg,
            },
        })
    }

    pub fn list_items(
        &self,
        limit: Option<u32>,
        cursor: Option<&str>,
    ) -> Result<ListItemsResponse, CredentialsError> {
        let mut qs = Vec::new();
        if let Some(l) = limit {
            qs.push(format!("limit={l}"));
        }
        if let Some(c) = cursor {
            qs.push(format!("cursor={}", urlencoding::encode(c)));
        }
        let path = if qs.is_empty() {
            "/items".to_string()
        } else {
            format!("/items?{}", qs.join("&"))
        };
        let val = self.request(reqwest::Method::GET, &path, None)?;
        let mut res: ListItemsResponse = serde_json::from_value(val)
            .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")))?;

        if self.decryption_key.is_some() && res.keys.is_some() {
            let vault = self.ensure_vault(res.keys.as_ref())?;
            for item in &mut res.items {
                if let (Some(ed), Some(iv)) = (&item.encrypted_data, &item.iv) {
                    if let Ok(plain) =
                        decrypt_item_payload(ed, iv, item.encrypted_account_key.as_deref(), &vault)
                    {
                        item.data = Some(plain);
                    }
                }
            }
        }
        Ok(res)
    }

    pub fn get_item_password(&self, id: &str) -> Result<Option<String>, CredentialsError> {
        let path = format!("/items/{}/password", urlencoding::encode(id));
        let val = self.request(reqwest::Method::GET, &path, None)?;
        if val.get("password").is_some() {
            return Ok(val
                .get("password")
                .and_then(Value::as_str)
                .map(str::to_owned));
        }
        let item: VaultItem = serde_json::from_value(val)
            .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")))?;
        if let (Some(ed), Some(iv)) = (&item.encrypted_data, &item.iv) {
            let vault = self.ensure_vault(item.keys.as_ref())?;
            let data = decrypt_item_payload(ed, iv, item.encrypted_account_key.as_deref(), &vault)?;
            return Ok(data
                .get("password")
                .and_then(|v| v.as_str())
                .map(str::to_string));
        }
        Err(CredentialsError::Decryption(
            "password response has no password or encrypted item".into(),
        ))
    }

    pub fn create_item(&self, fields: Map<String, Value>) -> Result<VaultItem, CredentialsError> {
        if self.decryption_key.is_some() {
            let listed = self.list_items(Some(1), None)?;
            let vault = self.ensure_vault(listed.keys.as_ref())?;
            let mut payload = fields.clone();
            payload
                .entry("type")
                .or_insert_with(|| Value::String("login".into()));
            let payload_val = Value::Object(payload);
            let (enc_data, iv, enc_key) = encrypt_new_item_payload(&payload_val, &vault)?;
            let created = self.request(
                reqwest::Method::POST,
                "/items",
                Some(
                    &json!({ "encryptedData": enc_data, "iv": iv, "encryptedAccountKey": enc_key }),
                ),
            )?;
            let mut out: VaultItem = serde_json::from_value(created)
                .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")))?;
            out.data = Some(payload_val);
            return Ok(out);
        }
        let created = self.request(
            reqwest::Method::POST,
            "/items",
            Some(&Value::Object(fields)),
        )?;
        serde_json::from_value(created)
            .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")))
    }

    pub fn update_item_password(
        &self,
        id: &str,
        new_password: &str,
    ) -> Result<VaultItem, CredentialsError> {
        let path = format!("/items/{}/password", urlencoding::encode(id));
        if self.decryption_key.is_some() {
            let cur_val = self.request(reqwest::Method::GET, &path, None)?;
            let cur: VaultItem = serde_json::from_value(cur_val)
                .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")))?;
            let vault = self.ensure_vault(cur.keys.as_ref())?;
            let mut data = decrypt_item_payload(
                cur.encrypted_data.as_deref().unwrap_or_default(),
                cur.iv.as_deref().unwrap_or_default(),
                cur.encrypted_account_key.as_deref(),
                &vault,
            )?;
            if let Some(obj) = data.as_object_mut() {
                obj.insert("password".into(), Value::String(new_password.into()));
            }
            let item_key = resolve_item_key(cur.encrypted_account_key.as_deref(), &vault)?;
            let (enc_data, iv) = seal_gcm(&serde_json::to_vec(&data).unwrap(), &item_key)?;
            let updated = self.request(
                reqwest::Method::PUT,
                &path,
                Some(&json!({ "encryptedData": enc_data, "iv": iv })),
            )?;
            return serde_json::from_value(updated)
                .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")));
        }
        let updated = self.request(
            reqwest::Method::PUT,
            &path,
            Some(&json!({ "password": new_password })),
        )?;
        serde_json::from_value(updated)
            .map_err(|e| CredentialsError::Decryption(format!("decode error: {e}")))
    }

    pub fn delete_item(&self, id: &str) -> Result<Value, CredentialsError> {
        let path = format!("/items/{}", urlencoding::encode(id));
        self.request(reqwest::Method::DELETE, &path, None)
    }

    pub fn generate(&self, body: Value) -> Result<Value, CredentialsError> {
        self.request(reqwest::Method::POST, "/generate", Some(&body))
    }
}
