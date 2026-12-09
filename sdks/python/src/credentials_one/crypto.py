from __future__ import annotations

import base64
import json
import os
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .errors import AuthenticationError, DecryptionError

API_TOKEN_PREFIX = "sf_pat_"
API_TOKEN_LOCAL_KEY_PREFIX = "sf_kek_"
API_TOKEN_LOCAL_KEK_INFO = "credentials-api-token-kek-v2"
API_TOKEN_KEK_INFO = "credentials-api-token-v1"

GCM_IV_BYTES = 12
GCM_TAG_BYTES = 16


@dataclass
class UnwrappedVaultKeys:
    vault_key: bytes
    private_key: rsa.RSAPrivateKey
    public_key: rsa.RSAPublicKey


def _b64url_to_int(value: str) -> int:
    clean = value.strip()
    pad = "=" * ((-len(clean)) % 4)
    raw = base64.urlsafe_b64decode(clean + pad)
    return int.from_bytes(raw, "big")


def derive_kek(decryption_key: str, kdf_salt_b64: str, info: str = API_TOKEN_LOCAL_KEK_INFO) -> bytes:
    if not decryption_key:
        raise AuthenticationError("Local decryption key (sf_kek_...) is required.")
    salt = base64.b64decode(kdf_salt_b64)
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=(info or API_TOKEN_LOCAL_KEK_INFO).encode("utf-8"),
    )
    return hkdf.derive(decryption_key.encode("utf-8"))


def open_gcm(ciphertext_b64: str, iv_b64: str, key: bytes) -> bytes:
    actual_ct = ciphertext_b64
    actual_iv = iv_b64

    if isinstance(actual_ct, str) and actual_ct.startswith('{"'):
        try:
            parsed = json.loads(actual_ct)
            if isinstance(parsed, dict) and parsed.get("ciphertext"):
                actual_ct = parsed["ciphertext"]
                if parsed.get("iv") and not actual_iv:
                    actual_iv = parsed["iv"]
        except json.JSONDecodeError:
            pass

    buf = base64.b64decode(actual_ct)
    if len(buf) <= GCM_TAG_BYTES:
        raise DecryptionError("Ciphertext is too short to contain a 16-byte AES-GCM auth tag.")
    iv = base64.b64decode(actual_iv)
    if len(iv) != GCM_IV_BYTES:
        raise DecryptionError(f"Invalid AES-GCM IV length: expected {GCM_IV_BYTES}, got {len(iv)}.")
    try:
        return AESGCM(key).decrypt(iv, buf, None)
    except Exception as exc:
        raise DecryptionError(f"AES-256-GCM decryption failed: {exc}") from exc


def seal_gcm(plaintext: bytes, key: bytes) -> dict[str, str]:
    iv = os.urandom(GCM_IV_BYTES)
    ct_and_tag = AESGCM(key).encrypt(iv, plaintext, None)
    return {
        "encryptedData": base64.b64encode(ct_and_tag).decode("ascii"),
        "iv": base64.b64encode(iv).decode("ascii"),
    }


def unwrap_key_blob(blob_json: str, kek: bytes) -> bytes:
    try:
        parsed = json.loads(blob_json)
    except json.JSONDecodeError as exc:
        raise DecryptionError("Wrapped key blob is not valid JSON.") from exc
    if not isinstance(parsed, dict) or not parsed.get("ciphertext") or not parsed.get("iv"):
        raise DecryptionError("Wrapped key blob is missing ciphertext or iv.")
    return open_gcm(parsed["ciphertext"], parsed["iv"], kek)


def _private_key_from_jwk(jwk: dict[str, Any]) -> rsa.RSAPrivateKey:
    required = ("n", "e", "d", "p", "q", "dp", "dq", "qi")
    for field in required:
        if field not in jwk:
            raise DecryptionError(f"RSA private JWK is missing required field '{field}'.")
    pub = rsa.RSAPublicNumbers(_b64url_to_int(jwk["e"]), _b64url_to_int(jwk["n"]))
    priv = rsa.RSAPrivateNumbers(
        p=_b64url_to_int(jwk["p"]),
        q=_b64url_to_int(jwk["q"]),
        d=_b64url_to_int(jwk["d"]),
        dmp1=_b64url_to_int(jwk["dp"]),
        dmq1=_b64url_to_int(jwk["dq"]),
        iqmp=_b64url_to_int(jwk["qi"]),
        public_numbers=pub,
    )
    return priv.private_key()


def unwrap_vault_keys(decryption_key: str, keys: dict[str, Any]) -> UnwrappedVaultKeys:
    key_version = keys.get("keyVersion", 2)
    info = keys.get("info") or (API_TOKEN_KEK_INFO if key_version < 2 else API_TOKEN_LOCAL_KEK_INFO)
    kek = derive_kek(decryption_key, keys["kdfSalt"], info)
    vault_key = unwrap_key_blob(keys["wrappedVaultKey"], kek)
    priv_json = unwrap_key_blob(keys["wrappedPrivateKey"], kek).decode("utf-8")
    jwk = json.loads(priv_json)
    private_key = _private_key_from_jwk(jwk)
    return UnwrappedVaultKeys(
        vault_key=vault_key,
        private_key=private_key,
        public_key=private_key.public_key(),
    )


def resolve_item_key(encrypted_account_key: str | None, vault: UnwrappedVaultKeys) -> bytes:
    if encrypted_account_key:
        try:
            return vault.private_key.decrypt(
                base64.b64decode(encrypted_account_key),
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
        except Exception as exc:
            raise DecryptionError(f"Failed to unwrap item key with RSA-OAEP-SHA256: {exc}") from exc
    return vault.vault_key


def decrypt_item_payload(
    encrypted_data: str,
    iv: str,
    encrypted_account_key: str | None,
    vault: UnwrappedVaultKeys,
) -> dict[str, Any]:
    item_key = resolve_item_key(encrypted_account_key, vault)
    plaintext = open_gcm(encrypted_data, iv, item_key).decode("utf-8")
    return json.loads(plaintext)


def encrypt_existing_item_payload(
    payload: dict[str, Any],
    encrypted_account_key: str | None,
    vault: UnwrappedVaultKeys,
) -> dict[str, str]:
    item_key = resolve_item_key(encrypted_account_key, vault)
    return seal_gcm(json.dumps(payload, separators=(",", ":")).encode("utf-8"), item_key)


def encrypt_new_item_payload(payload: dict[str, Any], vault: UnwrappedVaultKeys) -> dict[str, str]:
    item_key = os.urandom(32)
    sealed = seal_gcm(json.dumps(payload, separators=(",", ":")).encode("utf-8"), item_key)
    wrapped = vault.public_key.encrypt(
        item_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return {
        "encryptedData": sealed["encryptedData"],
        "iv": sealed["iv"],
        "encryptedAccountKey": base64.b64encode(wrapped).decode("ascii"),
    }
