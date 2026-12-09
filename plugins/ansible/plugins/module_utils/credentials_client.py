from __future__ import annotations

import base64
import json
import os
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

try:
    from credentials_one import CredentialsClient as SdkClient  # type: ignore
except ImportError:
    SdkClient = None

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

API_TOKEN_PREFIX = "sf_pat_"
API_TOKEN_LOCAL_KEY_PREFIX = "sf_kek_"
API_TOKEN_LOCAL_KEK_INFO = "credentials-api-token-kek-v2"
API_TOKEN_KEK_INFO = "credentials-api-token-v1"
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def _b64url_to_int(val: str) -> int:
    clean = val.strip()
    return int.from_bytes(base64.urlsafe_b64decode(clean + "=" * ((-len(clean)) % 4)), "big")


class VaultClient:
    """Self-contained zero-knowledge client for Ansible plugins (delegates to credentials-one when installed)."""

    def __init__(self, base_url: str, token: str, decryption_key: str | None = None, timeout: float = 30.0) -> None:
        if SdkClient is not None:
            self._sdk = SdkClient(base_url=base_url, token=token, decryption_key=decryption_key, timeout=timeout)
            return
        self._sdk = None
        clean_token = (token or "").strip()
        if not clean_token or clean_token.startswith(API_TOKEN_LOCAL_KEY_PREFIX) or not clean_token.startswith(API_TOKEN_PREFIX):
            raise ValueError("A valid sf_pat_... API token is required (never pass sf_kek_... as token).")
        trimmed = (base_url or "").strip().rstrip("/")
        if not trimmed:
            raise ValueError("base_url is required.")
        self.api_root = trimmed if trimmed.endswith("/api/v1") else (f"{trimmed}/v1" if trimmed.endswith("/api") else f"{trimmed}/api/v1")
        self._token = clean_token
        self._dek = decryption_key.strip() if decryption_key and decryption_key.strip() else None
        self._timeout = timeout
        self._vault: tuple[bytes, rsa.RSAPrivateKey] | None = None

    def _req(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        headers = {"Authorization": f"Bearer {self._token}", "Accept": "application/json"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(f"{self.api_root}{path}", data=data, headers=headers, method=method)
        with urllib.request.urlopen(req, timeout=self._timeout) as resp:
            raw = resp.read().decode("utf-8")
            return json.loads(raw) if raw else {}

    def _ensure_vault(self, keys: dict[str, Any]) -> tuple[bytes, rsa.RSAPrivateKey]:
        if self._vault is not None:
            return self._vault
        if not self._dek:
            raise ValueError("decryption_key (sf_kek_...) is required for local-mode tokens.")
        info = keys.get("info") or (API_TOKEN_KEK_INFO if keys.get("keyVersion", 2) < 2 else API_TOKEN_LOCAL_KEK_INFO)
        kek = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=base64.b64decode(keys["kdfSalt"]),
            info=info.encode("utf-8"),
        ).derive(self._dek.encode("utf-8"))

        def open_blob(blob_json: str) -> bytes:
            b = json.loads(blob_json)
            return AESGCM(kek).decrypt(base64.b64decode(b["iv"]), base64.b64decode(b["ciphertext"]), None)

        vault_key = open_blob(keys["wrappedVaultKey"])
        jwk = json.loads(open_blob(keys["wrappedPrivateKey"]).decode("utf-8"))
        priv = rsa.RSAPrivateNumbers(
            p=_b64url_to_int(jwk["p"]),
            q=_b64url_to_int(jwk["q"]),
            d=_b64url_to_int(jwk["d"]),
            dmp1=_b64url_to_int(jwk["dp"]),
            dmq1=_b64url_to_int(jwk["dq"]),
            iqmp=_b64url_to_int(jwk["qi"]),
            public_numbers=rsa.RSAPublicNumbers(_b64url_to_int(jwk["e"]), _b64url_to_int(jwk["n"])),
        ).private_key()
        self._vault = (vault_key, priv)
        return self._vault

    def _decrypt_item(self, row: dict[str, Any], keys: dict[str, Any] | None) -> dict[str, Any]:
        if "encryptedData" not in row or not self._dek:
            return row.get("data") or {}
        vault_key, priv = self._ensure_vault(row.get("keys") or keys or {})
        ek = row.get("encryptedAccountKey")
        item_key = (
            priv.decrypt(
                base64.b64decode(ek),
                padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
            if ek
            else vault_key
        )
        ct = row["encryptedData"]
        iv = row["iv"]
        if isinstance(ct, str) and ct.startswith('{"'):
            try:
                legacy = json.loads(ct)
                ct = legacy.get("ciphertext", ct)
                iv = legacy.get("iv", iv) if not iv else iv
            except json.JSONDecodeError:
                pass
        plain = AESGCM(item_key).decrypt(base64.b64decode(iv), base64.b64decode(ct), None)
        return json.loads(plain.decode("utf-8"))

    def _seal(self, payload: dict[str, Any], key: bytes) -> dict[str, str]:
        iv = os.urandom(12)
        ct = AESGCM(key).encrypt(iv, json.dumps(payload, separators=(",", ":")).encode("utf-8"), None)
        return {
            "encryptedData": base64.b64encode(ct).decode("ascii"),
            "iv": base64.b64encode(iv).decode("ascii"),
        }

    def _list_all_raw(self) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
        items: list[dict[str, Any]] = []
        keys: dict[str, Any] | None = None
        cursor: str | None = None
        while True:
            qs = urllib.parse.urlencode({"limit": 200, **({"cursor": cursor} if cursor else {})})
            res = self._req("GET", f"/items?{qs}")
            if res.get("keys") and keys is None:
                keys = res["keys"]
            items.extend(res.get("items", []))
            cursor = res.get("nextCursor")
            if not cursor:
                break
        return items, keys

    def resolve_and_get(self, id_or_title: str) -> dict[str, Any]:
        if self._sdk is not None:
            item = self._sdk.resolve_item(id_or_title)
            pw = self._sdk.get_item_password(item["id"])
            data = pw.get("data") or item.get("data") or {}
            if pw.get("password") is not None and "password" not in data:
                data = {**data, "password": pw["password"]}
            return {"id": item["id"], "data": data}

        if UUID_RE.match(id_or_title):
            row = self._req("GET", f"/items/{urllib.parse.quote(id_or_title, safe='')}/password")
            if "encryptedData" in row:
                data = self._decrypt_item(row, row.get("keys"))
            else:
                item = self._req("GET", f"/items/{urllib.parse.quote(id_or_title, safe='')}")
                data = {**(item.get("data") or {}), "password": row.get("password")}
            return {"id": id_or_title, "data": data}

        rows, keys = self._list_all_raw()
        for r in rows:
            data = self._decrypt_item(r, keys)
            if data.get("title") == id_or_title:
                if "password" not in data:
                    pw = self._req("GET", f"/items/{r['id']}/password")
                    data["password"] = pw.get("password") if "password" in pw else self._decrypt_item(pw, pw.get("keys")).get("password")
                return {"id": r["id"], "data": data}
        raise KeyError(f"Credentials.one item not found: {id_or_title}")

    def upsert_secret(self, title: str, fields: dict[str, Any], state: str = "present") -> dict[str, Any]:
        if self._sdk is not None:
            try:
                existing = self._sdk.resolve_item(title)
            except Exception:
                existing = None
            if state == "absent":
                if not existing:
                    return {"changed": False, "deleted": False}
                self._sdk.delete_item(existing["id"])
                return {"changed": True, "id": existing["id"], "deleted": True}
            if state == "rotate":
                if not existing:
                    raise KeyError(f"Cannot rotate missing item '{title}'")
                gen = self._sdk.generate(gen_type="password", preset="strong")
                new_pw = gen["results"][0]["value"]
                self._sdk.update_item_password(existing["id"], new_pw)
                return {"changed": True, "id": existing["id"], "rotated": True}
            if existing:
                self._sdk.update_item(existing["id"], **fields)
                return {"changed": True, "id": existing["id"]}
            created = self._sdk.create_item(title, **fields)
            return {"changed": True, "id": created["id"]}

        # Standalone fallback (works without credentials-one pip package)
        try:
            existing = self.resolve_and_get(title)
        except KeyError:
            existing = None

        if state == "absent":
            if not existing:
                return {"changed": False, "deleted": False}
            self._req("DELETE", f"/items/{urllib.parse.quote(existing['id'], safe='')}")
            return {"changed": True, "id": existing["id"], "deleted": True}

        if state == "rotate":
            if not existing:
                raise KeyError(f"Cannot rotate missing item '{title}'")
            gen = self._req("POST", "/generate", {"type": "password", "preset": "strong"})
            new_pw = gen["results"][0]["value"]
            if self._dek:
                cur = self._req("GET", f"/items/{urllib.parse.quote(existing['id'], safe='')}/password")
                vault_key, priv = self._ensure_vault(cur["keys"])
                ek = cur.get("encryptedAccountKey")
                item_key = (
                    priv.decrypt(base64.b64decode(ek), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                    if ek
                    else vault_key
                )
                merged = {**self._decrypt_item(cur, cur.get("keys")), "password": new_pw}
                self._req("PUT", f"/items/{urllib.parse.quote(existing['id'], safe='')}/password", self._seal(merged, item_key))
            else:
                self._req("PUT", f"/items/{urllib.parse.quote(existing['id'], safe='')}/password", {"password": new_pw})
            return {"changed": True, "id": existing["id"], "rotated": True}

        if existing:
            if self._dek:
                cur = self._req("GET", f"/items/{urllib.parse.quote(existing['id'], safe='')}/password")
                vault_key, priv = self._ensure_vault(cur["keys"])
                ek = cur.get("encryptedAccountKey")
                item_key = (
                    priv.decrypt(base64.b64decode(ek), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                    if ek
                    else vault_key
                )
                merged = {**self._decrypt_item(cur, cur.get("keys")), **fields}
                self._req("PATCH", f"/items/{urllib.parse.quote(existing['id'], safe='')}", self._seal(merged, item_key))
            else:
                self._req("PATCH", f"/items/{urllib.parse.quote(existing['id'], safe='')}", fields)
            return {"changed": True, "id": existing["id"]}

        payload = {"type": "login", "title": title, **fields}
        if self._dek:
            listed = self._req("GET", "/items?limit=1")
            _, priv = self._ensure_vault(listed["keys"])
            item_key = os.urandom(32)
            sealed = self._seal(payload, item_key)
            ek = base64.b64encode(
                priv.public_key().encrypt(
                    item_key,
                    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
            ).decode("ascii")
            created = self._req("POST", "/items", {**sealed, "encryptedAccountKey": ek})
        else:
            created = self._req("POST", "/items", payload)
        return {"changed": True, "id": created["id"]}
