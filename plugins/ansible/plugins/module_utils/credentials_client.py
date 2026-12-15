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
METADATA_PATCH_KEYS = {"isFavorite", "folderId"}


def _b64url_to_int(val: str) -> int:
    clean = val.strip()
    return int.from_bytes(base64.urlsafe_b64decode(clean + "=" * ((-len(clean)) % 4)), "big")


class VaultClient:
    """Self-contained zero-knowledge client for Ansible plugins (delegates to credentials-one when installed)."""

    def __init__(
        self,
        base_url: str = "https://credentials.one",
        token: str = "",
        decryption_key: str | None = None,
        timeout: float = 30.0,
    ) -> None:
        if SdkClient is not None:
            self._sdk = SdkClient(base_url=base_url, token=token, decryption_key=decryption_key, timeout=timeout)
            return
        self._sdk = None
        clean_token = (token or "").strip()
        if not clean_token or clean_token.startswith(API_TOKEN_LOCAL_KEY_PREFIX) or not clean_token.startswith(API_TOKEN_PREFIX):
            raise ValueError("A valid sf_pat_... API token is required (never pass sf_kek_... as token).")
        trimmed = (base_url or "https://credentials.one").strip().rstrip("/")
        self.api_root = trimmed if trimmed.endswith("/api/v1") else (f"{trimmed}/v1" if trimmed.endswith("/api") else f"{trimmed}/api/v1")
        self._token = clean_token
        self._dek = decryption_key.strip() if decryption_key and decryption_key.strip() else None
        self._timeout = timeout
        self._vault: tuple[bytes, rsa.RSAPrivateKey] | None = None

    @property
    def is_local_mode(self) -> bool:
        if self._sdk is not None:
            return self._sdk.is_local_mode
        return self._dek is not None

    def clear_cache(self) -> None:
        if self._sdk is not None:
            self._sdk.clear_cache()
        else:
            self._vault = None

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

    def _normalize_item(self, raw: dict[str, Any], keys: dict[str, Any] | None, decrypt: bool) -> dict[str, Any]:
        item: dict[str, Any] = {
            "id": raw["id"],
            "folderId": raw.get("folderId"),
            "collectionId": raw.get("collectionId"),
            "isFavorite": bool(raw.get("isFavorite")),
            "createdAt": raw.get("createdAt"),
            "updatedAt": raw.get("updatedAt"),
            "isLimitDisabled": raw.get("isLimitDisabled"),
            "data": raw.get("data"),
        }
        if "encryptedData" in raw:
            item["encryptedData"] = raw["encryptedData"]
            item["iv"] = raw.get("iv")
            item["encryptedAccountKey"] = raw.get("encryptedAccountKey")
            if decrypt and raw.get("iv") and (self._dek or self._vault):
                try:
                    item["data"] = self._decrypt_item(raw, keys)
                except Exception:
                    item["data"] = None
        return item

    def _seal(self, payload: dict[str, Any], key: bytes) -> dict[str, str]:
        iv = os.urandom(12)
        ct = AESGCM(key).encrypt(iv, json.dumps(payload, separators=(",", ":")).encode("utf-8"), None)
        return {
            "encryptedData": base64.b64encode(ct).decode("ascii"),
            "iv": base64.b64encode(iv).decode("ascii"),
        }

    # --- Full Python SDK Parity Methods ---

    def list_items(self, limit: int | None = None, cursor: str | None = None, decrypt: bool = True) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.list_items(limit=limit, cursor=cursor, decrypt=decrypt)
        params: dict[str, str] = {}
        if limit is not None:
            params["limit"] = str(limit)
        if cursor is not None:
            params["cursor"] = cursor
        qs = urllib.parse.urlencode(params)
        res = self._req("GET", f"/items?{qs}" if qs else "/items")
        keys_bundle = res.get("keys")
        if keys_bundle and decrypt and self._dek and self._vault is None:
            self._ensure_vault(keys_bundle)
        out: dict[str, Any] = {
            "items": [self._normalize_item(r, keys_bundle, decrypt) for r in res.get("items", [])],
        }
        if "nextCursor" in res:
            out["nextCursor"] = res["nextCursor"]
        if keys_bundle is not None:
            out["keys"] = keys_bundle
        return out

    def list_all_items(self, page_size: int = 200, decrypt: bool = True) -> list[dict[str, Any]]:
        if self._sdk is not None:
            return self._sdk.list_all_items(page_size=page_size, decrypt=decrypt)
        clamped = min(500, max(1, int(page_size)))
        items: list[dict[str, Any]] = []
        cursor: str | None = None
        while True:
            page = self.list_items(limit=clamped, cursor=cursor, decrypt=decrypt)
            items.extend(page["items"])
            cursor = page.get("nextCursor")
            if not cursor:
                break
        return items

    def get_item(self, item_id: str, decrypt: bool = True) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.get_item(item_id, decrypt=decrypt)
        res = self._req("GET", f"/items/{urllib.parse.quote(item_id, safe='')}")
        return self._normalize_item(res, res.get("keys"), decrypt)

    def get_item_password(self, item_id: str) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.get_item_password(item_id)
        res = self._req("GET", f"/items/{urllib.parse.quote(item_id, safe='')}/password")
        if "encryptedData" in res and res.get("iv"):
            data = self._decrypt_item(res, res.get("keys"))
            item = self._normalize_item(res, res.get("keys"), False)
            item["data"] = data
            return {
                "password": data.get("password") if isinstance(data.get("password"), str) else None,
                "data": data,
                "item": item,
            }
        pw = res.get("password")
        return {"password": pw if isinstance(pw, str) else None}

    def find_items(self, query: str) -> list[dict[str, Any]]:
        if self._sdk is not None:
            return self._sdk.find_items(query)
        needle = (query or "").strip().lower()
        items = self.list_all_items()
        if not needle:
            return items
        matched: list[dict[str, Any]] = []
        for item in items:
            data = item.get("data") or {}
            haystack = " ".join(str(data.get(k) or "").lower() for k in ("title", "url", "username"))
            if needle in haystack:
                matched.append(item)
        return matched

    def resolve_item(self, id_or_title: str) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.resolve_item(id_or_title)
        if UUID_RE.match(id_or_title):
            return self.get_item(id_or_title, decrypt=True)
        items = self.list_all_items()
        exact = [i for i in items if (i.get("data") or {}).get("title") == id_or_title]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise ValueError(f"Multiple items share exact title '{id_or_title}'. Use item UUID instead.")
        ci = [i for i in items if str((i.get("data") or {}).get("title") or "").lower() == id_or_title.lower()]
        if len(ci) == 1:
            return ci[0]
        if len(ci) > 1:
            raise ValueError(f"Multiple items match '{id_or_title}'. Use item UUID instead.")
        raise KeyError(f"Credentials.one item not found: {id_or_title}")

    def create_item(
        self,
        title: str,
        *,
        item_type: str = "login",
        username: str | None = None,
        password: str | None = None,
        url: str | None = None,
        notes: str | None = None,
        totp: str | None = None,
        tags: list[str] | None = None,
        is_favorite: bool | None = None,
        folder_id: str | None = None,
        extra_fields: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._sdk is not None and not extra_fields:
            return self._sdk.create_item(
                title,
                item_type=item_type,
                username=username,
                password=password,
                url=url,
                notes=notes,
                totp=totp,
                tags=tags,
                is_favorite=is_favorite,
                folder_id=folder_id,
            )
        if self._sdk is not None and extra_fields:
            created = self._sdk.create_item(
                title,
                item_type=item_type,
                username=username,
                password=password,
                url=url,
                notes=notes,
                totp=totp,
                tags=tags,
                is_favorite=is_favorite,
                folder_id=folder_id,
            )
            return self._sdk.update_item(created["id"], **extra_fields)

        if not title or not title.strip():
            raise ValueError("title is required.")
        payload: dict[str, Any] = {"type": item_type, "title": title}
        if username is not None:
            payload["username"] = username
        if password is not None:
            payload["password"] = password
        if url is not None:
            payload["url"] = url
        if notes is not None:
            payload["notes"] = notes
        if totp is not None:
            payload["totp"] = totp
        if tags is not None:
            payload["tags"] = tags
        if extra_fields:
            payload.update(extra_fields)

        if self._dek:
            if self._vault is None:
                listed = self._req("GET", "/items?limit=1")
                if not listed.get("keys"):
                    raise ValueError("Cannot encrypt a new local-mode item without account keys.")
                self._ensure_vault(listed["keys"])
            assert self._vault is not None
            _, priv = self._vault
            item_key = os.urandom(32)
            sealed = self._seal(payload, item_key)
            ek = base64.b64encode(
                priv.public_key().encrypt(
                    item_key,
                    padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
                )
            ).decode("ascii")
            body: dict[str, Any] = {**sealed, "encryptedAccountKey": ek}
            if is_favorite is not None:
                body["isFavorite"] = is_favorite
            if folder_id is not None:
                body["folderId"] = folder_id
            created = self._req("POST", "/items", body)
            out = self._normalize_item(created, None, False)
            out["data"] = payload
            return out

        body = dict(payload)
        if is_favorite is not None:
            body["isFavorite"] = is_favorite
        if folder_id is not None:
            body["folderId"] = folder_id
        created = self._req("POST", "/items", body)
        return self._normalize_item(created, None, False)

    def update_item_password(self, item_id: str, new_password: str) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.update_item_password(item_id, new_password)
        if not isinstance(new_password, str):
            raise ValueError("new_password must be a string.")
        if self._dek:
            cur = self._req("GET", f"/items/{urllib.parse.quote(item_id, safe='')}/password")
            vault_key, priv = self._ensure_vault(cur["keys"])
            ek = cur.get("encryptedAccountKey")
            item_key = (
                priv.decrypt(base64.b64decode(ek), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                if ek
                else vault_key
            )
            merged = {**self._decrypt_item(cur, cur.get("keys")), "password": new_password}
            updated = self._req("PUT", f"/items/{urllib.parse.quote(item_id, safe='')}/password", self._seal(merged, item_key))
            out = self._normalize_item(updated, None, False)
            out["data"] = merged
            return out
        updated = self._req("PUT", f"/items/{urllib.parse.quote(item_id, safe='')}/password", {"password": new_password})
        return self._normalize_item(updated, None, False)

    def update_item(self, item_id: str, **patch: Any) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.update_item(item_id, **patch)
        normalized: dict[str, Any] = {}
        for k, v in patch.items():
            if v is None:
                continue
            if k == "is_favorite":
                normalized["isFavorite"] = v
            elif k == "folder_id":
                normalized["folderId"] = v
            else:
                normalized[k] = v

        if self._dek:
            meta: dict[str, Any] = {}
            field_patch: dict[str, Any] = {}
            for k, v in normalized.items():
                if k in METADATA_PATCH_KEYS:
                    meta[k] = v
                else:
                    field_patch[k] = v

            if not field_patch:
                updated = self._req("PATCH", f"/items/{urllib.parse.quote(item_id, safe='')}", meta)
                return self._normalize_item(updated, None, False)

            cur = self._req("GET", f"/items/{urllib.parse.quote(item_id, safe='')}/password")
            vault_key, priv = self._ensure_vault(cur["keys"])
            ek = cur.get("encryptedAccountKey")
            item_key = (
                priv.decrypt(base64.b64decode(ek), padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))
                if ek
                else vault_key
            )
            merged = {**self._decrypt_item(cur, cur.get("keys")), **field_patch}
            updated = self._req("PATCH", f"/items/{urllib.parse.quote(item_id, safe='')}", {**meta, **self._seal(merged, item_key)})
            out = self._normalize_item(updated, None, False)
            out["data"] = merged
            return out

        updated = self._req("PATCH", f"/items/{urllib.parse.quote(item_id, safe='')}", normalized)
        return self._normalize_item(updated, None, False)

    def delete_item(self, item_id: str) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.delete_item(item_id)
        return self._req("DELETE", f"/items/{urllib.parse.quote(item_id, safe='')}")

    def generate(
        self,
        *,
        gen_type: str = "password",
        preset: str | None = None,
        options: dict[str, Any] | None = None,
        count: int | None = None,
    ) -> dict[str, Any]:
        if self._sdk is not None:
            return self._sdk.generate(gen_type=gen_type, preset=preset, options=options, count=count)
        body: dict[str, Any] = {"type": gen_type}
        if preset is not None and gen_type == "password":
            body["preset"] = preset
        if options is not None:
            body["options"] = options
        if count is not None:
            body["count"] = count
        return self._req("POST", "/generate", body)

    # --- Backward-Compatible Convenience Helpers ---

    def resolve_and_get(self, id_or_title: str) -> dict[str, Any]:
        item = self.resolve_item(id_or_title)
        pw = self.get_item_password(item["id"])
        data = pw.get("data") or item.get("data") or {}
        if pw.get("password") is not None and "password" not in data:
            data = {**data, "password": pw["password"]}
        return {
            "id": item["id"],
            "folderId": item.get("folderId"),
            "collectionId": item.get("collectionId"),
            "isFavorite": item.get("isFavorite", False),
            "createdAt": item.get("createdAt"),
            "updatedAt": item.get("updatedAt"),
            "data": data,
        }

    def upsert_secret(
        self,
        title: str | None,
        fields: dict[str, Any],
        state: str = "present",
        *,
        item_id: str | None = None,
        item_type: str | None = None,
        is_favorite: bool | None = None,
        folder_id: str | None = None,
        extra_fields: dict[str, Any] | None = None,
        generate_password: bool = False,
        gen_type: str = "password",
        preset: str | None = None,
        gen_options: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        lookup_ref = item_id or title
        if not lookup_ref:
            raise ValueError("Either id or title is required.")

        existing = None
        try:
            existing = self.resolve_item(lookup_ref)
        except Exception:
            existing = None

        if state == "absent":
            if not existing:
                return {"changed": False, "deleted": False}
            self.delete_item(existing["id"])
            return {"changed": True, "id": existing["id"], "deleted": True}

        if state == "password":
            if not existing:
                raise KeyError(f"Cannot update password on missing item '{lookup_ref}'")
            new_pw = fields.get("password")
            if new_pw is None:
                raise ValueError("password is required when state=password.")
            updated = self.update_item_password(existing["id"], new_pw)
            return {"changed": True, "id": existing["id"], "item": updated}

        if state == "rotate":
            if not existing:
                raise KeyError(f"Cannot rotate missing item '{lookup_ref}'")
            new_pw = fields.get("password")
            if not new_pw:
                gen = self.generate(
                    gen_type=gen_type,
                    preset=preset or ("strong" if gen_type == "password" else None),
                    options=gen_options,
                )
                new_pw = gen["results"][0]["value"]
            updated = self.update_item_password(existing["id"], new_pw)
            return {"changed": True, "id": existing["id"], "rotated": True, "item": updated}

        if existing:
            patch: dict[str, Any] = dict(fields)
            if title and item_id:
                patch["title"] = title
            if item_type is not None:
                patch["type"] = item_type
            if is_favorite is not None:
                patch["is_favorite"] = is_favorite
            if folder_id is not None:
                patch["folder_id"] = folder_id
            if extra_fields:
                patch.update(extra_fields)
            updated = self.update_item(existing["id"], **patch)
            return {"changed": True, "id": existing["id"], "item": updated}

        if not title:
            raise ValueError("title is required to create a new item.")
        password = fields.get("password")
        if generate_password and not password:
            gen = self.generate(
                gen_type=gen_type,
                preset=preset or ("strong" if gen_type == "password" else None),
                options=gen_options,
            )
            password = gen["results"][0]["value"]
        created = self.create_item(
            title,
            item_type=item_type or "login",
            username=fields.get("username"),
            password=password,
            url=fields.get("url"),
            notes=fields.get("notes"),
            totp=fields.get("totp"),
            tags=fields.get("tags"),
            is_favorite=is_favorite,
            folder_id=folder_id,
            extra_fields=extra_fields,
        )
        return {"changed": True, "id": created["id"], "item": created}
