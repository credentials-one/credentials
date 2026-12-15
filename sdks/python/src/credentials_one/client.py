from __future__ import annotations

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from .crypto import (
    API_TOKEN_LOCAL_KEY_PREFIX,
    API_TOKEN_PREFIX,
    UnwrappedVaultKeys,
    decrypt_item_payload,
    encrypt_existing_item_payload,
    encrypt_new_item_payload,
    unwrap_vault_keys,
)
from .errors import (
    AuthenticationError,
    CredentialsError,
    DecryptionError,
    ForbiddenError,
    NotFoundError,
    RateLimitError,
    ValidationError,
)

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)
METADATA_PATCH_KEYS = {"isFavorite", "folderId"}


def _normalize_api_root(base_url: str) -> str:
    trimmed = (base_url or "https://credentials.one").strip().rstrip("/")
    if trimmed.endswith("/api/v1"):
        return trimmed
    if trimmed.endswith("/api"):
        return f"{trimmed}/v1"
    return f"{trimmed}/api/v1"


class CredentialsClient:
    """Official zero-knowledge Python client for Credentials `/api/v1`."""

    def __init__(
        self,
        base_url: str = "https://credentials.one",
        token: str = "",
        decryption_key: str | None = None,
        timeout: float = 30.0,
        max_retries: int = 1,
    ) -> None:
        """Create an API client.

        Args:
            base_url: Optional Credentials site URL (defaults to `https://credentials.one`).
            token: `sf_pat_...` API token. Never pass the decryption key here.
            decryption_key: Optional `sf_kek_...` key for client-side decryption.
            timeout: Per-request timeout in seconds.
            max_retries: Retry count for rate limits and server errors.
        """
        clean_token = (token or "").strip()
        if not clean_token:
            raise AuthenticationError("API token (sf_pat_...) is required.")
        if clean_token.startswith(API_TOKEN_LOCAL_KEY_PREFIX):
            raise AuthenticationError(
                "Refusing to send decryption key (sf_kek_...) as bearer token. "
                "Pass sf_pat_... as token and sf_kek_... as decryption_key."
            )
        if not clean_token.startswith(API_TOKEN_PREFIX):
            raise AuthenticationError(f"API token must start with {API_TOKEN_PREFIX}.")

        clean_key = decryption_key.strip() if decryption_key and decryption_key.strip() else None
        if clean_key and not clean_key.startswith(API_TOKEN_LOCAL_KEY_PREFIX):
            raise ValidationError(f"decryption_key must start with {API_TOKEN_LOCAL_KEY_PREFIX}.")

        self.api_root = _normalize_api_root(base_url)
        self._token = clean_token
        self._decryption_key = clean_key
        self._timeout = timeout
        self._max_retries = max(0, max_retries)
        self._cached_vault: UnwrappedVaultKeys | None = None

    @classmethod
    def from_env(cls, env: dict[str, str] | None = None) -> CredentialsClient:
        """Create a client from CREDENTIALS_TOKEN and CREDENTIALS_KEY (defaults to https://credentials.one).

        Args:
            env: Optional mapping to read instead of the process environment.

        Returns:
            A configured client.
        """
        source = env if env is not None else os.environ
        base_url = source.get("CREDENTIALS_URL") or source.get("CREDENTIALS_BASE_URL") or "https://credentials.one"
        token = source.get("CREDENTIALS_TOKEN") or ""
        decryption_key = source.get("CREDENTIALS_KEY") or None
        return cls(base_url=base_url, token=token, decryption_key=decryption_key)

    @property
    def is_local_mode(self) -> bool:
        """Whether this client decrypts local-mode ciphertext using a key."""
        return self._decryption_key is not None

    def clear_cache(self) -> None:
        """Discard unwrapped vault keys held in memory by this client."""
        self._cached_vault = None

    def _ensure_vault_keys(self, keys_bundle: dict[str, Any] | None) -> UnwrappedVaultKeys:
        if self._cached_vault is not None:
            return self._cached_vault
        if not self._decryption_key:
            raise AuthenticationError(
                "Received local-mode ciphertext, but no decryption_key (CREDENTIALS_KEY / sf_kek_...) was provided."
            )
        if not keys_bundle:
            raise DecryptionError("Server response did not include local key wrap material ('keys').")
        self._cached_vault = unwrap_vault_keys(self._decryption_key, keys_bundle)
        return self._cached_vault

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.api_root}{path}"
        attempt = 0
        while True:
            headers = {
                "Authorization": f"Bearer {self._token}",
                "Accept": "application/json",
            }
            data: bytes | None = None
            if body is not None:
                headers["Content-Type"] = "application/json"
                data = json.dumps(body).encode("utf-8")

            req = urllib.request.Request(url, data=data, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=self._timeout) as resp:
                    raw = resp.read().decode("utf-8")
                    return json.loads(raw) if raw else {}
            except urllib.error.HTTPError as err:
                raw_err = err.read().decode("utf-8", errors="replace")
                try:
                    parsed = json.loads(raw_err)
                except json.JSONDecodeError:
                    parsed = {"error": raw_err or f"HTTP {err.code}"}
                msg = parsed.get("error") or parsed.get("message") or f"HTTP {err.code}"
                retry_after_hdr = err.headers.get("Retry-After") if err.headers else None
                retry_after = int(retry_after_hdr) if retry_after_hdr and retry_after_hdr.isdigit() else None

                if (err.code == 429 or err.code >= 500) and attempt < self._max_retries:
                    wait_s = min(retry_after, 10) if retry_after else 0.5 * (attempt + 1)
                    attempt += 1
                    time.sleep(wait_s)
                    continue

                if err.code == 400:
                    raise ValidationError(msg) from err
                if err.code == 401:
                    raise AuthenticationError(msg) from err
                if err.code == 403:
                    raise ForbiddenError(msg) from err
                if err.code == 404:
                    raise NotFoundError(msg) from err
                if err.code == 422:
                    raise DecryptionError(msg) from err
                if err.code == 429:
                    raise RateLimitError(msg, retry_after) from err
                raise CredentialsError(msg, err.code) from err
            except urllib.error.URLError as exc:
                raise CredentialsError(f"Network error calling {method} {path}: {exc.reason}", 0, "NETWORK_ERROR") from exc

    def _normalize_item(self, raw: dict[str, Any], keys_bundle: dict[str, Any] | None, decrypt: bool) -> dict[str, Any]:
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
            if decrypt and raw.get("iv") and (self._decryption_key or self._cached_vault):
                try:
                    vault = self._ensure_vault_keys(raw.get("keys") or keys_bundle)
                    item["data"] = decrypt_item_payload(
                        raw["encryptedData"],
                        raw["iv"],
                        raw.get("encryptedAccountKey"),
                        vault,
                    )
                except Exception:
                    item["data"] = None
        return item

    def list_items(self, limit: int | None = None, cursor: str | None = None, decrypt: bool = True) -> dict[str, Any]:
        """Fetch one page of vault items.

        Args:
            limit: Maximum items in this page; `None` uses the API default.
            cursor: Cursor returned as `nextCursor` by the previous page.
            decrypt: Decrypt local-mode items when a decryption key is available.

        Returns:
            A dictionary with `items`, optional `nextCursor`, and optional key bundle.
        """
        params: dict[str, str] = {}
        if limit is not None:
            params["limit"] = str(limit)
        if cursor is not None:
            params["cursor"] = cursor
        qs = urllib.parse.urlencode(params)
        res = self._request("GET", f"/items?{qs}" if qs else "/items")
        keys_bundle = res.get("keys")
        if keys_bundle and decrypt and self._decryption_key and self._cached_vault is None:
            self._cached_vault = unwrap_vault_keys(self._decryption_key, keys_bundle)
        out: dict[str, Any] = {
            "items": [self._normalize_item(r, keys_bundle, decrypt) for r in res.get("items", [])],
        }
        if "nextCursor" in res:
            out["nextCursor"] = res["nextCursor"]
        if keys_bundle is not None:
            out["keys"] = keys_bundle
        return out

    def list_all_items(self, page_size: int = 200, decrypt: bool = True) -> list[dict[str, Any]]:
        """Fetch every page of items and combine them into one list.

        Args:
            page_size: Requested page size, clamped to the API's 1–500 range.
            decrypt: Decrypt local-mode items when a decryption key is available.

        Returns:
            All accessible vault items.
        """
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
        """Fetch one item by its UUID.

        Args:
            item_id: UUID of the item to fetch.
            decrypt: Decrypt local-mode data when a decryption key is available.

        Returns:
            Item metadata and its available data.
        """
        res = self._request("GET", f"/items/{urllib.parse.quote(item_id, safe='')}")
        return self._normalize_item(res, res.get("keys"), decrypt)

    def get_item_password(self, item_id: str) -> dict[str, Any]:
        """Read an item's password using the `read:password` scope.

        Args:
            item_id: UUID of the item whose password is requested.

        Returns:
            Password and, in local mode, the decrypted item data and item object.
        """
        res = self._request("GET", f"/items/{urllib.parse.quote(item_id, safe='')}/password")
        if "encryptedData" in res and res.get("iv"):
            vault = self._ensure_vault_keys(res.get("keys"))
            data = decrypt_item_payload(res["encryptedData"], res["iv"], res.get("encryptedAccountKey"), vault)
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
        """Find items whose title, URL, or username contains query text.

        Matching ignores letter case. This currently fetches and decrypts all
        pages before filtering locally; an empty query returns every item.

        Args:
            query: Plain-text substring to search for.

        Returns:
            Matching items.
        """
        needle = (query or "").strip().lower()
        items = self.list_all_items()
        if not needle:
            return items
        matched: list[dict[str, Any]] = []
        for item in items:
            data = item.get("data") or {}
            haystack = " ".join(
                str(data.get(k) or "").lower() for k in ("title", "url", "username")
            )
            if needle in haystack:
                matched.append(item)
        return matched

    def resolve_item(self, id_or_title: str) -> dict[str, Any]:
        """Resolve an item by UUID or title.

        UUIDs are fetched directly. A title lookup fetches and decrypts all
        pages, preferring an exact match before a case-insensitive match.

        Args:
            id_or_title: Item UUID or title.

        Returns:
            The single matching item.

        Raises:
            ValidationError: When multiple items match the title.
            NotFoundError: When no item matches.
        """
        if UUID_RE.match(id_or_title):
            return self.get_item(id_or_title, decrypt=True)
        items = self.list_all_items()
        exact = [i for i in items if (i.get("data") or {}).get("title") == id_or_title]
        if len(exact) == 1:
            return exact[0]
        if len(exact) > 1:
            raise ValidationError(f"Multiple items share exact title '{id_or_title}'. Use item UUID instead.")
        ci = [i for i in items if str((i.get("data") or {}).get("title") or "").lower() == id_or_title.lower()]
        if len(ci) == 1:
            return ci[0]
        if len(ci) > 1:
            raise ValidationError(f"Multiple items match '{id_or_title}'. Use item UUID instead.")
        raise NotFoundError(f"No item found with id or title '{id_or_title}'.")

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
    ) -> dict[str, Any]:
        """Create an item in the vault.

        Args:
            title: Required item title.
            item_type: Item category, such as `login`, `note`, or `totp`.
            username: Optional username or account name.
            password: Optional password; requires a token with write access.
            url: Optional website or service URL.
            notes: Optional notes.
            totp: Optional TOTP secret or `otpauth://` URI.
            tags: Optional list of tags.
            is_favorite: Optional favorite state.
            folder_id: Optional destination folder UUID.

        Returns:
            The created item.
        """
        if not title or not title.strip():
            raise ValidationError("title is required.")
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

        if self._decryption_key:
            if self._cached_vault is None:
                listed = self.list_items(limit=1, decrypt=False)
                if listed.get("keys"):
                    self._cached_vault = unwrap_vault_keys(self._decryption_key, listed["keys"])
                else:
                    raise AuthenticationError(
                        "Cannot encrypt a new local-mode item without account keys (requires read:account + read:password)."
                    )
            body: dict[str, Any] = encrypt_new_item_payload(payload, self._cached_vault)
            if is_favorite is not None:
                body["isFavorite"] = is_favorite
            if folder_id is not None:
                body["folderId"] = folder_id
            created = self._request("POST", "/items", body)
            out = self._normalize_item(created, None, False)
            out["data"] = payload
            return out

        body = dict(payload)
        if is_favorite is not None:
            body["isFavorite"] = is_favorite
        if folder_id is not None:
            body["folderId"] = folder_id
        created = self._request("POST", "/items", body)
        return self._normalize_item(created, None, False)

    def update_item_password(self, item_id: str, new_password: str) -> dict[str, Any]:
        """Replace an item's password while preserving its other fields.

        Args:
            item_id: UUID of the item to update.
            new_password: New password value.

        Returns:
            Updated item metadata and data when available.
        """
        if not isinstance(new_password, str):
            raise ValidationError("new_password must be a string.")
        if self._decryption_key:
            current = self._request("GET", f"/items/{urllib.parse.quote(item_id, safe='')}/password")
            vault = self._ensure_vault_keys(current.get("keys"))
            existing = decrypt_item_payload(
                current["encryptedData"],
                current["iv"],
                current.get("encryptedAccountKey"),
                vault,
            )
            merged = {**existing, "password": new_password}
            sealed = encrypt_existing_item_payload(merged, current.get("encryptedAccountKey"), vault)
            updated = self._request("PUT", f"/items/{urllib.parse.quote(item_id, safe='')}/password", sealed)
            out = self._normalize_item(updated, None, False)
            out["data"] = merged
            return out

        updated = self._request(
            "PUT",
            f"/items/{urllib.parse.quote(item_id, safe='')}/password",
            {"password": new_password},
        )
        return self._normalize_item(updated, None, False)

    def update_item(self, item_id: str, **patch: Any) -> dict[str, Any]:
        """Update item fields or metadata.

        Args:
            item_id: UUID of the item to update.
            **patch: Fields to change. Use `is_favorite` and `folder_id` for
                metadata; other keys are treated as encrypted item data.

        Returns:
            Updated item metadata and data when available.
        """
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

        if self._decryption_key:
            meta: dict[str, Any] = {}
            field_patch: dict[str, Any] = {}
            for k, v in normalized.items():
                if k in METADATA_PATCH_KEYS:
                    meta[k] = v
                else:
                    field_patch[k] = v

            if not field_patch:
                updated = self._request("PATCH", f"/items/{urllib.parse.quote(item_id, safe='')}", meta)
                return self._normalize_item(updated, None, False)

            current = self._request("GET", f"/items/{urllib.parse.quote(item_id, safe='')}/password")
            vault = self._ensure_vault_keys(current.get("keys"))
            existing = decrypt_item_payload(
                current["encryptedData"],
                current["iv"],
                current.get("encryptedAccountKey"),
                vault,
            )
            merged = {**existing, **field_patch}
            sealed = encrypt_existing_item_payload(merged, current.get("encryptedAccountKey"), vault)
            updated = self._request(
                "PATCH",
                f"/items/{urllib.parse.quote(item_id, safe='')}",
                {**meta, **sealed},
            )
            out = self._normalize_item(updated, None, False)
            out["data"] = merged
            return out

        updated = self._request("PATCH", f"/items/{urllib.parse.quote(item_id, safe='')}", normalized)
        return self._normalize_item(updated, None, False)

    def delete_item(self, item_id: str) -> dict[str, Any]:
        """Move an item to the vault trash.

        Args:
            item_id: UUID of the item to delete.

        Returns:
            API deletion result.
        """
        return self._request("DELETE", f"/items/{urllib.parse.quote(item_id, safe='')}")

    def generate(
        self,
        *,
        gen_type: str = "password",
        preset: str | None = None,
        options: dict[str, Any] | None = None,
        count: int | None = None,
    ) -> dict[str, Any]:
        """Generate passwords or passphrases using the API.

        Args:
            gen_type: `password` or `passphrase`.
            preset: Optional password preset, such as `strong`.
            options: Optional generator settings for the selected type.
            count: Number of values to generate, within the API limit.

        Returns:
            Generated values and their metrics.
        """
        body: dict[str, Any] = {"type": gen_type}
        if preset is not None and gen_type == "password":
            body["preset"] = preset
        if options is not None:
            body["options"] = options
        if count is not None:
            body["count"] = count
        return self._request("POST", "/generate", body)
