import base64
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from credentials_one import (
    AuthenticationError,
    CredentialsClient,
    decrypt_item_payload,
    derive_kek,
    encrypt_new_item_payload,
    seal_gcm,
    unwrap_vault_keys,
)


def _int_to_b64url(n: int) -> str:
    length = max(1, (n.bit_length() + 7) // 8)
    raw = n.to_bytes(length, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _private_key_to_jwk(private_key: rsa.RSAPrivateKey) -> dict[str, str]:
    pn = private_key.private_numbers()
    pub = pn.public_numbers
    return {
        "kty": "RSA",
        "n": _int_to_b64url(pub.n),
        "e": _int_to_b64url(pub.e),
        "d": _int_to_b64url(pn.d),
        "p": _int_to_b64url(pn.p),
        "q": _int_to_b64url(pn.q),
        "dp": _int_to_b64url(pn.dmp1),
        "dq": _int_to_b64url(pn.dmq1),
        "qi": _int_to_b64url(pn.iqmp),
    }


def make_fixture():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    vault_key = os.urandom(32)
    raw_token = "sf_pat_" + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
    local_key = "sf_kek_" + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
    kdf_salt = base64.b64encode(os.urandom(16)).decode("ascii")
    kek = derive_kek(local_key, kdf_salt, "credentials-api-token-kek-v2")

    w_vault = seal_gcm(vault_key, kek)
    w_priv = seal_gcm(json.dumps(_private_key_to_jwk(priv)).encode("utf-8"), kek)

    keys = {
        "wrappedVaultKey": json.dumps({"ciphertext": w_vault["encryptedData"], "iv": w_vault["iv"]}),
        "wrappedPrivateKey": json.dumps({"ciphertext": w_priv["encryptedData"], "iv": w_priv["iv"]}),
        "kdfSalt": kdf_salt,
        "info": "credentials-api-token-kek-v2",
        "keyVersion": 2,
    }
    return raw_token, local_key, vault_key, priv, pub, keys


class TestPythonSdk(unittest.TestCase):
    def test_refuses_kek_as_bearer(self):
        with self.assertRaises(AuthenticationError):
            CredentialsClient("https://vault.example.com", "sf_kek_abc")

    def test_crypto_roundtrip_and_mobile_fallback(self):
        _, local_key, vault_key, _, _, keys = make_fixture()
        vault = unwrap_vault_keys(local_key, keys)

        payload = {"type": "login", "title": "Ansible Vault", "username": "deploy", "password": "pw!"}
        sealed = encrypt_new_item_payload(payload, vault)
        decrypted = decrypt_item_payload(sealed["encryptedData"], sealed["iv"], sealed["encryptedAccountKey"], vault)
        self.assertEqual(decrypted, payload)

        mob_payload = {"type": "login", "title": "Mobile", "password": "m-pw"}
        mob_sealed = seal_gcm(json.dumps(mob_payload).encode("utf-8"), vault_key)
        self.assertEqual(decrypt_item_payload(mob_sealed["encryptedData"], mob_sealed["iv"], None, vault), mob_payload)

    def test_end_to_end_http_crud(self):
        prev_no_proxy = os.environ.get("NO_PROXY")
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        raw_token, local_key, _, _, pub, keys = make_fixture()
        item_id = "11111111-1111-4111-8111-111111111111"
        item_key = os.urandom(32)
        sealed = seal_gcm(
            json.dumps({"type": "login", "title": "Prod Redis", "username": "default", "password": "old"}).encode("utf-8"),
            item_key,
        )
        wrapped_item_key = base64.b64encode(
            pub.encrypt(
                item_key,
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
        ).decode("ascii")

        store = {
            item_id: {
                "id": item_id,
                "folderId": None,
                "collectionId": None,
                "isFavorite": False,
                "createdAt": "2026-12-01T00:00:00Z",
                "updatedAt": "2026-12-01T00:00:00Z",
                "encryptedData": sealed["encryptedData"],
                "iv": sealed["iv"],
                "encryptedAccountKey": wrapped_item_key,
            }
        }
        leaked_key = False

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):
                pass

            def _send(self, code, data):
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps(data).encode("utf-8"))

            def do_GET(self):
                nonlocal leaked_key
                if local_key in str(self.headers):
                    leaked_key = True
                if self.headers.get("Authorization") != f"Bearer {raw_token}":
                    self._send(401, {"error": "Unauthorized"})
                    return
                if self.path.startswith("/api/v1/items?limit=") or self.path == "/api/v1/items":
                    self._send(200, {"items": list(store.values()), "nextCursor": None, "keys": keys})
                    return
                if self.path.endswith("/password"):
                    iid = self.path.split("/")[4]
                    row = store.get(iid)
                    if not row:
                        self._send(404, {"error": "Not found"})
                        return
                    self._send(200, {**row, "keys": keys})
                    return
                iid = self.path.split("/")[4]
                row = store.get(iid)
                self._send(200 if row else 404, {**row, "keys": keys} if row else {"error": "Not found"})

            def do_POST(self):
                nonlocal leaked_key
                length = int(self.headers.get("Content-Length", "0"))
                body_raw = self.rfile.read(length).decode("utf-8")
                if local_key in body_raw:
                    leaked_key = True
                body = json.loads(body_raw)
                if self.path == "/api/v1/items":
                    nid = "22222222-2222-4222-8222-222222222222"
                    row = {
                        "id": nid,
                        "folderId": None,
                        "collectionId": None,
                        "isFavorite": False,
                        "createdAt": "2026-12-02T00:00:00Z",
                        "updatedAt": "2026-12-02T00:00:00Z",
                        "encryptedData": body["encryptedData"],
                        "iv": body["iv"],
                        "encryptedAccountKey": body["encryptedAccountKey"],
                    }
                    store[nid] = row
                    self._send(201, row)

            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length).decode("utf-8"))
                iid = self.path.split("/")[4]
                store[iid]["encryptedData"] = body["encryptedData"]
                store[iid]["iv"] = body["iv"]
                self._send(200, store[iid])

            def do_DELETE(self):
                iid = self.path.split("/")[4]
                store.pop(iid, None)
                self._send(200, {"id": iid, "deleted": True})

        srv = HTTPServer(("127.0.0.1", 0), Handler)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            client = CredentialsClient(f"http://127.0.0.1:{srv.server_port}", raw_token, local_key)
            found = client.resolve_item("Prod Redis")
            self.assertEqual(found["data"]["password"], "old")

            client.update_item_password(item_id, "new-rotated")
            self.assertEqual(client.get_item_password(item_id)["password"], "new-rotated")

            created = client.create_item("New Secret", username="admin", password="p2")
            self.assertEqual(client.get_item_password(created["id"])["password"], "p2")
            self.assertTrue(client.delete_item(created["id"])["deleted"])
            self.assertFalse(leaked_key)
        finally:
            srv.shutdown()
            srv.server_close()
            if prev_no_proxy is None:
                os.environ.pop("NO_PROXY", None)
            else:
                os.environ["NO_PROXY"] = prev_no_proxy


if __name__ == "__main__":
    unittest.main()
