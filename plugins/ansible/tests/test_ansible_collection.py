import base64
import json
import os
import sys
import threading
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sdks" / "python" / "src"))
sys.path.insert(0, str(ROOT / "plugins" / "ansible" / "plugins" / "module_utils"))

import credentials_client
from credentials_client import VaultClient
from credentials_one import derive_kek, seal_gcm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _b64u(n: int) -> str:
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def _start_mock_server():
    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub = priv.public_key()
    pn = priv.private_numbers()
    pub_n = pn.public_numbers
    jwk = {
        "kty": "RSA",
        "n": _b64u(pub_n.n),
        "e": _b64u(pub_n.e),
        "d": _b64u(pn.d),
        "p": _b64u(pn.p),
        "q": _b64u(pn.q),
        "dp": _b64u(pn.dmp1),
        "dq": _b64u(pn.dmq1),
        "qi": _b64u(pn.iqmp),
    }
    vault_key = os.urandom(32)
    raw_token = "sf_pat_" + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
    local_key = "sf_kek_" + base64.urlsafe_b64encode(os.urandom(32)).rstrip(b"=").decode("ascii")
    salt = base64.b64encode(os.urandom(16)).decode("ascii")
    kek = derive_kek(local_key, salt, "credentials-api-token-kek-v2")
    wv = seal_gcm(vault_key, kek)
    wp = seal_gcm(json.dumps(jwk).encode("utf-8"), kek)
    keys = {
        "wrappedVaultKey": json.dumps({"ciphertext": wv["encryptedData"], "iv": wv["iv"]}),
        "wrappedPrivateKey": json.dumps({"ciphertext": wp["encryptedData"], "iv": wp["iv"]}),
        "kdfSalt": salt,
        "info": "credentials-api-token-kek-v2",
        "keyVersion": 2,
    }

    item_id = "33333333-3333-4333-8333-333333333333"
    item_key = os.urandom(32)
    sealed = seal_gcm(
        json.dumps({"type": "login", "title": "Ansible App", "username": "ans", "password": "ans-pw", "url": "https://ans.internal"}).encode("utf-8"),
        item_key,
    )
    ek = base64.b64encode(pub.encrypt(item_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode("ascii")
    store = {
        item_id: {
            "id": item_id,
            "folderId": None,
            "collectionId": None,
            "isFavorite": False,
            "createdAt": "now",
            "updatedAt": "now",
            "encryptedData": sealed["encryptedData"],
            "iv": sealed["iv"],
            "encryptedAccountKey": ek,
        }
    }
    counter = [0]

    class H(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _send(self, code, payload):
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps(payload).encode("utf-8"))

        def _body(self):
            length = int(self.headers.get("Content-Length", "0"))
            return json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

        def do_GET(self):
            parsed = urllib.parse.urlparse(self.path)
            qs = urllib.parse.parse_qs(parsed.query)
            if parsed.path == "/api/v1/items":
                items = list(store.values())
                limit = int(qs.get("limit", ["0"])[0])
                cursor = qs.get("cursor", [None])[0]
                if limit == 1 and not cursor and len(items) > 1:
                    return self._send(200, {"items": [items[0]], "nextCursor": "p2", "keys": keys})
                if cursor == "p2":
                    return self._send(200, {"items": items[1:], "nextCursor": None, "keys": keys})
                return self._send(200, {"items": items, "nextCursor": None, "keys": keys})
            if parsed.path.startswith("/api/v1/items/") and parsed.path.endswith("/password"):
                iid = parsed.path.split("/")[4]
                if iid not in store:
                    return self._send(404, {"error": "Not found"})
                return self._send(200, {**store[iid], "keys": keys})
            if parsed.path.startswith("/api/v1/items/"):
                iid = parsed.path.split("/")[4]
                if iid not in store:
                    return self._send(404, {"error": "Not found"})
                return self._send(200, {**store[iid], "keys": keys})
            return self._send(404, {"error": "Not found"})

        def do_POST(self):
            body = self._body()
            if self.path == "/api/v1/items":
                counter[0] += 1
                new_id = f"44444444-4444-4444-8444-44444444440{counter[0]}"
                row = {
                    "id": new_id,
                    "folderId": body.get("folderId"),
                    "collectionId": None,
                    "isFavorite": bool(body.get("isFavorite", False)),
                    "createdAt": "now",
                    "updatedAt": "now",
                    "encryptedData": body["encryptedData"],
                    "iv": body["iv"],
                    "encryptedAccountKey": body["encryptedAccountKey"],
                }
                store[new_id] = row
                return self._send(201, row)
            if self.path == "/api/v1/generate":
                count = int(body.get("count") or 1)
                gtype = body.get("type", "password")
                results = [
                    {
                        "value": f"word-one-two-{i}" if gtype == "passphrase" else f"GenPass!99_{i}",
                        "metrics": {"entropyBits": 90, "strength": {"label": "Strong", "score": 4}},
                    }
                    for i in range(count)
                ]
                return self._send(200, {"type": gtype, "options": body.get("options", {}), "results": results})
            return self._send(404, {"error": "Not found"})

        def do_PATCH(self):
            iid = self.path.split("/")[4]
            if iid not in store:
                return self._send(404, {"error": "Not found"})
            body = self._body()
            row = store[iid]
            if "encryptedData" in body:
                row["encryptedData"] = body["encryptedData"]
                row["iv"] = body["iv"]
            if "isFavorite" in body:
                row["isFavorite"] = body["isFavorite"]
            if "folderId" in body:
                row["folderId"] = body["folderId"]
            return self._send(200, row)

        def do_PUT(self):
            iid = self.path.split("/")[4]
            if iid not in store:
                return self._send(404, {"error": "Not found"})
            body = self._body()
            row = store[iid]
            row["encryptedData"] = body["encryptedData"]
            row["iv"] = body["iv"]
            return self._send(200, row)

        def do_DELETE(self):
            iid = self.path.split("/")[4]
            if iid not in store:
                return self._send(404, {"error": "Not found"})
            del store[iid]
            return self._send(200, {"id": iid, "deleted": True})

    srv = HTTPServer(("127.0.0.1", 0), H)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, f"http://127.0.0.1:{srv.server_port}", raw_token, local_key, item_id


class TestAnsibleCollection(unittest.TestCase):
    def _exercise_all_operations(self, vc: VaultClient, item_id: str):
        # resolve_and_get / resolve_item / get_item / get_item_password
        res = vc.resolve_and_get("Ansible App")
        self.assertEqual(res["data"]["password"], "ans-pw")
        self.assertEqual(vc.get_item(item_id)["data"]["username"], "ans")
        self.assertEqual(vc.get_item_password(item_id)["password"], "ans-pw")

        # create_item with full fields + metadata
        folder = "99999999-9999-4999-8999-999999999999"
        created = vc.create_item(
            "Cache Service",
            item_type="login",
            username="redis",
            password="init-pw",
            url="https://redis.internal",
            notes="prod cache",
            totp="JBSWY3DPEHPK3PXP",
            tags=["prod", "cache"],
            is_favorite=True,
            folder_id=folder,
        )
        self.assertEqual(created["folderId"], folder)
        self.assertTrue(created["isFavorite"])

        # list_items pagination + list_all_items + find_items
        p1 = vc.list_items(limit=1)
        self.assertEqual(p1["nextCursor"], "p2")
        p2 = vc.list_items(limit=1, cursor="p2")
        self.assertEqual(len(p2["items"]), 1)
        self.assertEqual(len(vc.list_all_items()), 2)
        self.assertEqual(len(vc.find_items("redis")), 1)

        # update_item (fields + metadata)
        updated = vc.update_item(created["id"], username="redis-admin", is_favorite=False)
        self.assertFalse(updated["isFavorite"])
        self.assertEqual(vc.get_item(created["id"])["data"]["username"], "redis-admin")

        # update_item_password
        vc.update_item_password(created["id"], "manual-pw-2")
        self.assertEqual(vc.get_item_password(created["id"])["password"], "manual-pw-2")

        # generate (password + passphrase)
        gen_pw = vc.generate(gen_type="password", preset="strong", options={"length": 24}, count=2)
        self.assertEqual(len(gen_pw["results"]), 2)
        gen_pp = vc.generate(gen_type="passphrase", options={"words": 4, "separator": "-"}, count=1)
        self.assertTrue(gen_pp["results"][0]["value"].startswith("word-one-two-"))

        # upsert_secret (rotate, password, absent)
        rot = vc.upsert_secret("Cache Service", {}, state="rotate")
        self.assertTrue(rot["rotated"])
        pw_set = vc.upsert_secret(None, {"password": "explicit-pw"}, state="password", item_id=created["id"])
        self.assertTrue(pw_set["changed"])
        self.assertEqual(vc.get_item_password(created["id"])["password"], "explicit-pw")
        deleted = vc.upsert_secret("Cache Service", {}, state="absent")
        self.assertTrue(deleted["deleted"])

    def test_vault_client_sdk_and_standalone_modes(self):
        prev_no_proxy = os.environ.get("NO_PROXY")
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
        srv, base_url, raw_token, local_key, item_id = _start_mock_server()
        try:
            # 1. Delegating to credentials-one SDK
            vc_sdk = VaultClient(base_url, raw_token, local_key)
            self.assertIsNotNone(vc_sdk._sdk)
            self._exercise_all_operations(vc_sdk, item_id)

            # 2. Standalone fallback mode (without credentials-one pip package)
            orig_sdk = credentials_client.SdkClient
            try:
                credentials_client.SdkClient = None
                vc_standalone = VaultClient(base_url, raw_token, local_key)
                self.assertIsNone(vc_standalone._sdk)
                self._exercise_all_operations(vc_standalone, item_id)
            finally:
                credentials_client.SdkClient = orig_sdk
        finally:
            srv.shutdown()
            srv.server_close()
            if prev_no_proxy is None:
                os.environ.pop("NO_PROXY", None)
            else:
                os.environ["NO_PROXY"] = prev_no_proxy


if __name__ == "__main__":
    unittest.main()
