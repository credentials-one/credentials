import base64
import json
import os
import sys
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "sdks" / "python" / "src"))
sys.path.insert(0, str(ROOT / "plugins" / "ansible" / "plugins" / "module_utils"))

from credentials_client import VaultClient
from credentials_one import derive_kek, seal_gcm
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def _b64u(n: int) -> str:
    b = n.to_bytes(max(1, (n.bit_length() + 7) // 8), "big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


class TestAnsibleCollection(unittest.TestCase):
    def test_vault_client_lookup_and_upsert(self):
        prev_no_proxy = os.environ.get("NO_PROXY")
        os.environ["NO_PROXY"] = "127.0.0.1,localhost"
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
        sealed = seal_gcm(json.dumps({"type": "login", "title": "Ansible App", "username": "ans", "password": "ans-pw"}).encode("utf-8"), item_key)
        ek = base64.b64encode(pub.encrypt(item_key, padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None))).decode("ascii")
        store = {item_id: {"id": item_id, "isFavorite": False, "createdAt": "now", "updatedAt": "now", "encryptedData": sealed["encryptedData"], "iv": sealed["iv"], "encryptedAccountKey": ek}}

        class H(BaseHTTPRequestHandler):
            def log_message(self, *args): pass
            def do_GET(self):
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                if self.path.startswith("/api/v1/items") and not self.path.endswith("/password") and self.path.count("/") == 3:
                    self.wfile.write(json.dumps({"items": list(store.values()), "nextCursor": None, "keys": keys}).encode("utf-8"))
                else:
                    self.wfile.write(json.dumps({**store[item_id], "keys": keys}).encode("utf-8"))

        srv = HTTPServer(("127.0.0.1", 0), H)
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            vc = VaultClient(f"http://127.0.0.1:{srv.server_port}", raw_token, local_key)
            res = vc.resolve_and_get("Ansible App")
            self.assertEqual(res["data"]["password"], "ans-pw")
        finally:
            srv.shutdown()
            srv.server_close()
            if prev_no_proxy is None:
                os.environ.pop("NO_PROXY", None)
            else:
                os.environ["NO_PROXY"] = prev_no_proxy


if __name__ == "__main__":
    unittest.main()
