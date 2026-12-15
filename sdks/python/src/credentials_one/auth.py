from __future__ import annotations

import base64
import hashlib
import os
import time
import urllib.parse
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

from .errors import AuthenticationError, ValidationError

SDK_VERSION = "1.2.0"
DEFAULT_TOOL_ID = "sdk-python"


def load_private_key_from_file(file_path: str, passphrase: str | None = None) -> Any:
    raw = Path(file_path).read_bytes()
    pwd = passphrase.encode("utf-8") if passphrase else None
    text = raw.decode("utf-8", errors="ignore")
    if "BEGIN OPENSSH PRIVATE KEY" in text:
        try:
            return serialization.load_ssh_private_key(raw, password=pwd)
        except Exception as exc:
            raise ValidationError(f"Could not load SSH private key from {file_path}: {exc}") from exc
    try:
        return serialization.load_pem_private_key(raw, password=pwd)
    except Exception as exc:
        raise ValidationError(f"Could not load PEM private key from {file_path}: {exc}") from exc


def extract_leaf_cert_der_b64(file_path: str) -> str:
    raw = Path(file_path).read_bytes()
    text = raw.decode("utf-8", errors="ignore")
    try:
        if "BEGIN CERTIFICATE" in text:
            cert = x509.load_pem_x509_certificate(raw)
        else:
            cert = x509.load_der_x509_certificate(raw)
        der = cert.public_bytes(serialization.Encoding.DER)
        return base64.b64encode(der).decode("ascii")
    except Exception as exc:
        raise ValidationError(f"Could not load X.509 certificate from {file_path}: {exc}") from exc


def canonical_request_string(
    *,
    method: str,
    path_with_query: str,
    timestamp: str,
    nonce: str,
    raw_body: bytes,
    binding_value: str,
) -> str:
    body_hash = hashlib.sha256(raw_body).hexdigest()
    binding_hash = hashlib.sha256(binding_value.encode("utf-8")).hexdigest()
    return "\n".join(
        [
            "credentials-request-v1",
            method.upper(),
            path_with_query,
            timestamp,
            nonce,
            body_hash,
            binding_hash,
        ]
    )


def sign_canonical(private_key: Any, canonical: str) -> str:
    payload = canonical.encode("utf-8")
    if isinstance(private_key, ed25519.Ed25519PrivateKey):
        sig = private_key.sign(payload)
    elif isinstance(private_key, ec.EllipticCurvePrivateKey):
        sig = private_key.sign(payload, ec.ECDSA(hashes.SHA256()))
    elif isinstance(private_key, rsa.RSAPrivateKey):
        sig = private_key.sign(payload, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValidationError(f"Unsupported signing key type: {type(private_key).__name__}")
    return base64.b64encode(sig).decode("ascii")


def sign_request_headers(
    *,
    method: str,
    url: str,
    raw_body: bytes = b"",
    binding_value: str,
    cert_private_key: Any | None = None,
    cert_leaf_der_b64: str | None = None,
    ssh_private_key: Any | None = None,
) -> dict[str, str]:
    if cert_private_key is None and ssh_private_key is None:
        return {}
    parsed = urllib.parse.urlparse(url)
    path_with_query = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    ts = str(int(time.time()))
    nonce = base64.urlsafe_b64encode(os.urandom(16)).rstrip(b"=").decode("ascii")
    canonical = canonical_request_string(
        method=method,
        path_with_query=path_with_query,
        timestamp=ts,
        nonce=nonce,
        raw_body=raw_body,
        binding_value=binding_value,
    )
    headers: dict[str, str] = {
        "X-Credentials-Timestamp": ts,
        "X-Credentials-Nonce": nonce,
    }
    if cert_private_key is not None:
        headers["X-Credentials-Cert-Signature"] = sign_canonical(cert_private_key, canonical)
        if cert_leaf_der_b64:
            headers["X-Credentials-Certificate"] = cert_leaf_der_b64
    if ssh_private_key is not None:
        headers["X-Credentials-Ssh-Signature"] = sign_canonical(ssh_private_key, canonical)
    return headers


def build_auth_headers(
    *,
    method: str,
    url: str,
    raw_body: bytes = b"",
    bearer_token: str | None = None,
    tool: str = DEFAULT_TOOL_ID,
    tool_version: str = SDK_VERSION,
    request_secret: str | None = None,
    client_id: str | None = None,
    client_secret: str | None = None,
    include_client_credentials: bool = False,
    binding_value: str | None = None,
    cert_private_key: Any | None = None,
    cert_leaf_der_b64: str | None = None,
    ssh_private_key: Any | None = None,
) -> dict[str, str]:
    clean_tool = (tool or DEFAULT_TOOL_ID).strip() or DEFAULT_TOOL_ID
    clean_ver = (tool_version or SDK_VERSION).strip()
    headers: dict[str, str] = {
        "Accept": "application/json",
        "X-Credentials-Tool": f"{clean_tool}/{clean_ver}" if clean_ver else clean_tool,
    }
    if bearer_token:
        headers["Authorization"] = f"Bearer {bearer_token}"
    if request_secret:
        headers["X-Credentials-Secret"] = request_secret
    if include_client_credentials and client_id and client_secret:
        headers["X-Client-Id"] = client_id
        headers["X-Client-Secret"] = client_secret

    effective_binding = binding_value if binding_value is not None else (bearer_token or "")
    if (cert_private_key is not None or ssh_private_key is not None) and not effective_binding:
        raise AuthenticationError("Cannot sign request without a bearer token or client_id binding.")

    headers.update(
        sign_request_headers(
            method=method,
            url=url,
            raw_body=raw_body,
            binding_value=effective_binding,
            cert_private_key=cert_private_key,
            cert_leaf_der_b64=cert_leaf_der_b64,
            ssh_private_key=ssh_private_key,
        )
    )
    return headers
