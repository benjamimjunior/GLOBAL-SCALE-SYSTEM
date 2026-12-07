"""JWT, palavras-passe e integridade SHA-256 partilhados pelos nós."""

from __future__ import annotations

import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone

import jwt

JWT_ALG = "HS256"
JWT_ISS = "gss-coordinator"
JWT_AUD = "gss-nodes"
PBKDF2_ROUNDS = 200_000


def canonical_bytes(payload: dict) -> bytes:
    return json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")


def sha256_payload(payload: dict) -> str:
    return hashlib.sha256(canonical_bytes(payload)).hexdigest()


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def hmac_payload(payload: dict, secret: str) -> str:
    """HMAC-SHA256 sobre o JSON canónico: autenticidade da mensagem entre nós (replicação)."""
    return hmac.new(secret.encode("utf-8"), canonical_bytes(payload), hashlib.sha256).hexdigest()


def verify_hmac(payload: dict, tag: str, secret: str) -> bool:
    return isinstance(tag, str) and hmac.compare_digest(hmac_payload(payload, secret), tag.strip().lower())


def verify_digest(payload: dict, digest: str) -> bool:
    if not isinstance(digest, str):
        return False
    return hmac.compare_digest(sha256_payload(payload), digest.strip().lower())


def legacy_canonical(txid: str, src: str, dst: str, amount_cents: int, currency: str = "USD") -> str:
    return f"{txid}|{src}|{dst}|{int(amount_cents)}|{currency}"


def legacy_ack_canonical(txid: str, status: str, request_hash: str) -> str:
    return f"{txid}|{status}|{request_hash}"


def hash_password(password: str, salt_hex: str) -> str:
    return hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), PBKDF2_ROUNDS
    ).hex()


def issue_token(username: str, role: str, full_name: str, secret: str, ttl_hours: float = 8) -> str:
    now = datetime.now(timezone.utc)
    body = {
        "sub": username,
        "role": role,
        "name": full_name,
        "iss": JWT_ISS,
        "aud": JWT_AUD,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=ttl_hours)).timestamp()),
    }
    token = jwt.encode(body, secret, algorithm=JWT_ALG)
    return token if isinstance(token, str) else token.decode("ascii")


def decode_token(token: str, secret: str) -> dict:
    return jwt.decode(
        token,
        secret,
        algorithms=[JWT_ALG],
        audience=JWT_AUD,
        issuer=JWT_ISS,
        leeway=30,
    )
