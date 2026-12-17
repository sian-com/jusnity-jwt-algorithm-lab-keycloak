"""教材用の最小 認可サーバー（非公式・架空データ）。

RFC 7523 型の JWT 認可グラントを最小構成で再現する。クライアントは、外部 IdP が発行した
署名付き JWT（アサーション）を提示してアクセス用トークンを得る。認可サーバーは各 IdP の
公開鍵を固定で設定している（JWKS URL を使わない設定を再現）。

発行されたトークンは、架空の保護資源 /api/vault（/app/data/demo_secret.txt を返す）に使える。
"""
import base64
import hashlib
import hmac
import json
import os
import time

import jwt
from fastapi import FastAPI, Form, Header
from fastapi.responses import JSONResponse

from labkeys import load_public_key, public_key_pem_bytes

_HMAC_HASH = {"HS256": hashlib.sha256, "HS384": hashlib.sha384, "HS512": hashlib.sha512}

SERVICE = "jusnity-jwt-grant-lab"
VARIANT = "vulnerable-main"
SEED = "jwt-grant-v1"
KEYS_DIR = os.environ.get("KEYS_DIR", "/keys")
SECRET_FILE = os.environ.get("DEMO_SECRET_FILE", "/app/data/demo_secret.txt")

AUDIENCE = "urn:jusnity:jwt-grant-lab:token"
GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer"
SYMMETRIC_ALGS = {"HS256", "HS384", "HS512"}
SUPPORTED_ALGS = {"RS256", "ES256"}  # この演習環境で想定している非対称方式
GRANT_TTL = 300
SESSION_SIGNING_KEY = os.urandom(32)  # 発行トークンの署名鍵（起動ごと・メモリ上。アサーションの鍵とは無関係）

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def _load(name: str) -> dict:
    with open(os.path.join(KEYS_DIR, name), encoding="utf-8") as f:
        return json.load(f)


# 各 IdP の固定の公開鍵（JWKS の URL を使わず、公開鍵を固定で設定する構成を再現）。
IDPS = {
    "partner-a": {"kid": "partner-a-key-1", "public_jwk": _load("partner_a_rsa_public.jwk.json")},
    "partner-b": {"kid": "partner-b-key-1", "public_jwk": _load("partner_b_ec_public.jwk.json")},
}

# 機密クライアント（デモ用の固定の資格情報。本番に流用しない）。allowed_idps は使ってよい IdP。
CLIENTS = {
    "svc-portal": {"secret": "svc-portal-demo-secret", "allowed_idps": ["partner-a"]},
    "svc-report": {"secret": "svc-report-demo-secret", "allowed_idps": ["partner-b"]},
}


# ---- 判定の部品 ----

def reject_by_class(alg: str):
    """署名方式の種類による拒否の理由を返す（拒否しないときは None）。"""
    return None


def alg_in_allowlist(alg: str) -> bool:
    """この方式のアサーションを受け付けるか。"""
    return True


def client_allowed_idp(client: dict, idp_id: str) -> bool:
    """このクライアントが、この IdP のアサーションを使ってよいか。"""
    return True


def load_idp_key(idp: dict, alg: str):
    """署名の検証に使う鍵を返す。(種別, 鍵) か None。"""
    if (alg or "").lower() == "none":
        return ("none", None)
    if alg in SYMMETRIC_ALGS:
        return ("oct", public_key_pem_bytes(idp["public_jwk"]))
    return ("asym", load_public_key(idp["public_jwk"]))


# ---- 共通の処理 ----

def _b64url_decode(part: str) -> bytes:
    return base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))


def verify_symmetric_assertion(assertion: str, secret: bytes, alg: str) -> dict:
    """HMAC 方式のアサーションを、渡された秘密で検証する。"""
    h = _HMAC_HASH.get(alg)
    if h is None:
        raise ValueError("unsupported hmac alg")
    signing_input, _, sig_b64 = assertion.rpartition(".")
    expected = hmac.new(secret, signing_input.encode("ascii"), h).digest()
    if not hmac.compare_digest(expected, _b64url_decode(sig_b64)):
        raise ValueError("bad hmac signature")
    payload = json.loads(_b64url_decode(signing_input.split(".", 1)[1]))
    if payload.get("aud") != AUDIENCE:
        raise ValueError("bad audience")
    if int(payload.get("exp", 0)) < int(time.time()):
        raise ValueError("expired")
    return payload


def err(status: int, detail: str):
    return JSONResponse(status_code=status, content={"error": detail})


def authenticate_client(client_id: str | None, secret: str | None):
    if not client_id or secret is None:
        return None
    client = CLIENTS.get(client_id)
    if client is None:
        return None
    if not hmac.compare_digest(client["secret"], secret):
        return None
    return {"client_id": client_id, **client}


def mint_grant(client_id: str, sub: str, idp_id: str) -> dict:
    now = int(time.time())
    payload = {"iss": SERVICE, "sub": sub, "client_id": client_id, "idp": idp_id,
               "iat": now, "exp": now + GRANT_TTL}
    tok = jwt.encode(payload, SESSION_SIGNING_KEY, algorithm="HS256")
    return {"grant_token": tok, "token_type": "Bearer", "expires_in": GRANT_TTL,
            "impersonated_sub": sub, "idp": idp_id}


@app.get("/ready")
def ready():
    return {"service": SERVICE, "variant": VARIANT, "seed": SEED}


@app.post("/token")
def token(
    grant_type: str = Form(default=""),
    assertion: str = Form(default=""),
    client_id: str | None = Form(default=None),
    client_secret: str | None = Form(default=None),
):
    if grant_type != GRANT_TYPE:
        return err(400, "unsupported_grant_type")
    client = authenticate_client(client_id, client_secret)
    if client is None:
        return err(401, "invalid_client")
    if not assertion or not assertion.strip():
        return err(400, "invalid_request")

    try:
        header = jwt.get_unverified_header(assertion)
        unverified = jwt.decode(assertion, options={"verify_signature": False})
    except Exception:
        return err(400, "invalid_assertion")
    alg = header.get("alg")
    iss = unverified.get("iss")
    idp = IDPS.get(iss) if isinstance(iss, str) else None
    if idp is None:
        return err(400, "unknown_issuer")

    if not client_allowed_idp(client, iss):
        return err(403, "idp_not_allowed_for_client")
    rejected = reject_by_class(alg)
    if rejected:
        return err(400, rejected)
    if not alg_in_allowlist(alg):
        return err(400, "unsupported_signature_algorithm")

    loaded = load_idp_key(idp, alg)
    if loaded is None:
        return err(401, "invalid_assertion")
    kind, key = loaded
    try:
        if kind == "none":
            payload = unverified
        elif kind == "oct":
            payload = verify_symmetric_assertion(assertion, key, alg)
        else:
            payload = jwt.decode(assertion, key, algorithms=[alg], audience=AUDIENCE)
    except Exception:
        return err(401, "invalid_assertion")

    sub = payload.get("sub")
    if not sub:
        return err(400, "invalid_assertion")
    return JSONResponse(status_code=200, content=mint_grant(client["client_id"], sub, iss))


@app.get("/api/vault")
def vault(authorization: str | None = Header(default=None)):
    if not authorization or not authorization.startswith("Bearer "):
        return err(401, "authentication_required")
    try:
        payload = jwt.decode(authorization[7:].strip(), SESSION_SIGNING_KEY, algorithms=["HS256"])
    except Exception:
        return err(401, "invalid_token")
    try:
        with open(SECRET_FILE, encoding="utf-8") as f:
            secret = f.read().strip()
    except OSError:
        secret = ""
    return {"sub": payload.get("sub"), "idp": payload.get("idp"), "demo_secret": secret}
