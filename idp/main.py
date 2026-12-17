"""架空の外部 IdP（公開鍵の配布と試験アサーションの署名・非公式の教材・架空データ）。

- `GET /ready`：起動確認。
- `GET /idp/{idp}/jwks`：その IdP の公開鍵（JWKS）を配布する。公開鍵は秘密ではなく、
  誰でも取得できる。この公開鍵のバイト列を対称鍵として使い回してしまうのが、取り違えの脆弱性。
- `GET /idp/{idp}/public-pem`：公開鍵の PEM（参考表示用）。

秘密鍵はこの IdP のコンテナだけが読み込み、固定の試験アサーション（make_assertion.py）の署名に使う。
認可サーバーのコンテナには公開鍵のファイルだけを渡している（docker-compose.yml）。
認可サーバーは、各 IdP の公開鍵を固定で設定している（JWKS URL を使わない設定を再現）。
"""
import json
import os

from fastapi import FastAPI, HTTPException

from labkeys import public_key_pem_bytes

SERVICE = "jusnity-jwt-grant-lab-idp"
SEED = "jwt-grant-v1"
KEYS_DIR = os.environ.get("KEYS_DIR", "/keys")

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


def _load(name: str) -> dict:
    with open(os.path.join(KEYS_DIR, name), encoding="utf-8") as f:
        return json.load(f)


IDP_PUBLIC = {
    "partner-a": _load("partner_a_rsa_public.jwk.json"),
    "partner-b": _load("partner_b_ec_public.jwk.json"),
}


@app.get("/ready")
def ready():
    return {"service": SERVICE, "seed": SEED, "idps": sorted(IDP_PUBLIC)}


@app.get("/idp/{idp}/jwks")
def jwks(idp: str):
    jwk = IDP_PUBLIC.get(idp)
    if jwk is None:
        raise HTTPException(status_code=404, detail="unknown_idp")
    return {"keys": [jwk]}


@app.get("/idp/{idp}/public-pem")
def public_pem(idp: str):
    jwk = IDP_PUBLIC.get(idp)
    if jwk is None:
        raise HTTPException(status_code=404, detail="unknown_idp")
    return {"idp": idp, "kid": jwk.get("kid"), "public_pem": public_key_pem_bytes(jwk).decode("ascii")}
