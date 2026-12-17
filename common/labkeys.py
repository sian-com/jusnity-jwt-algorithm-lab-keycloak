"""鍵を扱う共通処理（認可サーバーと外部 IdP で同じものを使う・非公式の教材）。

- JWK（JSON）から公開鍵・秘密鍵のオブジェクトを作る。
- 公開鍵の PEM（SubjectPublicKeyInfo）のバイト列を、どちらのサービスでも同じ値で得る。
  取り違えの脆弱な経路では、この公開鍵のバイト列が対称鍵（HMAC の秘密）として使い回される。
"""
import json

import jwt.algorithms as _alg
from cryptography.hazmat.primitives import serialization


def load_public_key(public_jwk: dict):
    """公開鍵の JWK から公開鍵オブジェクトを作る（RSA または EC）。"""
    raw = json.dumps(public_jwk)
    if public_jwk.get("kty") == "RSA":
        return _alg.RSAAlgorithm.from_jwk(raw)
    if public_jwk.get("kty") == "EC":
        return _alg.ECAlgorithm.from_jwk(raw)
    raise ValueError(f"unsupported kty: {public_jwk.get('kty')}")


def load_private_key(private_jwk: dict):
    """秘密鍵の JWK から秘密鍵オブジェクトを作る（RSA または EC）。IdP が署名に使う。"""
    raw = json.dumps(private_jwk)
    if private_jwk.get("kty") == "RSA":
        return _alg.RSAAlgorithm.from_jwk(raw)
    if private_jwk.get("kty") == "EC":
        return _alg.ECAlgorithm.from_jwk(raw)
    raise ValueError(f"unsupported kty: {private_jwk.get('kty')}")


def public_key_pem_bytes(public_jwk: dict) -> bytes:
    """公開鍵の PEM（SubjectPublicKeyInfo）のバイト列。両サービスで必ず同じ値になる。"""
    pub = load_public_key(public_jwk)
    return pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
