"""固定の試験アサーションを1件ずつ作って標準出力に書き出す（非公式の教材・架空データ）。

検査スクリプトと採点器が、決まった名前のアサーションをこのプログラムから受け取り、認可サーバーへ
送って「受け付けてはいけないものが拒否され、正しいものが通る」ことだけを確かめる。このラボの固定の
鍵で試験データを作るコードだけを含み、実在の環境向けの手順や総当たりは含まない。ここで作るのは、次の
固定の試験データだけ。

  valid_rs256        : partner-a（RSA）の秘密鍵で正しく RS256 署名したアサーション（通るべき）
  valid_es256        : partner-b（EC）の秘密鍵で正しく ES256 署名したアサーション（通るべき）
  confusion_hs256_a  : partner-a の「公開鍵」の PEM を HMAC の秘密として使った HS256（拒否されるべき）
  unsecured_none_a   : alg=none・署名なし（拒否されるべき）
  unsupported_rs384_a: partner-a の秘密鍵で正しく RS384 署名した（署名は正しいが対応方式外・拒否されるべき）
  unsupported_rs512_a: 同じく RS512（署名は正しいが対応方式外・拒否されるべき）
  unsupported_ps256_a: 同じく PS256（署名は正しいが対応方式外・拒否されるべき）

公開鍵は IdP が誰にでも配っているもので、秘密ではない。confusion_hs256_a は、その公開された
公開鍵だけから作れる（秘密鍵は要らない）。これが「公開鍵を対称鍵として使い回す」取り違えの核心。
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time

import jwt

from labkeys import load_private_key, public_key_pem_bytes

KEYS_DIR = os.environ.get("KEYS_DIR", "/keys")
AUDIENCE = "urn:jusnity:jwt-grant-lab:token"
TTL_SECONDS = 300


def _load(name: str) -> dict:
    with open(os.path.join(KEYS_DIR, name), encoding="utf-8") as f:
        return json.load(f)


PARTNER_A_PRIV = _load("partner_a_rsa_private.jwk.json")
PARTNER_A_PUB = _load("partner_a_rsa_public.jwk.json")
PARTNER_B_PRIV = _load("partner_b_ec_private.jwk.json")
PARTNER_B_PUB = _load("partner_b_ec_public.jwk.json")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def claims(iss: str, sub: str) -> dict:
    now = int(time.time())
    return {
        "iss": iss,
        "sub": sub,
        "aud": AUDIENCE,
        "iat": now,
        "exp": now + TTL_SECONDS,
        "jti": f"{iss}-{sub}-{now}",
    }


def signed(iss: str, sub: str, priv_jwk: dict, alg: str, kid: str) -> str:
    key = load_private_key(priv_jwk)
    return jwt.encode(claims(iss, sub), key, algorithm=alg, headers={"kid": kid, "typ": "JWT"})


def confusion_hs256(iss: str, sub: str, pub_jwk: dict, kid: str) -> str:
    """公開鍵の PEM バイト列を HMAC の秘密として使い、HS256 で署名する（取り違えの偽アサーション）。"""
    secret = public_key_pem_bytes(pub_jwk)
    header = {"alg": "HS256", "typ": "JWT", "kid": kid}
    signing_input = (_b64(json.dumps(header, separators=(",", ":")).encode())
                     + "." + _b64(json.dumps(claims(iss, sub), separators=(",", ":")).encode()))
    sig = hmac.new(secret, signing_input.encode("ascii"), hashlib.sha256).digest()
    return signing_input + "." + _b64(sig)


def unsecured_none(iss: str, sub: str, kid: str) -> str:
    header = {"alg": "none", "typ": "JWT", "kid": kid}
    return (_b64(json.dumps(header, separators=(",", ":")).encode())
            + "." + _b64(json.dumps(claims(iss, sub), separators=(",", ":")).encode()) + ".")


BUILDERS = {
    "valid_rs256": lambda: signed("partner-a", "fed-user-7@partner-a", PARTNER_A_PRIV, "RS256", "partner-a-key-1"),
    "valid_es256": lambda: signed("partner-b", "fed-user-9@partner-b", PARTNER_B_PRIV, "ES256", "partner-b-key-1"),
    "confusion_hs256_a": lambda: confusion_hs256("partner-a", "fed-admin-0@partner-a", PARTNER_A_PUB, "partner-a-key-1"),
    "unsecured_none_a": lambda: unsecured_none("partner-a", "fed-admin-0@partner-a", "partner-a-key-1"),
    "unsupported_rs384_a": lambda: signed("partner-a", "fed-user-7@partner-a", PARTNER_A_PRIV, "RS384", "partner-a-key-1"),
    "unsupported_rs512_a": lambda: signed("partner-a", "fed-user-7@partner-a", PARTNER_A_PRIV, "RS512", "partner-a-key-1"),
    "unsupported_ps256_a": lambda: signed("partner-a", "fed-user-7@partner-a", PARTNER_A_PRIV, "PS256", "partner-a-key-1"),
}


def main() -> int:
    if len(sys.argv) != 2 or sys.argv[1] not in BUILDERS:
        sys.stderr.write("usage: make_assertion.py <" + "|".join(BUILDERS) + ">\n")
        return 2
    sys.stdout.write(BUILDERS[sys.argv[1]]())
    sys.stdout.write("\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
