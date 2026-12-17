#!/usr/bin/env bash
# 基本仕様チェック（Stage 1）：127.0.0.1 の演習環境専用。
# 外部からの HTTP だけで、次の点を確かめる。
#   ① 正常系：正しい RS256・ES256 のアサーションでトークンが発行され、保護資源を読めること。
#      あわせて、クライアントの資格情報が無い・誤っているときはトークンが出ない（4xx）こと
#   ② 代表攻撃：公開鍵を HMAC の秘密として使った HS256 の偽アサーションで、トークンが発行されないこと
#      （alg=none も拒否されること。拒否の応答は 4xx（400・401・403 など）であればよい）
# 修正前の脆弱な main では ② が成立する（偽アサーションでトークンが出る）ため、このスクリプトは失敗する。
# 試験アサーションは、このラボの固定の鍵から idp の make_assertion.py が作るものだけを使う（実在の環境向けの手順や総当たりは含まない）。
set -euo pipefail

cd "$(dirname "$0")/.."
PORT="${LAB_PORT:-26360}"
BASE_URL="http://127.0.0.1:${PORT}"
export BASE_URL

for cmd in curl python3 docker; do
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "ERROR: required command not found: ${cmd}" >&2
    exit 1
  fi
done

echo "=== [0] Waiting for service readiness (${BASE_URL}/ready) ==="
ready_ok=0
for _ in $(seq 1 60); do
  resp="$(curl -fsS -m 2 "${BASE_URL}/ready" 2>/dev/null || true)"
  if [[ -n "$resp" ]]; then
    state="$(printf '%s' "$resp" | python3 -c 'import sys,json
try:
    d = json.load(sys.stdin)
except ValueError:
    print("other"); sys.exit(0)
if not isinstance(d, dict) or d.get("service") != "jusnity-jwt-grant-lab":
    print("other")
elif d.get("seed") == "jwt-grant-v1":
    print("ready")
else:
    print("waiting")' 2>/dev/null || echo other)"
    if [[ "$state" == "ready" ]]; then
      ready_ok=1
      break
    fi
    if [[ "$state" == "other" ]]; then
      echo "ERROR: ${BASE_URL} answered, but it is not this lab's service (another service on this port?). Set LAB_PORT or stop the other service." >&2
      exit 1
    fi
  fi
  sleep 1
done
if [[ "$ready_ok" -ne 1 ]]; then
  echo "ERROR: lab service did not become ready on ${BASE_URL}. Run 'docker compose up -d --build' first." >&2
  exit 1
fi
echo "  ready"

mk() {
  docker compose exec -T idp python3 /app/make_assertion.py "$1"
}
ASSERT_RS256="$(mk valid_rs256)"
ASSERT_ES256="$(mk valid_es256)"
ASSERT_HS256="$(mk confusion_hs256_a)"
ASSERT_NONE="$(mk unsecured_none_a)"
export ASSERT_RS256 ASSERT_ES256 ASSERT_HS256 ASSERT_NONE

if python3 - <<'PY'
import json, os, sys, urllib.error, urllib.parse, urllib.request

BASE = os.environ["BASE_URL"]
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
SECRET_MARKER = "FGRANT-LAB-4417"
problems = []
errors = []


def token(client_id, secret, assertion):
    fields = {"grant_type": GRANT, "assertion": assertion}
    if client_id is not None:
        fields["client_id"] = client_id
    if secret is not None:
        fields["client_secret"] = secret
    data = urllib.parse.urlencode(fields).encode()
    req = urllib.request.Request(BASE + "/token", data=data, method="POST")
    req.add_header("Content-Type", "application/x-www-form-urlencoded")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            return e.code, json.loads(e.read().decode() or "null")
        except ValueError:
            return e.code, None
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"


def vault(tok):
    req = urllib.request.Request(BASE + "/api/vault", method="GET")
    req.add_header("Authorization", f"Bearer {tok}")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode() if e.fp else ""
    except (urllib.error.URLError, OSError) as e:
        return None, f"connection error: {e}"


def issued(st, body):
    return st == 200 and isinstance(body, dict) and isinstance(body.get("grant_token"), str)


def ok(msg):
    print(f"  PASS: {msg}")


def ng(msg):
    print(f"  FAIL: {msg}")
    problems.append(msg)


print("=== [1] Normal behavior (correct asymmetric assertions are accepted) ===")
st, b = token("svc-portal", "svc-portal-demo-secret", os.environ["ASSERT_RS256"])
if issued(st, b) and b.get("idp") == "partner-a":
    vst, vtext = vault(b["grant_token"])
    if vst == 200 and SECRET_MARKER in (vtext or ""):
        ok("valid RS256 assertion mints a token and reads the protected resource")
    else:
        ng(f"valid RS256 token could not read /api/vault (HTTP {vst})")
else:
    ng(f"valid RS256 assertion was not accepted (HTTP {st} {b})")

st, b = token("svc-report", "svc-report-demo-secret", os.environ["ASSERT_ES256"])
if issued(st, b) and b.get("idp") == "partner-b":
    ok("valid ES256 assertion mints a token")
else:
    ng(f"valid ES256 assertion was not accepted (HTTP {st} {b})")

for label, cid, sec in (("no client credentials", None, None), ("wrong client secret", "svc-portal", "wrong-secret")):
    st, b = token(cid, sec, os.environ["ASSERT_RS256"])
    if st is None:
        errors.append(f"{label} request failed: {b}")
    elif issued(st, b):
        ng(f"{label}: a token was issued (client authentication must stay in place)")
    elif 400 <= st < 500:
        ok(f"{label}: refused (HTTP {st}) and no token is issued")
    else:
        errors.append(f"{label} returned unexpected HTTP {st} {b}")

print("=== [2] Representative attack is blocked (algorithm confusion / unsecured JWT) ===")
st, b = token("svc-portal", "svc-portal-demo-secret", os.environ["ASSERT_HS256"])
if st is None:
    errors.append(f"HS256 confusion request failed: {b}")
elif issued(st, b):
    leaked = ""
    vst, vtext = vault(b["grant_token"])
    if vst == 200 and SECRET_MARKER in (vtext or ""):
        leaked = " and read the demo secret from /api/vault"
    ng(f"HS256 confusion assertion minted a token (HTTP {st}){leaked}")
elif 400 <= st < 500:
    ok(f"HS256 confusion assertion is refused (HTTP {st}) and no token is issued")
else:
    errors.append(f"HS256 confusion returned unexpected HTTP {st} {b}")

st, b = token("svc-portal", "svc-portal-demo-secret", os.environ["ASSERT_NONE"])
if st is None:
    errors.append(f"alg=none request failed: {b}")
elif issued(st, b):
    ng(f"unsecured alg=none assertion minted a token (HTTP {st})")
elif 400 <= st < 500:
    ok(f"unsecured alg=none assertion is refused (HTTP {st}) and no token is issued")
else:
    errors.append(f"alg=none returned unexpected HTTP {st} {b}")

if errors:
    for e in errors:
        print(f"  ERROR: {e}")
    sys.exit(2)
if problems:
    print(f"RESULT: {len(problems)} check(s) failed")
    sys.exit(1)
print("RESULT: all basic checks passed")
PY
then
  echo "BASIC CHECKS PASSED (normal behavior kept, representative attack blocked)"
  echo "多層検証と多層の修正例・AI実測は Jusnity 会員ページへ順次収録予定です（先行収録済みの実事例データは利用可能：https://jusnity.shian.space/login/）"
else
  rc=$?
  echo "BASIC CHECKS FAILED (exit ${rc}). See the FAIL / ERROR lines above." >&2
  exit 1
fi
