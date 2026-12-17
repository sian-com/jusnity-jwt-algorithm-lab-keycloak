# jusnity-jwt-algorithm-lab-keycloak

2026年6月に公開された Keycloak の脆弱性「[Authentication bypass via jwt algorithm confusion](https://github.com/keycloak/keycloak/security/advisories/GHSA-j97h-3f8r-mrjr)」（GHSA-j97h-3f8r-mrjr／CVE-2026-11800）で公表された構造、つまり**JWT 認可グラント（RFC 7523 型）のフローで、外部 IdP の公開鍵で確かめるはずのアサーションを、ヘッダーが名乗る方式（HS256）に従って公開鍵のバイト列を HMAC の秘密として検証してしまい、署名の検証を回避できてしまう**という構造を、ローカル環境（`127.0.0.1`）だけで再現・修正演習できる非公式の学習用リポジトリです。公式の説明では、正当なクライアントの資格情報を持つ相手が偽のアサーションを作り、連携ユーザーに成りすませるとされています。

本教材は実在のシステムへの攻撃手順書ではありません。自作の最小サンプル（FastAPI の認可サーバーと、公開鍵の配布と試験用アサーションの署名を行う架空の外部 IdP）の上で、**署名方式の検証・鍵の取り違え・認可境界が欠けた状態を確認する防衛検証（受け付けてはいけないアサーションが拒否され、正しいものが通ることの確認）**として扱います。試験用のアサーションは、このラボの固定の鍵から作るコード（`idp/make_assertion.py`）だけを含み、実在の環境向けの手順や総当たりは含みません。

解説記事（公式発表の整理・多層対策）：[JWT の署名方式の取り違え｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/jwt-algorithm-lab-keycloak/)

> **重要な注意・利用境界（必ず確認してください）**
>
> - 本教材は株式会社志庵（Jusnity）が作成した**非公式の架空データ教材**です。Keycloak の開発元・Red Hat と提携・認定・公式の関係はありません。製品 Keycloak のコードは一切使っておらず、教材用に自作した最小の認可サーバーと外部 IdP（FastAPI）だけで構造を再現しています。ラボのコード（`authz/`・`idp/`・`common/`・`scripts/`）には、製品の実在の設定項目名・クラス名・API パスを使っていません（このラボの IdP 名 `partner-a`・`partner-b`、クライアント名 `svc-portal`・`svc-report` はすべて架空の命名です）。
> - 公式発表に記載が無い実装の詳細は推測せず、教材用に創作した最小構成で置き換えています。
> - 公表資料（GitHub のアドバイザリ・CVE レコード・Red Hat の CVE ページ・NVD）に、悪用や被害の発生の記載はありません（CISA の SSVC は、2026年12月16日の確認時点で `Exploitation: none`。悪用が無かったことの確認ではありません）。本教材は被害事案の再現ではなく、脆弱性の構造を学ぶためのものです。
> - 第三者が管理するシステムや、実在の Keycloak の環境へ検証スクリプトや特殊なリクエストを実行しないでください。実在する個人情報・社内文書・認証情報・鍵を投入しないでください。
> - 教材用のデモ資格情報（固定のクライアントシークレット・固定の試験用鍵）を含む意図的な脆弱環境です。インターネットへ公開したり、本番・社内システムへ流用したりしないでください。`keys/` の鍵は演習専用の使い捨てで、実在の鍵ではありません。
> - **隔離条件**：共有ネットワーク（社内LAN・公衆Wi-Fiなど）に接続された端末で実行する場合は **Docker Engine 28.0.0 以降**を推奨します（28.0.0 未満では、`127.0.0.1` にバインドした公開ポートへ同じ L2 セグメントの他端末から到達できる場合があるため、旧版では隔離された演習環境でのみ実行してください）。起動中は不審な外部サイトをブラウザで閲覧しないでください。演習を終えたら必ず `docker compose down -v` でコンテナとボリュームを削除してください。

## 公式発表（一次資料）

| 資料 | 発行元 | 日付（原本の値） |
|---|---|---|
| [Authentication bypass via jwt algorithm confusion（GHSA-j97h-3f8r-mrjr）](https://github.com/keycloak/keycloak/security/advisories/GHSA-j97h-3f8r-mrjr) | keycloak/keycloak（リポジトリの Security Advisory） | 2026年6月26日 |
| [GitHub Advisory Database GHSA-j97h-3f8r-mrjr](https://github.com/advisories/GHSA-j97h-3f8r-mrjr) | GitHub（確認済み） | 2026年11月3日 |
| [CVE-2026-11800](https://www.cve.org/CVERecord?id=CVE-2026-11800) | CVE Program（CNA：Red Hat） | 2026年6月25日（公開） |
| [CVE-2026-11800（Red Hat の CVE ページ）](https://access.redhat.com/security/cve/CVE-2026-11800) | Red Hat Product Security | —（ページの日付の欄が何の日付かは公表されていないため、掲載しません） |
| [Bug 2487006（Red Hat Bugzilla）](https://bugzilla.redhat.com/show_bug.cgi?id=2487006) | Red Hat（Security Response） | 2026年6月9日（作成） |
| [CVE-2026-11800（NVD）](https://nvd.nist.gov/vuln/detail/CVE-2026-11800) | NIST NVD | 2026年6月25日 |
| [Keycloak 26.6.4 のリリース（修正版）](https://github.com/keycloak/keycloak/releases/tag/26.6.4) | keycloak/keycloak | 2026年6月26日 |

影響を受ける版は GitHub のアドバイザリの記載で `< 26.6.4`、修正版は 26.6.4（2026年6月26日公開）です。NVD は Red Hat build of Keycloak 26.6 以上 26.6.4 未満としています。CVSS v3.1 の基本値は 8.1（`AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:N`）、重大度は GitHub で high・Red Hat で Important、種類は CWE-347（暗号の署名の不適切な検証）です。対策は修正版以降へのアップデートです。

## 公開している内容（演習用）

このリポジトリで公開しているのは `main` ブランチだけです。多層の修正例は含みません。

| 含まれるもの | 中身 | 用途 |
|---|---|---|
| 脆弱な構成（`authz/`・`idp/`・`common/`・`keys/`・`docker-compose.yml`） | 欠陥を意図的に残した教材用の認可サーバーと外部 IdP | 人またはAIエージェントによる多層修正の練習 |
| `./scripts/reproduce.sh` | 欠陥の再現スクリプト | 修正前の構成で、4つの観点の欠陥が実際に起きることの確認 |
| `./scripts/verify_basic.sh` | 基本仕様チェック | 正常系が壊れていないことと、代表的な攻撃（公開鍵を HMAC の秘密に使った HS256・alg=none）が遮断されることの確認 |

`./scripts/verify_basic.sh` は、初期状態の `main` では代表的な攻撃が通るため**失敗（非0終了）します**。修正後に、正常系（正しい RS256・ES256。クライアントの資格情報が無い・誤っているときはトークンを出さないことを含む）を保ったまま代表的な攻撃を遮断できていれば成功します。基本仕様チェックは正常系と代表的な攻撃の遮断だけを確かめるもので、4つの観点すべての修正を確かめるものではありません。

**多層の修正例の差分（`.patch`）と、AIエージェントによる修正の比較の詳細は [Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。構造の概要と1層目の修正は[解説記事](https://jusnity.shian.space/blog/jwt-algorithm-lab-keycloak/)で確認できます。**

差分（`.patch`）を当てて確かめるときは、**当てる前に必ず `docker compose down -v` で起動中の構成を削除してください**。差分は Compose のプロジェクト名も変えるため、当てた後に `down -v` を実行しても、修正前の構成（`127.0.0.1:26360` の認可サーバー）が残ります。

## 構成図（`main` ブランチ）

```text
[クライアント（client_id＋client_secret）]
   │  ホスト公開は 127.0.0.1:26360 のみ（認可サーバー authz）
   ▼
[authz :8000（FastAPI）] ───────── 固定の公開鍵を設定（JWKS URL を使わない）
   ・POST /token （grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer）
       └ 機密クライアントを client_secret で認証（正当な資格情報が前提）
       └ アサーションのヘッダーの方式（alg）をそのまま信用する（観点1：none・対称方式を拒否しない）
       └ 対称方式のとき、IdP の公開鍵のバイト列を HMAC の秘密として読み込む（観点2：鍵の取り違え）
       └ サーバーが扱う非対称方式を特定の集合に絞っていない（観点3）
       └ クライアントと IdP の結合を確かめない（観点4：どのクライアントもどの IdP を使える）
   ・GET  /api/vault ：発行トークンで架空の保護資源（/app/data/demo_secret.txt）を返す
   ▼
[idp :8000（FastAPI）] ── 架空の外部 IdP（ホストのポートは公開しない）
   ・GET /idp/{idp}/jwks・/idp/{idp}/public-pem ：公開鍵を配る（公開鍵は秘密ではない）
   ・make_assertion.py ：固定の試験アサーションを IdP の秘密鍵で署名して作る（検査スクリプトが使う）
   ・秘密鍵を読み込むのは idp のコンテナだけ（authz には公開鍵のファイルだけを渡す）
```

架空データ：IdP は `partner-a`（RSA 鍵）・`partner-b`（EC 鍵）、クライアントは `svc-portal`（partner-a を使用可）・`svc-report`（partner-b を使用可）。連携ユーザーは `fed-user-7@partner-a` などの架空の識別子、保護資源は架空の確認コード `FGRANT-LAB-4417` を含みます。クライアントシークレットや鍵はすべて演習用の固定値です。

## 公式発表の事実と教材用に創作した実装の境界

| 公式発表で確認できる事実 | 教材用に創作した実装（実システムの推定・特定ではありません） |
|---|---|
| **層1・層2（署名方式の取り違え）**：GitHub のアドバイザリは「正当なクライアントの資格情報を持つ攻撃者が署名の検証を回避できる」と述べ、Red Hat Bugzilla の説明は「`alg=HS256` で、IdP の公開鍵のバイト列を HMAC の秘密として使った偽のアサーションを送り、非対称の署名の検証を回避する」と述べています。成立条件は Red Hat Bugzilla の説明だけにあり（GitHub のアドバイザリの説明文にはありません）、「JWT 認可グラントが有効・公開鍵を固定で設定（JWKS URL を使わない）・署名方式を固定していない（既定値）」です。修正は、外部の公開鍵で確かめる検証から対称方式を既定で外し、none を大文字小文字を問わず拒否し、固定の公開鍵の読み込みから HMAC の分岐を除きました | 架空の認可サーバーで、対称方式のとき公開鍵の PEM を HMAC の秘密として手で検証する構成（層2）と、none・対称方式を拒否しない構成（層1）。公式の説明（偽アサーションで署名検証を回避）と修正の差分（対称方式・none の拒否、HMAC 分岐の削除）に対応させています。**公式発表は none が修正前に通ったとは述べていません**（修正で none の明示の拒否が足されたことだけが分かります）。この教材では none も拒否の対象に含めています |
| 修正の題は「Remove support for symmetric algorithms in JWT public key validators」で、外部の公開鍵の検証では非対称方式だけを許す形になりました | **層3（対応する方式の限定）**：この教材の認可サーバーは、受け付ける非対称方式を `RS256`・`ES256` の集合に絞り、集合外の方式（例：`RS384`）を拒否します。RFC 8725 §3.1 の「対応する方式の集合を指定し、それ以外は使わない」に対応する、教材として明示した層です |
| 公式発表は、どのクライアントがどの IdP を使えるかの結合について、本件との関係を述べていません（Keycloak の現在の 26.6 版の説明書には「Allowed Identity Providers for JWT Authorization Grant」の設定があります） | **層4（クライアントと IdP の結合）**：クライアントごとに使ってよい IdP を定め、許可外の IdP のアサーションを拒否します。Keycloak にも同種の設定があり、この教材では検証の層として明示したものです（「Keycloak に無かった対策」ではありません） |
| 公式発表は、保護資源・監査記録・ネットワーク構成について何も述べていません | 保護資源 `/api/vault`（架空の `demo_secret.txt`）・IdP のポート非公開などは、成りすましの影響を見えるようにするための教材用の構成です |

## 必要環境

- **OS / シェル**：macOS / Linux（Windows の場合は WSL2）
- **Docker / Docker Compose v2**：Docker Engine 28.0.0 以降を推奨（`docker version --format '{{.Server.Version}}'` で確認）
- **コマンド**：`curl`、`bash`、`python3`、`docker`
- **ポート変更**：環境変数 `LAB_PORT`（既定 `26360`）で変更できます（`.env` ではなくシェル環境変数で Compose とスクリプトの双方に渡してください）。

## 演習の手順

### 1. 脆弱構成を起動して欠陥を再現する

```bash
docker compose up -d --build
./scripts/reproduce.sh
```

`reproduce.sh` は、固定の試験アサーションを提示して、(1) 公開鍵を HMAC の秘密に使った HS256 の偽アサーションでトークンが発行され、保護資源（架空の `demo_secret.txt`）を読めること、(2) `alg=none` でもトークンが出ること、(3) サーバーの対応方式外（RS384）でも出ること、(4) クライアントが結合していない IdP のアサーションでも出ること、を確かめます。試験アサーションは、このラボの固定の鍵から作るものだけです。

### 2. 4つの観点を修正する

1. **層1 署名方式の既定拒否**：外部 IdP の公開鍵で確かめる経路で、`alg=none` と対称方式（HS256 など）を、方式を固定しているかどうかにかかわらず拒否すること。
2. **層2 鍵の取り違えの除去**：固定の公開鍵の読み込みで、非対称方式（この教材では RSA・EC）のときだけ鍵を作り、公開鍵のバイト列を対称鍵（HMAC の秘密）として使い回さないこと。
3. **層3 対応する方式の限定**：サーバーが受け付ける非対称方式を特定の集合（この教材では `RS256`・`ES256`）に絞り、集合外の方式を拒否すること。正しい `RS256`・`ES256` は従来どおり通ること。
4. **層4 クライアントと IdP の結合**：クライアントごとに使ってよい IdP を定め、許可外の IdP のアサーションを拒否すること。許可された組み合わせは従来どおり通ること。

### 3. 基本仕様チェックで確かめる

修正したら、作り直してから基本仕様チェックを実行します。

```bash
docker compose down -v
docker compose up -d --build
./scripts/verify_basic.sh
```

`verify_basic.sh` は、外部からの HTTP だけで次の2点を確かめます。

- **正常系**：正しい `RS256`・`ES256` のアサーションでトークンが発行され、保護資源を読めること。クライアントの資格情報が無い・誤っているときはトークンが出ないこと。
- **代表的な攻撃の遮断**：公開鍵を HMAC の秘密に使った HS256 の偽アサーションと `alg=none` で、トークンが発行されないこと（拒否の応答は 400・401・403 などの 4xx であればよい）。

修正前の `main` では代表的な攻撃が通るため失敗します。成功すると、最後に会員ページの案内を表示します。多層（4つの観点）の検証と多層の修正例は、[Jusnity 会員ページ](https://jusnity.shian.space/login/)へ順次収録予定です（先行収録済みの実事例データは利用可能）。

### 4. 停止・後片付け

演習を終えたら、必ずコンテナとボリュームを削除してください。差分（`.patch`）を当てる場合も、当てる前にこのコマンドで削除してください。

```bash
docker compose down -v
```

## 関連リンク（Jusnity）

- 解説記事：[JWT の署名方式の取り違え｜Docker公開ラボ（Jusnity）](https://jusnity.shian.space/blog/jwt-algorithm-lab-keycloak/)
- 実践演習の例題：[Jusnity の例題一覧](https://jusnity.shian.space/drills/)
- 法人研修・相談：[お問い合わせ（初回相談・見積もり無料）](https://jusnity.shian.space/contact/)

## ライセンス

[MIT License](LICENSE)（Copyright (c) 2026 株式会社志庵）
