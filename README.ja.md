<div align="center">

**偵察・Web 検査・インジェクション確認を、ひとつのローカルコンソールに。**

標準ライブラリだけで動く Python ツールキット · `127.0.0.1` にだけ束縛する Web コンソール · わざと脆弱な練習用ラボ

[![License: GPL v3](https://img.shields.io/badge/license-GPL--3.0-blue.svg)](LICENSE)
[![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Dependencies 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)](README.en.md#quick-start)
[![Modules 23](https://img.shields.io/badge/modules-23-orange.svg)](README.en.md#modules)

[简体中文](README.md) · [English](README.en.md) · **日本語** · [モジュール一覧](https://calvin1-tech.github.io/minirecon/)

</div>

> ⚠️ **自分が所有する、または書面で許可を得た対象にだけ使ってください。** 既定ではループバックとプライベート IP のみ許可され、外部の対象には明示的な確認が必要です。無許可のスキャンや攻撃は違法です。

## これは何か

ディストリビューションではなく、カーネルも入れ替えません。**依存ゼロの Python レイヤー**です。CLI とローカル Web コンソールが同じ検査関数を呼び、重い処理は OS の TCP/HTTP と上流の sqlmap に任せます。

| | |
| --- | --- |
| 🐍 動作環境 | Python 3.9+、標準ライブラリのみ（`pip install` 不要） |
| 🧩 モジュール | 23 個：偵察 9 · Web 7 · インジェクション 2 · ツール 5 |
| 🧪 セルフテスト | 30 項目のエンドツーエンド検証 |
| 🎯 ラボ | わざと脆弱な SQLite サイト（`127.0.0.1` のみ） |
| 📜 ライセンス | GPL-3.0 |
| 🖥️ 対応 OS | macOS（Linux は未検証、Windows は未対応確認） |

## クイックスタート

```bash
./deploy.sh      # ~/MiniRecon に同期
./build-app.sh   # ~/Desktop/MiniRecon.app を生成
```

またはコマンドラインで:

```bash
python3 minirecon.py web        # http://127.0.0.1:8764
python3 minirecon.py audit http://127.0.0.1:8765 --authorized
```

画面左下の「起動」でラボ（<http://127.0.0.1:8765>）を立ち上げ、**SQL インジェクション** に `http://127.0.0.1:8765/search?q=apple` を入れて実行すると、error-based の検出まで確認できます。

## モジュール

| グループ | モジュール | 内容 |
| --- | --- | --- |
| 偵察 | ポートスキャン | TCP connect、HTTP なら指紋とセキュリティヘッダも取得 |
| 偵察 | HTTP 指紋 / DNS / ネットワーク診断 | タイトル・ヘッダ・技術スタック、A/AAAA/逆引き、ping/traceroute/whois |
| 偵察 | サブドメイン列挙 / Banner 取得 | 47 個の前置詞で DNS 照会、SSH/FTP/Redis などの挨拶を読む |
| 偵察 | 露出面セルフチェック | 外部から見た自分：PTR・WHOIS・開放ポート・証明書 |
| 偵察 | Shodan プロファイル | 登録不要の公開インデックス（InternetDB）を参照。対象にはパケットを送らない |
| 偵察 | アセットライブラリ | scan/banner/expose の結果をスナップショットし、ポートやサービスの差分を表示 |
| Web | ディレクトリ探索 / SSL / XSS / CORS / 情報漏洩 / オープンリダイレクト / TLS 設定 | 60 パスの探索、証明書、反射、Origin 反射、キー露出、TLS 1.0/1.1 判定など |
| インジェクション | SQL インジェクション / sqlmap | error-based と boolean-based、確認後は sqlmap で深掘り（危険オプションは遮断） |
| ツール | 監査 / ワークフロー / エンコード / JWT / リバースシェル | 一括診断、ログイン状態と越権確認、各種変換、JWT デコード、生成のみで実行しない |

## 安全設計

1. **既定はローカルのみ**：`localhost`、`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`fc00::/7`、`.local` 以外はまず遮断。
2. **外部は二段確認**：`--authorized` とホスト名の再入力。Web コンソールではチェックボックス。
3. **検出のみ**：`--os-shell` や `--file-read/write` などは遮断、リバースシェルはテキスト生成のみ。
4. **コンソールは LAN に出さない**：`127.0.0.1` に束縛、書き込みは `X-MiniRecon` ヘッダと同一 Origin を要求。
5. **ラボもループバックのみ**：`0.0.0.0` に変更して公開しないこと。

## 既知の限界

- boolean-based は応答差に依存するため、ランダムトークン入りのページでは誤検知（medium）があり得ます。
- フォーム検査はセッションや CSRF トークンを保持しません。
- 内蔵エンジンは時間ベース・UNION・スタック注入を行いません（sqlmap に委譲）。
- ポートスキャンは TCP connect のみ（SYN スキャンやサービス判定なし）。

## ライセンス

Copyright (C) 2026 Calvin · **GPL-3.0**（[LICENSE](LICENSE)）。商用利用も可能ですが、改変版を再配布する場合は GPL での公開と著作権表示の保持が必要です。詳細と利用範囲は [AUTHORIZED_USE.md](AUTHORIZED_USE.md) を参照してください。
