# scs-cert-portal（SCS評価ドットコム 専門家確認・二重盲検Split-Vault基盤）

情報処理安全確保支援士（登録セキスペ） **中川 紘輔（登録番号：第029779号）** が主導する、**サプライチェーン強化に向けたセキュリティ対策評価制度（SCS評価制度・★3）** 無償確認ポータル（Product 2 / Phase 2A）のリポジトリです。

## 設計原則（完全0円・Security-by-Design）

- **Product 1 必須ゲート**：白紙の申請フォームを置かず、[SCS評価ドットコム（Product 1）](https://yazawaking.github.io/scs-commons/) から出力された `scs-handoff/v1`（`.scs-handoff.json`）のみを受付。サーバー側で全81基準・プレースホルダ社名除外・SHA-256を再検証。
- **二重盲検 Split-Vault 物理分離**：
  - `scs-vault-a-identity`：法人番号ロック・身元・同意・サーバー秘密情報（**`blind_case_id` や評価回答を一切保持しない**）
  - `scs-vault-b-blind`：6段階PIIスクラブ済の評価データ・EXIF除去済JPEG（`<= 180KB` 分割格納）・Turnstile単回消費記録（**社名・法人番号・メール・`org_hash`・`uid`・IPを一切保持しない**）
- **受取鍵 `K_pickup` 暗号封筒**：申請者ブラウザ上で生成した256bit乱数 `K_pickup` と `aad = blind_case_id` で `AES-256-GCM` 暗号化。鍵本体はURLフラグメント（`#CASE-XXXX.<K_pickup>`）のみに存在し、サーバーへ送信されません。
- **完全0円（Starter Tier）構成**：請求先アカウント未紐付け環境で稼働するため超過課金リスクはゼロ。再学習ありの無料AI APIは使わず、Mode 0（決定論プリスコアラー）を標準搭載し、`PreScorerPort` 経由で将来のZDR AIへ差し替え可能です。

## ローカル検証・テスト

```bash
npm install
npm run build
npm test
```

`npm test` は Phase 2A 受入セキュリティテスト全10項目（Turnstileリプレイ拒否、改ざん・Prototype Pollution・サンプル社名拒否、Firebase ID Token / フリーメール / MX / ドメイン不一致検査、レート制限、1法人同時1件ロック＆24h上限、Split-Vault結合キー不在、`K_pickup`+AAD復号耐性、6段階NFKCスクラバー＋Pass 6残留検査、JPEG EXIF/COMストリップ＆`<=180KB`、ログ非漏洩）を実行します。
