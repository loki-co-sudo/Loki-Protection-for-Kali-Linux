# 引き継ぎメモ（2026-07-14時点）

このファイルは、次のセッション/エージェントが作業を続けるための一時的な引き継ぎメモです。
恒久的な仕様は README.md、将来の機能開発計画は ROADMAP.md を参照してください。
記載のタスクが完了したら、このファイルの該当セクションは削除してください。

## 状況

- Loki Protection はこのKali実機（Kali GNU/Linux Rolling 2026.2）にインストール済み・稼働中
  - systemd管理下、起動時自動起動 有効（`systemctl is-enabled loki-protection` → `enabled`）
  - `/etc/loki-protection/config.json` はテンプレートから編集済み（下記「現在の設定」参照）
- Loki Hearing (ai-edr) はまだこのマシンに未導入。`/home/loki/projects/` 配下にセットアップ予定
  （リポジトリ: https://github.com/loki-co-sudo/Loki-Hearing 、現時点でWebFetch経由では404
  でアクセスできず内容未確認）

## 保留中のタスク: ai-edr導入後のLoki Protection側の設定

ai-edrのインストールが終わったら、Loki Protection側に以下を設定する必要があります
（詳細と背景: README.md の「Loki Hearing (ai-edr) と併用する場合の推奨設定」セクション）。

1. ai-edrのエントリーポイント（root権限でpython3から起動するメインスクリプト）の
   **絶対パス**を確認する
2. `/etc/loki-protection/config.json` の以下を編集する（`<...>` を実際のパスに置き換え）:
   ```jsonc
   {
     "process": {
       "ignore_paths": ["<ai-edrのインストールディレクトリ>"],
       "ignore_cmdline_substrings": ["<ai-edrのエントリーポイントの絶対パス>"]
     },
     "integrity": {
       "ignore_paths": ["<ai-edrの隔離(quarantine)先ディレクトリ>"]
     }
   }
   ```
   `config.json` は直接 `sudo` + テキストエディタで編集してもよいが、以下のように
   `loki_protection.config` のヘルパーを使うと構造を壊さず安全に読み書きできる:
   ```bash
   sudo python3 -c "
   from loki_protection.config import load_config, save_config
   cfg = load_config('/etc/loki-protection/config.json')
   cfg['process']['ignore_paths'].append('<ai-edrのインストールディレクトリ>')
   cfg['process']['ignore_cmdline_substrings'].append('<ai-edrのエントリーポイントの絶対パス>')
   cfg['integrity']['ignore_paths'].append('<ai-edrの隔離先ディレクトリ>')
   save_config('/etc/loki-protection/config.json', cfg)
   "
   ```
3. `sudo systemctl restart loki-protection` で反映
4. ai-edrをroot権限で起動し、Loki側に `suspicious_root_process` のCritical誤報が
   出ないことを確認する（`sudo journalctl -u loki-protection -f`）

### 注意点

- `ignore_cmdline_substrings` は必ず絶対パスで指定すること。ベア文字列（例: `"main.py"`）は
  `cmdline` への部分一致で判定されるため、攻撃者が `python3 /tmp/main.py` のような
  紛らわしいコマンドラインで検知を回避する抜け道になる。
- Loki Protectionはプロセスをkill/隔離しない設計、ai-edrはネットワークIP遮断をしない設計。
  役割は競合しないので、上記の除外設定以外は特に調整不要。
- `event_export`（ai-edr向けのJSON Lines出力アダプタ）は現時点でai-edr側に取り込み口が
  無いため、有効化しても連携はできない。ai-edr側の対応が入ってから検討する。

## 現在の設定（config.json の変更点、テンプレートからの差分）

- `log_append_only: true`（ログの改ざん・削除防止。実機で `lsattr` により `a` 属性の
  付与を確認済み）
- `network.whitelist_ips: []`（テンプレートのプレースホルダー例示IPを削除）
- `network.egress.notify: false`（普段使いデスクトップ運用のため、egress検知のログ・
  event_export・auto_blockは維持したままデスクトップ通知だけ抑制）
- `process.ignore_cmdline_substrings: ["/usr/local/bin/loki-protection"]`（既定値。
  Loki Protection自身の自己検知誤報を抑制）
- `process.suspicious_names` によるノイズ（`sudo python3`/`sudo bash` 等、日常的な
  sudo作業で誤検知するリスク）は、ユーザーの判断で「許容する」を選択済み（検知能力を
  優先し、抑制する仕組みは未実装・実装しない方針）
- `integrity.protection_mode: "off"`（`useradd`/`passwd`/`ssh-copy-id` 等の日常的な
  管理操作を妨げないよう、意図的に予防モードへは上げていない。ユーザーの判断）
- `network.default_deny_inbound` / `network.egress.default_deny_egress` は共に `false`
  のまま（普段使いデスクトップでは運用負荷が高すぎると判断し未適用）
