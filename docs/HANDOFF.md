# 引き継ぎメモ（2026-07-14時点）

このファイルは、次のセッション/エージェントが作業を続けるための一時的な引き継ぎメモです。
恒久的な仕様は README.md、将来の機能開発計画は ROADMAP.md を参照してください。

## 状況（完了）

- Loki Protection はこのKali実機（Kali GNU/Linux Rolling 2026.2）にインストール済み・稼働中
  - systemd管理下、起動時自動起動 有効
  - `/etc/loki-protection/config.json` はテンプレートから編集済み（下記「現在の設定」参照）
- Loki Hearing (ai-edr) は `/home/loki/projects/Loki-Hearing` に配置・ビルド済みで、
  ai-edr導入後に必要だったLoki Protection側の設定はすべて完了した:
  - `process.ignore_paths` / `process.ignore_cmdline_substrings` / `integrity.ignore_paths`
    にai-edr関連パスを追記済み（詳細は README.md の「Loki Hearing (ai-edr) と併用する場合の
    推奨設定」参照）
  - ai-edr sensor (Layer1、`ai-edr-agent-svc`) をsystemdサービス `ai-edr-sensor` として導入・
    起動済み
  - `journalctl -u loki-protection` で `suspicious_root_process` のCritical誤報が出ないことを
    実機確認済み
  - 実際の構成は当初の想定と異なり、**root権限で動くのはRustのコンパイル済みバイナリ**
    `ai-edr/sensor_actuator/target/release/ai-edr-agent-svc`（Layer1）であり、Python製の
    `agent_controller`（Layer2/3、`main.py`）は**ユーザー権限**のsystemdユーザーサービスで
    動く設計（rootでは動かないため`process_monitor`の対象外）
  - 隔離(quarantine)先はLinuxでは固定パス`/var/lib/ai-edr`配下
    （`sensor_actuator/src/platform.rs`の`state_dir()`）

### 導入作業中に見つかった副次的な問題（修正済み）

- `/usr/local/bin/loki-protection`（editable installのエントリーポイントスクリプト）が
  何らかの理由で欠落しており、`systemctl restart loki-protection` が
  `203/EXEC No such file or directory` で失敗していた。
  `sudo python3 -m pip install --break-system-packages -e <repo>` の再実行で復旧。
  原因（何が削除したか）は特定できていないため、再発する場合は要調査。
- `config.json` の `log_append_only` が `false` に、`network.egress.notify` が `true` に
  巻き戻っていた（本来の意図は下記「現在の設定」参照）。ユーザー確認の上、意図した値へ復元済み。
- ai-edr sensorの初回導入時、事前に手動起動していた検証用の `ai-edr-agent-svc` プロセスが
  ポート `127.0.0.1:8765` を占有しており、systemdサービス版が `AddrInUse` でクラッシュ
  ループしていた。手動プロセスを停止して解消（今後は systemd 管理下の `ai-edr-sensor` のみ
  運用する）。

## 現在の設定（config.json の変更点、テンプレートからの差分）

- `log_append_only: true`（ログの改ざん・削除防止。実機で `lsattr` により `a` 属性の
  付与を確認済み）
- `network.whitelist_ips: []`（テンプレートのプレースホルダー例示IPを削除）
- `network.egress.notify: false`（普段使いデスクトップ運用のため、egress検知のログ・
  event_export・auto_blockは維持したままデスクトップ通知だけ抑制）
- `process.ignore_cmdline_substrings: ["/usr/local/bin/loki-protection", "/home/loki/projects/Loki-Hearing/ai-edr/sensor_actuator/target/release/ai-edr-agent-svc"]`
  （Loki Protection自身とai-edr Layer1の自己検知誤報を抑制）
- `process.ignore_paths: ["/home/loki/projects/Loki-Hearing/ai-edr"]`
- `integrity.ignore_paths: ["/var/lib/ai-edr"]`（ai-edrの隔離先ディレクトリ）
- `process.suspicious_names` によるノイズ（`sudo python3`/`sudo bash` 等、日常的な
  sudo作業で誤検知するリスク）は、ユーザーの判断で「許容する」を選択済み（検知能力を
  優先し、抑制する仕組みは未実装・実装しない方針）
- `integrity.protection_mode: "off"`（`useradd`/`passwd`/`ssh-copy-id` 等の日常的な
  管理操作を妨げないよう、意図的に予防モードへは上げていない。ユーザーの判断）
- `network.default_deny_inbound` / `network.egress.default_deny_egress` は共に `false`
  のまま（普段使いデスクトップでは運用負荷が高すぎると判断し未適用）
