# Loki Protection for Kali Linux

Kali Linux 環境における「外部からの逆ハッキング（カウンター攻撃）」および「意図しない不正プロセスの挙動」をリアルタイムに検知・防御する、自己防衛特化型のセキュリティデーモンです。

セキュリティソフトがプリインストールされていない Kali Linux 環境を、ペネトレーションテスト等で安全に運用するために開発されています。

> **重要**: 本ツールは、逆ハッキング対策のためにファイアウォールを自動操作します。誤設定は自分自身の管理アクセスを遮断（セルフロックアウト）するリスクがあるため、導入前に「4. 安全に使うための注意事項」を必ず読んでください。

## 1. 主な機能

### モジュールA: ネットワーク監視とアクティブ防御
- 毎秒 `psutil` でリスニングポートを監視し、新規に開いたポートを検知（低重要度アラート）
  - **`network.notify_loopback_listen`（既定 `true`）**: 開発ツールやテストランナーが毎回ランダムなポートで localhost 限定の待受を開閉すると、通知が止まらずアラート疲れになる。`false` にすると、**localhost（`127.0.0.0/8` / `::1` / `::ffff:127.x`）だけで待受している非rootプロセス**のデスクトップ通知だけを止める。ログ・イベント連携出力（`event_export`）は常に記録し、`details` に `bind_addrs`（bindアドレス）と `owner_uid`（所有者UID）も残る。次の場合は設定に関わらず**通知する**: `0.0.0.0` / `::` / LAN側アドレスで開くポート、同じポートで localhost と外向きが混在するもの、root所有、所有者を確認できないもの（安全側に倒す）。プロセスから所有者が分からないとき（調べている間に現れた・既に終了した等）は、調べる前後に読んだカーネルのソケット一覧（`/proc/net/tcp`・`tcp6`）のUIDで補い、どちらから得たかを `owner_source`（`process` / `socket`）に残す。一覧からも消えている・所有者が複数いる場合は不明のまま通知する。ESTABLISHED の検知・自動遮断には影響しない
- Kali に対して外部から接続（Inbound / ESTABLISHED）してきた IP を検知し、`config.json` のホワイトリスト・信頼ネットワーク以外であれば **UFW で即座に自動遮断**（UFWの仕様で既存ルールが0件だと `insert 1` による最優先ルール挿入が失敗するため、その場合は自動的に末尾追加の deny ルールへフォールバックする）
- **許可フロー（Authorized Flow）**: 「この送信元IPから、このTCPポートだけ」を**期限付き**で自動遮断の対象から外せます（`loki-protection allow-flow add <IP> <ポート> --ttl 1h`）。送信元IP全体を信頼する `whitelist_ips` とは別物で、一致しない通信（同じIPの別ポートなど）は従来どおり検知・遮断されます。詳細は「6.5 許可フロー」を参照
- **出口（egress / outbound）監視**: 自ホストがリッスンしていないローカルポートから確立された ESTABLISHED 接続（＝自ホストから外部への発信）を検知し、宛先IPが `network.egress.whitelist_ips` / `trusted_networks` に含まれなければ **Critical アラート**を発報（リバースシェル・C2ビーコンの検知）。誤検知で自分の pentest 通信を止めないよう、既定では検知のみで自動遮断はしない（`network.egress.auto_block` で有効化可能）
  - **`network.egress.notify`（既定 `true`）**: 普段使いのデスクトップ運用では、ブラウザ等が新しい宛先IPへ接続するたびにCritical通知が頻発しアラート疲れの原因になる。`false` にすると検知・ログ記録・イベント連携出力（`event_export`）・`auto_block` は一切変えずに**デスクトップ通知だけ**を止められる（検知能力そのものは落とさない。ログは常時記録され続けるため事後確認は可能）
- **ESTABLISHED接続の検出バックエンド（`network.backend`, 既定 `auto`）**: `conntrack` コマンドが利用可能な環境では `conntrack -E` のイベントストリームを自動的に購読し、psutilの毎秒ポーリングでは取りこぼす「接続してすぐ閉じる短命な接続」も検知できるようにする。`conntrack` が無い環境では自動的に従来の psutil ポーリングにフォールバックする（LISTENポートの検出は常にpsutilが担当）
  - conntrack由来の接続は、イベントに含まれる**確定した通信方向（inbound/outbound）**で分類する。「LISTEN中のポートかどうか」による推定だと、リッスンしていないポートへの inbound SYN（ポートスキャン等も conntrack の `[NEW]` イベントとして現れる）を outbound と誤分類し、「egress（リバースシェル）検知」の誤報や攻撃元IPへの誤った方向の遮断につながるため
  - 自ホストのIP一覧は起動時だけでなく**約60秒ごとに再取得**する（VPN接続 (tun0) や DHCP 更新でIPが変わっても検知が素通りにならないようにするため）
- 起動時点で確立済みの SSH セッション元 IP は自動的に保護対象に追加し、デーモン自身の起動によって管理者がロックアウトされることを防止
- 同一 IP への繰り返しの遮断・通知はクールダウン（既定300秒）で抑制（inbound と egress は別クールダウンで管理）
- **default-deny inbound（`network.default_deny_inbound`, 既定 `false`, opt-in）**: 有効化すると「検知してから遮断」ではなく「許可した送信元以外は最初から通さない」予防的なUFWベースラインを起動時に適用し、停止時に必ず原状復帰する。詳細と安全な使い方は「4. 安全に使うための注意事項」を参照
- **default-deny egress（`network.egress.default_deny_egress`, 既定 `false`, opt-in）**: egress検知（上記）を予防に格上げし、許可した宛先以外への新規outbound接続をUFWで拒否する。DNS等も含めて全て許可制になるため要注意（詳細は同上）

### モジュールB: ファイル整合性・特権プロセス監視
- `watchdog` (inotify) により `/etc/passwd`, `/etc/shadow`, `/root/.ssh/` 以下の**内容変更**（作成・変更・削除・移動）をリアルタイム検知
  - 通常の読み取りアクセス（`ls`, `sudo`, PAM によるUID解決など）による誤検知は発生しません
- **予防オプション（`integrity.protection_mode`, 既定 `"off"`, opt-in）**: 検知だけでなく変更そのものを防ぐ／即座に戻す2モードを提供
  - `"immutable"`: 監視対象へ `chattr +i` を付与し書き換え自体を弾く（デーモン停止時に必ず解除）
  - `"restore"`: 変更検知時に起動時スナップショットから自動復元する（ファイル種別の対象のみ。ディレクトリは検知のみ継続）
  - 詳細と副作用の注意は「4. 安全に使うための注意事項」を参照
- root権限で新規に起動したプロセスを毎秒監査し、`nc` / `bash` / `python3` などの不審なプロセス名を持つプロセスが root 権限で起動した場合に Critical アラート
  - 判定は real UID と effective UID の**どちらか**が 0 なら対象（real だけを見ると、suid バイナリ経由の昇格 ── real は一般ユーザーのまま effective だけ root ── を見逃すため）
  - **カーネルスレッドの除外**: `kthreadd`（PID 2）の子プロセス、または実行ファイルの実体を持たないプロセス（`kworker` 等）は監視対象から除外します
  - **OS標準のパッケージ管理（apt/dpkg/自動更新）の子孫の除外**: 更新中は、メンテナンススクリプトが `py3compile`・`grub-mkconfig`・`mktexlsr`・`cnf-update-db` など無数の `sh` / `python3` をroot権限で起動し、不審プロセスのCritical通知が大量に出ます（INC-20260921-001、2026-10-05に再発）。コマンドを1つずつ除外してもパッケージが増えるたびに再発するため、**祖先のどれかが「rootのeuidで動く信頼できる更新プロセス」**であるときに限り、Critical判定から外します（`root_process_spawn` のinfoログは残ります）。信頼する更新プロセスは次のとおりです。実行ファイルが `/usr/bin/dpkg` / `apt` / `apt-get` / `aptitude` のもの、またはインタプリタ（`sh`/`bash`/`dash`/`python3`）で `/usr/lib/apt/apt.systemd.daily`・`/usr/lib/php/sessionclean`・`/usr/local/sbin/kali-auto-update.sh`・`/usr/bin/unattended-upgrade` を実行しているもの。**スクリプト型は、そのファイルがrootの所有で、グループ/その他から書き込めず、実体が `/usr/` 配下にある場合だけ**信頼します（一般ユーザーが同じ名前のスクリプトを置いて信頼を得るのを防ぐため）。祖先を辿れない場合（親が既に終了して孤児化した等）は信頼せず、従来どおり検知します。**この除外は設定では無効にできません**。更新の最中に、更新プロセスの子孫として紛れ込んだ不審プロセスは検知されないため、更新中の不審な挙動は `root_process_spawn` のinfoログで確認してください
  - **自身の `ufw status numbered` の除外**: 許可フローの回収（独立timerが毎分、デーモンも定期的）が実行する読み取り専用の `ufw status numbered` は、`python3` 経由で起動するため不審プロセスに自己一致してしまいます。設定（`ignore_cmdline_substrings`）に依らず、**コマンドライン全体が `/usr/bin/python3 /usr/sbin/ufw status numbered`（または `/usr/sbin/ufw status numbered`）に完全一致し、実行ファイルが `/usr/bin/python3*` か `/usr/sbin/ufw` の場合だけ**除外します（部分一致にしないのは、`bash -c "... ufw status numbered"` のような偽装を通さないため）。`ufw allow` / `delete` など、ルールを変更する呼び出しは除外しません
  - **systemdワーカープールの除外**: `systemd-udevd` / `systemd-userdbd` の子として大量に生成・消滅する短命ワーカー（`(udev-worker)`, `systemd-userwork:` 等）も除外します。これらはroot権限で見ると実在する正当なバイナリ（`/usr/bin/udevadm`, `/usr/lib/systemd/systemd-userwork`）を指すため「実行ファイルの有無」では判別できず、親プロセス名で判定します
  - 上記いずれも通常運用で常時大量に生成・消滅するため、全件を通知すると実質的なノイズになり、本来検知したい不審プロセスの通知が埋もれてしまいます（2026-09-19 実機で確認）
- **相互ホワイトリスト（`process.ignore_paths` / `ignore_cmdline_substrings`, `integrity.ignore_paths`）**: Loki Hearing (ai-edr) 等、同一ホストで併用する正当なroot権限ツールとの誤検知を抑制。詳細は「4. 安全に使うための注意事項」の「Loki Hearing (ai-edr) と併用する場合の推奨設定」を参照
- **自己検知の抑制（既定）**: Loki Protection 自身も `python3` 経由で起動するため、`suspicious_names` の `python3` に自己一致し、起動のたびに自分自身へCriticalアラートが出てしまう。`exe` は常に `/usr/bin/python3` になり `ignore_paths`（前方一致）は効かないため、`process.ignore_cmdline_substrings` に自身の絶対パス `/usr/local/bin/loki-protection` を既定で登録し抑制している（`config/config.example.json` / CLIの `init-config` 双方の既定値）。インストール先を変更した場合はこの値も合わせて変更すること。同じ理由で `/usr/local/bin/loki-killswitch`（同じく `python3` 経由で常駐する姉妹ツール）も既定で除外している（2026-09-19、併用時にCritical通知が連打されることを実機で確認）。
- **イベント連携アダプタ（`event_export`, 既定 `false`, opt-in）**: 検知イベントをai-edr等の外部ツールが取り込みやすいJSON Lines形式で別ファイルへ出力（Loki側の出力のみ完結。取り込み側の対応は連携先ツール次第）。詳細は「4. 安全に使うための注意事項」の「イベント連携アダプタ」を参照
- **設定ファイル自体の改ざん検知（`integrity.watch_config_file`, 既定 `true`, opt-out）**: 実際に読み込まれた `config.json` 自体も自動的に整合性監視対象へ加え、想定外の変更を Critical 検知する（`watch_paths` への手動追加は不要）。`protection_mode` を `"restore"`/`"immutable"` にしていれば config.json 自体も予防対象になる（副作用の注意は「4. 安全に使うための注意事項」参照）

### モジュールC: アラート・通知システム
- `notify-send` によるデスクトップ通知（重要度に応じて urgency / アイコンを変更）
  - root デーモンから、ログイン中のグラフィカルセッションを `loginctl` で検出し、そのユーザーの D-Bus セッションへ通知します
- **不審なroot権限プロセスの通知に、判断の材料を載せる**: コマンド名と番号だけでは正当なものか判断できないため、次を通知本文とログの `details` の両方に含めます。検知の条件は変えず、材料が「よくあるもの」に見えても通知は省かず、「安全」とも表示しません
  - **起動元**（`parents`）: 親をたどって最大4つ。例 `sudo ← zsh（loki）`。Docker・systemd・sudo などの分かりやすい名前は、**実行ファイルの場所が一致するときだけ**使う（プロセス名は偽装できるため）。`/usr/` 以外から動くもの・削除済みのファイルから動くものは、その場所も出す
  - **場所**（`place` / `container` / `service`）: このPC・systemdのサービス・Dockerのコンテナ名。コンテナ名はDockerの設定ファイルから名前だけを読む（環境変数などは取り出さない）
  - **理由・回数・動作中か**（`seen_count` / `running`）: 回数は、同じ実行内容と場所の組を監視の開始後に数えたもの（再起動で0に戻る）。終了済みのものには `kill` を勧めず、動作中でも先に `ps -fp` での確認を勧める（番号は使い回されるため）。`running` は検知した時点の状態
  - **限界**: 1秒間隔で調べるため、起動元が先に終わっていると「不明」になる。起動元が自然に見えても、正当とは限らない
- **相談用の番号（report_id）**: すべてのデスクトップ通知の末尾に5文字の番号を付け、同じ番号をログの `details.report_id` に残します。判断に迷ったら番号だけを伝えれば、相談された側が `journalctl -u loki-protection -o cat | grep <番号>` で該当の記録（起動元・実行内容など）を探せます。番号は通知ごとに無作為で、内容や安全性を表すものではありません
- **対応への導線（recommended_action）**: 検知して終わりにせず、「不審なら何をすればいいか／正当なら何をすればいいか」を具体的なコマンドや設定変更として、デスクトップ通知本文（末尾の `→` 行）とログの `details.recommended_action` 双方に含めます（`jq` 等で機械的に取り出すことも可能）。対象は `unknown_inbound_connection`（未知IPからの侵入） / `unknown_outbound_connection`（egress/リバースシェルの疑い） / `suspicious_root_process`（不審なroot権限プロセス） / `file_integrity_change`（重要ファイルの改ざん）の4種類。あくまで**提案**であり、遮断・kill・ホワイトリスト登録等の実行判断は常に利用者が行います（Loki Protection自身がプロセスkillや自動修復以上の対応を行うことはありません）
- `/var/log/loki-protection.log` へ JSON Lines 形式の構造化ログを出力（書き込み権限が無い場合は自動的にフォールバックし、ログ出力の失敗でデーモンが停止することはありません）
  - 検知イベントだけでなく起動メッセージや権限警告などの運用ログも JSON オブジェクトに包んで記録するため、**ファイルの全行が JSON として parse 可能**です（`event_type: "operational"` として区別）。`jq` 等でそのまま処理できます
  - **ログの多重化**: 全ログを `/dev/log` 経由で syslog/journald へも常時多重出力します（ベストエフォート）。ディスク容量枯渇やファイル権限変更などでログファイルへの書き込みが欠落しても、`journalctl` から loki-protection のエントリを確認できます（フィルタの具体的なタグは環境のjournald設定に依存するため、`journalctl | grep loki-protection` 等で確認してください）。`/dev/log` が存在しない環境（コンテナ等）では自動的にスキップされ、デーモンの起動は妨げられません
  - **ログのappend-only保護（`log_append_only`, 既定 `false`, opt-in）**: 有効化するとログファイルへ `chattr +a` を付与し、攻撃者による過去ログの削除・上書きを防ぐ。ローテーション時は自動的に一時解除→再付与する。詳細は「4. 安全に使うための注意事項」参照

## 2. 動作環境

- Kali Linux (Debian ベース)
- Python 3.9 以上
- root 権限での実行を前提（ネットワーク接続情報の取得・UFW操作・`/etc/shadow` の監視に必要）
- 依存ライブラリ: `psutil`, `watchdog`（標準コマンドとして `ufw`, `notify-send`, `loginctl` を利用）

## 3. インストール

```bash
sudo bash scripts/install.sh
```

このスクリプトは以下を行います。

1. `psutil` / `watchdog` を含む Python パッケージのインストール（`pip install -e .`）
2. `/etc/loki-protection/config.json` の作成（テンプレート: `config/config.example.json`）
3. systemd サービス `loki-protection.service` の登録（`systemctl enable`）

手動での操作は CLI からも可能です。

```bash
sudo loki-protection init-config                 # デフォルト設定ファイルを作成
sudo loki-protection install-service              # systemdサービスを登録
sudo systemctl start loki-protection               # 起動
sudo systemctl status loki-protection               # 状態確認
tail -f /var/log/loki-protection.log                # ログ確認
```

アンインストール:

```bash
sudo bash scripts/uninstall.sh
```

**環境によっては `sudo` の `secure_path` に `/usr/local/bin`（pipのインストール先）が含まれておらず、
`sudo loki-protection ...` が `command not found` になることがあります。** `install.sh` 自体は
インストール先を `sysconfig` から絶対パスで解決するためこの問題の影響を受けませんが、インストール後に
手動で `sudo loki-protection <サブコマンド>` を実行する際に同じ症状が出た場合は、次のいずれかで対処してください。

```bash
# 症状の確認
sudo bash -c 'echo $PATH'   # /usr/local/bin が含まれていなければ該当

# 対処1: 絶対パスで呼び出す
sudo /usr/local/bin/loki-protection status

# 対処2: sudoers の secure_path に /usr/local/bin を追加する（要 visudo）
```

## 4. 安全に使うための注意事項（必読）

- **`whitelist_ips` に、ペネトレーションテストのターゲットIPおよび自分の管理端末のIPを必ず設定してください。** 設定しない場合、正当な通信であっても未知のIPとして遮断される可能性があります。
- 既定で `protect_active_ssh_sessions_on_start: true` になっており、デーモン起動時点で接続中のSSHセッション元IPは自動的に保護されます。ただし **デーモン起動後に新しいIPからSSH接続する場合は、事前に `whitelist_ips` へ追加するか `auto_block` を無効化してください。**
- 誤って自分自身を遮断してしまった場合は、以下のコマンドで即座に解除できます（`unblock` は inbound自動遮断・egress自動遮断のどちらで遮断されたIPかを意識せず、両方向のルールを解除しようと試みます）。

  ```bash
  sudo loki-protection unblock <遮断されたIP>
  ```

- **一時的に特定のポートだけ通したい場合（例: 別の端末からKali上の簡易サーバへ動画を転送する）は、`whitelist_ips` に端末のIPを入れず、許可フローを使ってください。** UFWに手動で `allow` を足しても、自動遮断が先頭に挿入する送信元IP全体の `deny` が優先されるため通信できません（UFWは上から最初に一致したルールで決まります）。
- 自動遮断そのものを無効化したい場合は `config.json` の `network.auto_block` を `false` にしてください（検知・通知・ログ記録は継続されます）。
- **egress（出口）監視は既定で検知のみ**（`network.egress.auto_block: false`）です。Metasploit handler など、pentest 中の正当な外向き通信への接続先はあらかじめ `network.egress.whitelist_ips` に追加しておくとアラートが抑制されます。自動遮断を有効化する場合は誤検知の影響（自分の外向き通信が止まる可能性）を理解した上で `network.egress.auto_block: true` にしてください。
- `--dry-run` オプションを使うと、UFWコマンドを実際には実行せずログにのみ記録する動作確認ができます。

  ```bash
  sudo loki-protection run --dry-run
  ```

### default-deny inbound（`network.default_deny_inbound`, 既定 `false`, opt-in）を使う場合

「未知IPを検知してから遮断」ではなく「許可した送信元以外は最初から通さない」予防的な運用に切り替える機能です。**セルフロックアウトのリスクが最も高い機能なので、以下を必ず守ってください。**

- **事前に `sudo ufw enable` でUFWを有効化しておいてください。** UFWが無効な環境では「適用しても実際には何も強制されない」ため、Loki Protectionは安全側に倒して適用そのものをスキップし、Critical ログを残します（保護されていると誤認する方が危険なため）。
- 適用対象は `whitelist_ips` + `trusted_networks` + **起動時点でアクティブなSSHセッションの接続元IP** です。これらが1件も無い状態では、セルフロックアウト防止のため適用そのものを行いません。
- **IP/CIDRとして不正な設定エントリ（ホスト名や typo 等）は警告ログを残してスキップします**（デーモンは落ちません）。スキップの結果、許可対象が0件になった場合も上記と同じ理由で適用を中止します。
- 適用前に現在の UFW 設定ファイル（`/etc/ufw/user.rules` / `user6.rules` / `/etc/default/ufw` ── Debian/Kaliのufwパッケージでの標準的な配置。バックアップ方式のためファイル内容自体には依存しません）を `/etc/loki-protection/default-deny-backup/` へバックアップし、デーモン停止時（`systemctl stop` / `SIGTERM` / `SIGINT`）に**自動で原状復帰**します（復元に失敗した場合はバックアップとマーカーを保持し、次回の手動復旧に備えます）。**バックアップ自体に失敗した場合は、原状復帰の手段を失わないよう default-deny の適用そのものを中止します**（警告ログを確認してください）。
- `--dry-run` で実際にはUFWを変更せず、適用予定のコマンド一覧だけをログに出力して事前確認できます。
- **デーモンが `SIGKILL` 等で異常終了した場合、自動復元(`stop()`)が走らず default-deny が適用されたまま残ることがあります。** その場合は次のコマンドで手動復旧してください。

  ```bash
  sudo loki-protection restore-firewall
  ```

- 有効化するには `config.json` の `network.default_deny_inbound` を `true` にします。

### default-deny egress（`network.egress.default_deny_egress`, 既定 `false`, opt-in）を使う場合

T1-1のegress検知を「予防」に格上げする機能です。許可した宛先（`network.egress.whitelist_ips` + `whitelist_ips` + `trusted_networks`）以外への新規outbound接続を一切遮断します。**default-deny inboundとは逆に、DNS解決・apt update・NTPなど自ホストの通常のインターネット利用も含めて全て許可制になります。** 有効化する前に必ず理解してください。

- 有効化すると、DNSサーバ・パッケージミラー・pentestターゲット等、必要な宛先を **すべて** `network.egress.whitelist_ips` に明示しないとインターネットアクセスが機能しなくなります。まず `--dry-run` で影響範囲を確認することを強く推奨します。
- inbound同様、UFWが有効化されていない環境や許可宛先が1件も無い場合は適用しません。
- `network.default_deny_inbound` と `network.egress.default_deny_egress` は同じUFW設定ファイルを共有するため、**単一のバックアップ/復元**で両方を管理します（両方同時に有効化しても安全です）。片方だけ有効化することも可能です。
- 復元手順・`--dry-run`・`restore-firewall` による手動復旧は default-deny inbound と共通です（上記参照）。
- 有効化するには `config.json` の `network.egress.default_deny_egress` を `true` にします。

### integrity.protection_mode（`"off"`（既定）/ `"immutable"` / `"restore"`, opt-in）を使う場合

`/etc/passwd` 等の重要ファイルへの変更を「検知」から「予防」に格上げする機能です。**`immutable` モードは正当な運用（鍵の追加やパスワード変更）まで一緒にブロックする副作用があるため、対象を絞って使ってください。**

- **`"immutable"`**: `watch_paths` の各パスへ `chattr +i` を付与し、書き換え自体をカーネルレベルで拒否します。
  - **`/root/.ssh` をディレクトリごと immutable にすると、新しい公開鍵の追加（`ssh-copy-id` 等）ができなくなります。** ディレクトリではなく特定ファイル（例: `/root/.ssh/authorized_keys` を明示的に `watch_paths` に追加）を対象にするなど、範囲を絞ることを推奨します。
  - `/etc/passwd` / `/etc/shadow` を immutable にすると、`useradd` / `passwd` 等の正当な管理操作も失敗するようになります。運用上必要な変更を行う際は、事前にデーモンを停止するか `watch_paths` から一時的に除外してください。
  - デーモン停止時（`systemctl stop` / `SIGTERM` / `SIGINT`）に**必ず `chattr -i` で解除**します。`SIGKILL` 等で解除が実行されなかった場合は、次のコマンドで手動復旧してください。

    ```bash
    sudo loki-protection unlock-files
    ```

- **`"restore"`**: 起動時に対象ファイルの内容をスナップショット（`/etc/loki-protection/integrity-backup/` にバックアップ、パーミッション `0600`）し、変更を検知するたびに自動でスナップショットの内容へ書き戻します。
  - **`/etc/passwd` / `/etc/shadow` は既定の `watch_paths` に含まれているため、`restore` を有効化すると `useradd` / `passwd` 等の正当な管理操作による変更も区別なく自動的に元へ戻されます。** 運用上必要な変更を行う際は、事前にデーモンを停止するか、変更したいパスを一時的に `watch_paths` から除外してください。
  - **ディレクトリは自動復元の対象外**です（`/root/.ssh` 等をディレクトリごと指定した場合、検知（アラート）は継続しますが自動復元は行われません。永続化対応は Loki Hearing (ai-edr) の役割）。個別ファイルを自動復元したい場合は、そのファイルパスを直接 `watch_paths` に追加してください。
  - スナップショットはデーモン再起動をまたいで維持されます（改ざん後に再起動すると、その時点の内容を新たな「正解」として上書きしてしまうことを防ぐため）。ベースラインをリセットしたい場合は `/etc/loki-protection/integrity-backup/` を手動で削除してから再起動してください。
- 有効化するには `config.json` の `integrity.protection_mode` を `"immutable"` または `"restore"` にします。

### 設定・ログの改ざん検知（T5-3）

- **`integrity.watch_config_file`（既定 `true`, opt-out）**: 実際に起動時 `--config` で読み込んだ設定ファイル自体を、他の `watch_paths` と同様に自動的に整合性監視対象へ加えます。手動で `watch_paths` に追加する必要はありません。
  - **`integrity.protection_mode` を `"restore"` にしている場合、config.json も自動復元の対象になります。** つまり `loki-protection whitelist add` 等でCLIから正当に書き換えても、次回の変更検知タイミングで起動時スナップショットへ巻き戻されます。運用上 `whitelist add/remove` を使う場合は、事前にデーモンを停止するか、`protection_mode` を `"off"`/`"immutable"` にしてください。
  - **`protection_mode` を `"immutable"` にしている場合、config.json も `chattr +i` の対象になります。** デーモン稼働中は `whitelist add/remove` 等の書き込みが失敗します（デーモン停止時に自動解除、または `sudo loki-protection unlock-files` で手動解除）。
  - 監視自体を無効化したい場合は `integrity.watch_config_file` を `false` にしてください。
  - **`protection_mode: "off"`（既定）でも検知自体は有効なため、`loki-protection whitelist add/remove` を実行するとCLIによる正当な変更でも「🔒 重要ファイルの変更を検知」Criticalアラートが1件発報されます。** `/etc/passwd` 等の既存の監視対象と同じ挙動（監視対象への変更は変更主体を問わず検知する）ですが、config.json はCLI自身が日常的に書き換えるファイルであるため、想定内のアラートである旨をあらかじめ把握しておいてください。デーモン稼働中に `whitelist add/remove` を使う場合は、このアラートが出ることを前提に運用するか、事前にデーモンを停止してください。
- **`log_append_only`（既定 `false`, opt-in）**: ログファイル（`log_path`）へ `chattr +a` を付与し、削除・過去分の上書きを防ぎます。
  - ローテーション（`RotatingFileHandler`、既定10MBごと）時はカーネルが append-only ファイルの rename・unlink を拒否するため、Loki Protection はアクティブなログファイルだけでなく、既にローテーション済みの世代ファイル（`.1`〜`.backupCount`。世代シフトの際にrenameまたは上書き削除の対象になるため）も含めて一時的に `-a` を外してからローテーションし、完了後に全世代へ `+a` を再付与します（2回目以降のローテーションでも欠けなく保護されます）。
  - `chattr` が利用できない環境（コマンド未インストール等）では警告ログを出して通常のログ出力は継続します（デーモンは停止しません）。
  - `CAP_LINUX_IMMUTABLE` 権限が必要です（`loki_protection/systemd/loki-protection.service` の `CapabilityBoundingSet` には既定で含まれています）。
  - 有効化すると、ログファイルの手動削除やローテーション世代数（`backupCount=5`）を超えた古いログの自動削除にも `chattr -a` の解除が必要になる点に注意してください。
  - **検証状況**: ユニットテストは `chattr` 呼び出し自体をモック化しているため、実際の `chattr -a`/`+a` とファイル rename の相互作用（append-onlyファイルのrename拒否・O_APPENDでの書き込み継続等）は、この開発環境にroot権限で稼働できる実機が無く検証できていません（T5-2の`systemd-analyze security`と同様の制約）。導入時は非本番環境で `sudo loki-protection run` を実際に動かし、10MBを超えるログ出力でローテーションを発生させ、`lsattr` で `.log` と `.log.1`〜`.5` すべてに `a` 属性が付与されることを確認してください。
- **`log_group_readable_group`（既定 `null`, opt-in）**: 指定したグループ名にログファイル（`log_path`）の所有グループを変更し、`0640`（グループ読み取り可）にします。ai-edr/Loki Watchtowerのような、root権限を持たない読み取り専用の外部ツールにログを渡すための対応です。
  - **既定は `null`（無効）で、従来通りログファイルはroot専有（`rw-------`）のままです。** 有効化するかどうかは利用者の判断に委ねます。
  - 有効化する場合、事前にグループを作成し、ログを読ませたいユーザーをそのグループに追加してください: `sudo groupadd loki-protection && sudo usermod -aG loki-protection <ユーザー名>`（反映にはログアウト/ログインが必要）。グループ名は任意（`log_group_readable_group` に指定した文字列がそのまま使われます）。
  - 指定したグループがOS側に存在しない場合は、権限変更をスキップして警告を標準エラーに出すだけで、デーモンの起動やログ出力自体は妨げません。
  - ローテーション（`RotatingFileHandler`）で新しいアクティブファイルが作られるたびに権限を再適用するため、ローテーション直後だけ権限が既定に戻ってしまうことはありません。`log_append_only` と併用可能です（`chattr +a` はファイルの rename/unlink を拒否するだけで、chown/chmod 自体は妨げません）。
  - **検証状況**: ユニットテストに加え、この開発環境（非root）で実際にログファイルを作成し、`0640` かつ指定グループへの所有グループ変更が反映されることを確認済みです（本番相当のroot起動での確認は上記append-onlyと同様に未実施ですが、rootは任意のグループへchownできるため、非rootでの検証よりも制約は緩くなります）。

### Loki Hearing (ai-edr) と併用する場合の推奨設定

同一ホストで Loki Protection と [Loki Hearing (ai-edr)](../Loki%20Hearing/) を併用する場合、役割分担は明確です:

| 領域 | 担当 |
|---|---|
| ネットワーク境界（IP遮断・inbound/egress・UFW） | **Loki Protection** |
| ホスト内挙動（プロセス kill/suspend・永続化削除・ファイル隔離・LLMトリアージ） | **Loki Hearing (ai-edr)** |

Loki Protection はプロセスを kill/quarantine しません（検知して ai-edr に委ねる想定）。ai-edr はネットワーク IP 遮断をしません。ただし双方が互いの正当な動作を「攻撃」と誤認する既知の摩擦点があるため、以下の除外設定を追加してください。

ai-edr は2つのコンポーネントに分かれており、root権限で動くのは **Layer1（`sensor_actuator`、Rustのコンパイル済みバイナリ）のみ** です。Layer2/3（`agent_controller`、Python `main.py`）はユーザー権限のsystemdユーザーサービスとして動く設計であり、rootでは動かないため、Loki Protectionの`process_monitor`（root起動プロセスのみ監査）の対象にはそもそも入りません。

- **ai-edr の Layer1（`sensor_actuator`のバイナリ、例: `ai-edr-agent-svc`）はプロセス名が `suspicious_names` に一致しないため通常はCritical化しませんが、環境によってはラッパースクリプト経由の起動でcmdlineが一致するケースもあるため、念のため除外設定を入れておくと安全です。**必ず ai-edr のエントリポイント（Layer1バイナリ）の絶対パス（例: `/opt/ai-edr/sensor_actuator/target/release/ai-edr-agent-svc`）を指定してください。** ベア文字列（例: `"ai-edr-agent-svc"`）は `cmdline` への部分一致で判定されるため、攻撃者が紛らわしいコマンドラインで検知を回避する抜け道になります。絶対パスであれば、攻撃者が ai-edr のインストール先に書き込める時点で既に侵害されているため実害は限定的です。ルート権限プロセス起動自体の info ログ（`log_all_root_spawns`）は無害なので、この除外後も継続して記録されます。
- **ai-edr が `/root/.ssh` 配下等を quarantine（ファイル移動）すると、Loki の整合性監視が「移動」を Critical 検知します。** `integrity.ignore_paths` に ai-edr の隔離先ディレクトリ（Linuxでは固定パス `/var/lib/ai-edr`、`sensor_actuator/src/platform.rs`の`state_dir()`）を追加してください。
- ai-edr の Layer1 root サービス起動を Loki が info ログに残すのは無害です（対処不要）。

`ignore_cmdline_substrings` / `ignore_paths` は単純な部分一致・前方一致で判定されるため、**エントリは可能な限り具体的に（絶対パスで）指定してください。** 曖昧なエントリは、そのままCritical検知に対する攻撃者側の抜け道になります。

```jsonc
{
  "process": {
    "ignore_paths": ["/opt/ai-edr"],
    "ignore_cmdline_substrings": ["/opt/ai-edr/sensor_actuator/target/release/ai-edr-agent-svc"]
  },
  "integrity": {
    "ignore_paths": ["/var/lib/ai-edr"]
  }
}
```

### イベント連携アダプタ（`event_export`, 既定 `false`, opt-in, T4-2）

Loki が検知したイベントを、ai-edr 等の外部ツールが取り込みやすい形（JSON Lines、メインログ
とは別ファイル）で出力するオプション機能です。

- **現状、ai-edr側には本アダプタの出力を取り込む受け口（ingest API等）は存在しません。** ai-edr の
  `control_api` はループバック限定・Bearerトークン認証というROADMAP記載の想定通りの実装ですが、
  実体は GUI（Tauriアプリ）向けの片方向API（`GET /status`, `GET /pending`, `GET /audit/tail`,
  `POST /pending/{id}/approve|deny`）であり、外部イベントの受信には対応していません。そのため
  本アダプタは **Loki Protection側の責務（取り込みやすい形で出力すること）のみ** を完結させます。
  ai-edr等の取り込み側の実装は、それぞれのツール側の対応を待ってください。
- 有効化すると、`event_export.min_severity`（既定 `"critical"`）以上のイベントのみを
  `event_export.output_path`（既定 `/var/log/loki-protection-events.jsonl`）へ1行1JSONで追記します。
  メインログ（`log_path`）と同じJSON Lines契約に従うため、`jq`や外部ツールでそのまま読み込めます。
- 連携出力の書き込みに失敗しても（ディスク容量枯渇等）警告ログを出すのみで、メインログ・
  デスクトップ通知・デーモン自体には一切影響しません。
- **メインログ（`RotatingFileHandler`使用）と異なり、この出力ファイル自体にはローテーション機能がありません。** 既定では `min_severity: "critical"` のみを出力するため増加量は少ない想定ですが、長期運用する場合はローテーション（`logrotate` 等）の設定は利用側の責任になります。
- 有効化するには `config.json` の `event_export.enabled` を `true` にします。

## 5. 設定ファイル (`/etc/loki-protection/config.json`)

```jsonc
{
  "scan_interval_sec": 1,
  "log_path": "/var/log/loki-protection.log",
  "log_append_only": false,                     // opt-in。trueでログファイルにchattr +aを付与(削除・改ざん防止)
  "log_group_readable_group": null,             // opt-in。グループ名を指定するとログを0640+そのグループ所有にする(Watchtower等の外部ツール向け)
  "network": {
    "enabled": true,
    "whitelist_ips": ["203.0.113.10"],       // 許可するターゲット/管理IP（単一IPまたはCIDR）
    "trusted_networks": ["127.0.0.0/8", "::1/128"],
    "monitored_ports_exclude": [22],          // 新規ポート監視から除外するポート
    "notify_loopback_listen": true,           // falseでlocalhost限定の非root待受のデスクトップ通知だけ抑制（ログは常時記録。外向き・root・所有者不明は通知）
    "auto_block": true,                        // UFWによる自動遮断の有効/無効
    "protect_active_ssh_sessions_on_start": true,
    "block_cooldown_sec": 300,
    "backend": "auto",                          // ESTABLISHED検出: "auto"|"psutil"|"conntrack"
    "egress": {
      "enabled": true,                          // 出口(egress/outbound)監視の有効/無効
      "whitelist_ips": [],                      // 出口通信を許可する宛先（単一IPまたはCIDR）
      "auto_block": false,                       // 未許可宛先への自動遮断（既定false=検知のみ）
      "notify": true,                             // falseで検知・ログは維持したままデスクトップ通知だけ抑制（普段使いデスクトップ向け）
      "default_deny_egress": false                // opt-in。trueでegressのdefault-denyを適用（要UFW有効化、要whitelist）
    },
    "authorized_flows": {                         // 許可フロー。`loki-protection allow-flow` で管理（状態はconfig.jsonに書かない）
      "enabled": true,
      "state_path": "/var/lib/loki-protection/authorized-flows.json",
      "default_ttl_sec": 3600,                    // 既定1時間
      "max_ttl_sec": 86400,                       // 上限24時間（これより大きい値を書いても86400に切り詰め）
      "reap_interval_sec": 30                     // デーモン内の補助回収スレッドの間隔
    },
    "default_deny_inbound": false               // opt-in。trueでinboundのdefault-denyを適用（要UFW有効化、要whitelist）
  },
  "integrity": {
    "enabled": true,
    "watch_paths": ["/etc/passwd", "/etc/shadow", "/root/.ssh"],
    "protection_mode": "off",                   // opt-in。"immutable"|"restore"（副作用はREADME参照）
    "ignore_paths": [],                         // ai-edrの隔離先等、除外するパス（前方一致）
    "watch_config_file": true                   // opt-out。config.json自体も改ざん検知対象に含める
  },
  "process": {
    "enabled": true,
    "suspicious_names": ["nc", "ncat", "bash", "python3", "..."],
    "log_all_root_spawns": true,
    "alert_on_suspicious_only": true,
    "ignore_paths": [],                         // ai-edr等の実行ファイルパス（前方一致）を除外
    "ignore_cmdline_substrings": ["/usr/local/bin/loki-protection"]  // 既定でLoki自身を自己検知から除外（cmdlineへの部分一致）
  },
  "notification": { "enabled": true },
  "event_export": {
    "enabled": false,                           // opt-in。trueでai-edr等向けのJSON Lines出力を有効化
    "output_path": "/var/log/loki-protection-events.jsonl",
    "min_severity": "critical"                  // "info"|"low"|"warning"|"critical"。この重要度以上のみ出力
  }
}
```

CLIからのホワイトリスト操作:

```bash
sudo loki-protection whitelist add 203.0.113.10
sudo loki-protection whitelist remove 203.0.113.10
sudo loki-protection whitelist list
```

## 6. CLIコマンド一覧

| コマンド | 説明 |
|---|---|
| `loki-protection run [--dry-run]` | デーモンをフォアグラウンドで起動 |
| `loki-protection init-config` | デフォルト設定ファイルを作成 |
| `loki-protection status` | 稼働状況を表示（PIDファイルは通常root専用のため、非rootで実行すると「稼働中の可能性があります」と表示されます。確実な状態確認には `sudo` を付けるか `systemctl status loki-protection` を使用してください） |
| `loki-protection block <IP>` | 指定IPを即座にUFWで遮断 |
| `loki-protection unblock <IP>` | 指定IPの遮断を解除（inbound/egressどちらの自動遮断ルールも解除を試みる） |
| `loki-protection whitelist add/remove/list <IP>` | ホワイトリスト管理 |
| `loki-protection allow-flow add <IP> <ポート> [--ttl 1h] [--comment ..]` / `remove` / `list` / `reap` | 許可フロー（単一の送信元IP+単一のTCPポートを期限付きで許可）の管理（要root）。`add` は回収timerが稼働していないと拒否される |
| `loki-protection allow-flow status` | 回収timerの死活を確認（稼働・最終実行・許可数。問題があれば終了コード1） |
| `loki-protection install-flow-reaper` | 期限切れ回収のsystemd timerを登録（要root。`allow-flow add` の前提） |
| `loki-protection test-notify` | デスクトップ通知の動作確認 |
| `loki-protection install-service` / `uninstall-service` | systemdサービスの登録/解除（要root） |
| `loki-protection restore-firewall` | default-deny inbound/egress適用中の異常終了からの手動復旧（要root） |
| `loki-protection unlock-files` | immutable保護適用中の異常終了からの手動復旧（要root） |

## 6.5 許可フロー（Authorized Flow）

### なぜ必要か

自動遮断は、未知のIPからのinbound接続を検知すると、そのIP**全体**への `deny` をUFWの先頭に挿入します。UFWは上から最初に一致したルールで判定するため、同じIPに対して `allow ... port 8765` を足しても、先頭の `deny from <IP>` が勝って通信できません（2026-10-02に、Windows端末からKaliの8765番へ動画を転送しようとして発生）。`whitelist_ips` に端末のIPを入れる方法は、そのIPからの**全ポートを無条件に信頼**してしまうため推奨しません。

### 仕様

- 許可の単位は「単一の送信元IP + 自ホスト側の単一TCPポート + 有効期限」です。CIDR・ポート範囲・全許可（`0.0.0.0` 等）は指定できません。
- 有効期限は必須で、**既定1時間・上限24時間**です（設定で緩められません）。
- 送信元IPと自ホスト側ポートの**両方が一致**したinbound接続だけが遮断の対象から外れます（`authorized_flow_connection` を重要度 `info` で記録、デスクトップ通知なし）。それ以外（同じIPの別ポート、別IPの同じポート、期限切れ）は従来の検知ポリシーで評価され、これまでどおり未知のIPとして遮断されます。許可フローを理由にした特別な遮断ルールや例外は増えません。
- 許可はUFWの `allow in proto tcp from <IP> to any port <ポート>`（コメント `loki-protection:flow:<ID>`）と、状態ファイル（`network.authorized_flows.state_path`、root専用 0600）の両方で管理します。状態は `config.json` に書かないため、設定ファイルの整合性監視アラートや `protection_mode` とは衝突しません。
- IPv4射影IPv6アドレス（`::ffff:a.b.c.d`）はIPv4に正規化して判定します（`trusted_networks` / `whitelist_ips` / SSHセッション保護にも同じ正規化が効くため、`::ffff:127.0.0.1` のような表記の信頼済みの相手が誤って遮断されなくなります）。

### 使い方

```bash
# 初回だけ: 期限切れ回収timerを登録（これが無いと allow-flow add は拒否されます）
sudo loki-protection install-flow-reaper

sudo loki-protection allow-flow add 192.168.40.39 8765 --ttl 1h --comment "VOD転送"
sudo loki-protection allow-flow list
sudo loki-protection allow-flow remove 192.168.40.39 8765     # 使い終わったらすぐ閉じる
```

- 同じ送信元IPに対する既存の自動遮断ルール（`deny from <IP>`）が残っていると、許可より先に評価されるため通信できません。`add` は検出して警告しますが、**自動では削除しません**。正当な通信と確認できたら `sudo loki-protection unblock <IP>` で解除してください。
- 同じ(IP, ポート)に再度 `add` すると、期限が延長されます。

### 期限が切れたあとにポートが開き続けないための設計

UFWのルールは再起動後も残るため、デーモンが止まっていても確実に閉じる仕組みが必要です。

| 場面 | 対策 |
|---|---|
| 期限が切れた（デーモン稼働中） | 状態ファイルの期限で**信頼は即時に失効**します。UFWルールはデーモン内の補助スレッド（既定30秒間隔）が閉じます |
| デーモン停止中・異常終了中・再起動後に期限が切れた | デーモンから**独立した** `loki-protection-flow-reaper.timer`（起動30秒後＋1分間隔）が `allow-flow reap` を実行して閉じます。**TTLちょうどに閉じる保証ではなく、デーモン停止中は期限切れ後も最大でおよそ1分15秒（timer周期60秒＋精度5秒＋実行10秒）UFWの許可ルールが開いたまま残りえます**（下の「回収の遅れと露出時間」）。`allow-flow add` はこのtimerが稼働していない場合は許可を作りません |
| デーモンの起動時・停止時 | 起動時と停止時にも期限切れを回収します |
| 状態ファイルが消えた・壊れた・他者が書き込める権限になった | 何も信頼しません（フェイルクローズ）。回収時は、状態に対応しない `loki-protection:flow:` タグ付きルールを**孤児として全て閉じ**、Criticalで通知します（状態ファイルは上書きしません） |
| ルールを閉じられなかった | 状態を残して次の回収で再試行し、Criticalで通知します。その間も信頼は失効したままです。`ufw delete` は一致するルールが無くても成功（終了コード0）を返すため、**削除のたびに `ufw status numbered` を読み直し、ルールが実際に消えたことを確認**してから成功とします（残っていれば失敗扱い） |
| `add` の途中で落ちた | 状態ファイル→UFWルールの順に作るため、「回収できないルールだけが残る」状態は作りません |

#### 回収の遅れと露出時間（仕様）

- **デーモンが動いている間**: 期限が切れた瞬間に、状態ファイル上の期限判定で信頼は失効します（`authorized_flow_connection` は記録されず、通常の検知ポリシーに戻る）。UFWルールはデーモン内の補助スレッドが `reap_interval_sec`（既定30秒）以内に閉じます。
- **デーモンが停止している間**: 監視そのものが止まっているため、UFWの許可ルールだけが残ります。独立timerが次に回るまで、**TTL経過後も最大でおよそ1分15秒**（周期60秒＋`AccuracySec` 5秒＋1回の実行10秒）許可ルールが開いたままになりえます。この値は `loki_protection/systemd/loki-protection-flow-reaper.timer` の値から導いており（`tests/test_authorized_flows.py` が突き合わせ、最悪位相のシミュレーションでも検証）、timerの周期を変えたら見積りも更新が必要です。
- 露出を小さくしたい場合は、TTLを必要最小限にし、使い終わったら `allow-flow remove` で即時に閉じてください。

#### 回収timer（reaper）自体が止まった場合の検知と復旧

独立timerが止まると、デーモンも止まっている間は誰も許可を閉じません。次の3つで検知・復旧します。
- **作成時の拒否**: `allow-flow add` は、timerが稼働していなければ許可を作りません。
- **heartbeat**: timerが回るたびに `<state_path>.reaper-heartbeat` に最終実行時刻を書きます。許可がある間にこれが3分（周期の3倍）更新されない、直近の回収で閉じられないルールがあった、または期限切れが3分以上残っている場合は、**デーモンが `authorized_flow_reaper_stalled`（Critical）で通知**します（回復時は `authorized_flow_reaper_recovered`）。許可が1件も無ければ何も通知しません。期限が来る前（TTLの途中）でも検知できます。
- **手動確認**: `sudo loki-protection allow-flow status` が、timerの稼働・最終実行・状態ファイル内の許可数を表示し、問題があれば終了コード1を返します（`allow-flow list` も警告を表示）。
- **復旧**: `sudo systemctl start loki-protection-flow-reaper.timer` → `sudo loki-protection allow-flow reap`（その場で回収） → `journalctl -u loki-protection-flow-reaper.service` で失敗原因を確認。それでも閉じられない場合は `sudo ufw status numbered` でタグ `loki-protection:flow:` のルールを確認し、`allow-flow remove <IP> <ポート>` で閉じます。
- **検知できないケース**: デーモンとtimerの**両方**が止まっている間は、通知する主体がいません（再起動時にデーモンが起動時回収を行うまで、または `allow-flow status` / `reap` を手で実行するまで解消されません）。TTLが最長24時間であることが上限です。`systemctl list-timers` で timer の稼働を定期的に確認してください。

#### ロールバック（状態ディレクトリは削除しない）

`/var/lib/loki-protection` ディレクトリ全体は削除しません（他の用途のファイルが入る可能性があるため）。この機能が作るファイルを名前で指定して退避・削除します。

```bash
# 1. 現状を記録し、許可を1件ずつ閉じる（UFWの許可ルールも削除される）
sudo loki-protection allow-flow list
sudo loki-protection allow-flow remove <IP> <ポート>
sudo ufw status numbered | grep 'loki-protection:flow:'      # 何も出なければOK

# 2. 回収timerを止めて、ユニットファイルを削除
sudo systemctl disable --now loki-protection-flow-reaper.timer
sudo rm /etc/systemd/system/loki-protection-flow-reaper.service /etc/systemd/system/loki-protection-flow-reaper.timer
sudo systemctl daemon-reload

# 3. 状態ファイルは削除せず退避し、ロックとheartbeatだけ名前を指定して削除（ディレクトリは残す）
sudo mv /var/lib/loki-protection/authorized-flows.json /var/lib/loki-protection/authorized-flows.json.rollback-$(date +%Y%m%d%H%M%S)
sudo rm -f /var/lib/loki-protection/authorized-flows.json.lock /var/lib/loki-protection/authorized-flows.json.reaper-heartbeat
```

systemdユニット（`loki_protection/systemd/`）はパッケージデータとして同梱されるため、非editable（wheel）の配備でも `install-service` / `install-flow-reaper` が動きます。`install-flow-reaper` は `systemctl` の `daemon-reload` / `enable --now` が失敗すると、エラーを表示して終了コード1で終わります。
旧版への戻しは、`/opt/loki-protection/releases/` に旧版のvenvを置いておけば、`current` の向きを戻して再起動するだけ（オフライン）で行えます。

コードを旧版へ戻す手順と、実機適用の段階ごとの成功判定・復旧方法は `docs/AUTHORIZED_FLOW_ROLLOUT.md`、開発環境と稼働環境の分離は `docs/DEPLOYMENT_SEPARATION.md` を参照してください。

制約と注意:
- 状態ファイルの期限は壁時計（UTC）で判定します。rootが時計を戻せば延長できますが、その権限があれば他の防御も無効にできるため脅威モデル外です。
- 回収は `ufw delete allow in proto tcp from <IP> to any port <ポート>`（コメント指定なし）を実行します。ufwはコメントを照合に使わないため、**同じ仕様の手動ルールは、コメントの有無・内容にかかわらず一緒に閉じられます**（`ufw/common.py` の `Rule.match` と `backend_iptables.py` の削除処理を読んで確認）。送信先IPを指定したルール（例: `192.168.40.118 8765/tcp ALLOW IN 192.168.40.39`）など、仕様が違うルールは触りません。孤児ルールとして扱うのは `loki-protection:flow:` タグ付きのものだけです。
- `default_deny_inbound` / `default_deny_egress` を有効にしている場合は、停止時のUFWバックアップからの復元で、実行中に追加した許可ルールが巻き戻ることがあります（巻き戻る方向は閉じる側なので安全側ですが、状態ファイルとは一時的にずれます）。
- Loki KillSwitchは `allow out` ルールと outgoing の既定ポリシーのみを、自分が記録した仕様で管理するため、`allow in` の許可フローとは重なりません。

## 7. 非機能要件

- **低負荷**: 各監視モジュールは `scan_interval_sec`（既定1秒）ごとにスリープを挟んで実行され、CPU使用率・メモリ消費を抑えています。
- **依存関係の最小化**: 外部ライブラリは `psutil` と `watchdog` のみ。遮断・通知は標準コマンド（`ufw`, `notify-send`）に委譲しています。
- **堅牢性**: 各監視スレッドのループは try-except で保護されており、パースエラーや権限不足などの想定外の例外が発生してもデーモン全体が停止することはありません（開発時に、非root環境で `/root/.ssh` へのアクセス権限エラーによりスレッドがクラッシュする不具合を発見し修正済みです）。
- **死活監視・自動復帰（T5-1、tamper resistance）**: systemdサービスは `Restart=always` + `WatchdogSec=30` で構成されています。
  - **`systemctl stop` / `restart`（SIGTERM）はクリーン停止として扱います**: 停止時の後始末（default-deny復元・`chattr -i` 解除・許可フローの回収・`daemon_stop`・PID/マーカー削除）が走ります。以前のコードは、シグナルハンドラが停止フラグを先に立てるため後始末が即returnで飛ばされ、再起動のたびに次の起動が `daemon_unclean_restart`（Critical）と誤判定されていました（`tests/test_daemon.py` に回帰テストあり）。
  - **SIGKILL・OOM-kill等で強制終了した場合**: systemdが自動的にプロセスを再起動します（`RestartSec=5`）。再起動後、デーモンは前回の停止が正常（`systemctl stop`/`SIGTERM`）でなかったことをディスク上のマーカー（`/run/loki-protection.alive`）から検知し、`event_type: "daemon_unclean_restart"` の **Critical アラート**をログ・デスクトップ通知の両方に残します。
  - **プロセス全体がフリーズした場合**（カーネルレベルのデッドロック等でメインスレッドごと停止した場合）: `Type=notify` + `WatchdogSec=30` により、デーモンが15秒ごとに送るハートビート（`sd_notify(WATCHDOG=1)`）が30秒間途絶えるとsystemdが強制終了→自動再起動し、上記と同じCriticalアラートが記録されます。systemd管理下でない場合（`sudo loki-protection run` の直接起動等）は自動的に無効化され、通常通り動作します。
    - **既知の制約**: このハートビートはメインスレッド（0.5秒スリープループ）から送信されるため、個々の監視スレッド（NetworkMonitor等）だけが内部でハング（例: `psutil` 呼び出しが永久にブロックする等）した場合は検知できません（メインスレッド自体は動き続けているため）。スレッド単位のハング検知（各スレッドの最終応答時刻を追跡し、いずれかが停止したらハートビートを止める等）は未実装で、将来の改善候補です。
  - **手動検証手順**:
    ```bash
    sudo systemctl start loki-protection
    sudo kill -9 $(cat /run/loki-protection.pid)
    sleep 6   # RestartSec=5 経過を待つ
    sudo systemctl status loki-protection      # Active: active (running) に復帰していること
    sudo journalctl -u loki-protection -n 20   # daemon_unclean_restart のCriticalログを確認
    ```

- **systemdサービスのハードニング（T5-2）**: `loki_protection/systemd/loki-protection.service` に以下のサンドボックス設定を適用しています。
  - `NoNewPrivileges=true`（root実行と両立: 既に持つroot権限は制限されず、setuidバイナリ経由の権限追加取得のみを禁止）
  - `ProtectSystem=full`（`/usr`, `/boot`, `/efi`, `/etc` を読み取り専用化）+ `ProtectHome=read-only`（`/home`, `/root`, `/run/user` を読み取り専用化）
  - `ReadWritePaths=/etc/loki-protection /etc/passwd /etc/shadow -/etc/ufw -/root/.ssh`（Loki Protection自身の設定・UFWルールファイル・既定の`protection_mode: immutable`対象への書き込みに必要な範囲のみ許可。`/etc/ufw`と`/root/.ssh`は`-`プレフィックスにより、ufw未インストールやSSH鍵未作成でパスが存在しない環境でも起動失敗にならないようにしています）
  - `ReadWritePaths=-/run/user`（デスクトップ通知はログイン中ユーザーのD-Busソケット `/run/user/<uid>/bus` への接続を必要としますが、`ProtectHome=read-only` は `/run/user` も読み取り専用にし、読み取り専用マウント上のUNIXソケットへは接続自体が失敗するため、通知経路のためだけに個別に書き込み許可しています）
  - `CapabilityBoundingSet`をUFW操作(`CAP_NET_ADMIN`/`CAP_NET_RAW`)・immutable制御(`CAP_LINUX_IMMUTABLE`)・保護ファイル読み取り(`CAP_DAC_OVERRIDE`/`CAP_DAC_READ_SEARCH`)・プロセス監査(`CAP_SYS_PTRACE`)・`chattr`のUID非依存動作(`CAP_FOWNER`)・デスクトップ通知のUID切り替え(`CAP_SETUID`/`CAP_SETGID`/`CAP_AUDIT_WRITE` ── 通知は `runuser -u <ログインユーザー> -- notify-send` で実行するため、これらが無いと通知が全て静かに失敗します)に必要な最小限へ絞り込み
  - `AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE`: `CapabilityBoundingSet` に含めるだけでは、`NoNewPrivileges=true` 下で fork/exec される通知用の子プロセス（`runuser`）がこれらのcapabilityを実効的に行使できず `runuser: cannot set user id: 許可されていない操作です` で失敗することが実機検証で判明したため、明示的に Ambient として付与している（詳細は [docs/ROADMAP.md](docs/ROADMAP.md) T7-6）
  - `ProtectKernelModules` / `ProtectKernelTunables` / `ProtectKernelLogs` / `ProtectControlGroups` / `RestrictSUIDSGID` / `LockPersonality` / `UMask=0077` を有効化（既知の副作用がほぼない標準的な追加ハードニング）
  - **`MemoryDenyWriteExecute` は既定でコメントアウトしています**（CPythonのネイティブ拡張と衝突する既知の報告があり、この開発環境では実機検証ができなかったため）。有効化する場合は必ず実機で動作確認してください。
  - **検証状況**: `systemd-analyze verify` によるユニットファイルの構文検証、および `systemd-analyze security --offline=true` による静的な露出度解析はこの開発環境で実施済みです（結果: `Overall exposure level: 6.3 MEDIUM` ── UFW操作・ファイル整合性監視・immutable制御に必要な権限を意図的に残しているため、最大限厳格な設定より露出度は高めですが、これは機能要件との明示的なトレードオフです）。実機のKali Linux（systemd管理下）での動作確認により、デスクトップ通知は上記の `AmbientCapabilities` 追加で正常に表示されることを確認済みです。**ただし、inbound自動遮断・整合性監視・chattr（immutable/restoreモード）等、その他の機能のsystemdサービスとしての動作確認はまだ行えていません。** 導入時は必ず以下の手順で実機検証してください。
    ```bash
    sudo systemctl daemon-reload
    sudo systemd-analyze security loki-protection.service   # 静的な露出度スコアを確認（インストール後の実ユニットに対して）
    sudo systemctl restart loki-protection
    sudo systemctl status loki-protection    # Active: active (running) であること
    # 各モジュールが実際にサンドボックス内で動作することを確認:
    #  - inbound自動遮断: 未許可IPからの接続を模擬し、UFWルールが実際に反映されるか
    #    （CAP_NET_ADMIN + /etc/ufw のReadWritePaths検証）
    #  - 整合性監視: /etc/passwd 等への変更検知が動作するか
    #  - protection_mode: immutable を使う場合: chattr +i が実際に成功するか
    #  - デスクトップ通知: Criticalアラート発生時に通知が表示されるか
    #    （/run/user/<uid>/bus への到達性の検証。ProtectHome=read-onlyの影響を最も受けやすい経路）
    ```

## 8. プロジェクト構成

```
loki_protection/
  cli.py               CLIエントリポイント
  daemon.py            全モジュール統合・シグナルハンドリング
  config.py            設定の読み込み/保存
  logging_utils.py     JSON構造化ログ
  alerting.py          デスクトップ通知 + ログ出力
  event_export.py       外部ツール（ai-edr等）向けのオプトインJSON Lines出力アダプタ
  firewall.py          UFW連携コントローラ
  network_monitor.py   モジュールA: ポート監視・inbound/egress検知・自動遮断
  conntrack_backend.py モジュールA: conntrackイベント購読バックエンド（任意・自動フォールバック）
  default_deny.py       モジュールA: default-deny inbound/egress適用（opt-in・dry-run・自動原状復帰）
  authorized_flows.py   モジュールA: 許可フロー（単一IP+単一ポートの期限付き許可・期限切れ回収）
  net_utils.py          IPv4射影IPv6アドレスの正規化
  integrity_monitor.py モジュールB-1: ファイル整合性監視
  file_protection.py    モジュールB-1: immutable/restore予防オプション（opt-in）
  process_monitor.py   モジュールB-2: root権限プロセス監査
  process_context.py   不審なrootプロセスの通知に載せる、起動元・場所などの調査
  sd_watchdog.py        systemd死活監視連携（sd_notify, クラッシュマーカー）
config/config.example.json  設定ファイルのテンプレート
loki_protection/systemd/loki-protection.service
loki_protection/systemd/loki-protection-flow-reaper.service, .timer   許可フローの期限切れ回収（デーモンから独立）
scripts/install.sh, uninstall.sh
tests/                 単体テスト（pytest）
```

## 9. 今後の強化計画（ロードマップ）

本ツールは現状「検知・事後対応型」です。予防型へ近づけ多層防御を強化していくための
実装ロードマップを [docs/ROADMAP.md](docs/ROADMAP.md) にまとめています
（出口/リバースシェル対策、default-deny、Loki Hearing (ai-edr) との役割分担・連携など）。

また、コードレビューで確認したものの設計判断・優先度の理由で見送った**既知の制限**
（restore モードのベースライン更新手段、`suspicious_names` 完全一致による亜種の見逃し、
SSH保護のポート22固定、OS再起動を跨ぐ異常終了の検知不可、`status` のPID再利用誤判定）を、
将来の改善タスクとして同ドキュメントの **Phase 7** に実装方針・受け入れ条件つきで記録しています。

なお、**systemd配下でのデスクトップ通知**は実機検証により `NoNewPrivileges=true` と `sudo`
（setuidビット依存）の組み合わせで通知が失敗する不具合が見つかり、`runuser`（setuid非依存）
への置き換えで修正済みです（詳細は [docs/ROADMAP.md](docs/ROADMAP.md) T7-6 参照）。

## 10. テスト

```bash
python3 -m pip install -e .
python3 -m pip install pytest
python3 -m pytest tests/ -v
```

### レッドチーム・シナリオのテスト（T6-1）

`tests/test_redteam_scenarios.py` に、代表的な攻撃シナリオごとの検知/遮断ロジックを
回帰確認するテストがあります（「守れているつもり」を排し、退行を検知するのが目的）。

- **bind shell**: 新規listenポートの検知（低重要度）→ 未知IPからの接続を検知・自動遮断
- **reverse shell**（T1-1の回帰）: 未知の宛先への outbound 接続を egress で検知（`auto_block`有効時は自動遮断も確認）
- **認証情報窃取**: `/etc/shadow` 相当ファイルの変更検知（実ファイルシステム・実watchdogスレッドを使用）+ 窃取データ送信を模した outbound 接続の検知
- **永続化**: `authorized_keys` への追記検知、かつ Loki Protection 自身がファイルを削除・隔離・書き換えしないこと（対処は Loki Hearing (ai-edr) へ委譲する設計であることの確認）

**制約**: これらは検知/遮断の**ロジック**を検証するテストです。実際のDocker/VM隔離環境で
bind/reverseシェルを起動し、実OSのUFW・conntrack・chattr操作まで通しで検証すること
（ROADMAP T6-1が本来想定する「隔離環境での自動再現」）は、この開発環境にroot権限で
稼働できる実機が無いため行えていません。CI等、より実機に近い環境が用意できた場合は、
Docker/VM上での実プロセス（実際の`nc`リスナー等）を使った検証に拡張することを推奨します。

### 許可フローのテスト

`tests/test_authorized_flows.py`（入力検証・状態ファイル・UFWルールの開閉・期限切れ回収）と、
`tests/test_network_monitor.py` の `NetworkMonitorAuthorizedFlowTest` /
`NetworkMonitorIPv4MappedTrustTest`（2026-10-02の誤遮断の再現、同じIPの別ポート・別IPの同じポート・
期限切れ・状態破損での遮断継続、IPv4射影表記の信頼判定）で固定しています。UFWは実機に触れない
代役（`FakeFirewall`）で模しています。

**制約（未検証）**: systemd timer/serviceの実機での動作と、実UFWに対する `allow in proto tcp ... port` の
追加・削除は、この開発環境のテストでは実行していません（UFWは代役で模しています）。次の2点は、実行では
なく**インストール済みufwのPythonソースを読んで**確認しました: (1) 通常の `ufw status` は incoming ルールの
`IN` を省略し `numbered` のときだけ `ALLOW IN` と表示する（そのため `list_rules()` は `numbered` を使い、
パーサは両形式を読む。テストの行はufw自身の整形式から生成）、(2) `ufw delete` はコメント指定なしなら
コメント付きの同一仕様ルールも削除し、一致するルールが無ければメッセージだけ出して終了コード0で終わる
（そのため削除後に再読み込みで確認する）。実機適用時に手順で確認してください。

### 誤検知（false positive）の回帰スイート（T6-2）

`tests/test_false_positive_regressions.py` に、正当な pentest 操作（Metasploit、nmap、
自分のSSH）で誤爆しないことを固定化するテストがあります。

- **自分のSSH**: 起動時のアクティブSSHセッション保護（`protect_active_ssh_sessions_on_start`）、
  および `whitelist_ips` に明示登録した管理用IPのどちらでも、セルフロックアウトが起きないこと
- **nmap**: `trusted_networks`/`whitelist_ips` に登録済みの監査元ホストから複数ポートへの
  スキャンを受けても誤遮断しないこと
- **Metasploit**: `egress.whitelist_ips` に登録した自分のハンドラ（C2インフラ）宛の通信は
  検知自体が発生しないこと。**未登録の場合でも `egress.auto_block` の既定値 `false` により、
  検知（可視化）はするが接続そのものは妨げないこと**（この既定値は「pentest中の正当な外向き
  通信を誤って止めない」ための意図的な設計であり、誤検知ではありません）

**方針**: 「正当」の判定根拠は常に Loki が持つ信頼メカニズム（`trusted_networks` /
`whitelist_ips` / `egress.whitelist_ips` / 起動時アクティブSSHセッション保護）のみです。
通信内容の振る舞いから「無害そうだ」と推測して検知そのものを黙らせるテストは意図的に
含めていません（それは検知ロジックの後退であり、T4-1で修正した `ignore_cmdline_substrings`
のベア文字列評価回避策と同種の失敗パターンになるため）。
