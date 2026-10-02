# 許可フロー（Authorized Flow）の実機適用手順

この文書は、`feature/authorized-flow`（タグ `authorized-flow-impl-1` 以降）の実装を、稼働中のKali
（`loki-protection.service` が動いているホスト）へ段階的に適用する手順と、各段階の**成功判定**・
**失敗時の復旧方法**をまとめたものです。**各段階はHiroの承認が必要な区切り（承認ゲート）**で、
承認なしに次へ進みません。この文書自体は何も実行しません。

## 前提と不変条件

- 稼働側の作業ツリー（`~/projects/Loki-Protection-for-Kali-Linux`）は、ブランチ
  `live/pre-authorized-flow`（旧コード、タグ `pre-authorized-flow` = `6644959`）に置いている。
  `/usr/local/bin/loki-protection` は editable install のため、この作業ツリーのコードを直接読む。
- 稼働中のデーモンは、メモリ上の旧コードで動いている。再起動するまで新コードは読まれない。
- **既存のUFWルールは、明示的に承認された1件を除いて変更しない**。特に次は**維持**する
  （対象の正体はHiroが別途確認する）:
  - `DENY IN 10.48.154.54` / `10.48.156.239` / `::ffff:10.48.138.170`
  - `DENY IN ::ffff:192.168.40.117`
  - `DENY IN ::ffff:127.0.0.1`
- 開発は稼働側の作業ツリーでは行わない（`docs/DEPLOYMENT_SEPARATION.md`）。

### UFW不変条件の確認（各段階の前後で実行）

```bash
# 段階の前に、現状を保存（rootだけが読める場所）。--noclobber相当で上書きしないよう段階番号を付ける
sudo sh -c 'umask 077; ufw status numbered > /root/ufw-before-stage<N>.txt'
# 段階の後に、保存と比べる。意図した差分（その段階が変えると明記した行）だけが出ること
sudo ufw status numbered | sudo diff /root/ufw-before-stage<N>.txt -
```

- `ufw status numbered` は読み取り専用。`diff` の出力が空なら、UFWは変わっていない。
- 番号は行の追加・削除でずれるため、比較は内容（`To`/`Action`/`From`/コメント）で見る。
- 保存ファイルにはIPアドレスが入る。`/root` 配下（0600）に置き、リポジトリやIssueに貼らない。

### UFWルールそのもののバックアップ（Stage 5以降の前に1回）

```bash
sudo cp -a /etc/ufw /root/ufw-backup-$(date +%Y%m%d%H%M%S)
```

`/etc/ufw/user.rules` と `user6.rules` が、ufwのルール本体。復旧が必要な場合に参照する。
（`default_deny_inbound` / `default_deny_egress` は現状無効。有効にしている場合は停止時の
バックアップ復元と相互作用するため、先に確認する。）

## Stage 0: 事前確認（実施済み・読み取りのみ）

2026-10-02に、UFW・サービスを変更せずに確認した事実:

| 項目 | 結果 |
|---|---|
| 稼働デーモン | `loki-protection.service` active、PID 1070、2026-09-21 17:47起動 |
| インストール済みunit | リポジトリの `systemd/loki-protection.service` とコメントを除いて同一 |
| `/var/lib/loki-protection` | 存在しない（初回の `allow-flow` が作成する） |
| `/opt/loki-protection` | 存在しない |
| 既存のtimer | `loki-*` のtimerは無い |
| Python / ufw | Python 3.14.7 / ufw 0.36.2 |
| ビルド環境 | setuptools・wheel・venv・pip・psutil・watchdog が利用可能（オフラインで wheel をビルドし、venv に非editableでインストールできることを、スクラッチ領域で確認済み） |
| 他ツールへの影響 | `~/projects` 配下の他リポジトリに `import loki_protection` は無い（システム全体のeditable解除の影響を受けない）。`loki-killswitch.service` は別パッケージ（`/usr/local/bin/loki-killswitch`、同じeditable方式）で、今回は触らない |
| 主unitの権限 | `ProtectSystem=full`、`ReadWritePaths` に `/etc/ufw` を含む、`CapabilityBoundingSet` に `CAP_NET_ADMIN` を含む |

## Stage 1: 新版の配備（`/opt` に置くだけ。まだ使わない）【承認ゲート】

目的: 新コードを、稼働側が**まだ参照しない**場所へ、非editableで置く。

```bash
# 開発側（一般ユーザー）: wheelを作り、チェックサムを控える
cd ~/projects/.worktrees/lp-authorized-flow
RELEASE_ID=$(git describe --tags --always)            # 例: authorized-flow-impl-1-5-gabc1234
python3 -m pip wheel --no-build-isolation --no-deps --no-index --wheel-dir /tmp/lp-dist .
sha256sum /tmp/lp-dist/loki_protection-*.whl

# 稼働側（root）: 一般ユーザーが書ける場所から直接インストールしない。root所有の場所へコピーして照合する
sudo install -d -m 0755 -o root -g root /opt/loki-protection/releases /root/lp-staging
sudo install -m 0644 -o root -g root /tmp/lp-dist/loki_protection-*.whl /root/lp-staging/
sudo sha256sum /root/lp-staging/loki_protection-*.whl      # 開発側の値と一致すること
sudo python3 -m venv --system-site-packages /opt/loki-protection/releases/$RELEASE_ID/venv
sudo /opt/loki-protection/releases/$RELEASE_ID/venv/bin/pip install --no-deps --no-index /root/lp-staging/loki_protection-*.whl
```

- **成功判定**（すべて）:
  1. 2つの `sha256sum` が一致。
  2. `/opt/loki-protection/releases/$RELEASE_ID/venv/bin/loki-protection --version` が `loki-protection 0.1.0`。
  3. `cd /tmp && /opt/loki-protection/releases/$RELEASE_ID/venv/bin/python -c "import loki_protection; print(loki_protection.__file__)"` が `/opt/loki-protection/releases/...` を指す（**作業ツリーやsystemのeditableを指していない**）。
  4. `/opt/loki-protection/releases/$RELEASE_ID/venv/bin/loki-protection --help` に `allow-flow` がある。
  5. `readlink /usr/local/bin/loki-protection` や `systemctl show loki-protection -p MainPID` が**変わっていない**（稼働側は無影響）。
- **失敗時の復旧**: 新規に作ったディレクトリだけを名前で指定して削除する。
  `sudo rm -r /opt/loki-protection/releases/$RELEASE_ID`（この段階では誰も参照していない。`readlink`
  で `current` がこれを指していないことを確認してから）。`/root/lp-staging` のwheelも名前指定で削除。
- UFW: **変更なし**（`diff` が空）。

## Stage 2: CLIの切替とeditableの解除【承認ゲート】

`/usr/local/bin/loki-protection` を、新版へのシンボリックリンクに替える。

> 重要: pipは editable install の記録（`RECORD`）にこのファイルを含めている。**先にファイルを
> 置き換えてからpip uninstallすると、新しいリンクが消える**。そのため、editableの解除と
> リンクの作成は**同じ段階で、この順に**行う。この間（数秒）はCLIが存在しないが、稼働中のデーモンは
> 影響を受けない（`Restart=always` の `RestartSec=5` があるため、万一その間に落ちても再試行される）。

```bash
ID_DIR=/opt/loki-protection/releases/$RELEASE_ID
sudo ln -sfn $ID_DIR /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current   # 原子的に切替
sudo cp -a /usr/local/bin/loki-protection /root/loki-protection.editable-script.bak
sudo python3 -m pip uninstall -y loki-protection        # 環境によっては --break-system-packages が必要（要検証）
sudo ln -s /opt/loki-protection/current/venv/bin/loki-protection /usr/local/bin/loki-protection
```

- **成功判定**（すべて）:
  1. `loki-protection --version` と `loki-protection allow-flow --help` が動く（一般ユーザーで可）。
  2. `cd /tmp && python3 -c "import loki_protection"` が**失敗する**（editableが外れている）。
  3. `sudo loki-protection status` が「稼働中」。`systemctl show loki-protection -p MainPID,ActiveState` が不変（PID 1070、active）。
  4. `ls /usr/local/lib/python3*/dist-packages | grep -i loki_protection` が空。
- **失敗時の復旧**: 旧editableを戻す。
  `sudo python3 -m pip install -e /home/loki/projects/Loki-Protection-for-Kali-Linux`（稼働側の作業ツリーは旧コード）。
  リンクだけ戻すなら `sudo rm /usr/local/bin/loki-protection && sudo cp -a /root/loki-protection.editable-script.bak /usr/local/bin/loki-protection`。
- UFW: **変更なし**（`diff` が空）。

## Stage 3: 回収timerの登録【承認ゲート】

```bash
sudo loki-protection install-flow-reaper
```

- **成功判定**（すべて）:
  1. `systemctl is-active loki-protection-flow-reaper.timer` が `active`、`systemctl list-timers loki-protection-flow-reaper.timer` に `NEXT` がある。
  2. 手動で1回実行: `sudo systemctl start loki-protection-flow-reaper.service` →
     `systemctl show loki-protection-flow-reaper.service -p Result,ExecMainStatus` が `Result=success` / `ExecMainStatus=0`。
  3. `journalctl -u loki-protection-flow-reaper.service -n 20 --no-pager` に `Read-only file system` や `Traceback` が無い（サンドボックス設定 `ProtectSystem=full`・`ReadWritePaths` が効くかの確認。**この設定は実機で未検証**）。
  4. `sudo loki-protection allow-flow status` が終了コード0（`echo $?`）。`/var/lib/loki-protection/authorized-flows.json.reaper-heartbeat` が作られ、`ok: true`。
  5. UFW `diff` が空（許可が1件も無いので、回収は何も変えない）。
- **失敗時の復旧**:
  ```bash
  sudo systemctl disable --now loki-protection-flow-reaper.timer
  sudo rm /etc/systemd/system/loki-protection-flow-reaper.service /etc/systemd/system/loki-protection-flow-reaper.timer
  sudo systemctl daemon-reload
  sudo rm -f /var/lib/loki-protection/authorized-flows.json.reaper-heartbeat      # 名前を指定して削除（ディレクトリは消さない）
  ```
- サンドボックスで失敗した場合は、`systemd/loki-protection-flow-reaper.service` の `ReadWritePaths` を直して再登録する（デーモンには影響しない）。

## Stage 4: デーモンの再起動（新コードの読み込み）【承認ゲート】

> 再起動中（数秒）は監視が止まる。`Restart=always` と `WatchdogSec=30` がある。

```bash
sudo sh -c 'umask 077; ufw status numbered > /root/ufw-before-stage4.txt'
sudo systemctl restart loki-protection
```

- **成功判定**（すべて）:
  1. `systemctl show loki-protection -p ActiveState,SubState,NRestarts,MainPID` が `active`/`running`、`NRestarts=0`、PIDが新しい。
  2. `sudo grep "許可フロー(Authorized Flow)を有効化しました" /var/log/loki-protection.log | tail -1` に、再起動直後の時刻の行がある（**新コードが実際に読まれた証拠**）。
  3. 同ログに `daemon_start` があり、`Traceback`・`デーモンが異常終了` 系の行が無い。
  4. UFW `diff` が空。10.48.x.x / 192.168.40.117 / `::ffff:127.0.0.1` のdenyが残っている。
  5. 5分間 `systemctl is-active loki-protection` が `active` のまま（再起動ループになっていない）。
- **失敗時の復旧**: 旧版へ戻す。
  1. `sudo rm /usr/local/bin/loki-protection && sudo python3 -m pip install -e /home/loki/projects/Loki-Protection-for-Kali-Linux`（旧editable。リンクの作り直しは Stage 2 の復旧参照）。
  2. `sudo systemctl restart loki-protection` → 上の成功判定1・3を確認。
  3. 通信が止まった場合は `playbooks/network-down.md`（`loki-incident-response`）の break-glass 手順。

## Stage 5: 既存denyの解除（192.168.40.39のみ）と許可フローの作成【承認ゲート】

> 既存の自動遮断ルールを削除する。**対象は `192.168.40.39` の1件だけ**。ほかのdenyは触らない。

```bash
sudo sh -c 'umask 077; ufw status numbered > /root/ufw-before-stage5.txt'
sudo cp -a /etc/ufw /root/ufw-backup-$(date +%Y%m%d%H%M%S)
sudo loki-protection unblock 192.168.40.39
sudo loki-protection allow-flow add 192.168.40.39 8765 --ttl 1h --comment "VOD転送"
```

- **成功判定**（すべて）:
  1. UFW `diff`: **消えたのは `DENY IN 192.168.40.39` の1行だけ**、増えたのは
     `8765/tcp ALLOW IN 192.168.40.39 # loki-protection:flow:<ID>` の1行だけ。ほかは不変。
  2. `sudo loki-protection allow-flow list` に `192.168.40.39 -> 8765/tcp` が `[有効]`、期限が約1時間後。
  3. Surface（`192.168.40.39`）から `Test-NetConnection 192.168.40.118 -Port 8765` が `TcpTestSucceeded: True`。
  4. **6分以上後**（自動遮断の記憶 `block_cooldown_sec` = 300秒を超えたあと）にもう一度 `True`。
  5. `sudo grep "192.168.40.39" /var/log/loki-protection.log | tail` に `authorized_flow_connection` があり、**新しい `unknown_inbound_connection` が無い**。
- **失敗時の復旧**:
  ```bash
  sudo loki-protection allow-flow remove 192.168.40.39 8765
  sudo ufw insert 1 deny from 192.168.40.39 to any comment loki-protection:auto-block     # 解除したdenyを戻す
  ```
  バックアップ `/root/ufw-backup-*/user.rules` と `ufw status numbered` の保存を突き合わせて確認する。
- 実機で行わないこと: 「同じIPの別ポート」「別IP」など、遮断されるべき通信の負のテストは、実機の `192.168.40.39` で
  行わない（本物の自動遮断が発動し、Surfaceを再度遮断してしまう）。これらはユニットテストで検証している。

## Stage 6: 独立reaperの受け入れテスト（デーモン停止を伴う）【承認ゲート】

目的: デーモンが止まっていても、独立timerだけで期限切れのUFWルールが閉じることを確認する。

> **この間、デーモンは停止している（約4〜5分）。自動遮断が働かない**。信頼できるネットワークで、
> 短時間に限って行い、成功・失敗にかかわらず**必ずデーモンを再起動する**。

```bash
sudo loki-protection allow-flow add 192.168.40.39 8765 --ttl 2m --comment "reaper受け入れテスト"
sudo systemctl stop loki-protection            # ここからデーモン停止
# TTL(2分) + 最大の遅れ(約1分15秒) + 余裕 = 約4分待つ
sudo ufw status numbered | grep 'loki-protection:flow:'    # 4分後に何も出ないこと
sudo systemctl start loki-protection           # 必ず再起動
```

- **成功判定**（すべて）:
  1. 期限（2分）+ 90秒以内に、`ufw status numbered` から `loki-protection:flow:` のルールが消える（仕様の最大露出 約1分15秒 以内）。
  2. `journalctl -u loki-protection-flow-reaper.service --since "10 min ago" --no-pager` に、その回で許可を閉じた記録がある。
  3. `sudo loki-protection allow-flow status` が終了コード0、heartbeatが新しい。
  4. 再起動後 `systemctl is-active loki-protection` が `active`。
- **失敗時の復旧**（デーモンは**先に起動**してから調べる）:
  1. `sudo systemctl start loki-protection`
  2. `sudo loki-protection allow-flow reap`（その場で回収） → `sudo loki-protection allow-flow remove 192.168.40.39 8765`
  3. `journalctl -u loki-protection-flow-reaper.service` で原因を確認（サンドボックスの書き込み拒否、ufw実行権限など）。
  4. 閉じられなければ `ufw status numbered` でタグ付きルールを確認し、手動で削除（仕様を指定: `sudo ufw delete allow in proto tcp from 192.168.40.39 to any port 8765`）。

## Stage 7: reaper停止の検知の受け入れテスト（timer停止を伴う）【承認ゲート】

目的: timerが止まったとき、デーモンが気付いて通知することを確認する。

```bash
sudo loki-protection allow-flow add 192.168.40.39 8765 --ttl 1h        # timerが稼働中のうちに作る（停止中は作れない）
sudo systemctl stop loki-protection-flow-reaper.timer
# 約4分待つ（heartbeat途絶3分 + デーモンの確認周期30秒 + 余裕）
sudo loki-protection allow-flow status ; echo "exit=$?"                 # exit=1
sudo systemctl start loki-protection-flow-reaper.timer
# 約2分待つ
sudo loki-protection allow-flow status ; echo "exit=$?"                 # exit=0
sudo loki-protection allow-flow remove 192.168.40.39 8765
```

- **成功判定**（すべて）:
  1. 停止後、約4分以内に `loki-protection.log` に `authorized_flow_reaper_stalled`（Critical）が**1件**出る（連打されない）。デスクトップ通知も出る。
  2. 停止中の `allow-flow status` が終了コード1で、問題として「heartbeat…更新されていません」を表示。
  3. timer再開後、`authorized_flow_reaper_recovered`（info）が出て、`status` が終了コード0に戻る。
- **失敗時の復旧**: 通知が出なくても、まず `sudo systemctl start loki-protection-flow-reaper.timer`。デーモンが
  生きているか（`systemctl is-active loki-protection`）、`reap_interval_sec` を確認する。許可は `allow-flow remove` で閉じる。

## Stage 8: 後始末【承認ゲート】

Surfaceでの転送が終わったら、許可を閉じる。手動で足した期限なしのルール `[7] temporary-vod-transfer` は、
許可フローで置き換えたうえで、**承認を得て**削除する。

```bash
sudo loki-protection allow-flow remove 192.168.40.39 8765
sudo sh -c 'umask 077; ufw status numbered > /root/ufw-before-stage8.txt'
# ルール [7] の仕様: 192.168.40.118 8765/tcp ALLOW IN 192.168.40.39（コメント temporary-vod-transfer）
sudo ufw delete allow in proto tcp from 192.168.40.39 to 192.168.40.118 port 8765
```

- **成功判定**: UFW `diff` で消えたのは `192.168.40.118 8765/tcp ALLOW IN 192.168.40.39` の1行だけ（コメント指定なしの
  `ufw delete` は、コメント付きの同一仕様ルールに一致する）。Surfaceから8765へ接続できなくなる。
- **失敗時の復旧**: `sudo ufw allow in proto tcp from 192.168.40.39 to 192.168.40.118 port 8765 comment temporary-vod-transfer`。

## 全体のロールバック

状態ディレクトリ `/var/lib/loki-protection` は**削除しない**。この機能のファイルを名前で指定して退避・削除する
（README「6.5 許可フロー」の「ロールバック」参照）。

```bash
# 1. 許可を閉じる（UFWルールも削除される）
sudo loki-protection allow-flow list
sudo loki-protection allow-flow remove <IP> <ポート>
sudo ufw status numbered | grep 'loki-protection:flow:'          # 何も出なければOK
# 2. timerを止めて、ユニットを削除
sudo systemctl disable --now loki-protection-flow-reaper.timer
sudo rm /etc/systemd/system/loki-protection-flow-reaper.service /etc/systemd/system/loki-protection-flow-reaper.timer
sudo systemctl daemon-reload
# 3. 状態ファイルは退避し、ロックとheartbeatだけ名前を指定して削除（ディレクトリは残す）
sudo mv /var/lib/loki-protection/authorized-flows.json /var/lib/loki-protection/authorized-flows.json.rollback-$(date +%Y%m%d%H%M%S)
sudo rm -f /var/lib/loki-protection/authorized-flows.json.lock /var/lib/loki-protection/authorized-flows.json.reaper-heartbeat
# 4. コードを旧版へ（Stage 4の失敗時の復旧と同じ）。旧editableへ戻し、デーモンを再起動
sudo rm /usr/local/bin/loki-protection && sudo python3 -m pip install -e /home/loki/projects/Loki-Protection-for-Kali-Linux
sudo systemctl restart loki-protection
# 5. 通信が止まったら playbooks/network-down.md の break-glass 手順
```

## 未検証のこと（実機で初めて分かる）

- 実機のufwでの `allow in proto tcp ... port` の追加・削除（ufwのソースは読んで挙動を確認したが、実行はしていない）。
- 回収timerのサンドボックス設定（`ProtectSystem=full` + `ReadWritePaths`）が、ufwの実行に十分か（Stage 3の成功判定3）。
- `pip uninstall` が環境の外部管理保護（PEP 668）で `--break-system-packages` を要求するか（Stage 2）。
- `--system-site-packages` のvenvが、システムのPython更新（マイナーバージョン変更）後も動くか（更新時は配備し直す）。
