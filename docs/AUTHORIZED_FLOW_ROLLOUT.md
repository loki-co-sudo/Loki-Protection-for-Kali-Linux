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

> **`sudo` でCLIを呼ぶときは絶対パス `/usr/local/bin/loki-protection` を使う。** このホストの `sudo` の `secure_path` に `/usr/local/bin` が無く、`sudo loki-protection` は `command not found` になる（2026-10-03のStage 3で確認。`scripts/install.sh` にも同じ注意がある）。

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

## 実施状況（2026-10-04時点）

| Stage | 状況 |
|---|---|
| 1〜4 | 完了。Stage 4 で、デーモンのSIGTERM停止時に後始末が飛ばされるバグ（旧コードから。INC-20261003-001）を発見 |
| 5 | **省略**（Surface連携が別の方法で解決したため。`192.168.40.39` のdeny・許可フローは作っていない） |
| 6・7 | 完了（テスト専用宛先 `192.0.2.1:65000`）。成功判定すべて通過 |
| 追加配備 | SIGTERM修正と、回収の `ufw status numbered` の自己誤検知の除外（INC-20261004-001）を含む `authorized-flow-impl-1-8-gc9576ad` を配備済み（`current`）。`previous` は動作確認済みの `authorized-flow-impl-1-3-g9ab1f94`、`pre-authorized-flow` のvenvも残している |
| 追加配備（2026-12-27） | 短命なlocalhost待受の所有者を補う `authorized-flow-impl-1-12-g0d7561a` をHiroが配備（`current`）。`previous` は `authorized-flow-impl-1-11-g26112a8`。15:04に再起動し、`active`・`NRestarts=0`、エラーの記録なし。短命な待受での通知の減り方は、隔離したネットワークでだけ確認し、実機では未確認 |
| 8 | **未判断**。手動ルール `[7] temporary-vod-transfer` と `192.168.40.39` のdenyは残っている。要否はひろが判断 |

`ufw allow` / `delete` を伴う許可の追加・回収が、プロセス監視にCritical通知を出すかは未確認（許可フローを実運用で使ったときに確認する）。

## Stage 一覧（実機への影響と承認）

| Stage | 目的 | 実機への影響 | 承認 | 失敗時の戻し方 |
|---|---|---|---|---|
| 0 | 読み取りのみの事前確認 | なし | 不要 | 不要 |
| 1 | 新版・旧版を `/opt` へ配置 | ファイル追加のみ。稼働側は参照しない | **必要** | 新規ディレクトリを名前指定で削除 |
| 2 | CLIのリンク切替・editable解除 | CLIの実体が変わる。デーモンは旧コードのまま稼働（以後の自動再起動は新コード） | **必要** | `current` を旧版へ戻しリンクを張り直す（オフライン） |
| 3 | 回収timerの登録 | systemd unit追加。UFWは変えない | **必要** | timer停止・unit削除 |
| 4 | デーモン再起動（新コード読込） | 監視が数秒止まる | **必要** | `current` を旧版へ戻し再起動 |
| 5 | 許可フロー作成・既存deny 1件の解除 | **UFW変更**（+1/-1行）。Surface→8765が通る | **必要** | `allow-flow remove` とdenyの再挿入 |
| 6 | 独立reaperの受け入れテスト | **デーモンを約4〜5分停止**。UFWは一時的に1行増減（テスト専用宛先） | **必要** | デーモンを先に起動→`reap`→`remove` |
| 7 | reaper停止検知の受け入れテスト | timerを数分停止。UFWは一時的に1行増減（テスト専用宛先） | **必要** | timerを起動→`remove` |
| 8 | 後始末（手動ルール[7]の削除） | **UFW変更**（-1行）。Surface→8765が閉じる | **必要** | `ufw allow ... comment temporary-vod-transfer` |

各Stageの前後でUFW不変条件の確認を行い、**承認なしに次のStageへ進まない**。いずれのStageも、開発側（本リポジトリの作業）からは実行しない。

## Stage 0: 事前確認（実施済み・読み取りのみ）

2026-10-02に、UFW・サービスを変更せずに確認した事実:

| 項目 | 結果 |
|---|---|
| 稼働デーモン | `loki-protection.service` active、PID 1070、2026-09-21 17:47起動 |
| インストール済みunit | リポジトリの `loki_protection/systemd/loki-protection.service`（旧コードでは `systemd/`）とコメントを除いて同一 |
| `/var/lib/loki-protection` | 存在しない（初回の `allow-flow` が作成する） |
| `/opt/loki-protection` | 存在しない |
| 既存のtimer | `loki-*` のtimerは無い |
| Python / ufw | Python 3.14.7 / ufw 0.36.2 |
| ビルド環境 | setuptools・wheel・venv・pip・psutil・watchdog が利用可能（オフラインで wheel をビルドし、venv に非editableでインストールできることを、スクラッチ領域で確認済み） |
| 他ツールへの影響 | `~/projects` 配下の他リポジトリに `import loki_protection` は無い（システム全体のeditable解除の影響を受けない）。`loki-killswitch.service` は別パッケージ（`/usr/local/bin/loki-killswitch`、同じeditable方式）で、今回は触らない |
| editableの実体（2026-10-03確認） | `/usr/local/lib/python3.13/dist-packages` と `python3.14/dist-packages` の両方に `__editable__.loki_protection-0.1.0.pth`・`__editable___loki_protection_0_1_0_finder.py`・`loki_protection-0.1.0.dist-info`（`loki_killswitch` も同じ構成。今回は触らない） |
| 外部管理保護（PEP 668） | `/usr/lib/python3.13/EXTERNALLY-MANAGED` と `python3.14/EXTERNALLY-MANAGED` が**存在する**。Stage 2 の `pip uninstall` は `--break-system-packages` が必要 |
| 主unitの権限 | `ProtectSystem=full`、`ReadWritePaths` に `/etc/ufw` を含む、`CapabilityBoundingSet` に `CAP_NET_ADMIN` を含む |

## Stage 1: 新版・旧版の配備（`/opt` に置くだけ。まだ使わない）【承認ゲート】

目的: 新コードと**ロールバック先の旧コード**の両方を、稼働側がまだ参照しない場所へ、非editableで置く。
旧版も置いておくのは、ロールバックを**オフライン・git/pip不要**（`current` の向き先を戻して再起動するだけ）に
するため（通信が止まっている状況こそロールバックが必要になる）。

> ビルドは、作業ツリーではなく**コミット済みの内容をエクスポートしたクリーンなディレクトリ**で行う。
> 作業ツリーには無視されている古い `build/lib` が残りうる（setuptoolsがwheelへ取り込む恐れがある）。

```bash
# 開発側（一般ユーザー）: コミット済みの内容だけからwheelを作り、チェックサムを控える
cd ~/projects/.worktrees/lp-authorized-flow
git status --short                                       # 空であること（未コミットの変更を配備しない）
NEW_ID=$(git describe --tags --always --dirty)           # 例: authorized-flow-impl-1-8-g1a2b3c4（-dirty が付いたら中止）
OLD_ID=pre-authorized-flow
WORK=$(mktemp -d)                                        # 一般ユーザー専用の作業場所
for pair in "new:HEAD" "old:pre-authorized-flow"; do
  name=${pair%%:*}; ref=${pair#*:}
  mkdir -p $WORK/$name && git archive $ref | tar -x -C $WORK/$name
  (cd $WORK/$name && python3 -m pip wheel --no-build-isolation --no-deps --no-index --wheel-dir $WORK/dist-$name .)
done
sha256sum $WORK/dist-new/*.whl $WORK/dist-old/*.whl
python3 -m zipfile -l $WORK/dist-new/*.whl | grep -E 'systemd/|authorized_flows'   # 新版: ユニット3本とauthorized_flows.pyがある
echo "WORK=$WORK NEW_ID=$NEW_ID"                         # 以降のroot側コマンドで使う値を控える

# 稼働側（root）: 一般ユーザーが書ける場所から直接インストールしない。root所有の場所へコピーして照合する
sudo install -d -m 0755 -o root -g root /opt/loki-protection/releases
sudo install -d -m 0700 -o root -g root /root/lp-staging/new /root/lp-staging/old
sudo install -m 0644 -o root -g root $WORK/dist-new/*.whl /root/lp-staging/new/   # wheelのファイル名は変えない（pipが名前を検証する）。新旧は別ディレクトリ
sudo install -m 0644 -o root -g root $WORK/dist-old/*.whl /root/lp-staging/old/
sudo sha256sum /root/lp-staging/new/*.whl /root/lp-staging/old/*.whl      # 開発側の値と一致すること
for pair in "$NEW_ID:new" "$OLD_ID:old"; do
  id=${pair%%:*}; name=${pair#*:}
  sudo python3 -m venv --system-site-packages /opt/loki-protection/releases/$id/venv
  sudo /opt/loki-protection/releases/$id/venv/bin/pip install --no-deps --no-index /root/lp-staging/$name/*.whl
done
```

- **成功判定**（すべて）:
  1. 開発側と `/root/lp-staging` の `sha256sum` が、新旧とも一致。
  2. 新旧どちらも `/opt/loki-protection/releases/<ID>/venv/bin/loki-protection --version` が `loki-protection 0.1.0`。
  3. 新旧どちらも `cd /tmp && /opt/loki-protection/releases/<ID>/venv/bin/python -c "import loki_protection; print(loki_protection.__file__)"` が `/opt/loki-protection/releases/...` を指す（**作業ツリーやsystemのeditableを指していない**）。
  4. 新版の `--help` に `allow-flow` と `install-flow-reaper` がある。**旧版の `--help` には無い**（取り違えていない確認）。
  5. 新版の `venv/lib/python3*/site-packages/loki_protection/systemd/` に `loki-protection.service`・`loki-protection-flow-reaper.service`・`loki-protection-flow-reaper.timer` がある（Stage 3 の `install-flow-reaper` が読むユニット。旧版には無いが、旧版では使わない）。
  6. `readlink /usr/local/bin/loki-protection` や `systemctl show loki-protection -p MainPID` が**変わっていない**（稼働側は無影響）。
- **失敗時の復旧**: 新規に作ったディレクトリだけを名前で指定して削除する。
  `sudo rm -r /opt/loki-protection/releases/$NEW_ID /opt/loki-protection/releases/$OLD_ID`（この段階では誰も参照していない。
  `/opt/loki-protection/current` はまだ存在しないはず）。`/root/lp-staging/new` と `/root/lp-staging/old` も名前指定で削除。
- UFW: **変更なし**（`diff` が空）。

## Stage 2: CLIの切替とeditableの解除【承認ゲート】

`/usr/local/bin/loki-protection` を、新版へのシンボリックリンクに替える。

> 重要1: pipは editable install の記録（`RECORD`）にこのファイルを含めている。**先にファイルを
> 置き換えてからpip uninstallすると、新しいリンクが消える**。そのため、editableの解除と
> リンクの作成は**同じ段階で、この順に**行う。この間（数秒）はCLIが存在しないが、稼働中のデーモンは
> 影響を受けない（`Restart=always` の `RestartSec=5` があるため、万一その間に落ちても再試行される）。
>
> 重要2: **この段階を終えた時点から、デーモンがクラッシュして自動再起動すると新コードを読む**
> （実質的に Stage 4 の再起動が「待機状態」になる）。Stage 2 の承認は、Stage 4 を含む心づもりで出す。
>
> 重要3: このホストは `EXTERNALLY-MANAGED`（PEP 668）が有効なので、`pip uninstall` には
> `--break-system-packages` が必要。editableは `python3.13` と `python3.14` の両方の
> `/usr/local/lib/python3*/dist-packages` にあるため、**両方のインタプリタで**解除する。

```bash
ID_DIR=/opt/loki-protection/releases/$NEW_ID
# 旧版(OLD_ID)も、ロールバック用に先にlinkを用意しておく（現行は新版）
sudo ln -sfn $ID_DIR /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current   # 原子的に切替
sudo ln -sfn /opt/loki-protection/releases/$OLD_ID /opt/loki-protection/previous.new && sudo mv -T /opt/loki-protection/previous.new /opt/loki-protection/previous
sudo cp -a /usr/local/bin/loki-protection /root/loki-protection.editable-script.bak   # 参考用（復旧は旧版venvで行う）
for py in python3.13 python3.14; do
  sudo $py -m pip uninstall -y --break-system-packages loki-protection || true      # 入っていない版は失敗してよい
done
sudo ln -sfn /opt/loki-protection/current/venv/bin/loki-protection /usr/local/bin/loki-protection
```

- **成功判定**（すべて）:
  1. `loki-protection --version` と `loki-protection allow-flow --help` が動く（一般ユーザーで可）。
  2. `cd /tmp && python3 -c "import loki_protection"` が**失敗する**（editableが外れている）。
  3. `sudo /usr/local/bin/loki-protection status` が「稼働中」。`systemctl show loki-protection -p MainPID,ActiveState` が不変（PID 1070、active）。
  4. `ls /usr/local/lib/python3.14/dist-packages | grep -i loki_protection` が空（`loki_killswitch` は**残る**のが正しい）。
     > 実機（2026-10-03）では、`python3.13` のインタプリタは既に無く（`/usr/bin/python3.14` のみ）、`/usr/local/lib/python3.13/dist-packages` に古いeditableの残骸だけがある。どのインタプリタも読まないので無害で、`pip uninstall` もできない（スクリプトは `command -v` で飛ばす）。残骸は放置してよい。
  5. `readlink /usr/local/bin/loki-protection` が `/opt/loki-protection/current/venv/bin/loki-protection`。
- **失敗時の復旧**（**オフライン**。旧版のvenvへ戻す）:
  ```bash
  sudo ln -sfn /opt/loki-protection/releases/$OLD_ID /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current
  sudo ln -sfn /opt/loki-protection/current/venv/bin/loki-protection /usr/local/bin/loki-protection
  ```
  デーモンの再起動が必要な場合は `sudo systemctl restart loki-protection`（旧コードで起動する）。リンクが消えた・壊れた場合は
  `sudo cp -a /root/loki-protection.editable-script.bak /usr/local/bin/loki-protection` でも戻せるが、
  editableを解除済みだと動かない（その場合は上のリンクを使う）。
- UFW: **変更なし**（`diff` が空）。

## Stage 3: 回収timerの登録【承認ゲート】

```bash
sudo /usr/local/bin/loki-protection install-flow-reaper
```

- **成功判定**（すべて）:
  1. `systemctl is-active loki-protection-flow-reaper.timer` が `active`、`systemctl list-timers loki-protection-flow-reaper.timer` に `NEXT` がある。
  2. 手動で1回実行: `sudo systemctl start loki-protection-flow-reaper.service` →
     `systemctl show loki-protection-flow-reaper.service -p Result,ExecMainStatus` が `Result=success` / `ExecMainStatus=0`。
  3. `journalctl -u loki-protection-flow-reaper.service -n 20 --no-pager` に `Read-only file system` や `Traceback` が無い（サンドボックス設定 `ProtectSystem=full`・`ReadWritePaths` が効くかの確認。**この設定は実機で未検証**）。
  4. `sudo /usr/local/bin/loki-protection allow-flow status` が終了コード0（`echo $?`）。`/var/lib/loki-protection/authorized-flows.json.reaper-heartbeat` が作られ、`ok: true`。
  5. UFW `diff` が空（許可が1件も無いので、回収は何も変えない）。
- **失敗時の復旧**:
  ```bash
  sudo systemctl disable --now loki-protection-flow-reaper.timer
  sudo rm /etc/systemd/system/loki-protection-flow-reaper.service /etc/systemd/system/loki-protection-flow-reaper.timer
  sudo systemctl daemon-reload
  sudo rm -f /var/lib/loki-protection/authorized-flows.json.reaper-heartbeat      # 名前を指定して削除（ディレクトリは消さない）
  ```
- `install-flow-reaper` は `systemctl daemon-reload` / `enable --now` が失敗すると、エラーを表示して**終了コード1**で終わる（以前は常に成功と表示していた）。
- サンドボックスで失敗した場合は、`loki_protection/systemd/loki-protection-flow-reaper.service` の `ReadWritePaths` を直して再登録する（デーモンには影響しない）。
- 設定の比較（2026-10-03、読み取りのみ）: 稼働実績のある主unit（`systemctl cat loki-protection`）は `ProtectSystem=full`・`ReadWritePaths=-/etc/ufw ...` で
  ufwを実行できている。回収unitは同じ `ProtectSystem=full` + `-/etc/ufw` で、主unitより**緩い**（`ProtectHome` なし・capability制限なし・`/etc/loki-protection` は読むだけ）。
  サンドボックス起因の失敗リスクは低いが、実機のsystemd下では未実行のため、Stage 3 の成功判定3で必ず確認する。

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
- **失敗時の復旧**（**オフライン**。pip・git・ネットワーク不要）: 旧版へ戻す。
  1. `sudo ln -sfn /opt/loki-protection/releases/$OLD_ID /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current`
     （`/usr/local/bin/loki-protection` はこれを指すリンクなので、そのまま旧版になる）
  2. `sudo systemctl restart loki-protection` → 上の成功判定1・3を確認（旧版のログには「許可フロー…有効化」の行は出ない）。
  3. 通信が止まった場合は `playbooks/network-down.md`（`loki-incident-response`）の break-glass 手順。

## Stage 5: 許可フローの作成と、既存deny（192.168.40.39のみ）の解除【承認ゲート】

> 既存の自動遮断ルールを削除する。**対象は `192.168.40.39` の1件だけ**。ほかのdenyは触らない。
>
> **順序は「許可を先に作る → denyを解除」**。先にdenyを解除すると、許可が無い間にSurfaceの再接続が
> `unknown_inbound_connection` として検知され、再び遮断されうる。`allow-flow add` は、既存denyが残っていると
> 「許可より先に評価されるためまだ通信できない」と警告して、解除コマンドを案内する（自動では消さない）。

```bash
sudo sh -c 'umask 077; ufw status numbered > /root/ufw-before-stage5.txt'
sudo cp -a /etc/ufw /root/ufw-backup-$(date +%Y%m%d%H%M%S)
sudo /usr/local/bin/loki-protection allow-flow add 192.168.40.39 8765 --ttl 1h --comment "VOD転送"   # 「既存の遮断ルールが残っています」と警告が出る（想定どおり）
sudo /usr/local/bin/loki-protection unblock 192.168.40.39                                          # 警告で挙がったdenyの解除
```

- **成功判定**（すべて）:
  1. UFW `diff`: **消えたのは `DENY IN 192.168.40.39` の1行だけ**、増えたのは
     `8765/tcp ALLOW IN 192.168.40.39 # loki-protection:flow:<ID>` の1行だけ。ほかは不変。
  2. `sudo /usr/local/bin/loki-protection allow-flow list` に `192.168.40.39 -> 8765/tcp` が `[有効]`、期限が約1時間後。
  3. Surface（`192.168.40.39`）から `Test-NetConnection 192.168.40.118 -Port 8765` が `TcpTestSucceeded: True`。
  4. **6分以上後**（自動遮断の記憶 `block_cooldown_sec` = 300秒を超えたあと）にもう一度 `True`。
  5. `sudo grep "192.168.40.39" /var/log/loki-protection.log | tail` に `authorized_flow_connection` があり、**新しい `unknown_inbound_connection` が無い**。
- **失敗時の復旧**:
  ```bash
  sudo /usr/local/bin/loki-protection allow-flow remove 192.168.40.39 8765
  sudo ufw insert 1 deny from 192.168.40.39 to any comment loki-protection:auto-block     # 解除したdenyを戻す（デーモンの自動遮断と同じ形式）
  ```
  バックアップ `/root/ufw-backup-*/user.rules` と `ufw status numbered` の保存を突き合わせて確認する。
- 実機で行わないこと: 「同じIPの別ポート」「別IP」など、遮断されるべき通信の負のテストは、実機の `192.168.40.39` で
  行わない（本物の自動遮断が発動し、Surfaceを再度遮断してしまう）。これらはユニットテストで検証している。
- **同じ `(IP, ポート)` の許可は1件しか持てない**（IDが `(IP, ポート)` から決まるため）。再度 `add` すると期限が**上書き**される
  （延長にも短縮にもなる）。Stage 6・7 は、Stage 5 の許可を壊さないよう別の宛先を使う。

## Stage 6: 独立reaperの受け入れテスト（デーモン停止を伴う）【承認ゲート】

目的: デーモンが止まっていても、独立timerだけで期限切れのUFWルールが閉じることを確認する。

> **この間、デーモンは停止している（約4〜5分）。自動遮断が働かない**。信頼できるネットワークで、
> 短時間に限って行い、成功・失敗にかかわらず**必ずデーモンを再起動する**。
>
> 宛先は**テスト専用の `192.0.2.1`（RFC 5737 の文書用アドレス）:`65000`** を使う。実通信が来ない宛先なので、
> Stage 5 の `192.168.40.39:8765`（実運用の許可）を上書き・失効させない。UFWには一時的にこの1行だけが増減する。

```bash
sudo /usr/local/bin/loki-protection allow-flow add 192.0.2.1 65000 --ttl 2m --comment "reaper受け入れテスト"
sudo systemctl stop loki-protection            # ここからデーモン停止
# TTL(2分) + 最大の遅れ(約1分15秒) + 余裕 = 約4分待つ
sudo ufw status numbered | grep 'loki-protection:flow:'    # 4分後に、192.0.2.1 の行が消えていること（Stage 5 の許可は残る）
sudo systemctl start loki-protection           # 必ず再起動
```

- **成功判定**（すべて）:
  1. 期限（2分）+ 90秒以内に、`ufw status numbered` から `192.0.2.1` の `loki-protection:flow:` ルールが消える（仕様の最大露出 約1分15秒 以内）。
  2. `journalctl -u loki-protection-flow-reaper.service --since "10 min ago" --no-pager` に、その回で許可を閉じた記録がある。
  3. `sudo /usr/local/bin/loki-protection allow-flow status` が終了コード0、heartbeatが新しい。
  4. 再起動後 `systemctl is-active loki-protection` が `active`。
- **失敗時の復旧**（デーモンは**先に起動**してから調べる）:
  1. `sudo systemctl start loki-protection`
  2. `sudo /usr/local/bin/loki-protection allow-flow reap`（その場で回収） → `sudo /usr/local/bin/loki-protection allow-flow remove 192.0.2.1 65000`
  3. `journalctl -u loki-protection-flow-reaper.service` で原因を確認（サンドボックスの書き込み拒否、ufw実行権限など）。
  4. 閉じられなければ `ufw status numbered` でタグ付きルールを確認し、手動で削除（仕様を指定: `sudo ufw delete allow in proto tcp from 192.0.2.1 to any port 65000`）。

## Stage 7: reaper停止の検知の受け入れテスト（timer停止を伴う）【承認ゲート】

目的: timerが止まったとき、デーモンが気付いて通知することを確認する。

```bash
sudo /usr/local/bin/loki-protection allow-flow add 192.0.2.1 65000 --ttl 1h        # timerが稼働中のうちに作る（停止中は作れない。Stage 5 の許可とは別のエントリ）
sudo systemctl stop loki-protection-flow-reaper.timer
# 約4分待つ（heartbeat途絶3分 + デーモンの確認周期30秒 + 余裕）
sudo /usr/local/bin/loki-protection allow-flow status ; echo "exit=$?"                 # exit=1
sudo systemctl start loki-protection-flow-reaper.timer
# 約2分待つ
sudo /usr/local/bin/loki-protection allow-flow status ; echo "exit=$?"                 # exit=0
sudo /usr/local/bin/loki-protection allow-flow remove 192.0.2.1 65000
```

- **成功判定**（すべて）:
  1. 停止後、約4分以内に `loki-protection.log` に `authorized_flow_reaper_stalled`（Critical）が**1件**出る（連打されない）。デスクトップ通知も出る。
  2. 停止中の `allow-flow status` が終了コード1で、問題として「heartbeat…更新されていません」を表示。
  3. timer再開後、`authorized_flow_reaper_recovered`（info）が出て、`status` が終了コード0に戻る。
- **失敗時の復旧**: 通知が出なくても、まず `sudo systemctl start loki-protection-flow-reaper.timer`。デーモンが
  生きているか（`systemctl is-active loki-protection`）、`reap_interval_sec` を確認する。許可は `allow-flow remove` で閉じる。

## Stage 8: 後始末【承認ゲート】

Surfaceでの転送が終わったら、許可を閉じる（Stage 5 の1時間の許可が既に期限切れで回収済みなら、`remove` は「該当する許可フローはありません」で終了コード1になる。その場合は想定どおりなので次へ進む）。手動で足した期限なしのルール `[7] temporary-vod-transfer` は、
許可フローで置き換えたうえで、**承認を得て**削除する。

```bash
sudo /usr/local/bin/loki-protection allow-flow remove 192.168.40.39 8765
sudo sh -c 'umask 077; ufw status numbered > /root/ufw-before-stage8.txt'
# ルール [7] の仕様: 192.168.40.118 8765/tcp ALLOW IN 192.168.40.39（コメント temporary-vod-transfer）
sudo ufw delete allow in proto tcp from 192.168.40.39 to 192.168.40.118 port 8765
```

- **成功判定**: UFW `diff` で消えたのは `192.168.40.118 8765/tcp ALLOW IN 192.168.40.39` の1行だけ（コメント指定なしの
  `ufw delete` は、コメント付きの同一仕様ルールに一致する）。Surfaceから8765へ接続できなくなる。
- **失敗時の復旧**: `sudo ufw allow in proto tcp from 192.168.40.39 to 192.168.40.118 port 8765 comment temporary-vod-transfer`。

## 全体のロールバック

状態ディレクトリ `/var/lib/loki-protection` は**削除しない**。この機能のファイルを名前で指定して退避・削除する
（README「6.5 許可フロー」の「ロールバック」参照）。**順序が重要**: 旧版のCLIには `allow-flow` が無いため、
**先に許可を閉じ、timerを止めてから**コードを旧版へ戻す（逆順だと、旧版CLIで回収unitが毎分失敗し、開いたままのルールが残る）。
旧版への戻しは**オフライン**（`/opt` の旧版venvへ向きを変えるだけ。pip・git・ネットワーク不要）。

```bash
# 1. 許可を閉じる（UFWルールも削除される）
sudo /usr/local/bin/loki-protection allow-flow list
sudo /usr/local/bin/loki-protection allow-flow remove <IP> <ポート>              # 一覧の各行について
sudo ufw status numbered | grep 'loki-protection:flow:'          # 何も出なければOK
# 2. timerを止めて、ユニットを削除
sudo systemctl disable --now loki-protection-flow-reaper.timer
sudo rm /etc/systemd/system/loki-protection-flow-reaper.service /etc/systemd/system/loki-protection-flow-reaper.timer
sudo systemctl daemon-reload
# 3. 状態ファイルは退避し、ロックとheartbeatだけ名前を指定して削除（ディレクトリは残す）
sudo mv /var/lib/loki-protection/authorized-flows.json /var/lib/loki-protection/authorized-flows.json.rollback-$(date +%Y%m%d%H%M%S)
sudo rm -f /var/lib/loki-protection/authorized-flows.json.lock /var/lib/loki-protection/authorized-flows.json.reaper-heartbeat
# 4. コードを旧版へ（オフライン）。リンクの向きを戻し、デーモンを再起動
sudo ln -sfn /opt/loki-protection/releases/pre-authorized-flow /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current
sudo ln -sfn /opt/loki-protection/current/venv/bin/loki-protection /usr/local/bin/loki-protection
sudo systemctl restart loki-protection
# 5. 通信が止まったら playbooks/network-down.md の break-glass 手順
```

- 旧editable（作業ツリーを読む形）へ戻す必要は**ない**。戻す場合は `sudo python3 -m pip install --break-system-packages --no-build-isolation --no-index -e /home/loki/projects/Loki-Protection-for-Kali-Linux`
  （PEP 668のため `--break-system-packages` が必要で、稼働側の作業ツリーが `live/pre-authorized-flow` であることを先に確認する。ホームのコードをrootが読む構造に戻る点に注意）。

## 未検証のこと（実機で初めて分かる）

- 実機のufwでの `allow in proto tcp ... port` の追加・削除（ufwのソースは読んで挙動を確認したが、実行はしていない）。
- 回収timerのサンドボックス設定（`ProtectSystem=full` + `ReadWritePaths`）が、ufwの実行に十分か（Stage 3の成功判定3）。
- `pip uninstall --break-system-packages` が、`python3.13` と `python3.14` の両方で期待どおりeditableを外すか（Stage 2。`EXTERNALLY-MANAGED` は両方に存在することを確認済み）。
- `--system-site-packages` のvenvが、システムのPython更新（マイナーバージョン変更）後も動くか（更新時は配備し直す）。
