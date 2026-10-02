# 開発環境と稼働環境の分離（提案）

状態: **提案**（未実施。実施は段階ごとにHiroの承認が必要）。実機適用の手順は
`docs/AUTHORIZED_FLOW_ROLLOUT.md` の Stage 1〜2 がこの提案の最初の一歩にあたる。

## 何が問題か（2026-10-02に実際に起きたこと）

稼働中の `loki-protection.service` は、`/usr/local/bin/loki-protection`（editable installのスクリプト）経由で、
`~/projects/Loki-Protection-for-Kali-Linux` の**作業ツリーのコードを直接読む**。そのため:

1. **意図しない実機反映**: 作業ツリーでブランチを切り替える・コミットする・`git pull` するだけで、
   次に起動する新しいプロセスと、デーモンの再起動（`Restart=always` / `WatchdogSec=30` による
   クラッシュ復帰を含む）が、未承認・未検証のコードを読む。今回、許可フローの開発を稼働側の
   作業ツリーで行ったため、承認前にこの状態になっていた。
2. **権限境界の問題（セキュリティ）**: rootで動くデーモンが、一般ユーザー（`loki`）が書き込めるホームディレクトリの
   コードを実行している。`loki` 権限で動く任意のプロセス（ペネトレーションテスト用ツール、ブラウザの脆弱性、
   誤って実行した第三者のスクリプトなど）が `loki_protection/*.py` を書き換えれば、次の再起動で**root権限の
   コード実行**になる。防御ツール自身が最も狙われやすい経路で、ホームの外のroot所有の場所へ置くべき。
3. 同じ構造が `Loki-KillSwitch`（`/usr/local/bin/loki-killswitch`、`__editable__.loki_killswitch` が
   `dist-packages` にある）にもある。同じ方針を別途適用する（このリポジトリの作業では触らない）。

## 提案する構成

| 役割 | 場所 | 所有・権限 | 内容 |
|---|---|---|---|
| 開発 | `~/projects/Loki-Protection-for-Kali-Linux` または `~/projects/.worktrees/<名前>` | `loki` | 通常のgit作業。**`pip install -e` は専用の `.venv` の中だけ**で行い、システム全体にはeditableを入れない |
| 稼働 | `/opt/loki-protection/releases/<RELEASE_ID>/venv` | `root:root` 0755 | リリースごとのvenv（非editable、wheelからインストール） |
| 現行版の指定 | `/opt/loki-protection/current` → `releases/<RELEASE_ID>` | `root:root` | シンボリックリンク。切替は原子的（`ln -sfn` + `mv -T`） |
| 実行ファイル | `/usr/local/bin/loki-protection` → `/opt/loki-protection/current/venv/bin/loki-protection` | `root:root` | systemd unit の `ExecStart` は**変更不要** |
| 設定・状態・ログ | `/etc/loki-protection`、`/var/lib/loki-protection`、`/var/log` | 現状どおり | コードと分離されたまま |

- `RELEASE_ID` は `git describe --tags --always`（タグ + コミットid）にする。`pyproject.toml` のバージョン
  （現状 `0.1.0` のまま）では、別の版を区別できない。
- ビルドは一般ユーザーで行い、**インストールだけをrootで行う**。一般ユーザーが書き込める `/tmp` からrootが
  直接インストールしない。root所有の場所へコピーし、チェックサムを照合してからインストールする
  （手順は `AUTHORIZED_FLOW_ROLLOUT.md` Stage 1）。

## 切替とロールバック

```bash
# 切替（原子的）。続けて sudo systemctl restart loki-protection
sudo ln -sfn /opt/loki-protection/releases/<NEW_ID> /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current
# ロールバック: 1つ前のIDへ切り替えるだけ（コードの巻き戻しにgit操作もpipも不要）
sudo ln -sfn /opt/loki-protection/releases/<PREV_ID> /opt/loki-protection/current.new && sudo mv -T /opt/loki-protection/current.new /opt/loki-protection/current
sudo systemctl restart loki-protection
```

直近3版程度を `releases/` に残し、古い版は名前を指定して削除する（`current` が指す版は消さない）。

## スクラッチ領域での実験結果（2026-10-02、ホストは変更していない）

- オフラインで wheel をビルドできた: `python3 -m pip wheel --no-build-isolation --no-deps --no-index .`
  （`python3 -m build` はこの環境では直接実行できなかったため `pip wheel` を使う）。
- `python3 -m venv --system-site-packages` に wheel を `pip install --no-deps --no-index` した結果、
  `import loki_protection` は**venv内のコピー**を指し、システムの editable finder（作業ツリーを指す）には
  影響されなかった。`allow-flow` を含むCLIが動いた。稼働側の既存CLI（旧コード）と作業ツリーは影響を受けなかった。

## 未検証・注意点

- **`--system-site-packages` の依存**: `psutil` / `watchdog` はシステムのPythonのものを使うため、システムの
  Pythonのマイナーバージョンが上がる更新（現在3.14）の後は、venvが壊れうる。更新後は配備し直す。
  完全に隔離するなら、依存のwheelを事前にダウンロードしてオフラインでvenvへ入れる（ビルド時にネットワークが要る）。
- systemd配下（`ProtectSystem=full`、`/opt` 以下の実行）での動作は実機で未検証。
- `pip uninstall` が外部管理保護（PEP 668）で `--break-system-packages` を要求するかは未検証。

## 移行の段階（いずれも承認が必要。順序が重要）

1. 新版を `/opt` に配備（まだ使わない）— `AUTHORIZED_FLOW_ROLLOUT.md` Stage 1。
2. CLIの切替とeditableの解除を**同じ段階で**行う（pipの記録に `/usr/local/bin/loki-protection` が含まれており、
   先にリンクを置くと `pip uninstall` がそれを消すため）— Stage 2。
3. デーモンの再起動で新版を読み込む— Stage 4。
4. 以後、`Loki-KillSwitch` など他の常駐ツールにも同じ方針を適用する（別作業・別承認）。

## 移行までの暫定ルール

- 稼働側の作業ツリー `~/projects/Loki-Protection-for-Kali-Linux` は、ブランチ `live/pre-authorized-flow`
  （タグ `pre-authorized-flow`）に固定し、**そこでは `git switch` / `checkout` / `pull` / `commit` をしない**。
  操作する前に `git -C ~/projects/Loki-Protection-for-Kali-Linux branch --show-current` が
  `live/pre-authorized-flow` を表示することを確認する。
- 開発は `git worktree`（`~/projects/.worktrees/lp-authorized-flow`、ブランチ `feature/authorized-flow`）で行う。
  worktreeで `python3 -m pytest` を実行すると、カレントディレクトリが `sys.path` の先頭に入るため、editable
  install（稼働側の作業ツリー）ではなく**worktreeのコード**が読まれる（確認済み）。
- **提案（未実施）**: このリポジトリの `AGENTS.md` は「`master` へ直接コミットして push する」を定めており、
  稼働側の作業ツリーで作業したAIエージェントがその規約に従うと、承認前のコードが実機へ反映される。
  稼働側の作業ツリーでは作業しないことを `AGENTS.md` に明記する変更を、`live/pre-authorized-flow`
  ブランチ（ドキュメントのみの1コミット）と開発ブランチの両方に入れたい。稼働側の作業ツリーを再び変更する
  ことになるため、承認をもらってから行う。
