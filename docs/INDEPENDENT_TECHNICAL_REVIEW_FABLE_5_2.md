# Loki Protection for Kali Linux 独立技術レビュー（Fable 5.2）

> **この文書の位置づけ**: 独立レビュアーによる**改善提案**であり、確定した実装指示ではない。
> 採否・優先順位はオーナーが決める。採用する項目は「実装手順」を 1 項目 = 1 タスクとして切り出せる粒度で書いてある。
> 今回のレビューではコード・設定・テスト・実機の状態を一切変更していない（追加したのは本書のみ）。
>
> **実装する人への前提（必読）**: 稼働側の作業ツリー（`~/projects/Loki-Protection-for-Kali-Linux`、
> ブランチ `live/pre-authorized-flow`）ではファイルを変える操作をしない。開発は別の `git worktree` で行い、
> 実機への適用（CLI 切替、systemd 変更、サービス再起動、UFW 変更）はオーナーの明示的な承認を得てから
> `docs/AUTHORIZED_FLOW_ROLLOUT.md`（`feature/authorized-flow` ブランチにある）の段階に従って行う。

## 1. レビュー概要

- レビュー日: 2026-11-10
- レビュアー: Claude Fable 5.2（独立技術レビュー。コード変更なし、実機の UFW・systemd には触れていない）
- 結論の要約:
  - セルフロックアウト対策、systemd ハードニング、入力検証、テスト量（287 件）は丁寧に作られている。
  - **`master`（デフォルトブランチ）のコードでは、SIGTERM で停止したときに後始末（default-deny の復元、許可フロー回収、PID ファイル削除、正常停止マーク）が実行されない**。dry-run で再現した。これは `loki-incident-response` の INC-20261003-001 として記録済みの既知の不具合で、修正（`f826d97`）は `feature/authorized-flow` にあり、同 Incident の記録によれば 2026-10-04 に実機へ配備済みである。**しかし既定ブランチ `master` には今も入っていない**。
  - コードの系統が 3 本（稼働中 `live/pre-authorized-flow`、既定 `master`、最新 `feature/authorized-flow`）に分かれ、既定ブランチが「稼働中でも最新でもない」状態になっている。
  - 自動遮断ルールに期限が無く、起動後に始まった SSH セッションの接続元は保護されない。Kali の通常利用（リバースシェルの待ち受け、新しい場所からの SSH）で正常な通信を遮断しうる。

## 2. 対象ブランチ・コミット・確認範囲

| 項目 | 値 |
|---|---|
| リモート | `https://github.com/loki-co-sudo/Loki-Protection-for-Kali-Linux.git`（PRIVATE） |
| デフォルトブランチ | `master` |
| **レビュー対象コミット** | `0f74e59f618a64ee6f83326e757bdb5bdf02d477`（2026-10-02、`origin/master` の先頭） |
| 稼働側の作業ツリー | `live/pre-authorized-flow` = `6644959`（`origin/master` より 2 コミット古い。許可フロー導入前） |
| 最新の開発ブランチ | `origin/feature/authorized-flow` = `26112a8`（2026-10-24、`origin/master` より 11 コミット先行） |

確認方法: `origin/master` を `git archive` で一時ディレクトリへ展開して読んだ（稼働側の作業ツリーは変更していない）。
`feature/authorized-flow` は既存の worktree（`~/projects/.worktrees/lp-authorized-flow`）を読み取りのみで参照した。

- 精読: `loki_protection/daemon.py`、`firewall.py`、`network_monitor.py`、`default_deny.py`、`config/config.example.json`、`systemd/loki-protection.service`
- 構造確認（関数一覧と該当箇所）: `authorized_flows.py`、`cli.py`、`process_monitor.py`
- 実行した検証:
  - `python3 -m pytest -q`（`origin/master` 展開物）→ **287 passed**
  - `python3 -m pytest -q`（`feature/authorized-flow`）→ **337 passed, 20 subtests passed**
  - SIGTERM 停止経路の再現スクリプト（dry-run、一時ディレクトリ、監視スレッドすべて無効。UFW には触れない）→ 5 章 P1 に結果
- 実行していない検証: root 権限での実行、実機 UFW への適用、systemd 経由の起動、conntrack バックエンド、実際の遮断動作

## 3. プロジェクトの目的と現状

Kali Linux 向けの自己防衛デーモン。ネットワーク監視（新規リスニングポート、未知 IP からの inbound、未許可宛先への egress）、
ファイル整合性監視、root プロセス監視、UFW による自動遮断、default-deny（opt-in）、許可フロー（期限付きの単一 IP + 単一ポート許可）を持つ。

| 区分 | 内容 |
|---|---|
| 実装済み（`master`） | 上記の監視 3 種、inbound 自動遮断（既定 ON）、egress 検知（自動遮断は既定 OFF）、default-deny（既定 OFF）、許可フロー、独立 reaper timer、systemd watchdog、イベント出力 |
| 実装済みだが `master` に未反映 | SIGTERM 停止の修正、reaper の heartbeat、apt/dpkg 誤検知対策、localhost 限定リスニング通知の抑制、実機適用手順書、環境分離の文書（すべて `feature/authorized-flow`） |
| 未実装 | 自動遮断ルールの期限切れ、KillSwitch との相互識別、CI |
| 未確認（本レビュー外） | INC-20260919-001 の根本原因（仮説のまま）。`process_monitor.py` に自動 kill の実装は無い（提案メッセージのみ）ことは今回も確認した |

## 4. 技術的な強み（変更不要と判断した部分）

1. **UFW 引数の検証**。IP は `ipaddress` で正規化し、`subprocess` へはリストで渡す（シェルを介さない）。ポートは `bool` を除外した整数検査。このままでよい。
2. **default-deny のセルフロックアウト対策**。UFW 無効時・許可 0 件時・バックアップ失敗時は適用しない。失敗時はロールバック、復元失敗時はマーカーを残して再試行可能にする。設計判断として妥当。
3. **許可フローの状態ファイル**。`flock` で直列化、`fsync` + `os.replace` で原子的に置換、権限検査あり。
4. **psutil を検知の下限として維持**（conntrack はイベントを「加算」するだけ）。conntrack が黙って機能しない場合でも検知が消えない。
5. **systemd ユニットのハードニング**（`ProtectSystem=full`、`CapabilityBoundingSet`、`NoNewPrivileges`、各設定の理由コメント付き）。実機で判明した失敗（`runuser` の capability）が記録されている点も良い。
6. **監視ループの例外耐性**（`NetworkMonitor.run` は例外を握って継続）と、IPv4 射影 IPv6 の正規化（`normalize_ip`）。
7. **誤検知の回帰テスト**（`tests/test_false_positive_regressions.py`）が実例ベースで存在する。

## 5. 重大な懸念事項

| ID | 重要度 | 要約 | 状態 |
|---|---|---|---|
| P1 | High（`master` のコードとして） | `master` で SIGTERM 停止時に `stop()` の後始末が実行されない | **再現済み**。既知（INC-20261003-001）。修正は `feature/authorized-flow` の `f826d97`、実機は配備済みと記録されている。`master` のみ未反映 |
| P2 | High | 既定ブランチ・稼働コード・最新コードが 3 系統に分かれている | 事実（ブランチ比較） |
| P3 | Medium | 自動遮断ルールに期限が無く、蓄積し続ける | コード読解 |
| P4 | Medium | 起動後に始まった SSH セッションの接続元が保護されない | コード読解 |
| P5 | Medium | default-deny の復元が UFW 設定ファイル全体を上書きし、適用後に他ツールが加えた変更を消す | コード読解 |
| P6 | Medium | CI が無い（root 実行・自動遮断を行うツールとして） | 事実（`.github/` なし） |

### P1 の再現結果

`origin/master` の `daemon.py`:

- 225〜227 行: シグナルハンドラは `self._stop_event.set()` だけを行う。
- 162〜171 行: フォアグラウンドのループは `_stop_event` が立つと抜け、`self.stop()` を呼ぶ。
- 173〜176 行: `stop()` の先頭が `if self._stop_event.is_set(): return`。

したがって SIGTERM / SIGINT 経由では、`stop()` は必ず先頭で return する。再現（dry-run、監視無効、一時パス）:

```
シグナル 15 を受信しました。停止処理を開始します。
pid file still exists after SIGTERM shutdown: True
crash marker exists after SIGTERM shutdown: True
daemon_stop event logged: False
next start would report unclean restart: True
```

同じスクリプトを `feature/authorized-flow` で実行すると、PID ファイル削除・`daemon_stop` 記録・正常停止マークがすべて行われた。

影響（`master` のコードを実行した場合）:

- `systemctl stop` / `restart` のたびに、次回起動で「異常終了から自動復帰しました」の **Critical 通知が誤って出る**（アラート疲れ、本当の異常終了との区別が付かなくなる）。
- `default_deny.restore()` が呼ばれないため、default-deny を有効にしている場合、停止しても UFW の default-deny が残る（README の「停止時に原状復帰」と不一致）。復旧には `loki-protection restore-firewall` が必要。
- 停止時の許可フロー回収が動かない（独立 timer があれば補完される）。

`live/pre-authorized-flow` ブランチの `daemon.py` 157〜160 行にも同じ `if self._stop_event.is_set(): return` がある（コード上の確認）。

**既存の記録との関係**: この不具合は `~/projects/loki-incident-response/incidents/INC-20261003-001-protection-sigterm-cleanup-skipped.md` に、発見の経緯・原因・修正・実機確認まで記録されている。同記録によれば、修正版は 2026-10-04 に release `authorized-flow-impl-1-8-gc9576ad` として実機へ配備され、再起動で `daemon_stop` が出ることが確認されている（本レビューでは実機を確認していない。記録の引用である）。したがって**実機の利用者への影響は解消済みと記録されており、残っている問題は「既定ブランチ `master` が、実機で既に直っている不具合を含んだままである」こと**である。本レビューの再現は、`master` のコードに不具合が残っていることの確認にあたる。

既存テストが検出できなかった理由: `tests/test_daemon.py` は `start(foreground=False)` の後に `stop()` を直接呼ぶ経路だけを試しており、シグナル経由（`_stop_event` が先に立つ経路）を通っていない。

## 6. 改善推奨事項

共通の完了条件: `AGENTS.md` の開発ルールに従う。worktree で `python3 -m pytest -q` が全件 pass、挙動を変えたら同じコミットで `README.md` を更新、コミットは英語プレフィックス + 日本語説明。**テストは必ず dry-run または `FirewallController` のモックで行い、実機の UFW を呼ばない。**

### P1（High）SIGTERM 停止の修正を `master` に反映する

- **推奨する改善方針**: 新しく書き直さず、`feature/authorized-flow` の `f826d97`（「SIGTERMでの停止時にstop()の後始末が飛ばされ…」）を `master` に取り込む。P2 の方針（ブランチ統合）を採るなら P2 に含めて解決する。P2 を先送りする場合のみ、単独で cherry-pick する。
- **変更対象**: `loki_protection/daemon.py`、`tests/test_daemon.py`
- **実装手順（単独で行う場合）**:
  1. `git worktree add ../.worktrees/lp-p1 -b fix/sigterm-stop origin/master`
  2. `git cherry-pick f826d97`。競合した場合は無理に解消せず、P2 の統合を先に行う判断をオーナーに仰ぐ。
  3. 取り込めない場合の最小修正: `stop()` 用に `self._stopped = False` を `__init__` に追加し、`stop()` の先頭を `if self._stopped: return` / `self._stopped = True` / `self._stop_event.set()` に変える（`Loki-KillSwitch/loki_killswitch/daemon.py` の `stop()` と同じ形）。
- **追加するテスト**（`tests/test_daemon.py`。`f826d97` に同等のテストが含まれていれば追加不要）:
  - 全監視を無効にした設定・`dry_run=True`・一時パスでデーモンを作り、`daemon._stop_event.set()` を呼んでから `daemon.stop()` を呼ぶ。期待: PID ファイルが無い、`CrashMarker.check_unclean_shutdown()` が `False`、ログに `daemon_stop` がある。
  - default-deny のモックを差し込み、同じ経路で `restore()` が 1 回呼ばれたことを assert する（「呼ばれたこと」を直接確認する）。
  - `stop()` を 2 回呼んでも `restore()` は 1 回だけ。
- **受入条件**: 上記テスト pass、既存 287 件 pass。
- **追加検証の必要性**: 実機で `systemctl restart loki-protection` 後に「異常終了から自動復帰」が出ないこと（オーナー承認のうえ、ロールアウト手順の中で確認）。

### P2（High）ブランチ 3 系統を整理し、既定ブランチの意味を 1 つに決める

- **指摘内容**: `master`（既定）は稼働中のコードでも最新のコードでもない。`feature/authorized-flow` は 11 コミット先行し、実機適用の記録（`docs/AUTHORIZED_FLOW_ROLLOUT.md`）、AGENTS.md の更新、複数の誤検知修正、P1 の修正を含む。
- **想定される影響**: (a) 新しい作業者・エージェントが `master` を基準にすると、既に直っている不具合（P1）を含むコードから始めることになる。(b) `master` の AGENTS.md には「稼働側の作業ツリーで作業しない」規則が無い（`feature` 側にしか無い）。(c) `loki-agent-control` の Dispatcher は「既定ブランチで作業して既定ブランチへ push」する設計のため、このリポジトリを対象に加えると古い系統に変更が積まれる。
- **推奨する改善方針**（オーナーの判断が必要。提案は次のとおり）:
  1. `feature/authorized-flow` の内容をレビューし、`master` へ統合する（fast-forward 可能。`origin/master` は `feature` の祖先である。`git merge-base --is-ancestor origin/master origin/feature/authorized-flow` で確認できる）。
  2. 統合後は「`master` = レビュー済みの最新」「`live/*` = 実機で動かしている版（タグでも可）」の 2 つに役割を固定し、README の冒頭に 3 行で書く。
  3. `feature/listen-port-notify-scope` は `feature/authorized-flow` と同じコミット（`26112a8`）を指しているため、統合後に削除候補とする（削除はオーナーが行う）。
- **実装手順**（統合を承認された場合）:
  1. 新しい worktree で `git fetch origin && git checkout -b integrate/authorized-flow origin/master && git merge --ff-only origin/feature/authorized-flow`。
  2. `python3 -m pytest -q` が 337 件 pass することを確認。
  3. `git push origin integrate/authorized-flow` し、PR を作る（直接 `master` へ push しない。root 権限で動くコードのため、差分をオーナーが確認できる形にする）。
  4. マージ後、稼働側の作業ツリーには**触れない**（`live/pre-authorized-flow` のまま）。実機の切替は `docs/AUTHORIZED_FLOW_ROLLOUT.md` に従って別途行う。
- **受入条件**: `origin/master` に `docs/AUTHORIZED_FLOW_ROLLOUT.md` と `docs/DEPLOYMENT_SEPARATION.md` が存在する。`master` で P1 の再現スクリプト相当のテストが pass する。README にブランチの役割が書かれている。
- **追加検証の必要性**: 手順書に記録された実機適用の現在地（どの Stage まで済んでいるか）と、実機で実際に動いている版の一致。本レビューでは実機の配備状態（wheel 配備か editable install か）を確認していない。

### P3（Medium）自動遮断ルールに期限を付ける

- **指摘内容**: `network_monitor.py` 277 行 `block_ip(ip, comment="loki-protection:auto-block")` と 363 行 `block_out_to(...)` で追加した UFW ルールは、誰かが `loki-protection unblock <ip>` を実行するまで残る。`block_cooldown_sec`（既定 300）は**通知と再遮断の抑制**であり、ルールの削除ではない。
- **想定される影響**: (a) 誤遮断が自然には回復しない。DHCP やクラウドで IP が再割当されると、無関係な相手を遮断し続ける。(b) ルールが増え続け、`ufw status` の可読性と適用時間が悪化する。(c) `insert 1` で常に先頭へ入るため、後から追加した許可ルールより優先され続ける。
- **推奨する改善方針**: 既存の許可フロー（`FlowStore` / `FlowManager` / `FlowReaper`）と同じ仕組みで、遮断にも期限を持たせる。別の仕組みを新設せず、同じ状態ファイル形式・同じ reaper に相乗りする。
- **変更対象の候補**: 新規 `loki_protection/auto_blocks.py`（または `authorized_flows.py` を一般化）、`network_monitor.py`、`daemon.py`、`cli.py`、`config.py`、`config/config.example.json`
- **実装手順**:
  1. 設定キー `network.auto_block_ttl_sec`（既定 `86400`。`0` は「期限なし」= 現行と同じ挙動）を `config.py` の既定値と `config.example.json` に追加する。
  2. `auto_blocks.py` に `BlockStore`（状態ファイル `/etc/loki-protection/auto-blocks.json`、項目は `ip` / `direction`（`"in"` | `"out"`）/ `created_at` / `expires_at`）を作る。ファイル操作は `FlowStore` の `_locked` / `_write` と同じ手順（`flock`、一時ファイル、`fsync`、`os.replace`、`0600`）を使う。可能なら共通の基底クラスに切り出す。
  3. `_on_inbound_connection` / `_on_outbound_connection` で遮断が成功した（`blocked is True`）ときだけ `BlockStore` に記録する。
  4. `FlowReaper` の周期処理に「期限切れ遮断の回収」を足す: 期限切れの項目について `unblock_ip` または `unblock_out_to` を呼び、成功したら状態ファイルから消す。失敗した項目は残し、次周期で再試行する（許可フローの `expired_failed` と同じ扱い）。
  5. `loki-protection status` に「自動遮断中: N 件（最短の期限: …）」を表示する。`loki-protection unblock <ip>` は状態ファイルからも削除する。
  6. アラート本文の `recommended_action` に「この遮断は <期限> に自動解除されます」を追記する。
- **追加するテスト**:
  - 遮断成功時に `BlockStore` へ 1 件入る／遮断失敗時は入らない。
  - 時刻を進めて回収を呼ぶと、`unblock_ip` が該当 IP で 1 回呼ばれ、状態が空になる（呼ばれた引数を assert）。
  - `unblock_ip` が `False` を返す場合、項目が残る。
  - `auto_block_ttl_sec = 0` のとき、回収で何も解除されない。
  - 状態ファイルが壊れている（不正 JSON）場合、例外で監視ループが止まらない。
- **受入条件**: テスト pass。README に TTL の説明と既定値がある。
- **追加検証の必要性**: 既に実機に溜まっている `loki-protection:auto-block` ルールの扱い（状態ファイルに無い既存ルール）。初回は回収対象にせず、件数を `status` で警告表示するだけにし、削除はオーナーが `unblock` で行う運用を推奨する。

### P4（Medium）起動後の SSH セッションも保護対象にする

- **指摘内容**: `_protect_active_ssh_sessions`（`network_monitor.py` 120〜133 行）は `run()` の最初に 1 回だけ呼ばれる。起動後に、`whitelist_ips` / `trusted_networks` に無い IP から SSH で入ると、`monitored_ports_exclude: [22]` は**新規リスニングポート通知の除外**であって inbound 接続の除外ではないため、`_on_inbound_connection` が接続元を自動遮断する。
- **根拠**: `_scan` の `new_ports` 処理だけが `_exclude_ports` を参照する（191〜195 行付近）。`_on_inbound_connection`（247 行〜）は `local_port` を除外判定に使っていない。
- **想定される影響**: 外出先など新しい IP から SSH でログインした直後（1 秒以内のスキャン）に、その IP が `insert 1 deny` される。認証に成功した正規の管理アクセスを自分で切る。既定設定（`auto_block: true`）で成立する。
- **推奨する改善方針**: 「SSH の認証に成功したセッションの接続元」は遮断しない。判定は推測ではなく OS の情報で行う。
- **実装手順**:
  1. `network_monitor.py` に `_authenticated_ssh_peers() -> set[str]` を追加する。`psutil.users()` の各要素の `host` 属性（リモートログイン元。空文字やローカル端末名は除外）を `normalize_ip` して返す。IP として解釈できない値は捨てる。
  2. `_on_inbound_connection` の先頭、`_is_trusted` の直後に次を追加する: `local_port == 22`（設定キー `network.ssh_port`、既定 22 を新設）かつ `ip` が `_authenticated_ssh_peers()` に含まれる場合、遮断せず `severity="low"` の `ssh_session_from_new_ip` イベントを記録して return する（通知は出す。遮断だけをしない）。
  3. 認証前の接続（総当たり中など）は `psutil.users()` に現れないため、従来どおり遮断対象になる。この非対称を README に書く。
  4. スキャン間隔（1 秒）とログイン完了の前後関係で、認証完了前に遮断が走る場合がある。これを減らすため、22 番ポート宛の未知 inbound は「初回検知から `ssh_grace_sec`（既定 20 秒）待ち、その時点で `_authenticated_ssh_peers()` に入っていなければ遮断」とする。保留中の接続は `dict[ip, first_seen]` で持ち、`_prune_expired_action_times` と同じ場所で掃除する。
- **追加するテスト**: `psutil.users` をモックし、(a) 認証済みの接続元は `block_ip` が呼ばれない、(b) 未認証の接続元は猶予後に `block_ip` が 1 回呼ばれる、(c) 猶予中は呼ばれない、(d) 22 番以外のポートは従来どおり即時遮断、(e) `host` が空・ホスト名のみの場合は保護対象にならない。
- **受入条件**: テスト pass。README の「SSH 保護」節に起動後セッションの扱いが書かれている。
- **追加検証の必要性**: `psutil.users()` の `host` が Kali の sshd で IP を返すか（ホスト名を返す設定の場合は機能しない）。実機確認が必要（未検証）。

### P5（Medium）default-deny の復元をファイル全体の上書きから差分方式に変える

- **指摘内容**: `default_deny.py` の `_restore_backup`（273 行〜）は、適用時に保存した `/etc/ufw/user.rules`、`user6.rules`、`/etc/default/ufw` を**丸ごと書き戻す**。適用から復元までの間に他ツールやユーザーが追加したルール（KillSwitch のタグ付きルール、許可フロー、手動の `ufw allow`、P3 の自動遮断）は消える。
- **根拠**: `_restore_backup` は `shutil.copy2(backup, src)` を全ファイルに対して行う。一方 `Loki-KillSwitch/loki_killswitch/firewall.py` は同じ問題を避けるため「自分が入れたルール仕様と元のポリシー値だけを記録し、ピンポイントで戻す」方式を採っており、その理由を docstring に明記している。
- **想定される影響**: default-deny を有効にした環境で停止・`restore-firewall` を行うと、他ツールの状態と UFW の実状態が食い違う（例: KillSwitch の marker は「武装中」なのにルールが無い）。`~/projects/AGENTS.md` の「他ツールの変更を古い状態で上書きしない」に反する。既定では default-deny は OFF のため、影響は有効化した場合に限る。
- **推奨する改善方針**: KillSwitch と同じ方式に揃える。
- **実装手順**:
  1. `apply()` で、追加した allow ルールの仕様（`["allow", "from", ip, "to", "any"]` 等、comment を除いた削除用の形）と、変更前の default ポリシー（incoming / outgoing それぞれ）をマーカー JSON に保存する。変更前ポリシーは `ufw status verbose` の `Default:` 行から取得する（KillSwitch の `_get_default_outgoing_policy` を参考にし、incoming 版も作る）。取得できなければ適用を中止する。
  2. `restore()` は、マーカーの各ルールを `ufw delete <仕様>` で削除し、ポリシーを記録値へ戻す。すべて成功したらマーカーを消す。1 つでも失敗したらマーカーを残す（現行と同じ再試行の考え方）。
  3. ファイル全体のバックアップは「最後の手段」として残し、`restore-firewall --from-file-backup` を明示したときだけ使う。実行前に「適用後に追加された他のルールも消える」旨を表示して確認を求める。
  4. 旧形式のマーカー（ルール仕様を持たない）に出会った場合は、従来のファイル復元にフォールバックし、警告ログを出す（移行）。
- **追加するテスト**: `FirewallController` をモックし、(a) `apply` 後のマーカーにルール仕様と元ポリシーが入る、(b) `restore` が各仕様の `delete` と元ポリシーへの `default` を呼ぶ（呼び出し引数を assert）、(c) `delete` が 1 件失敗するとマーカーが残る、(d) 旧形式マーカーではファイル復元経路に入る、(e) 元ポリシーが取得できないと `apply` が `False` を返し、ルールを 1 つも追加しない。
- **受入条件**: テスト pass。README の default-deny 節が新方式を説明している。
- **追加検証の必要性**: 実機の `ufw status verbose` の出力形式（ロケールで `Default:` の表記が変わる可能性。KillSwitch 側の既存実装が実機で動いているかと合わせて確認）。

### P6（Medium）CI を追加する

- **指摘内容**: `.github/` が無く、テストは手元でのみ実行される。P1 は `feature` ブランチで直っていたが、`master` に残っていることを自動で知らせる仕組みが無い。
- **実装手順**: `.github/workflows/ci.yml` を追加。`on: [push, pull_request]`、`ubuntu-latest`、Python 3.9 と 3.12 の 2 つ（`pyproject.toml` の `requires-python = ">=3.9"` を守っているかの確認のため）で `pip install -r requirements.txt pytest` → `python -m pytest -q`。テストは UFW を呼ばない（dry-run / モック）ため、ランナー上で安全に動く想定。
- **受入条件**: PR で CI が緑になる。README にバッジまたは CI の説明がある。
- **追加検証の必要性**: 既存テストに root や実機 UFW を前提にしたものが無いか（本レビューでは非 root で 287 件 pass を確認済み）。Actions の利用枠（他リポジトリで節約運用をしているため、`pull_request` のみにする選択肢もある。オーナー判断）。

### P7（Low）default-deny 適用後のマーカー書き込み失敗

- **根拠**: `apply()` 226 行で `_write_marker` を呼ぶが、`_write_marker` は失敗しても警告ログだけで、`apply()` は `True` を返す。マーカーが無いと `restore()` は「未適用」と判断して何もしない。
- **影響**: ディスクフル等でマーカーが書けなかった場合、default-deny が適用されたまま、停止しても戻らない。発生条件は狭い。
- **実装手順**: `_write_marker` が `bool` を返すようにし、`False` なら `_restore_backup()`（P5 実施後は差分ロールバック）を呼んで `apply()` は `False` を返す。テスト: マーカーのパスを書き込み不可にして `apply()` が `False`、かつロールバックが呼ばれることを assert。

### P8（Low）inbound / outbound の方向推定（psutil 経路）

- **根拠**: `_scan` 205〜211 行。conntrack の方向が無い接続は「ローカルポートがリスニング中でなければ outbound」と推定する。
- **判断**: conntrack が使える環境では確定した方向を使っており、psutil 経路は下限の保険である。誤分類しても egress 自動遮断は既定 OFF のため、**このままでよい**。README に「conntrack が無い環境では方向が推定になる」と 1 行あれば十分（既に書かれていれば不要。未確認）。

## 7. 優先順位付きの改善ロードマップ

| 順 | 項目 | 規模 | 備考 |
|---|---|---|---|
| 1 | P2 ブランチ統合（P1 を含む） | 小（fast-forward + PR） | オーナーのレビューと承認が前提。これで P1 は解決する |
| 2 | P6 CI 追加 | 小 | P2 の PR と同時でもよい |
| 3 | P4 起動後 SSH の保護 | 中 | 管理アクセス喪失の防止。実機確認が 1 点必要 |
| 4 | P3 自動遮断の期限 | 中 | 許可フローの仕組みを再利用 |
| 5 | P5 default-deny の差分復元 | 中 | default-deny を実際に使う予定がある場合に優先度を上げる |
| 6 | P7 | 小 | P5 と同じ PR でよい |

KillSwitch との相互識別（INC-20260919-001 の恒久対策の未完了分）は、根本原因が仮説のままであるため、本書では新しい対策を提案しない。
先に必要なのは原因の確認であり、対策を足すことではない（8 章の検証 3）。

## 8. 推奨するテスト・検証方法

1. **停止経路のテスト**（P1）: シグナル経由を模した単体テストを必ず持つ。`stop()` を直接呼ぶテストだけでは検出できないことが今回分かっている。
2. **誤遮断の回帰テスト**: P3・P4 の各ケースを `tests/test_false_positive_regressions.py` に追加する（実例ベースで 1 ケース 1 テスト）。
3. **KillSwitch との統合テスト**（未実装の恒久対策）: 両ツールの `FirewallController` を同じ「UFW の偽実装」（ルール一覧とポリシーをメモリ上で保持し、`ufw` コマンド列を解釈するクラス）に向け、`KillSwitch 武装 → Protection default-deny 適用 → Protection 復元 → KillSwitch 解除` の順で実行して、最終状態が初期状態と一致することを確認する。偽実装はこのリポジトリの `tests/` に置き、KillSwitch 側は import せずコマンド列（文字列）で再現する（リポジトリ間の結合を避けるため）。
4. **実機確認**（オーナー承認が必要）: `systemctl restart` 後の通知、`psutil.users()` の `host` の形式、`ufw status verbose` の出力形式。

## 9. 未確認・未検証の事項

- 実機で現在動いているコードの版と配備方式。INC-20261003-001 は「2026-10-04 に release `authorized-flow-impl-1-8-gc9576ad` を配備」と記録しているが、本レビューでは実機を確認していない。`docs/AUTHORIZED_FLOW_ROLLOUT.md` の進行状況も読んでいない。稼働側の作業ツリー（`live/pre-authorized-flow`）と、実機で実際に読み込まれているコードの関係（editable install が今も有効か、wheel 配備に切り替わったか）は、P2 の整理の際に確認が必要である。
- P4 の `psutil.users()` の挙動、P5 の `ufw status verbose` の形式。
- conntrack バックエンド（`conntrack_backend.py`）、整合性監視（`integrity_monitor.py`、`file_protection.py`）、アラート経路（`alerting.py`）、ログの追記専用化（`logging_utils.py`）は精読していない。ログ・証拠の改ざん耐性は評価対象外とした。
- INC-20260919-001 の根本原因（仮説のまま。本レビューで新しい証拠は得ていない）。
- `feature/authorized-flow` の 11 コミットの内容そのもののレビュー（P1 の修正が効くこととテスト pass のみ確認）。

## 10. 総合評価

| 観点 | 評価 | 根拠 |
|---|---|---|
| アーキテクチャ | 良 | モジュール分割が明確、UFW 操作が 1 クラスに集約 |
| 信頼性 | 可 | 監視ループは堅牢。`master` の停止経路に不具合（P1）、ブランチ分岐（P2） |
| セキュリティ | 良 | 入力検証、最小権限の systemd 設定。自身のログ保護は未評価 |
| 誤遮断への耐性 | 要改善 | 期限なしの自動遮断（P3）、起動後 SSH（P4）。許可フローは良い対策 |
| テスト・CI | 可 | 単体テストは充実。CI なし、停止経路・ツール間統合のテストなし |
| 日常利用への影響 | 可 | 通知抑制の設定は増えている（`feature` 側）。既定の `auto_block: true` は Kali の用途（待ち受け、スキャン応答）と衝突しやすい |

最も効果が大きく、かつ小さい作業は **P2（既存の修正を既定ブランチに入れる）** である。実機では既に動いていると記録されているコードが、既定ブランチに無い状態を解消する。
新しい機能を足す前に、既に書かれて検証されているコードを既定の系統へ揃えることを推奨する。
