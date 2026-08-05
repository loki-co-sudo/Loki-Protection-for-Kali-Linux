# Loki Protection 強化ロードマップ ―「保険」から「防弾チョッキ」へ

## 0. このドキュメントの目的と前提

現在の Loki Protection は **検知・事後対応型（reactive / detective）** のツールである。
本ロードマップは、これを可能な限り **予防型（preventive）** に近づけ、多層防御の
「面」を埋めていくための実装計画である。将来の AI エージェントが、上から順に
（または依存関係に従って）タスクを拾って実装していけるように、各タスクに
**目的・実装方針・受け入れ条件（テスト）** を明記する。

### 正直な前提（過大約束をしない）

- **汎用OS上で「完全な防弾」は原理的に不可能。** カーネルの脆弱性・ゼロデイ・
  物理アクセス・正規ツールの悪用まで含めて 100% 止められる単体ソフトは存在しない。
- 現実的な到達目標は次の4つを満たす **defense-in-depth の中の一枚の強い板** になること:
  1. **既定拒否（default-deny）** の姿勢 — 「悪いものを見つけて止める」から「許可したものだけ通す」へ。
  2. **イベント駆動** — 1秒ポーリングの取りこぼしを、カーネルイベント（netfilter/eBPF/fanotify）で塞ぐ。
  3. **出口対策（egress）** — 現状最大の穴。リバースシェルは *外向き* に出ていくが、今は inbound しか見ていない。
  4. **自己防衛（tamper resistance）** — 攻撃者に真っ先に殺されない・無効化されないこと。

### Loki Hearing (ai-edr) との棲み分け（重要 / 実装前に必読）

同一ホストで併用する前提。**役割を明確に分け、機能を重複させないこと。**

| 領域 | 担当 | 理由 |
|---|---|---|
| ネットワーク境界（IP遮断・inbound/egress・UFW/nftables） | **Loki Protection** | Kali のペンテスト自己防衛に特化。軽量・LLM非依存で常時稼働。 |
| ホスト内挙動（プロセス kill/suspend・永続化削除・ファイル隔離・LLMトリアージ） | **Loki Hearing (ai-edr)** | 既に人間承認ゲート・保護リスト・サーキットブレーカー付きで実装済み。**再発明しない。** |

- **Loki Protection はプロセスを kill/quarantine しない**（検知して ai-edr に渡す）。
- **ai-edr はネットワーク IP 遮断をしない**（そこは Loki Protection の縄張り）。
- 詳細な競合分析と相互ホワイトリスト設定は本書 Phase 4 を参照。

---

## Phase 1 ―検知の穴を塞ぐ（最優先 / detective の穴埋め）

「防弾」以前に、今のバージョンには **見えていない攻撃** がある。まずそこを塞ぐ。

### T1-1. 出口（egress / outbound）接続の監視 ★最重要

- **目的**: リバースシェル・C2ビーコン・データ持ち出しは *外向き* 接続で成立する。
  現状は inbound の established しか見ておらず、**リバースシェルを完全に見逃す。**
  「逆ハッキング対策」を名乗る以上、ここが最大の欠落。
- **実装方針**:
  - `network_monitor._scan()` に outbound（`laddr_port` が listen ポート *でない* established）を
    別カテゴリとして拾うロジックを追加。
  - 宛先 IP が `trusted_networks` / `egress_whitelist`（新設）外なら
    `severity="critical"` でアラート。既定は **検知のみ**（自分の pentest 通信を止めないため）。
  - `config` に `network.egress.enabled` / `egress_whitelist` / `egress_auto_block` を追加。
  - よく使う pentest の宛先（Metasploit handler 等）は誤爆するので、既定 auto_block は **false**。
- **受け入れ条件**:
  - 新テスト: listen していないローカルポートからの established を outbound として分類し、
    非許可宛先でアラートが1回上がること。許可宛先では上がらないこと。
  - inbound の既存挙動・テストが一切壊れないこと（`35 passed` 以上を維持）。
  - README のモジュールA説明に egress 監視を追記。

### T1-2. ポーリング取りこぼしの縮小（イベント駆動化の第一歩）

- **目的**: 1秒間隔だと、接続してすぐ閉じる高速な攻撃通信を取りこぼす。
- **実装方針（段階的）**:
  - まず `conntrack`（`conntrack -E` の event stream）を任意バックエンドとして追加し、
    利用可能なら psutil ポーリングの代わりにイベント購読する
    （`network_monitor` を「バックエンド差し替え可能」に薄くリファクタ）。
  - `conntrack` が無い環境では現行ポーリングに自動フォールバック。
  - 将来的な eBPF バックエンド（T2-3）への布石として、
    「接続イベント → 判定 → アクション」の内部インターフェースを切り出しておく。
- **受け入れ条件**:
  - `conntrack` 未導入環境でも従来通り動く（フォールバックのテスト）。
  - バックエンド抽象化後も既存の inbound テストが通る。

### T1-3. ログの取りこぼし・欠損に対する堅牢化

- **目的**: セキュリティツールのログが落ちること自体がインシデント。
- **実装方針**: ログ書き込み失敗時に stderr だけでなく `logger` の別ハンドラ（syslog/journald）へも
  多重化。JSON Lines 契約は維持（`event_type: "operational"` は導入済み）。
- **受け入れ条件**: journald ハンドラ追加後もファイルは純粋 JSON Lines を維持（既存テストで担保）。

---

## Phase 2 ―予防姿勢へ（reactive → preventive）

「見つけて遮断」から「最初から許可したものしか通さない」へ姿勢を転換する。

### T2-1. Default-deny の inbound ファイアウォール適用（opt-in）

- **目的**: 未知IPからの接続を「検知してから塞ぐ」のではなく「そもそも入れない」。
- **実装方針**:
  - `config.network.default_deny_inbound`（既定 false、opt-in）を追加。
  - true の場合、起動時に UFW/nftables で
    「established/related は許可、whitelist と保護中SSH は許可、それ以外の new inbound は drop」
    のベースラインルールを適用。停止時に **必ず原状復帰**（適用前ルールを退避 → 復元）。
  - **セルフロックアウト対策を最優先**: 適用前に現行SSHセッションを許可ルール化、
    `--dry-run` で生成ルールをプレビューできること、失敗時は自動ロールバック。
- **受け入れ条件**:
  - `--dry-run` で「適用予定ルール」を出力し実際には変更しないテスト。
  - 起動→停止でファイアウォールが元の状態に戻ることを検証（ルール退避/復元のユニットテスト）。
  - README の「安全に使うための注意事項」に default-deny 有効化手順とロールバックを追記。

### T2-2. Egress の allowlist 化（opt-in）

- **目的**: T1-1 の検知を予防に格上げ。許可した宛先以外への外向き接続を止める。
- **実装方針**: `default_deny_egress`（既定 false）。有効時は allowlist 以外の new outbound を drop。
  pentest 用途を壊さないため **明示的 opt-in + 明快な無効化コマンド** を用意。
- **受け入れ条件**: dry-run プレビュー、原状復帰、README 追記。

### T2-3. 重要ファイルの「予防」オプション（immutable / restore-on-change）

- **目的**: 現状 `/etc/passwd` 等は *変更を検知するだけ*。予防するなら変更を防ぐ／即座に戻す。
- **実装方針（2モード、opt-in）**:
  - `immutable`: 監視対象へ `chattr +i` を付与（停止時に解除）。書き換え自体を弾く。
  - `restore`: 変更検知時に、起動時スナップショット（ハッシュ＋バックアップ）から自動復元。
  - どちらも既定 off。`/root/.ssh` を immutable にすると鍵追加ができなくなる等の副作用を README に明記。
- **受け入れ条件**: restore モードで、監視ファイルを書き換えると元に戻ることを一時ディレクトリで検証。

---

## Phase 3 ―実行の防止（exec gating）※高難度・要検討

### T3-1. 未知 root バイナリの実行ブロック（fanotify/eBPF-LSM）

- **目的**: root プロセスの起動を「検知」から「許可/拒否」へ。
- **実装方針**:
  - Linux の `fanotify` `FAN_OPEN_EXEC_PERM` で exec をインターセプトし、
    許可リスト外の root exec を deny するデーモンを追加（別モジュール、既定 off）。
  - 誤爆で **システムが起動不能になる危険が極めて高い** ため、必ず monitor-only モードを既定にし、
    enforce モードは十分な許可リストと `--dry-run` 相当のシミュレーション後にのみ。
  - **注意**: ここは ai-edr のプロセス制御領域と重なる。Phase 4 を先に読み、
    「Loki は exec ゲートのネットワーク隣接部分だけ担い、汎用プロセス制御は ai-edr に委ねる」
    のか「Loki 側に持つ」のかを設計判断してから着手すること。
- **受け入れ条件**: monitor-only で正しく exec を観測できること。enforce は隔離環境（VM/コンテナ）での
  手動検証手順を README に整備してから。

---

## Phase 4 ―Loki Hearing (ai-edr) との統合・競合回避

同一ホスト併用時の摩擦をゼロにし、両者を1つの防御体系として機能させる。

### T4-1. 相互ホワイトリスト（誤検知の相殺）

- **目的**: 互いを攻撃と誤認しない。
- **既知の摩擦点と対処**:
  - ai-edr の Layer2 コントローラが **root で `python3` を実行すると、Loki が
    `suspicious_names` の `python3` に一致して Critical 誤報**を出す
    → Loki 側に `process.ignore_paths` / `ignore_cmdline_substrings`（例: `ai-edr`, `main.py`）を新設して除外。
  - ai-edr が `/root/.ssh` 配下等を **quarantine（ファイル移動）** すると、Loki の整合性監視が
    「移動」を Critical 検知 → Loki の `integrity.ignore_paths` に ai-edr の隔離先を追加。
  - ai-edr の Layer1 root サービス起動を Loki が info ログに残すのは無害（対処不要）。
- **受け入れ条件**: 除外設定で当該イベントが抑制されることをテスト。README に併用時の推奨設定を追記。

### T4-2. イベント連携（Loki → ai-edr へホスト側対応を委譲）

- **目的**: Loki がネットワークで捉えた脅威のうち、ホスト側対応（該当プロセスの suspend/kill 等）が
  必要なものを ai-edr に渡し、二重実装を避ける。
- **実装方針**: Loki のアラートを ai-edr が取り込める形（JSON Lines / ローカル HTTP）で出力する
  オプション出力アダプタを追加。ai-edr の `control_api`（Bearerトークン認証）に準じた連携を検討。
- **受け入れ条件**: 連携出力のスキーマ整合テスト。連携無効時に既存挙動が不変であること。

### T4-3. 役割境界のドキュメント化

- 本書 §0 の表を README にも要約掲載し、「Loki=ネットワーク境界 / ai-edr=ホスト内挙動」を明文化。

---

## Phase 5 ―自己防衛の堅牢化（tamper resistance）

攻撃者は防御ソフトを最初に無効化する。殺されにくく・気づける状態にする。

### T5-1. デーモンの死活監視と自動復帰

- **実装方針**: systemd の `Restart=always` 化 + watchdog（`WatchdogSec`）。
  プロセスが `SIGKILL` された・ハングした場合に自動再起動し、その事実を Critical ログに残す。
- **受け入れ条件**: kill 後に自動再起動され、再起動イベントがログに出ること（統合テスト or 手順書）。

### T5-2. systemd サービスのハードニング

- **実装方針**: unit に `ProtectSystem=strict`, `ProtectHome`, `NoNewPrivileges` の見直し、
  `CapabilityBoundingSet` を必要最小（`CAP_NET_ADMIN` 等）に、ログ/設定以外は read-only。
  ※ root 権限が必要な機能を壊さない範囲で段階適用。
- **受け入れ条件**: ハードニング後もネットワーク遮断・整合性監視・プロセス監査が動作すること
  （`--dry-run` 起動 + 各モジュールのスモークテスト）。

### T5-3. 設定・ログの改ざん検知

- **実装方針**: `config.json` 自体を整合性監視対象に含め、想定外変更を Critical 化。
  ログは append-only（`chattr +a`）オプション。
- **受け入れ条件**: 設定改ざんが検知されるテスト。

### T5-4. ログの外部ツール向けグループ共有読み取り（Loki Watchtowerからの要望で追加）

- **目的**: Loki Watchtower（複数の監視ツールのログを横断表示する読み取り専用ビューア）等、
  root権限を持たない外部ツールにログを渡せるようにする。`log_path`（`/var/log/loki-protection.log`）
  は既定でroot専有（`rw-------`）のため、そのままでは一般ユーザーで動くWatchtowerから読めない。
- **実装方針**: `config.json` に `log_group_readable_group`（既定 `null`, opt-in）を追加。
  指定したグループへログファイルの所有グループを変更し `0640` にする
  (`logging_utils._GroupReadableRotatingFileHandler`)。ローテーション時も再適用する。
  グループが存在しない場合は権限変更をスキップし警告のみ出す(デーモンを止めない)。
  `log_append_only` と併用可能(`chattr +a`はrename/unlinkのみ拒否し、chown/chmodは妨げない)。
- **受け入れ条件**: `tests/test_logging_utils.py::GroupReadableLogHandlerTest`
  (グループ存在時のchown/chmod、グループ不在時のスキップ、ローテーション後の再適用、
  append-onlyとの併用)。**実装・テスト済み。** 非root環境で実際にファイル作成→
  指定グループへの所有変更→`0640`が反映されることを確認済み(README「4. 安全に使うための
  注意事項」参照)。グループ作成・ユーザーのグループ追加(`sudo groupadd`/`usermod -aG`)は
  利用者自身が行う必要がある。

---

## Phase 6 ―継続的検証（「防弾」を名乗るための証拠）

予防を主張するなら、**攻撃シナリオで実際に止まることを自動検証**し続ける必要がある。

### T6-1. レッドチーム・シナリオのテストハーネス

- **目的**: 「守れているつもり」を排し、退行を検知する。
- **実装方針**: 隔離環境（Docker/VM）で以下を自動再現し、Loki が検知/遮断することをアサート:
  - bind シェル（新規 listen ポート → 未知IPからの接続を遮断）
  - **リバースシェル（外向き接続を検知/遮断）** ← T1-1 の回帰テスト
  - 認証情報窃取（`/etc/shadow` 読み取り→ *変更* 検知、cred の外部送信を egress で検知）
  - 永続化（`/root/.ssh/authorized_keys` 追記の検知 → ai-edr へ委譲）
- **受け入れ条件**: CI で回るシナリオ群。各シナリオに「検知した/遮断した」の明示アサート。

### T6-2. 誤検知（false positive）の回帰スイート

- **目的**: 正当な pentest 操作（Metasploit、nmap、自分のSSH）で誤爆しないことを固定化。
- **受け入れ条件**: 代表的な正当操作を流し、アラートが上がらない（または低重要度に留まる）ことをアサート。

---

## Phase 7 ―既知の制限と将来の改善（2026-07-13 コードレビューの残課題）

2026-07-13 の全体コードレビュー（コミット `6cf6e61` で致命的バグ群は修正済み）で
確認したが、設計判断・優先度の理由で**意図的に見送った**残課題。いずれも現状の
挙動はドキュメント化されており「壊れている」わけではないが、将来改善の価値がある。

### T7-1. restore モードのベースライン更新手段（stale baseline）

- **現状の挙動**: `protection_mode: "restore"` のベースライン（スナップショット）は
  「バックアップが既に存在すればそれを正とする」設計（改ざん後の再起動で汚染された
  内容を新たな正解として取り込まないため）。副作用として、**正当な変更
  （`useradd`・パスワード変更等）をデーモン停止中に行っても、ベースラインは古いまま
  残り、次にそのファイルへ変更イベントが起きた時点で正当な変更ごと巻き戻される**。
- **実装方針（案）**: `loki-protection rebaseline [--path <対象>]` コマンドを新設し、
  管理者が明示的に「現在の内容を新しい正とする」操作でスナップショットを更新できる
  ようにする（要root。実行自体を warning ログに残し、監査可能にする）。
- **受け入れ条件**: rebaseline 後は現在内容への復元が行われないこと、
  rebaseline 前の改ざんは従来通り巻き戻されることをテスト。README の
  `protection_mode: "restore"` 節に運用手順を追記。

### T7-2. suspicious_names の完全一致による亜種の見逃し

- **現状の挙動**: `process.suspicious_names` はプロセス名／cmdline先頭の basename との
  **完全一致**のみ。`python3.11`・`nc.traditional`・`socat1` 等のバージョン付き/別名
  バイナリは既定リストに一致せず見逃す。
- **見送った理由**: 単純な前方一致・部分一致に広げると誤検知（例: `python3-config`,
  `bash-completion` 系ヘルパー）が増え、Critical 通知の信頼性を損なうトレードオフが
  あるため、レビュー時点では現状維持とした。
- **実装方針（案）**: 名前を正規化してから比較する（末尾のバージョン数字・`.` 区切り
  サフィックスを除去: `python3.11`→`python3`, `nc.traditional`→`nc`）。正規化ルールは
  誤検知回帰スイート（T6-2）で担保する。もしくは `suspicious_name_patterns`（正規表現、
  opt-in）を別キーで追加し、既定挙動は変えない。
- **受け入れ条件**: `python3.11`（root起動）が Critical 判定されること。
  T6-2 の誤検知スイートが全通過を維持すること。

### T7-3. SSHセッション保護のポート22ハードコード

- **現状の挙動**: 起動時のアクティブSSHセッション保護（セルフロックアウト防止）は
  `laddr.port == 22` 固定。非標準ポートで sshd を運用している場合は保護されない
  （default-deny inbound の許可IP収集も同様）。
- **実装方針（案）**: `network.ssh_ports`（既定 `[22]`）を新設し、
  `network_monitor._protect_active_ssh_sessions()` と
  `default_deny.collect_inbound_allow_ips()` の両方で参照する。
- **受け入れ条件**: 非標準ポートを設定した場合にそのポートのESTABLISHED接続元が
  保護対象になることをテスト。README の該当2箇所を更新。

### T7-4. クラッシュマーカーの tmpfs 配置（再起動を跨ぐ異常終了は検知不可）

- **現状の挙動**: クラッシュマーカー `/run/loki-protection.alive` は tmpfs 上にあるため、
  **電源断・カーネルパニック等でOSごと再起動した場合はマーカーが消え、
  `daemon_unclean_restart` の Critical アラートが出ない**（SIGKILL・OOM-kill 等、
  OS再起動を伴わない異常終了は検知できる）。
- **実装方針（案）**: マーカーを `/etc/loki-protection/`（永続領域）へ移すか、
  永続セカンダリマーカーを併用する。ただし「正常なOS再起動（shutdown時にsystemdが
  デーモンを正常停止させる）」では誤報しないこと、および ProtectSystem=full 環境での
  書き込み可否（ReadWritePaths）を確認すること。
- **受け入れ条件**: マーカーパスを一時ディレクトリに差し替えた再現テストで、
  「消えないマーカー」により再起動跨ぎの異常終了が検知されること。
  正常停止→起動で誤報しないこと（既存テストの維持）。

### T7-5. status コマンドの PID 再利用誤判定（軽微）

- **現状の挙動**: `loki-protection status` は PIDファイルの番号へ `kill(pid, 0)` を送る
  だけなので、デーモン異常終了後に**同じPIDが別プロセスへ再利用されていると
  「稼働中」と誤報告**する。
- **実装方針（案）**: psutil で当該PIDのプロセス名/cmdline に `loki-protection` が
  含まれるかまで確認する。
- **受け入れ条件**: PIDが別プロセスに再利用されたケースを模擬し「停止しています」と
  報告されることをテスト。

### T7-6. systemd 配下でのデスクトップ通知の実機検証（解決済み）

- **実機検証の結果**: 実際にKali実機（systemd管理下）で稼働させたところ、Criticalイベント
  発生時にデスクトップ通知が表示されないことを確認した。`journalctl -u loki-protection` に
  `sudo: unable to open /etc/sudoers : Operation not permitted` が継続的に記録されており、
  原因は systemdユニットの `NoNewPrivileges=true` が `sudo`（setuidビット依存）のユーザー切替を
  無効化していたことだった。`CAP_SETUID`/`CAP_SETGID` はBoundingSetに含まれていても、
  `sudo` 自体がsetuidの動作を前提とした自己防衛ロジックを持つため、この組み合わせでは機能しない。
- **修正1（sudo→runuser）**: `alerting.py` の `_desktop_notify` を `sudo -u <user> ...` から
  `runuser -u <user> -- ...` へ置き換えた。`runuser` はsetuidビットを持たず、呼び出し元（root）が
  既に保持する権限だけでユーザー切替を行うため、`NoNewPrivileges=true` の影響を受けない。
- **修正2（AmbientCapabilities追加）**: 修正1適用後も実機では `runuser: cannot set user id:
  許可されていない操作です` で失敗し続けた。`CapabilityBoundingSet` に `CAP_SETUID`/`CAP_SETGID`
  を含めるだけでは、`NoNewPrivileges=true` 下で fork/exec される子プロセス（runuser）がその
  capabilityを実効的に行使できないため、`systemd/loki-protection.service` に
  `AmbientCapabilities=CAP_SETUID CAP_SETGID CAP_AUDIT_WRITE` を追加することで解決した。
- **検証状況**: 実機のKali Linux（systemd管理下、グラフィカルセッションあり）で
  `suspicious_root_process` を実際に発火させ、デスクトップにCritical通知（recommended_action
  の案内行を含む）が表示されることを確認済み。

---

## 実装の進め方（AIエージェント向け運用ルール）

1. **1タスク＝1PR/1コミット単位**で、上から着手（Phase 1 が最優先）。
2. 各タスクは必ず **受け入れ条件のテストを先に用意**し、`python3 -m pytest tests/ -v` が
   通過した出力を証拠として添える（CLAUDE.md のループ開発ルールに従う）。
3. **アサーションを弱めてテストを通さない。** 直すのはコードであり評価基準ではない。
4. 挙動を変えたら **README.md を同じ変更で必ず更新**（CLAUDE.md）。
5. 予防系（default-deny / immutable / egress-block / exec-enforce）は **すべて既定 off の opt-in** とし、
   セルフロックアウト・システム停止のリスクを README に明記し、`--dry-run` と原状復帰を必須とする。
6. Phase 3/4 の着手前に **Loki Hearing 側の該当機能を確認**し、機能重複を避ける
   （プロセス制御・ファイル隔離は原則 ai-edr 側）。
