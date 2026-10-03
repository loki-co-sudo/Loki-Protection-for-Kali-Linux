## 開発環境と稼働環境（最初に必ず読む）

`~/projects/Loki-Protection-for-Kali-Linux`（稼働側の作業ツリー）は、現在 **editable install を通じて、実機の
`loki-protection.service`（root）が直接読むコード**です。ここでブランチを切り替える・コミットする・`git pull` する
だけで、次に起動するプロセスとデーモンの再起動（`Restart=always` によるクラッシュ復帰を含む）が、未承認のコードを
読みます。また、rootで動くプロセスがホーム配下のコードを実行しているため、ここは一般ユーザー権限のプロセスから
書き換えられうる点でも注意が必要です（詳細は `docs/DEPLOYMENT_SEPARATION.md`）。

- **稼働側の作業ツリーでは作業しない**。`git switch` / `checkout` / `pull` / `commit` / `merge` / `rebase` を含む、
  ファイルを変える git 操作もしない。ここは `live/pre-authorized-flow`（タグ `pre-authorized-flow` = 旧コード）に固定する。
  触る前に `git -C ~/projects/Loki-Protection-for-Kali-Linux branch --show-current` が `live/pre-authorized-flow`
  であることを確認し、違えば**何もせず**ひろへ報告する。
- **開発は git worktree で行う**: `~/projects/.worktrees/lp-authorized-flow`（ブランチ `feature/authorized-flow`）。
  worktree で `python3 -m pytest` を実行すると、カレントディレクトリが `sys.path` の先頭に入るため、稼働側ではなく
  worktree のコードが読まれる。
- **`master` は稼働側へ切り替えない**。`master` には許可フロー（実機未適用）が含まれる。実機への適用は
  `docs/AUTHORIZED_FLOW_ROLLOUT.md` の段階ごとに、ひろの承認を得てから行う。
- 以下の「コミット規約」の「commit と push まで行う」は、**稼働側の作業ツリーには適用しない**（そこでは何も
  コミットしない）。許可フローの実装が適用承認を得るまでは、`feature/authorized-flow` で開発する。
- ロールバックの基準点は `master` ではなく、タグ `pre-authorized-flow`（= `live/pre-authorized-flow`、旧コード）。
  `master` は許可フロー実装を既に含む（`feature/authorized-flow` は `master` に数コミット足したもの）。
  `master` へのマージ・push は、ひろの明示的な指示があるときだけ行う。

## 実機への適用は人間の承認制（エージェントの禁止事項）

開発作業（開発ブランチ・worktree 内のコード/ドキュメント変更、ユニットテスト、静的解析、`/tmp` や
スクラッチ領域でのwheelビルド・venv作成、読み取り専用のコマンド）は、原則として承認なしで行ってよい。
次の**実機への適用**は、**ひろの明示的な承認なしに実行しない**（承認は、その操作・その段階ごとに取る。
前の承認は次に持ち越さない）。必要になったら、実行せずにコマンドと理由・影響・ロールバック方法を報告する。

- systemd: unitの追加・変更・削除、`daemon-reload`、サービス・timerの起動/停止/再起動/enable/disable
  （`loki-protection`、`loki-protection-flow-reaper`、および他のLoki系サービス）
- ファイアウォール: UFW、iptables/nftables のルールの追加・削除・変更、`ufw enable/disable/reload`
  （`ufw status` のような読み取りは可）
- インストール/アンインストール: `pip install/uninstall`（venv外）、`install.sh` / `uninstall.sh`、
  `install-service` / `install-flow-reaper` / `uninstall-service`、`/usr/local/bin`・`/opt` への配置、リンクの付け替え
- 本番の設定・状態・ログ: `/etc/loki-protection`、`/etc/ufw`、`/var/lib/loki-protection`、`/var/log/loki-protection.log`、
  `/etc/systemd/system` の変更・上書き・削除
- 実機に影響するCLI: `loki-protection` の `block` / `unblock` / `whitelist` / `allow-flow add|remove|reap` /
  `restore-firewall` / `unlock-files` などを、`--dry-run` なしで実行すること（`--dry-run` はUFWに触れない約束だが、
  実機の状態ファイル・ログには触れうるため、迷ったら報告する）
- 既存のネットワーク接続に影響する操作（VPN、ルーティング、インターフェースの変更）

次も禁止する: 既存の安全機構（default-deny、自動遮断、通知、break-glass、ロールバック手順、`REAPER_*` の見積りと
unitの整合を確かめるテスト）の**無断での無効化・弱体化**。テストは、通すために基準を弱めない
（`~/projects/AGENTS.md` の「Agent behavior」と同じ）。実機適用の手順書は `docs/AUTHORIZED_FLOW_ROLLOUT.md`
（各Stageが承認ゲート）。

## 開発ルール

- **機能や挙動を変更したら、毎回 `README.md` も同じ変更で更新する**（コミット前に。日本語で）。README を「完了の定義」に含めること。

### ループ開発（すべてのコーディングタスクに適用）

コーディングは1回きりの「直線」ではなく、チェックが通るまで回す「ループ」で行う:

1. 【変更】コードを修正・追加する。
2. 【検証】`python3 -m pytest` を実行する（worktree のルートで実行すると、稼働側ではなくworktreeのコードが読まれる）。
   配備物（wheel・同梱ファイル）に関わる変更では、`git archive` したクリーンなディレクトリでwheelをビルドし、スクラッチの venv で動作確認する。
3. 【修正】失敗したらエラーログを読み、原因を特定して直し、手順2へ戻る。

停止条件:
- 【成功】すべて通過したときだけ「完了」と報告する。**通過した出力（末尾）を証拠として添える**。
- 【上限】ループは最大 **5 回**。使い切ったら止めて、何が残っているかを報告する。
- 【手詰まり】**同じエラーが2回連続**したら思考の固着と判断して止め、別コンテキスト
  （新しいセッション/会話）での修復を提案する。

絶対禁止:
- チェック出力（通過の証拠）なしで「完了」と報告すること。
- テストを通すためにアサーションを削除・弱体化・スキップすること。直すのはコードであり、評価基準ではない。

## コミット規約

- コミットメッセージは **English のプレフィックス**（`feat:` / `fix:` / `chore:` / `docs:` / `refactor:` など）+ **日本語の説明**で書く。
  - 例: `feat: AIチャットのストリーミング応答に対応`
- **AIエージェントは、実装(タスク)が終わったら特別な理由がない限り commit と push まで行う**。
  - 例外: ユーザーが明示的に止めた場合、破壊的で不可逆な操作を含む場合、チェックが未通過の場合。

## 記事化について

機能が一区切りしたら、`~/projects/Loki-Saga`(技術記事の下書きリポジトリ)への記事化を
聞かれなくても提案してよい。**このリポジトリは非公開のまま**なので、記事に実装コード
そのものは載せない(設計判断・学びの言語化にとどめる)。公開の可否は必ずチャットで確認
する。詳細は `Loki-Saga/AGENTS.md` 参照。