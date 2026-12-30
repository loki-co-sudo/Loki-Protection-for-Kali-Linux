# Loki Protection for Kali Linux

常駐の監視・防御ツール。このリポジトリは**公開**なので、秘密情報、実機の設定値（除外や許可先の実値）、未修正の弱点の具体的な突き方を、
コード・文書・コミット文に書かない。

## 開発環境と稼働環境（最初に必ず読む）

実機の `loki-protection.service`（root）は、`/opt/loki-protection/current` が指す配備版（root 所有、非 editable）で動く。
どの版かは `readlink /opt/loki-protection/current` で分かる。背景は `docs/DEPLOYMENT_SEPARATION.md`。
この文書と `docs/AUTHORIZED_FLOW_ROLLOUT.md` が手元のブランチに無いときは、`feature/root-process-context` にある。

- **`~/projects/Loki-Protection-for-Kali-Linux`（本体の作業ツリー）では作業しない**。`live/pre-authorized-flow`（タグ
  `pre-authorized-flow` = 旧コード）に固定してあり、`git switch` / `pull` / `commit` / `merge` / `rebase` など、ファイルを変える git 操作もしない。
  触る前に `git branch --show-current` で確認し、違うブランチなら**何もせず** Hiro へ報告する。
- **開発は `~/projects/.worktrees/` の git worktree で行う**。どのブランチが実機の版を含むかは、配備版の ID のコミットを
  `git branch --contains` で調べて選ぶ（`master` は実機の版より古いことがある）。
- `master` へのマージ・push は、Hiro の明示的な指示があるときだけ行う。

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

## 検証

```bash
python3 -m pytest    # worktree のルートで実行する（worktree 側のコードが読まれる）
```

配備物（wheel・同梱ファイル）に関わる変更では、`git archive` したクリーンなディレクトリで wheel をビルドし、スクラッチの venv で動作を確かめる。

## 進め方

- 機能や挙動を変えたら、同じコミットで `README.md` を日本語で更新する。
- 検証が通ったら、開発ブランチへの commit と push まで行ってよい（止められた場合と、元に戻せない操作を含む場合を除く）。

## 記事化

機能が一区切りしたら、`~/projects/Loki-Saga` への記事化を提案してよい。このリポジトリは公開だが、記事には実装コードを載せず、
設計判断と学びに絞る。公開の可否は記事ごとにチャットで確認する（`Loki-Saga/AGENTS.md`）。
