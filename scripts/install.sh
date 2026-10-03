#!/usr/bin/env bash
# Loki Protection for Kali Linux のインストールスクリプト
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "root権限で実行してください: sudo bash scripts/install.sh" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

echo "== 依存パッケージの確認 =="
if ! command -v ufw >/dev/null 2>&1; then
  echo "警告: ufw が見つかりません。'apt install ufw' でインストールすることを推奨します。" >&2
fi
if ! command -v notify-send >/dev/null 2>&1; then
  echo "警告: notify-send が見つかりません（libnotify-bin）。デスクトップ通知が動作しません。" >&2
fi

echo "== Python パッケージのインストール =="
# systemdユニットはパッケージデータ（loki_protection/systemd/）として同梱されている。
# このスクリプトは開発用のeditableインストール。非editableの配備は docs/AUTHORIZED_FLOW_ROLLOUT.md を参照。
python3 -m pip install --break-system-packages -e "$PROJECT_ROOT"

echo "== 設定ファイルの作成 =="
mkdir -p /etc/loki-protection
if [[ ! -f /etc/loki-protection/config.json ]]; then
  cp "$PROJECT_ROOT/config/config.example.json" /etc/loki-protection/config.json
  echo "設定ファイルを作成しました: /etc/loki-protection/config.json"
  echo "重要: whitelist_ips に、検証対象および管理端末のIPを必ず設定してください。"
else
  echo "既存の設定ファイルを保持します: /etc/loki-protection/config.json"
fi

echo "== systemd サービスの登録 =="
# 環境によっては sudo の secure_path に /usr/local/bin が含まれず、
# PATH 経由の `loki-protection` 呼び出しが command not found になるため、
# pip のインストール先を sysconfig から直接解決して絶対パスで呼び出す。
LOKI_PROTECTION_BIN="$(python3 -c 'import sysconfig; print(sysconfig.get_path("scripts"))')/loki-protection"
if [[ ! -x "$LOKI_PROTECTION_BIN" ]]; then
  echo "エラー: $LOKI_PROTECTION_BIN が見つかりません（pip install に失敗している可能性があります）" >&2
  exit 1
fi
"$LOKI_PROTECTION_BIN" install-service

echo ""
echo "インストールが完了しました。"
echo "起動:   sudo systemctl start loki-protection"
echo "状態確認: sudo systemctl status loki-protection"
echo "ログ確認: tail -f /var/log/loki-protection.log"
