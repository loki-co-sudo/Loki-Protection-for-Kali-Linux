#!/usr/bin/env bash
# Loki Protection for Kali Linux のアンインストールスクリプト
set -euo pipefail

if [[ $EUID -ne 0 ]]; then
  echo "root権限で実行してください: sudo bash scripts/uninstall.sh" >&2
  exit 1
fi

echo "== systemd サービスの解除 =="
loki-protection uninstall-service || true

echo "== Python パッケージの削除 =="
python3 -m pip uninstall --break-system-packages -y loki-protection || true

read -r -p "設定ファイル /etc/loki-protection を削除しますか？ [y/N]: " ans
if [[ "$ans" =~ ^[Yy]$ ]]; then
  rm -rf /etc/loki-protection
  echo "設定ファイルを削除しました。"
else
  echo "設定ファイルは保持されました。"
fi

echo "アンインストールが完了しました。"
