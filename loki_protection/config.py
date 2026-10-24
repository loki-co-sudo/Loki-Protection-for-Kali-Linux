"""設定ファイル (config.json) の読み込み・保存・デフォルト値管理。"""

from __future__ import annotations

import copy
import json
import os
from pathlib import Path
from typing import Any

DEFAULT_CONFIG_PATH = "/etc/loki-protection/config.json"

# デフォルト設定。ユーザー設定は deep-merge されるため、
# ここに無いキーを config.json に書いても無視されず保持される。
DEFAULT_CONFIG: dict[str, Any] = {
    "scan_interval_sec": 1,
    "log_path": "/var/log/loki-protection.log",
    # T5-3: ログファイルにchattr +aを付与し、削除・先頭からの上書き（過去分の改ざん）を防ぐ。
    # 既定false（opt-in）。ローテーション時は一時的に-aを外し、新ファイル作成後に
    # +aを再付与する。CAP_LINUX_IMMUTABLE権限が必要（systemdユニットには既定で含まれる）。
    "log_append_only": False,
    # ログファイルを指定グループから読み取り可能にする(所有グループ変更 + 0640)。
    # Watchtower（複数の監視ツールのログを横断表示する読み取り専用ビューア）等、
    # root以外の外部ツールにログを渡す用途。既定null(無効、従来通りroot専有=rw-------)。
    # 有効にする場合は先に `sudo groupadd <グループ名>` でグループを作成し、
    # ログを読ませたいユーザーをそのグループに追加すること（詳細はREADME参照）。
    "log_group_readable_group": None,
    "pid_file": "/run/loki-protection.pid",
    "network": {
        "enabled": True,
        # 接続を許可するターゲットIP（単一IPまたはCIDR表記）
        "whitelist_ips": [],
        # 常に信頼するネットワーク（デフォルトはループバックのみ）
        "trusted_networks": ["127.0.0.0/8", "::1/128"],
        # 新規ポート開放の監視から除外するポート（SSHは常時開いているため既定で除外）
        "monitored_ports_exclude": [22],
        # ホワイトリスト外IPからのInbound接続を検知した際にUFWで自動遮断するか
        "auto_block": True,
        # 起動時点で確立済みのSSHセッション元IPを自動的に保護し、自己ロックアウトを防ぐ
        "protect_active_ssh_sessions_on_start": True,
        # 同一IPへの再遮断・再アラートを抑制するクールダウン秒数
        "block_cooldown_sec": 300,
        # ESTABLISHED接続の検出バックエンド: "auto"(既定)はconntrackコマンドが
        # 利用可能なら自動的にイベント購読を使い、無ければpsutilの毎秒ポーリングに
        # フォールバックする。"psutil"で強制的にポーリングのみ、"conntrack"で
        # 強制的にイベント購読を試み、それでも使えなければ同様にフォールバックする。
        "backend": "auto",
        # localhost限定のLISTENによる「新規リスニングポート」のデスクトップ通知。開発ツールや
        # テストランナーが毎回ランダムなポートを開閉して通知が止まらない環境では false にする。
        # falseでもログ・event_exportは常に記録し、外部に開くポート・root所有・所有者不明の
        # 待受は通知する（検知能力は落とさない）。既定 true は従来どおり全て通知。
        "notify_loopback_listen": True,
        # 出口（egress/outbound）監視: リバースシェル・C2ビーコンは外向き接続で成立するため、
        # inbound とは別に確立済みのoutbound接続（自ホストがリッスンしていないローカルポート発）を監視する
        "egress": {
            "enabled": True,
            # 出口通信を許可する宛先IP（単一IPまたはCIDR表記）。trusted_networks/whitelist_ipsに加えて評価される
            "whitelist_ips": [],
            # 未許可宛先へのoutbound接続をUFWで自動遮断するか。
            # pentest中の正当な外向き通信（Metasploit handler等）を誤って止めないよう既定はfalse（検知のみ）
            "auto_block": False,
            # T2-2: default-deny egress（既定false、opt-in）。trueの場合、起動時にUFWで
            # whitelist_ips/trusted_networks/egress.whitelist_ips以外への新規outbound接続を
            # 拒否するベースラインを適用し、停止時に必ず原状復帰する。DNS等の正常なインター
            # ネット利用も含めて全て許可制になるため、有効化前に必ずREADMEを確認すること。
            "default_deny_egress": False,
            # 普段使いのデスクトップ運用等でegressのCritical通知が頻発しノイズになる場合に
            # false へ変更する。検知・ログ記録・event_export・auto_blockは一切変わらず、
            # デスクトップ通知だけが止まる（アラート疲れ対策。検知能力は落とさない）。
            "notify": True,
        },
        # 許可フロー（Authorized Flow）: 明示的に許可した「単一の送信元IP + 単一のTCPポート」
        # だけを、期限付きで自動遮断の対象から外す。送信元IP全体を信頼する whitelist_ips とは
        # 別物で、許可フロー以外の通信は従来どおり評価される。管理は
        # `loki-protection allow-flow add/list/remove`（状態は config.json ではなく state_path
        # に保存するため、整合性監視のアラートや protection_mode と衝突しない）。
        "authorized_flows": {
            "enabled": True,
            "state_path": "/var/lib/loki-protection/authorized-flows.json",
            "default_ttl_sec": 3600,
            # 24時間(86400)を超える値を書いても、実装側で86400に切り詰められる
            "max_ttl_sec": 86400,
            # デーモン内の補助回収スレッドの間隔（独立した回収系はsystemd timer）
            "reap_interval_sec": 30,
        },
        # T2-1: default-deny inbound（既定false、opt-in）。trueの場合、起動時にUFWで
        # whitelist_ips/trusted_networks/起動時アクティブSSHセッション元以外からの
        # 新規inbound接続を拒否するベースラインを適用し、停止時に必ず原状復帰する。
        # UFWが有効化(enable)されていない環境や許可IPが1件も無い場合はセルフロック
        # アウト防止のため適用しない（詳細はREADMEの「安全に使うための注意事項」）。
        "default_deny_inbound": False,
    },
    "integrity": {
        "enabled": True,
        "watch_paths": ["/etc/passwd", "/etc/shadow", "/root/.ssh"],
        # T2-3: 変更の「検知」を「予防」に格上げするopt-inモード。既定"off"（検知のみ、従来通り）。
        # "immutable": watch_pathsへchattr +iを付与し書き換え自体を弾く（停止時に必ず解除）。
        #   /root/.ssh をimmutableにすると鍵の追加ができなくなる等の副作用があるためREADME必読。
        # "restore": 変更検知時に起動時スナップショットから自動復元する（ファイル種別の対象のみ。
        #   ディレクトリは検知のみ継続）。
        "protection_mode": "off",
        # T4-1: Loki Hearing (ai-edr) 等が隔離(quarantine)でファイルを移動した際の
        # 誤検知を避けるための除外パス（ai-edrの隔離先ディレクトリ等）。既定は空。
        "ignore_paths": [],
        # T5-3: 起動時に指定された --config のパス自体も自動的に監視対象へ加える
        # （watch_pathsへの手動追加は不要）。config.json改ざんもCritical検知の対象にする。
        # 既定true（opt-out）。protection_mode: immutable と併用する場合、config.json自体が
        # chattr +i の対象になり `loki-protection whitelist add` 等が失敗するようになる点に注意
        # （詳細はREADME参照）。
        "watch_config_file": True,
    },
    "process": {
        "enabled": True,
        # root権限で起動した際に特に警戒するプロセス名
        "suspicious_names": [
            "nc", "ncat", "netcat", "socat", "bash", "sh", "dash", "zsh",
            "perl", "python", "python3", "ruby", "php", "telnet",
        ],
        # root権限プロセスの起動を全て監査ログに残すか
        "log_all_root_spawns": True,
        # デスクトップ通知は suspicious_names に一致した場合のみ発報するか
        "alert_on_suspicious_only": True,
        # T4-1: Loki Hearing (ai-edr) 等、正当なroot権限ツールをsuspicious_names誤検知
        # から除外する。ignore_paths は実行ファイルパスの前方一致、
        # ignore_cmdline_substrings はcmdline文字列への部分一致で判定する。
        # （例: ai-edrのLayer2コントローラがrootでpython3を実行するとsuspicious_namesの
        # python3に一致しCritical誤報になるケース）
        "ignore_paths": [],
        # Loki Protection自身もpython3経由で起動するため、上記のsuspicious_namesの
        # "python3" に自己一致してCritical誤報が出る（起動のたびに毎回発報される）。
        # exeパスは常に /usr/bin/python3 になり ignore_paths は一致しないため、
        # ai-edrと同様の理由で ignore_cmdline_substrings に自身の絶対パスを既定登録する。
        # loki-killswitchも同じくpython3経由で常駐するため、併用時の誤検知を避けるため
        # 既定で除外する（2026-09-19、実機でloki-killswitchがsuspicious_root_process
        # Critical通知の連打を引き起こすことを確認）。
        "ignore_cmdline_substrings": [
            "/usr/local/bin/loki-protection",
            "/usr/local/bin/loki-killswitch",
        ],
    },
    "notification": {
        "enabled": True,
    },
    # T4-2: Loki Hearing (ai-edr) 等の外部ツールが取り込みやすい形でイベントを出力する
    # オプトイン出力アダプタ（既定false）。既存のメインログ(log_path)とは別ファイルに、
    # min_severity以上のイベントのみをJSON Lines形式で追記する。
    # 注意: ai-edr側には現状（このロードマップ策定時点）本アダプタの出力を取り込む
    # 受け口（ingest API等）は存在しない。ai-edrのcontrol_apiはGUI向けの片方向API
    # （/status, /pending, /audit/tail, /pending/{id}/approve|deny）であり、外部
    # イベントの受信には対応していないため、本機能はLoki Protection側の責務（取り込み
    # やすい形での出力）のみを完結させる。取り込み側の実装は連携先ツールの対応を待つ。
    "event_export": {
        "enabled": False,
        "output_path": "/var/log/loki-protection-events.jsonl",
        # "info"|"low"|"warning"|"critical"。この重要度以上のイベントのみ出力する
        "min_severity": "critical",
    },
}


def _deep_merge(base: dict[str, Any], override: dict[str, Any]) -> dict[str, Any]:
    """override の値を base に再帰的にマージした新しい dict を返す。"""
    result = copy.deepcopy(base)
    for key, value in override.items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            result[key] = _deep_merge(result[key], value)
        else:
            result[key] = value
    return result


def load_config(path: str | os.PathLike[str]) -> dict[str, Any]:
    """設定ファイルを読み込み、デフォルト値とマージして返す。

    ファイルが存在しない場合はデフォルト設定をそのまま返す（新規作成はしない）。
    JSONとして壊れている場合は ValueError を送出する。
    """
    config_path = Path(path)
    if not config_path.exists():
        return copy.deepcopy(DEFAULT_CONFIG)

    try:
        with config_path.open("r", encoding="utf-8") as f:
            user_config = json.load(f)
    except json.JSONDecodeError as exc:
        raise ValueError(f"設定ファイルの解析に失敗しました: {config_path} ({exc})") from exc

    if not isinstance(user_config, dict):
        raise ValueError(f"設定ファイルの形式が不正です（オブジェクトである必要があります）: {config_path}")

    return _deep_merge(DEFAULT_CONFIG, user_config)


def save_config(path: str | os.PathLike[str], config: dict[str, Any]) -> None:
    """設定を JSON ファイルとして保存する。親ディレクトリが無ければ作成する。"""
    config_path = Path(path)
    config_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = config_path.with_suffix(config_path.suffix + ".tmp")
    with tmp_path.open("w", encoding="utf-8") as f:
        json.dump(config, f, ensure_ascii=False, indent=2)
        f.write("\n")
    tmp_path.replace(config_path)


def init_default_config(path: str | os.PathLike[str], force: bool = False) -> Path:
    """デフォルト設定ファイルを新規作成する。既に存在する場合は force=True でなければ何もしない。"""
    config_path = Path(path)
    if config_path.exists() and not force:
        return config_path
    save_config(config_path, DEFAULT_CONFIG)
    return config_path
