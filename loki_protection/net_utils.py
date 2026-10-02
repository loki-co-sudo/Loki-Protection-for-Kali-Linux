"""IPアドレス表記の正規化など、複数モジュールで共有する小さなユーティリティ。"""

from __future__ import annotations

import ipaddress


def normalize_ip(value: str) -> str:
    """IPv4射影IPv6アドレス（`::ffff:a.b.c.d`）をIPv4表記へ正規化する。

    デュアルスタックのソケットはIPv4クライアントを `::ffff:a.b.c.d` として報告する。
    Pythonの `ipaddress` はIPバージョンが違うと `in` 判定が必ずFalseになるため、
    正規化しないと `127.0.0.0/8` のようなIPv4の信頼ネットワークや許可フローに
    一致せず、信頼済みの相手まで「未知のIP」になる。IPアドレスとして解釈できない
    文字列はそのまま返す（呼び出し側が不正値として扱う）。
    """
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return value
    mapped = getattr(addr, "ipv4_mapped", None)
    return str(mapped) if mapped is not None else str(addr)
