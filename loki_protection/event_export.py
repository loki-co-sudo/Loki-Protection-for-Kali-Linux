"""T4-2: 外部ツール（Loki Hearing (ai-edr) 等）向けのオプトイン・イベント出力アダプタ。

Loki ProtectionとLoki Hearing (ai-edr) は別プロセス・別リポジトリの独立ツールであり、
ai-edr側には現状、外部からのイベントを取り込む受け口（ingest API等）が存在しない
（ai-edrの `control_api` はGUI向けの片方向API — `/status` / `/pending` /
`/audit/tail` / `/pending/{id}/approve|deny` — であり、外部イベントの受信には
対応していない。ROADMAPのT4-2が想定した「control_apiに準じた連携」は、この
実態と整合しないため見送った）。

そのため本モジュールはLoki Protection側の責務（外部ツールが取り込みやすい形で
イベントを出力すること）だけを完結させる。取り込み側（ai-edr等）の実装は、
連携先ツールの対応を待つ（本ツールの範囲外）。
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_SEVERITY_RANK = {"info": 0, "low": 1, "warning": 2, "critical": 3}
_DEFAULT_MIN_SEVERITY = "critical"


class EventExporter:
    """min_severity以上のイベントのみを、メインログとは別のJSON Linesファイルへ追記する。"""

    def __init__(
        self,
        output_path: str | Path,
        min_severity: str = _DEFAULT_MIN_SEVERITY,
        logger: logging.Logger | None = None,
    ) -> None:
        self._output_path = Path(output_path)
        self._min_rank = _SEVERITY_RANK.get(min_severity, _SEVERITY_RANK[_DEFAULT_MIN_SEVERITY])
        self._logger = logger

    def export(self, event_type: str, severity: str, details: dict[str, Any]) -> None:
        if _SEVERITY_RANK.get(severity, 0) < self._min_rank:
            return
        record = {
            "timestamp": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
            "event_type": event_type,
            "severity": severity,
            "details": details,
        }
        try:
            self._output_path.parent.mkdir(parents=True, exist_ok=True)
            with self._output_path.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        except OSError as exc:
            if self._logger:
                self._logger.warning(f"イベント連携ファイル({self._output_path})への書き込みに失敗しました: {exc}")
