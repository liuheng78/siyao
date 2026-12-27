"""审计日志：append-only JSONL，绝不记录密码值。"""
import datetime
import json
import threading

from . import config

_SECRET_KEYS = {"password", "pass", "secret", "authorization", "credential", "assertion"}


class Audit:
    def __init__(self):
        self._lock = threading.Lock()
        config.AUDIT_DIR.mkdir(parents=True, exist_ok=True)
        self._path = config.AUDIT_DIR / "audit.log"

    def log(self, event: str, **fields) -> None:
        rec = {
            "ts": datetime.datetime.now(datetime.timezone.utc).astimezone().isoformat(timespec="milliseconds"),
            "event": event,
        }
        for k, v in fields.items():
            lk = k.lower()
            if any(s in lk for s in _SECRET_KEYS) and k != "challenge_id":
                v = "<redacted>"
            rec[k] = v
        line = json.dumps(rec, ensure_ascii=False)
        with self._lock:
            with open(self._path, "a", encoding="utf-8") as f:
                f.write(line + "\n")

    def recent(self, fp_prefix: str, events: set[str] | None = None,
               tail_bytes: int = 524288) -> list[dict]:
        """尾部扫描按 fp 前缀过滤历史记录（批准页风险标注/KYA 画像数据源）。

        只读、fail-open（文件缺失/损坏返回空列表——风险标注宁缺毋滥，不阻塞批准页）。"""
        if not fp_prefix:
            return []
        try:
            size = self._path.stat().st_size
            with open(self._path, "rb") as f:
                if size > tail_bytes:
                    f.seek(size - tail_bytes)
                data = f.read()
        except OSError:
            return []
        out = []
        for line in data.splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if str(rec.get("agent_fp", "")).startswith(fp_prefix[:16]) and \
                    (events is None or rec.get("event") in events):
                out.append(rec)
        return out
