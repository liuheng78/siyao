"""vault 模糊检索（ad-hoc 授权配套，2026-12-21）。

安全边界：只处理**元数据**（条目名 / URI 域名 / username），password 与 secure note
内容永不出 adapter——本模块接触不到它们。

三层匹配（全部纯标准库，可单测）：
1. Phase 1 关键词：名称全等 > 前缀 > 子串 > token 重叠 > 域名匹配，中英别名表双向扩展
2. Phase 2 语义（可选）：OLLAMA_EMBED_URL 配置时用 bge-m3 embedding 余弦相似加权；
   任何异常静默降级到 Phase 1（检索永不因语义层故障而失败）
3. 空查询 → 空结果（绝不整库枚举——检索必须带至少 1 个有效字符）
"""
import json
import math
import re
import threading
import time
import unicodedata
from urllib import request as urlrequest

from . import config

_PUNCT = re.compile(r"[\s\-\_\.\,\;\:\!\?\(\)\[\]\{\}/\\|@#~`\"'+*=&%^<>\u3000]+")


def normalize(s: str) -> str:
    """小写 + NFKC + 标点/空白 → 单空格。CJK 不受影响（无大小写）。"""
    s = unicodedata.normalize("NFKC", (s or "").lower())
    return _PUNCT.sub(" ", s).strip()


def tokens(s: str) -> list[str]:
    n = normalize(s)
    return n.split() if n else []


def host_of(uri: str) -> str:
    """从 URI（可无 scheme）提取主机名。失败返回 ""。"""
    u = (uri or "").strip()
    if not u:
        return ""
    if "://" not in u:
        u = "//" + u
    try:
        from urllib.parse import urlsplit
        return (urlsplit(u).hostname or "").lower()
    except ValueError:
        return ""


def origin_of(uri: str) -> str:
    """URI → origin（scheme://host[:port]，无 path/query/fragment）。无法解析 → ""。

    ad-hoc 绑定的目的地钉扎用：批准时钉死 scheme://host:port，proxy 只可能发往该 origin。
    无 scheme 的 URI 按 https 补全（BW 条目 URI 常省略 scheme）。"""
    u = (uri or "").strip()
    if not u:
        return ""
    if "://" not in u:
        u = "https://" + u.lstrip("/")
    try:
        from urllib.parse import urlsplit
        sp = urlsplit(u)
        if not sp.hostname:
            return ""
        port = f":{sp.port}" if sp.port else ""
        return f"{sp.scheme.lower()}://{sp.hostname.lower()}{port}"
    except ValueError:
        return ""


class AliasTable:
    """search_aliases.json：中英/俗名别名表，mtime 热加载，双向展开。
    格式：{"亚马逊": "amazon"} 或 {"amazon": ["亚马逊", "aws"]}；值可为字符串或列表。"""

    def __init__(self):
        self._mtime = -1.0
        self._map: dict[str, set[str]] = {}
        self._lock = threading.Lock()

    def _maybe_reload(self) -> None:
        try:
            mt = config.SEARCH_ALIASES_FILE.stat().st_mtime
        except OSError:
            mt = 0.0
        if mt == self._mtime:
            return
        with self._lock:
            raw = config.load_json(config.SEARCH_ALIASES_FILE, {})
            m: dict[str, set[str]] = {}
            if isinstance(raw, dict):
                for k, v in raw.items():
                    vals = {str(v)} if isinstance(v, str) else {str(x) for x in (v or [])}
                    m.setdefault(normalize(k), set()).update(vals)
                    for val in vals:
                        m.setdefault(normalize(val), set()).add(normalize(k))
            self._map = m
            self._mtime = mt

    def expand(self, token: str) -> set[str]:
        """token 的同义扩展（含自身方向的对侧词）。未命中返回空集。"""
        self._maybe_reload()
        with self._lock:
            return set(self._map.get(normalize(token), set()))


_ALIASES = AliasTable()

# --- Phase 2：embedding 缓存（按归一化文本键控；超限整体清空，量级小无需 LRU） ---
_EMBED_CACHE: dict[str, list[float]] = {}
_EMBED_LOCK = threading.Lock()
_EMBED_MAX = 4000

# 「无代理一律直连」一致性保证：urlopen 默认遵守代理环境变量（HTTP_PROXY 等），
# 与 broker 策略相悖——用空 ProxyHandler 的 opener 强制直连（同 proxy.py trust_env=False）。
_DIRECT_OPENER = urlrequest.build_opener(urlrequest.ProxyHandler({}))


def _embed_texts(texts: list[str]) -> list[list[float]] | None:
    """批量取 embedding；未配置/任何异常 → None（调用方降级到关键词层）。"""
    if not config.OLLAMA_EMBED_URL or not texts:
        return None
    todo = [t for t in texts if t and t not in _EMBED_CACHE]
    try:
        if todo:
            payload = json.dumps({"model": config.OLLAMA_EMBED_MODEL, "input": todo}).encode()
            req = urlrequest.Request(config.OLLAMA_EMBED_URL.rstrip("/") + "/api/embed",
                                      data=payload, headers={"Content-Type": "application/json"})
            with _DIRECT_OPENER.open(req, timeout=config.EMBED_TIMEOUT) as r:
                resp = json.loads(r.read().decode())
            vecs = resp.get("embeddings") or []
            if len(vecs) != len(todo):
                return None
            with _EMBED_LOCK:
                if len(_EMBED_CACHE) > _EMBED_MAX:
                    _EMBED_CACHE.clear()
                for t, v in zip(todo, vecs):
                    if isinstance(v, list) and v:
                        _EMBED_CACHE[t] = [float(x) for x in v]
    except Exception:  # noqa: BLE001 —— 语义层故障必须静默降级，绝不阻断检索
        return None
    out = [_EMBED_CACHE.get(t) for t in texts]
    return out if all(v is not None for v in out) else None


def _cosine(a: list[float], b: list[float]) -> float:
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    return dot / (na * nb) if na and nb else 0.0


def item_text(item: dict) -> str:
    """embedding 用文本：名称 + 域名（不含 username——少一分元数据外发）。"""
    hosts = " ".join(sorted({host_of(u) for u in (item.get("uris") or []) if host_of(u)}))
    return normalize(f"{item.get('name') or ''} {hosts}")


def _score(query_tokens: list[str], query_norm: str, item: dict) -> int:
    name = normalize(item.get("name") or "")
    name_toks = set(name.split()) if name else set()
    hosts = {host_of(u) for u in (item.get("uris") or [])}
    host_toks: set[str] = set()
    for h in hosts:
        host_toks.update(re.split(r"[.\-]", h))
    score = 0
    if name and name == query_norm:
        score += 1000
    elif name and query_norm and name.startswith(query_norm):
        score += 400
    elif name and query_norm and query_norm in name:
        score += 250
    hit_tok = 0
    for qt in query_tokens:
        if not qt:
            continue
        variants = {qt} | _ALIASES.expand(qt)
        vtoks: set[str] = set()
        for v in variants:  # 别名值可含空格（如 "cloud drive"）→ 展开成 token 比对
            vtoks.update(normalize(v).split())
        if any(vt in name_toks for vt in vtoks):
            hit_tok += 1
        elif any(qt in nt or nt in qt for nt in name_toks):
            hit_tok += 1  # 词级部分匹配（如 calibre 命中 calibre-web）
        if any(any(v in h for v in variants) for h in hosts):
            score += 80
    if query_tokens:
        score += min(hit_tok, 4) * 60
        if hit_tok == len(set(query_tokens)):
            score += 100  # 全 token 命中加成
    return score


def search(query: str, items: list[dict], limit: int = 10) -> list[tuple[int, dict]]:
    """模糊检索：返回 [(score, item)] 降序，score>0 才入选。空查询 → []（防整库枚举）。"""
    q_norm = normalize(query or "")
    if not q_norm:
        return []
    q_toks = q_norm.split()
    limit = max(1, min(int(limit or 10), 50))
    scored: list[tuple[int, dict]] = []
    for it in items:
        s = _score(q_toks, q_norm, it)
        if s > 0:
            scored.append((s, it))
    scored.sort(key=lambda x: -x[0])
    scored = scored[:limit]
    # Phase 2：语义层可用时，对关键词粗排前 3*limit 做余弦重排（加权叠加，不替换）
    if config.OLLAMA_EMBED_URL and scored:
        pool = scored[: max(limit * 3, limit)]
        texts = [q_norm] + [item_text(it) for _, it in pool]
        vecs = _embed_texts(texts)
        if vecs:
            qv = vecs[0]
            rescored = []
            for (base_s, it), v in zip(pool, vecs[1:]):
                cos = max(0.0, _cosine(qv, v))
                rescored.append((base_s + int(cos * 300), it))
            rescored.sort(key=lambda x: -x[0])
            merged = {id(it): (s, it) for s, it in rescored}
            for s, it in scored:
                merged.setdefault(id(it), (s, it))  # 池外候选保持原分（不会更高分）
            return [merged[k] for k in sorted(merged, key=lambda k: -merged[k][0])][:limit]
    return scored


def candidates_for_page(query: str, items: list[dict], limit: int = 10) -> list[dict]:
    """给批准页/agent API 的候选元数据（绝无密码字段）。"""
    out = []
    for _score_v, it in search(query, items, limit):
        hosts = sorted({host_of(u) for u in (it.get("uris") or []) if host_of(u)})
        out.append({
            "ref": it.get("id") or it.get("name") or "",
            "name": it.get("name") or "",
            "hosts": hosts[:5],
            "username": (it.get("username") or "")[:80],
            "has_password": bool(it.get("has_password")),
            "score": _score_v,
        })
    return out
