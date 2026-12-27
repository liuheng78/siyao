#!/usr/bin/env python3
"""Agent 自主入驻客户端（self-enroll，2026-12-25）。

在 **agent 主机** 上运行：本地生成 EC 密钥对 + CSR + 高熵配对码 → 提交 broker
登记端点（9443）→ 打印「请把配对码与链接告知所有者」→ 轮询 → 批准后一次性领取
证书+CA 落盘（私钥 600）。

纯标准库 + openssl CLI（macOS/Ubuntu
自带），agent 主机无需安装任何 Python 包。

用法：
  python3 self_enroll.py --broker https://siyao.example.com:9443
  可选：--name <本地文件名标签>、--code <配对码>（缺省自动生成）、
        --out-dir ~/.agents/secrets/mtls、--ca-file <ca.pem>（严格验证服务端）、
        --insecure（显式接受 TOFU 首连）、--wait <秒>（轮询上限，缺省 1900）

身份模型（2026-12-26 所有者原则）：agent_id 由 broker 随机分配且唯一（ag-+8hex），
客户端不声明任何名字；证书 CN=分配 id。本地文件默认以分配 id 命名，--name 可指定
稳定标签（如 agent-smoke）供脚本引用。

信任说明：未提供 --ca-file 时提交连接不验证服务端证书（TOFU 语义——提交物只有
公开物料 CSR+码，真正信任建立发生在所有者授权页的真 RP WebAuthn）。严格模式用
--ca-file 钉扎。
"""
import argparse
import hashlib
import json
import os
import secrets
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


def die(msg: str, code: int = 1):
    print(f"[self-enroll] {msg}", file=sys.stderr)
    sys.exit(code)


def sh(cmd: list[str], stdin: str | None = None) -> str:
    p = subprocess.run(cmd, input=stdin, capture_output=True, text=True)
    if p.returncode != 0:
        die(f"命令失败: {' '.join(cmd)}\n{p.stderr.strip()[:400]}")
    return p.stdout


def make_key_csr(tmpdir: Path) -> tuple[Path, Path, str]:
    """openssl 生成 EC 私钥 + CSR（subject 留空——身份标识由 broker 分配，无自报名）。"""
    key_path = tmpdir / "agent.key"
    csr_path = tmpdir / "agent.csr"
    sh(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout",
        "-out", str(key_path)])
    os.chmod(key_path, 0o600)
    # req -new 不带 -out 时 CSR 走 stdout；-subj "/"=空 subject（服务端重建 CN=分配 id）
    csr_pem = sh(["openssl", "req", "-new", "-key", str(key_path), "-subj", "/"])
    csr_path.write_text(csr_pem)
    return key_path, csr_path, csr_pem


def http_json(url: str, ctx: ssl.SSLContext, method: str = "GET", body: dict | None = None,
              timeout: int = 30) -> tuple[int, dict]:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=timeout) as r:
            return r.status, json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, {"error": raw[:300]}


def main():
    ap = argparse.ArgumentParser(description="agent 自主入驻客户端")
    ap.add_argument("--broker", required=True, help="broker 浏览器端口基址，如 https://siyao.example.com:9443")
    ap.add_argument("--name", default="", help="本地文件名标签（可选；缺省用 broker 分配的 ag-* id）")
    ap.add_argument("--code", default="", help="配对码（缺省自动生成高熵码）")
    ap.add_argument("--out-dir", default=str(Path.home() / ".agents" / "secrets" / "mtls"))
    ap.add_argument("--ca-file", default="", help="严格模式：用此 CA 验证 broker 服务端证书")
    ap.add_argument("--insecure", action="store_true", help="显式接受不验证服务端（TOFU 首连）")
    ap.add_argument("--wait", type=int, default=1900, help="轮询等待上限秒（缺省 1900≈ENROLL_TTL）")
    ap.add_argument("--poll", type=float, default=4.0, help="轮询间隔秒（缺省 4）")
    args = ap.parse_args()

    broker = args.broker.rstrip("/")
    code = args.code.strip() or secrets.token_urlsafe(12)

    # TLS 上下文
    ctx = ssl.create_default_context(cafile=args.ca_file) if args.ca_file else ssl._create_unverified_context()
    if not args.ca_file and not args.insecure:
        print("[self-enroll] ⚠ 未提供 --ca-file：提交连接不验证服务端证书（TOFU）。"
              "严格模式请加 --ca-file <ca.pem>。", file=sys.stderr)

    # 密钥对 + CSR
    import tempfile
    with tempfile.TemporaryDirectory(prefix="enroll-") as td:
        tmp = Path(td)
        key_path, _csr_path, csr_pem = make_key_csr(tmp)

        # 提交登记（agent_id 由 broker 分配，客户端不提供名字）
        status, body = http_json(f"{broker}/enroll", ctx, method="POST",
                                 body={"csr_pem": csr_pem, "code": code})
        if status != 200 or not body.get("ok"):
            die(f"提交被拒 HTTP {status}: {body.get('error', '?')} ({body.get('error_code', '?')})", 2)
        eid = body["eid"]
        agent_id = body.get("agent_id") or "?"
        enroll_url = body.get("enroll_url", f"{broker}/enroll/{eid}")

        print("=" * 62)
        print(f"[self-enroll] broker 分配 id : {agent_id}")
        print(f"[self-enroll] 配对码          : {code}")
        print(f"[self-enroll] 请把上面两行告知所有者（授权页需比对配对码）")
        print(f"[self-enroll] 授权链接        : {enroll_url}")
        print(f"[self-enroll] 待批有效期      : {body.get('expires_in', '?')}s；本脚本轮询上限 {args.wait}s")
        print("=" * 62, flush=True)

        # 轮询领取
        t0 = time.time()
        qs = urllib.parse.urlencode({"code": code})
        while time.time() - t0 < args.wait:
            time.sleep(args.poll)
            try:
                st, vb = http_json(f"{broker}/enroll/{eid}/status?{qs}", ctx, timeout=15)
            except Exception as e:
                print(f"[self-enroll] 轮询异常（继续重试）: {type(e).__name__}", file=sys.stderr)
                continue
            status_v = vb.get("status")
            if st == 429:
                print("[self-enroll] 被限速，放慢轮询…", file=sys.stderr)
                time.sleep(5)
                continue
            if st == 404 or vb.get("error_code") == "ENROLLMENT_NOT_FOUND":
                die("入驻请求不存在/码不符/已过期——请重新提交", 3)
            if status_v == "denied":
                die("所有者已拒绝此次入驻。", 4)
            if status_v in ("approved",) and vb.get("cert_pem"):
                # 交付响应里的 agent_id 应与提交时一致（broker 分配值），不一致即异常
                delivered_id = vb.get("agent_id")
                if delivered_id and delivered_id != agent_id:
                    die(f"交付的 agent_id 与提交时不一致（{delivered_id} != {agent_id}）", 7)
                label = args.name.strip() or agent_id
                out = Path(args.out_dir).expanduser()
                out.mkdir(parents=True, exist_ok=True)
                pem_path = out / f"{label}.pem"
                key_dst = out / f"{label}.key"
                ca_path = out / "ca.pem"
                pem_path.write_text(vb["cert_pem"])
                os.chmod(pem_path, 0o644)
                key_dst.write_bytes(key_path.read_bytes())
                os.chmod(key_dst, 0o600)
                ca_msg = ""
                if vb.get("ca_pem"):
                    ca_path.write_text(vb["ca_pem"])
                    os.chmod(ca_path, 0o600)
                    ca_fp = hashlib.sha256(vb["ca_pem"].encode()).hexdigest()[:16]
                    ca_msg = f"，CA 指纹(sha256前16)={ca_fp}"
                print(f"[self-enroll] ✓ 已批准并领取证书：{pem_path}（私钥 {key_dst} 600{ca_msg}）")
                print(f"[self-enroll] 之后 mTLS 调用 19443 用：--cert {pem_path} --key {key_dst}"
                      + (f" --cacert {ca_path}" if vb.get("ca_pem") else ""))
                return
            if status_v == "delivered":
                die("证书已在先前轮询中交付（本进程未保存？）——请检查 --out-dir", 5)
            print(f"[self-enroll] 状态: {status_v}（等待所有者批准…）", flush=True)
        die(f"等待超时（{args.wait}s）——授权可能未完成；可重新运行查询或让所有者检查授权页", 6)


if __name__ == "__main__":
    main()