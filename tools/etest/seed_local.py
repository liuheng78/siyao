#!/usr/bin/env python3
"""本地测试实例种子：生成 canary 凭证文件、测试 agent 证书+注册表、mock vault、targets。

只写文件（服务未启动前运行）；canary 值只落文件，绝不打印明文（只打印长度/哈希前 8）。
幂等：已存在则跳过（--force 重建）。
"""
import json
import os
import secrets
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
ETEST = REPO / ".etest-local"
DATA = ETEST / "data"


def main(force=False):
    os.environ.setdefault("BROKER_DATA", str(DATA))
    sys.path.insert(0, str(REPO / "broker"))
    from broker import config
    assert str(config.DATA) == str(DATA), f"BROKER_DATA 未生效: {config.DATA}"
    config.ensure_dirs()
    from broker import ca as ca_mod

    if force or not ca_mod.ca_present():
        ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()

    ETEST.mkdir(parents=True, exist_ok=True)
    # 1) mock 上游凭证（canary）——只写文件
    creds_file = ETEST / "mock-creds.json"
    if force or not creds_file.exists():
        canary_pw = "CANARY-" + secrets.token_hex(12)
        creds_file.write_text(json.dumps({"username": "mockuser", "password": canary_pw}))
        creds_file.chmod(0o600)
    creds = json.loads(creds_file.read_text())

    # 2) mock vault：测试目标条目（broker 取密源）
    mv = {
        "demo-item": {"username": "demo-u", "password": creds["password"],
                      "uris": ["http://127.0.0.1:18098"]},
        "adhoc-token-item": {"username": creds["username"], "password": creds["password"],
                             "uris": ["http://127.0.0.1:18098/api/auth"]},
        "fill-page-item": {"username": creds["username"], "password": creds["password"],
                           "uris": ["http://127.0.0.1:18098/"]},
    }
    config.save_json_atomic(config.MOCK_VAULT, mv)

    # 3) targets.json：demo→mock headers-echo（basic 注入测试）
    tg = {
        "demo": {"upstream": "http://127.0.0.1:18098", "auth": {"type": "basic"},
                 "bw_item": "demo-item", "display_name": "演示系统", "trust_ttl": 300},
    }
    config.save_json_atomic(config.TARGETS_FILE, tg)

    # 4) 测试 agent 注册表（v2）：alpha（全权）、beta（隔离对照）、ghost-revoked（吊销态）
    agents = {}
    certs_out = ETEST / "certs"
    certs_out.mkdir(exist_ok=True)
    for name in ("etest-alpha", "etest-beta", "etest-ghost"):
        cert_pem, key_pem = ca_mod.client_key_pem(name)
        (certs_out / f"{name}.pem").write_bytes(cert_pem)
        (certs_out / f"{name}.key").write_bytes(key_pem)
        os.chmod(certs_out / f"{name}.key", 0o600)
        from cryptography import x509 as x
        from cryptography.hazmat.primitives import hashes
        fp = x.load_pem_x509_certificate(cert_pem).fingerprint(hashes.SHA256()).hex()
        agents[name] = {"name": name, "fps": [fp],
                        "allowed_targets": ["demo"] if name != "etest-beta" else [],
                        "rate_per_min": 120}
    agents["etest-ghost"]["revoked"] = True
    config.save_json_atomic(config.AGENTS_FILE, {"version": 2, "agents": agents})

    ca_fp = ca_mod.ca_fingerprint()
    print(f"[seed] data={DATA} ca_sha256={ca_fp}")
    print(f"[seed] mock user={creds['username']} pass_len={len(creds['password'])} "
          f"pass_sha8={__import__('hashlib').sha256(creds['password'].encode()).hexdigest()[:8]}")
    print(f"[seed] agents: alpha(demo) beta(无target) ghost(revoked)")
    print(f"[seed] ca pem: {DATA}/ca/ca.pem  agent certs: {certs_out}/")


if __name__ == "__main__":
    main(force="--force" in sys.argv)