"""入口：serve（生产）+ onboarding CLI（init-ca / issue-agent）。"""
import argparse
import asyncio
import signal
import sys

import uvicorn

from . import config


def bootstrap() -> None:
    config.ensure_dirs()
    from . import ca as ca_mod

    fresh_ca = not ca_mod.ca_present()
    if fresh_ca:
        ca_mod.generate_root_ca()
    ca_mod.ensure_server_cert()

    for f, default in ((config.AGENTS_FILE, {}), (config.TARGETS_FILE, {}),
                       (config.MOCK_VAULT, {})):
        if not f.exists():
            config.save_json_atomic(f, default)

    ca_fp = ca_mod.ca_fingerprint()
    print(f"[broker] data={config.DATA}", flush=True)
    print(f"[broker] CA SHA-256={ca_fp}", flush=True)
    if fresh_ca:
        print("[broker] ⚠ 已自动生成新根 CA——生产环境应改用阶段 0 CA（init-ca 播种），"
              "否则手机/浏览器需重新信任根证书", flush=True)
    print(f"[broker] agent mTLS :0.0.0.0:{config.AGENT_PORT} | browser https://…:{config.BROWSER_PORT}"
          f" | origin={config.ORIGIN} rp_id={config.RP_ID}", flush=True)


async def amain() -> None:
    bootstrap()
    from .agent_server import AgentServer
    from .browser_app import create_app
    from .handlers import Core

    core = Core()
    core.approval.prewarm()  # 启动预热（2026-12-20）：后台跑通取密全路径，首批准即 warm；BW_PREWARM=0 可关
    agent = AgentServer(core)
    await agent.start()

    uv_cfg = uvicorn.Config(
        app=create_app(core), host="0.0.0.0", port=config.BROWSER_PORT,
        ssl_certfile=str(config.SERVER_FULL), ssl_keyfile=str(config.SERVER_KEY),
        log_level="info", access_log=False, ws="none", lifespan="off",
    )
    usrv = uvicorn.Server(uv_cfg)

    loop = asyncio.get_running_loop()
    stop = asyncio.Event()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, stop.set)
        except NotImplementedError:
            pass

    agent_task = asyncio.create_task(agent.serve_forever())
    server_task = asyncio.create_task(usrv.serve())
    await stop.wait()
    usrv.should_exit = True
    agent_task.cancel()
    await asyncio.gather(server_task, return_exceptions=True)
    try:
        await agent_task
    except (asyncio.CancelledError, Exception):
        pass
    await agent.stop()


def cmd_init_ca(args) -> None:
    config.ensure_dirs()
    from . import ca as ca_mod
    if ca_mod.ca_present() and not args.force:
        print("CA 已存在（--force 覆盖）:", config.AGENT_CA_PEM)
        return
    ca_mod.import_ca(args.key, args.cert)
    print("CA 已播种:", config.AGENT_CA_PEM, "SHA-256=", ca_mod.ca_fingerprint())


def cmd_issue_agent(args) -> None:
    config.ensure_dirs()
    from . import ca as ca_mod
    from .policy import agents_doc_to_v2, sanitize_agent_id
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    if not ca_mod.ca_present():
        raise SystemExit("CA 未初始化：先 init-ca 或 bootstrap")
    cert_pem, key_pem = ca_mod.client_key_pem(args.name, days=args.days)
    cert = x509.load_pem_x509_certificate(cert_pem)
    fp = ca_mod.cert_fingerprint_hex(cert)

    out = args.out_dir
    out.mkdir(parents=True, exist_ok=True)
    pem_path = out / f"agent-{args.name}.pem"
    key_path = out / f"agent-{args.name}.key"
    pem_path.write_bytes(cert_pem)
    key_path.write_bytes(key_pem)
    key_path.chmod(0o600)
    pem_path.chmod(0o644)

    # 身份数据模型 v2（M1）：agent_id 主键、证书指纹为可轮换属性。
    # 既有 v1 注册表（fp 平铺键控）加载即归一为 v2 视图后写回——自然迁移。
    doc = agents_doc_to_v2(config.load_json(config.AGENTS_FILE, {}))
    aid = sanitize_agent_id(args.name) or fp[:16]
    allowed = [t.strip() for t in (args.allow or "").split(",") if t.strip()]
    entry = doc["agents"].get(aid)
    if entry is None:
        doc["agents"][aid] = {"name": args.name, "fps": [fp],
                              "allowed_targets": allowed,
                              "rate_per_min": config.RATE_PER_MIN_DEFAULT}
        print(f"agent={args.name} agent_id={aid} 指纹={fp}（新注册）")
    else:
        # 轮换语义：新指纹追加（旧证书到期前仍有效=优雅轮换）；--revoke-old 立即作废旧指纹
        if fp not in entry.get("fps", []):
            entry.setdefault("fps", []).append(fp)
        if args.revoke_old:
            entry["fps"] = [fp]
        if args.allow:
            entry["allowed_targets"] = allowed
        print(f"agent={args.name} agent_id={aid} 指纹={fp}"
              f"{'（已吊销旧指纹）' if args.revoke_old else '（追加，共 %d 张有效）' % len(entry.get('fps', []))}")
    config.save_json_atomic(config.AGENTS_FILE, doc)
    print(f"证书: {pem_path}\n私钥: {key_path}")
    entry = doc["agents"][aid]
    print(f"allowed_targets: {entry.get('allowed_targets') or '[]（默认拒绝，编辑 registry/agents.json 添加）'}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="broker", description="Bitwarden-Agent 凭证授权 Broker")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("serve", help="启动 broker（默认）")
    p_ca = sub.add_parser("init-ca", help="播种内网 CA（阶段 0 rootCA）")
    p_ca.add_argument("--key", required=True, type=str)
    p_ca.add_argument("--cert", required=True, type=str)
    p_ca.add_argument("--force", action="store_true")
    p_ag = sub.add_parser("issue-agent", help="签发 agent 客户端证书并注册（v2：agent_id 主键，指纹可轮换）")
    p_ag.add_argument("name")
    p_ag.add_argument("--allow", default="", help="逗号分隔的允许目标")
    p_ag.add_argument("--days", type=int, default=3650, help="证书有效期天数（M1 建议 per-agent 90 天+定期轮换）")
    p_ag.add_argument("--revoke-old", action="store_true", help="轮换：立即吊销该 agent_id 的旧指纹（仅留新证）")
    p_ag.add_argument("--out-dir", default=None)
    from pathlib import Path
    p_ag.set_defaults(out_dir=Path.home() / ".agents" / "secrets" / "mtls")
    args = ap.parse_args(argv)

    if args.cmd in (None, "serve"):
        asyncio.run(amain())
    elif args.cmd == "init-ca":
        from pathlib import Path
        args.key, args.cert = Path(args.key), Path(args.cert)
        cmd_init_ca(args)
    elif args.cmd == "issue-agent":
        from pathlib import Path
        args.out_dir = Path(args.out_dir)
        cmd_issue_agent(args)


if __name__ == "__main__":
    main()
