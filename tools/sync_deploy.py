#!/usr/bin/env python3
"""siyao 本地→远端部署主机同步 + 构建触发。

用法:
  python3 sync_deploy.py          # 同步源码 + compose + 触发构建（构建日志在远端 build.log）
  python3 sync_deploy.py --wait   # 同步后轮询构建完成并打印摘要

目标主机经环境变量配置:
  SIYAO_DEPLOY_HOST     SSH 目标（默认 deploy@example.com）
  SIYAO_SSH_PORT         SSH 端口（默认 22）
  SIYAO_SUDO_PW_ENTRY    sudo 密码的 pass 条目（默认 siyao/sudo-pass）

同步内容（与 docs/deployment.md §首次部署一致）:
  broker/{broker,tests,requirements.txt} → /opt/siyao/build/
  deploy/docker-compose.yml               → /opt/siyao/compose.yaml

sudo 密码经 stdin 一次喂入（pass show），命令行不落明文。SSH 走 BatchMode 密钥。
"""
import base64
import os
import subprocess
import sys
import time

DEPLOY_HOST = os.environ.get("SIYAO_DEPLOY_HOST", "deploy@example.com")
PORT = os.environ.get("SIYAO_SSH_PORT", "22")
LOCAL = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(LOCAL)  # siyao/


def ssh_cmd(cmd: str, sudo_pw: str | None = None, timeout: int = 600) -> str:
    """SSH 执行远端命令。sudo_pw 非空时走 sudo -S（密码只经 stdin）。"""
    if sudo_pw is not None:
        full = f"sudo -S /bin/sh -s 2>/dev/null"
        payload = f"{sudo_pw}\n{cmd}\n"
    else:
        full = cmd
        payload = None
    p = subprocess.run(
        ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "-p", PORT, DEPLOY_HOST, full],
        input=payload, capture_output=True, text=True, timeout=timeout)
    if p.returncode != 0:
        raise RuntimeError(f"ssh rc={p.returncode}: {(p.stderr or p.stdout)[:400]}")
    return p.stdout


def b64_push(rel_paths: list[str], remote_dir: str, sudo_pw: str | None = None) -> None:
    """本地文件经 base64 管道上传并解包到远端目录（目标拒 scp/sftp 时的兜底）。

    rel_paths 为相对 ROOT 的路径列表；远端在 remote_dir 下保持相对结构。
    """
    # 打包 → base64 → 远端解码 → 解包
    tar_local = subprocess.run(
        ["tar", "czf", "-", "-C", ROOT] + rel_paths, capture_output=True)
    if tar_local.returncode != 0:
        raise RuntimeError("本地 tar 失败")
    blob = base64.b64encode(tar_local.stdout).decode()
    # 远端：解码落盘 /tmp（短路径）→ 解包到目标
    script = f"mkdir -p {remote_dir} && base64 -d > /tmp/siyao-sync.tgz <<'B64EOF'\n{blob}\nB64EOF\n"
    script += f"tar xzf /tmp/siyao-sync.tgz -C {remote_dir} && rm -f /tmp/siyao-sync.tgz && echo SYNC_OK\n"
    out = ssh_cmd(script, sudo_pw=sudo_pw, timeout=900)
    print(out.strip()[-200:])


def main() -> None:
    wait = "--wait" in sys.argv
    sudo_pw = subprocess.run(["pass", "show", os.environ.get("SIYAO_SUDO_PW_ENTRY", "siyao/sudo-pass")],
                             capture_output=True, text=True).stdout.splitlines()[0]

    # 1) 同步源码：整包 broker/ → staging，再重排为构建上下文规范布局。
    #    布局教训：Dockerfile 是 COPY broker /app/broker + COPY requirements.txt，
    #    故 build_dir/broker/ 必须是**包本体扁平文件**（admin.py/main.py/...），不是嵌套包目录。
    print("== 同步 broker/（staging→重排）==")
    b64_push(["broker"], "/tmp/siyao-stage", sudo_pw)
    rearrange = r"""
set -e
B=/opt/siyao/build
S=/tmp/siyao-stage/broker
rm -rf "$B/broker"          # 清旧扁平副本 + 误嵌套目录，整目录重建
mkdir -p "$B/broker"
cp -R "$S/broker/." "$B/broker/"   # 包本体扁平文件 → build_dir/broker/
cp "$S/requirements.txt" "$B/requirements.txt"
cp "$S/Dockerfile" "$B/Dockerfile"
rm -rf /tmp/siyao-stage
echo REARRANGE_OK
ls "$B/broker" | head -20
"""
    out = ssh_cmd(rearrange, sudo_pw=sudo_pw, timeout=120)
    print(out.strip()[-400:])
    # compose 单独落到 /opt/siyao/compose.yaml（目录结构不同）
    print("== 同步 compose.yaml ==")
    compose_b64 = base64.b64encode(
        open(os.path.join(ROOT, "deploy/docker-compose.yml"), "rb").read()).decode()
    out = ssh_cmd(
        f"printf '%s' '{compose_b64}' | base64 -d > /opt/siyao/compose.yaml "
        "&& echo COMPOSE_OK", sudo_pw=sudo_pw)
    print(out.strip())

    # 2) 触发镜像构建（nohup 后台，日志在远端 build.log）
    print("== 触发镜像构建 ==")
    out = ssh_cmd(
        "cd /opt/siyao/build && "
        "sed 's|^FROM --platform=$BUILDPLATFORM |FROM |' Dockerfile > Dockerfile.local && "
        "DOCKER_BUILDKIT=0 nohup /usr/local/bin/docker build -t siyao:0.1.0 "
        "-f Dockerfile.local . > build.log 2>&1 & echo BUILD_PID=$!",
        sudo_pw=sudo_pw, timeout=120)
    print(out.strip())

    if not wait:
        print("\n构建已在远端后台运行；查看进度: ssh 后 tail -f /opt/siyao/build/build.log")
        return
    # 3) 轮询构建完成
    print("== 等待构建 ==")
    for i in range(120):
        time.sleep(15)
        log = ssh_cmd("tail -3 /opt/siyao/build/build.log", sudo_pw=sudo_pw)
        tail = log.strip().splitlines()[-1] if log.strip() else ""
        print(f"[{i*15:>4}s] {tail[:120]}")
        if "Successfully tagged" in log or "writing image" in log.lower():
            print("BUILD DONE")
            print("提醒：force-recreate 后 gpg-agent 内存缓存清空（方案三设计语义），"
                  "取密前需所有者在管理页解锁一次——这是预期行为，非故障。")
            break
    else:
        print("构建超时（>30min），请人工查看 build.log")


if __name__ == "__main__":
    main()