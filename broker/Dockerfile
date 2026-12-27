# broker 容器：python + pass(GPG) + node/bw CLI（生产 BW_ADAPTER=cli 用）
# 交叉架构部署常见 amd64。python:3.11-slim 的 docker hub tag 在跨平台拉取时落到错误 arch（实测 exec format error），
# 故弃用该基座，改 debian:trixie-slim（多架构）+ 源码编译 amd64 CPython 3.11.18（npmmirror 镜像源）。
FROM --platform=$BUILDPLATFORM debian:trixie-slim

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    BROKER_DATA=/data

# 国内镜像提速（直连 deb.debian.org 极慢易 exit 100；兼容 deb822 与旧格式）
# 注意：必须用 http://——trixie-slim 基座无 ca-certificates，apt 走 https 会 TLS 验证失败 → 包列表空 → exit 100
RUN sed -i 's|http://deb.debian.org|http://mirrors.tuna.tsinghua.edu.cn|g; s|http://security.debian.org|http://mirrors.tuna.tsinghua.edu.cn|g' \
        /etc/apt/sources.list.d/debian.sources /etc/apt/sources.list 2>/dev/null || true

# 编译依赖 + Debian 系统包（pass/curl/git/nodejs）
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential zlib1g-dev libssl-dev libffi-dev libbz2-dev liblzma-dev uuid-dev \
    libsqlite3-dev libreadline-dev tk-dev libncurses-dev libgdbm-dev \
    gnupg pass curl ca-certificates nodejs npm git \
    && rm -rf /var/lib/apt/lists/*

# 编译 CPython 3.11.18（--enable-shared 对齐官方 slim；npmmirror 二进制镜像）
RUN curl -fsSL https://registry.npmmirror.com/-/binary/python/3.11.18/Python-3.11.18.tar.xz -o /tmp/python.tar.xz \
    && tar xJf /tmp/python.tar.xz -C /tmp \
    && cd /tmp/Python-3.11.18 \
    && ./configure --enable-shared --prefix=/usr/local --with-ensurepip=install \
    && make -j"$(nproc)" && make altinstall \
    && ldconfig \
    && rm -rf /tmp/Python-3.11.18* /tmp/python.tar.xz

# 官方 Bitwarden CLI（生产取密用；mock 模式不需要但一并装入，便于切换）
RUN npm config set registry https://registry.npmmirror.com \
    && npm install -g @bitwarden/cli --no-fund --no-audit

COPY requirements.txt /app/requirements.txt
# altinstall 不建无版本号 python/pip 符号链接 → 显式用 python3.11 -m pip
RUN python3.11 -m pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple -r /app/requirements.txt

COPY broker /app/broker
WORKDIR /app

# 9443=浏览器口（批准页/WebAuthn）19443=agent mTLS API
EXPOSE 9443 19443
VOLUME ["/data"]

# altinstall 不建无版本号符号链接：统一用 python3.11
CMD ["python3.11", "-m", "broker.main", "serve"]