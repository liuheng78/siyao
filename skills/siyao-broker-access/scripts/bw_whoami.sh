#!/bin/sh
# 查询本客户端证书的身份与可用目标。用法: bw_whoami.sh
# 输出 JSON: {name, fingerprint, allowed_targets, known_targets}
set -e
. "$(dirname "$0")/_common.sh"
bw_curl "$BW_BASE/api/v1/whoami"
