#!/bin/sh
# vault 模糊检索（2026-12-21，ad-hoc 配套）。用法: bw_search.sh <query> [limit]
# 只返回元数据（名称/域名/username/has_password）——密码与 secure note 内容永不出 broker。
# 空查询回空结果（防整库枚举）。中英别名表 + 可选 bge-m3 语义重排（服务端配置）。
set -e
. "$(dirname "$0")/_common.sh"
Q="${1:?用法: bw_search.sh <query> [limit]}"
LIMIT="${2:-10}"
BODY=$(python3 -c 'import json,sys; print(json.dumps({"q":sys.argv[1],"limit":int(sys.argv[2])}))' "$Q" "$LIMIT")
bw_curl -X POST -H 'Content-Type: application/json' --data "$BODY" \
	"$BW_BASE/api/v1/vault/search"