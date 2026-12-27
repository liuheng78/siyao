#!/bin/sh
# 长轮询等待批准终态（批 A-4，替代盲轮询）。用法: bw_wait.sh <cid> [timeout秒]
# timeout 默认 300（=待批 TTL）；上限由 broker 钳制（APPROVAL_TTL+600）。
# 输出 JSON: {cid, status, waited_ms, timed_out}；status ∈ pending(仅timed_out)/approved/denied/expired/failed/not_found。
# approved 后凭证窗口开启，立即可用 bw_proxy.sh（首次调用可能 409：后台取密中，等几秒重试）。
set -e
. "$(dirname "$0")/_common.sh"
CID="${1:?用法: bw_wait.sh <cid> [timeout]}"
T="${2:-300}"
bw_curl "$BW_BASE/api/v1/approval/$CID/wait?timeout=$T"