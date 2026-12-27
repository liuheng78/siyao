#!/bin/sh
# 轮询批准状态。用法: bw_status.sh <cid>
# 输出 JSON: {cid, status, ...}；status ∈ pending/approved/denied/expired/not_found。
# approved 后凭证窗口开启，立即可用 bw_proxy.sh（首次调用可能 409：后台取密中，等几秒重试）。
set -e
. "$(dirname "$0")/_common.sh"
CID="${1:?用法: bw_status.sh <cid>}"
bw_curl "$BW_BASE/api/v1/approval/$CID"
