#!/bin/sh
# siyao-broker-access 公共配置。环境变量可覆盖：
#   BW_BROKER_HOST  (默认 siyao.example.com)
#   BW_BROKER_PORT  (默认 19443)
#   BW_MTLS_CERT / BW_MTLS_KEY  (默认 ~/.agents/secrets/mtls/agent-smoke.pem|.key)
#   BW_CA            (默认 ~/.agents/secrets/mtls/ca.pem；缺失时回退 --insecure 并告警)
#   BW_CONTENT_TYPE  (bw_proxy.sh/vproxy 有 body 时默认 application/json；置空=回到 curl 缺省 form-urlencoded)
BW_BROKER_HOST="${BW_BROKER_HOST:-siyao.example.com}"
BW_BROKER_PORT="${BW_BROKER_PORT:-19443}"
BW_MTLS_CERT="${BW_MTLS_CERT:-$HOME/.agents/secrets/mtls/agent-smoke.pem}"
BW_MTLS_KEY="${BW_MTLS_KEY:-$HOME/.agents/secrets/mtls/agent-smoke.key}"
BW_CA="${BW_CA:-$HOME/.agents/secrets/mtls/ca.pem}"
BW_BASE="https://${BW_BROKER_HOST}:${BW_BROKER_PORT}"

# bw_curl [curl 参数...] —— mTLS + CA 校验封装；输出（业务 JSON）走 stdout。
bw_curl() {
	if [ ! -f "$BW_MTLS_CERT" ] || [ ! -f "$BW_MTLS_KEY" ]; then
		echo "[err] mTLS 客户端证书不存在: $BW_MTLS_CERT / $BW_MTLS_KEY（先向所有者申请注册）" >&2
		return 3
	fi
	if [ -f "$BW_CA" ]; then
		curl -sS --cert "$BW_MTLS_CERT" --key "$BW_MTLS_KEY" --cacert "$BW_CA" "$@"
	else
		echo "[warn] CA 证书缺失（$BW_CA），回退 --insecure" >&2
		curl -sS --cert "$BW_MTLS_CERT" --key "$BW_MTLS_KEY" --insecure "$@"
	fi
}
