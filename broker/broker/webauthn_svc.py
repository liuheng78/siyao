"""WebAuthn 服务：passkey 注册（一用户多凭证记录，每设备一条）+ assertion 验签。

库：py_webauthn 3.x。挑战绑定、origin/rp_id 校验、UV 标志、签名计数由库执行；
本模块负责凭证存储（data/webauthn/credentials.json）与签名计数持久化。
"""
import datetime
import secrets
import threading

import webauthn
from webauthn.helpers import cose, structs, options_to_json_dict

from . import config
from .policy import b64u_decode, b64u_encode


class WebAuthnError(Exception):
    pass


class WebAuthnService:
    def __init__(self):
        self._lock = threading.Lock()
        self._creds: dict[str, dict] = config.load_json(config.WEBAUTHN_FILE, {})
        self._reg_challenges: dict[str, bytes] = {}  # state_id -> challenge（注册用，短命）
        self._user_id: bytes = self._ensure_user_id()

    # --- 用户句柄（稳定，跨设备同一用户） ---
    def _ensure_user_id(self) -> bytes:
        f = config.DATA / "webauthn" / "user_id"
        if f.exists():
            return b64u_decode(f.read_text().strip())
        f.parent.mkdir(parents=True, exist_ok=True)
        uid = secrets.token_bytes(16)
        f.write_text(b64u_encode(uid))
        try:
            f.chmod(0o600)
        except OSError:
            pass
        return uid

    # --- 存储 ---
    def _save(self):
        config.save_json_atomic(config.WEBAUTHN_FILE, self._creds)

    def credentials(self) -> list[dict]:
        with self._lock:
            return [
                {"cred_id": cid, "label": r.get("label", ""), "sign_count": r.get("sign_count", 0),
                 "created": r.get("created", "")}
                for cid, r in sorted(self._creds.items(), key=lambda kv: kv[1].get("created", ""))
            ]

    # --- 注册 ---
    def begin_registration(self) -> tuple[str, dict]:
        """返回 (state_id, publicKey options dict)——注册页 JS 直接用。"""
        with self._lock:
            exclude = [structs.PublicKeyCredentialDescriptor(id=b64u_decode(cid))
                       for cid in self._creds]
            opts = webauthn.generate_registration_options(
                rp_id=config.RP_ID,
                rp_name="siyao",
                user_name="owner",
                user_id=self._user_id,
                attestation=structs.AttestationConveyancePreference.NONE,
                # 与阶段 0 真机验证通过的组合对齐：platform attachment + residentKey
                # required + UV required（Edge/Android 实测该组合可唤起平台生物识别；
                # discouraged+requireResidentKey:false 组合曾抛 DOMException "Not implemented"）
                authenticator_selection=structs.AuthenticatorSelectionCriteria(
                    authenticator_attachment=structs.AuthenticatorAttachment.PLATFORM,
                    user_verification=structs.UserVerificationRequirement.REQUIRED,
                    resident_key=structs.ResidentKeyRequirement.REQUIRED,
                ),
                supported_pub_key_algs=[cose.COSEAlgorithmIdentifier.ECDSA_SHA_256,
                                        cose.COSEAlgorithmIdentifier.EDDSA],
                exclude_credentials=exclude or None,
                timeout=60000,
            )
            challenge = opts.challenge if isinstance(opts.challenge, bytes) else b64u_decode(opts.challenge)
            state = secrets.token_urlsafe(16)
            self._reg_challenges[state] = challenge
        return state, options_to_json_dict(opts)

    def finish_registration(self, state: str, credential, label: str) -> str:
        with self._lock:
            challenge = self._reg_challenges.pop(state, None)
        if challenge is None:
            raise WebAuthnError("注册 state 无效或已过期")
        try:
            res = webauthn.verify_registration_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=config.RP_ID,
                expected_origin=config.ORIGIN,
                require_user_presence=True,
                require_user_verification=True,
            )
        except Exception as e:
            raise WebAuthnError(f"注册验签失败: {type(e).__name__}: {e}")
        cid = b64u_encode(res.credential_id)
        with self._lock:
            self._creds[cid] = {
                "public_key": _b64(res.credential_public_key),
                "sign_count": res.sign_count,
                "label": label or "unlabeled",
                "created": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
            }
            self._save()
        return {"cid": cid, "sign_count": int(res.sign_count),
                "label": label or "unlabeled"}

    # --- 撤销（管理页） ---
    def revoke(self, cid: str) -> dict:
        """按 cred_id 撤销凭证。硬规则（2026-12-21 所有者确认）：仅剩最后 1 条时拒绝——
        全部撤销后无任何方式完成批准（批准必须 WebAuthn 验签），会造成管理锁死。
        返回 {"revoked","label","remaining"}；值层面只有 cred_id/label，无秘密。"""
        with self._lock:
            if cid not in self._creds:
                raise WebAuthnError("未知凭证（未注册或已撤销）")
            if len(self._creds) <= 1:
                raise WebAuthnError("不能撤销最后一条凭证（防锁死）：请先注册新设备凭证，再撤销旧凭证")
            rec = self._creds.pop(cid)
            self._save()
        return {"revoked": cid, "label": rec.get("label", ""), "remaining": len(self._creds)}

    # --- 断言（批准） ---
    def make_authentication_options_json(self, challenge: bytes) -> dict:
        """批准页 JS 用：challenge 由 ApprovalManager 持有并绑定。"""
        with self._lock:
            allow = [structs.PublicKeyCredentialDescriptor(id=b64u_decode(cid)) for cid in self._creds]
            opts = webauthn.generate_authentication_options(
                rp_id=config.RP_ID,
                challenge=challenge,
                allow_credentials=allow or None,
                user_verification=structs.UserVerificationRequirement.REQUIRED,
                timeout=120000,
            )
        return options_to_json_dict(opts)

    def verify_assertion(self, challenge: bytes, credential) -> dict:
        """验签 + 签名计数持久化。返回 {"cred_id","label","sign_count","user_verified"}。"""
        if not self._creds:
            raise WebAuthnError("本设备还没有可用凭证——请先在批准页完成「注册本设备凭证」")
        try:
            raw_id = _extract_raw_id(credential)
        except ValueError as e:
            # 结构错误（缺 id/rawId、非法 base64）→ 统一 WebAuthnError，端点回 403 而非 500
            raise WebAuthnError(f"凭证格式无效: {type(e).__name__}") from None
        cid = b64u_encode(raw_id)
        with self._lock:
            rec = self._creds.get(cid)
        if rec is None:
            raise WebAuthnError("未知凭证（未注册或非本 broker 签发）")
        try:
            res = webauthn.verify_authentication_response(
                credential=credential,
                expected_challenge=challenge,
                expected_rp_id=config.RP_ID,
                expected_origin=config.ORIGIN,
                credential_public_key=_unb64(rec["public_key"]),
                credential_current_sign_count=int(rec.get("sign_count", 0)),
                require_user_verification=True,
            )
        except Exception as e:
            raise WebAuthnError(f"断言验签失败: {type(e).__name__}: {e}")
        new_count = int(getattr(res, "new_sign_count", rec.get("sign_count", 0)))
        with self._lock:
            rec["sign_count"] = new_count
            self._save()
        return {"cred_id": cid, "label": rec.get("label", ""), "sign_count": new_count,
                "user_verified": bool(getattr(res, "user_verified", False))}


# --- 辅助 ---
def _extract_raw_id(credential) -> bytes:
    if isinstance(credential, dict):
        rid = credential.get("id") or credential.get("rawId")
        if isinstance(rid, str):
            return b64u_decode(rid)
    raise ValueError("credential 缺少 id/rawId")


def _b64(b: bytes) -> str:
    import base64
    return base64.b64encode(b).decode()


def _unb64(s: str) -> bytes:
    import base64
    return base64.b64decode(s)
