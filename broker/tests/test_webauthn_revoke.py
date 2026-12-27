"""WebAuthnService.revoke 单测：撤销成功 / 最后一条硬规则 / 未知 cred_id / 撤销后验签拒绝。

cred_id 键 = b64u_encode(原始凭证 id)，测试用真实编码值保证 verify_assertion 查找路径一致。
"""
import pytest

import broker.webauthn_svc as ws
from broker import config
from broker.policy import b64u_encode


def make_service(monkeypatch, tmp_path, raw_ids=(b"\x01", b"\x02")):
    monkeypatch.setattr(config, "DATA", tmp_path)
    monkeypatch.setattr(config, "WEBAUTHN_FILE", tmp_path / "webauthn" / "credentials.json")
    svc = ws.WebAuthnService()
    svc._creds = {b64u_encode(raw): {"public_key": "cHVi", "sign_count": 0,
                                      "label": f"dev-{raw.hex()}",
                                      "created": "2026-12-21T00:00:00+00:00"}
                   for raw in raw_ids}
    return svc


def test_revoke_removes_credential(monkeypatch, tmp_path):
    svc = make_service(monkeypatch, tmp_path)
    cid1 = b64u_encode(b"\x01")
    out = svc.revoke(cid1)
    assert out == {"revoked": cid1, "label": "dev-01", "remaining": 1}
    assert [c["cred_id"] for c in svc.credentials()] == [b64u_encode(b"\x02")]
    # 已持久化：重新加载后撤销生效
    reloaded = ws.WebAuthnService()
    reloaded._creds = config.load_json(config.WEBAUTHN_FILE, {})
    assert cid1 not in reloaded._creds


def test_revoke_last_credential_rejected(monkeypatch, tmp_path):
    svc = make_service(monkeypatch, tmp_path, raw_ids=(b"\xaa",))
    with pytest.raises(ws.WebAuthnError, match="最后一条"):
        svc.revoke(b64u_encode(b"\xaa"))
    assert len(svc.credentials()) == 1  # 守卫后存储未动


def test_revoke_unknown_cid_raises(monkeypatch, tmp_path):
    svc = make_service(monkeypatch, tmp_path)
    with pytest.raises(ws.WebAuthnError, match="未知凭证"):
        svc.revoke(b64u_encode(b"\xff\xff"))


def test_revoked_credential_no_longer_authorizes(monkeypatch, tmp_path):
    svc = make_service(monkeypatch, tmp_path)
    cid1 = b64u_encode(b"\x01")
    svc.revoke(cid1)
    # verify_assertion 对已撤销 cid → "未知凭证"（在验签前即拒绝；未撤销时会走到验签失败而非此错误）
    with pytest.raises(ws.WebAuthnError, match="未知凭证"):
        svc.verify_assertion(b"challenge", {"id": cid1})
