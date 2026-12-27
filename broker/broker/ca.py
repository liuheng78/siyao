"""内网 CA 与证书签发（cryptography）。CA 复用阶段 0 rootCA（手机已信任）。"""
import datetime
import ipaddress
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from . import config


def _load_pem_key(path: Path):
    data = path.read_bytes()
    return serialization.load_pem_private_key(data, password=None)


def ca_present() -> bool:
    return config.AGENT_CA_KEY.exists() and config.AGENT_CA_PEM.exists()


def import_ca(key_src: Path, cert_src: Path) -> None:
    """把阶段 0 的 CA 私钥/证书播种进数据目录。"""
    config.CA_DIR.mkdir(parents=True, exist_ok=True)
    for src, dst in ((key_src, config.AGENT_CA_KEY), (cert_src, config.AGENT_CA_PEM)):
        data = Path(src).read_bytes()
        # 校验确实是证书/私钥对
        if dst == config.AGENT_CA_PEM:
            x509.load_pem_x509_certificate(data)
        else:
            serialization.load_pem_private_key(data, password=None)
        dst.write_bytes(data)
    config.AGENT_CA_KEY.chmod(0o600)


def _ca_pair():
    if not ca_present():
        raise SystemExit("CA 未初始化：先运行 `python -m broker.main init-ca --from <rootCA.key> <rootCA.pem>`")
    key = _load_pem_key(config.AGENT_CA_KEY)
    cert = x509.load_pem_x509_certificate(config.AGENT_CA_PEM.read_bytes())
    return key, cert


def _build_cert(subject_cn: str, dns_sans, ip_sans, eku_server_auth: bool, days: int,
                 public_key=None):
    """构造并签发证书。public_key=None → 新生成 EC 私钥（现有语义）；
    传入外部公钥（如 CSR 中的）→ 仅签不发私钥（self-enroll 路径，2026-12-25）。"""
    ca_key, ca_cert = _ca_pair()
    key = None if public_key is not None else ec.generate_private_key(ec.SECP256R1())
    pub = public_key if public_key is not None else key.public_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject_cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(ca_cert.subject)
        .public_key(pub)
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, key_encipherment=False, key_cert_sign=False,
                crl_sign=False, content_commitment=False, data_encipherment=False,
                encipher_only=False, decipher_only=False, key_agreement=False,
            ),
            critical=True,
        )
    )
    if eku_server_auth:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
    else:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
    sans: list = [x509.DNSName(d) for d in dns_sans]
    sans += [x509.IPAddress(ipaddress.ip_address(i)) for i in ip_sans]
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    builder = (builder
               .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), critical=False)
               .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
                              critical=False))
    cert = builder.sign(private_key=ca_key, algorithm=hashes.SHA256())
    return cert, key


def issue_server_cert(dns_sans=None, ip_sans=None, days: int = 825):
    dns = list(dns_sans or [config.PUBLIC_HOST, "localhost"])
    ips = list(ip_sans or ["127.0.0.1"])
    cert, key = _build_cert("broker-server", dns, ips, eku_server_auth=True, days=days)
    return cert, key


def issue_client_cert(agent_name: str, days: int = 3650):
    cert, key = _build_cert(f"agent-{agent_name}", [], [], eku_server_auth=False, days=days)
    return cert, key


def sign_csr_pem(csr_pem: bytes, subject_cn: str, days: int = 3650) -> bytes:
    """用 CA 签 agent 提交的 CSR（self-enroll，2026-12-25）。

    校验 CSR 自签名（is_signature_valid）——公钥确为其私钥持有者声明；CN 一律由服务端
    从 sanitize 后的 agent_id 重建（CSR subject 自报、不可信，不采用）。
    返回签好证书的 PEM。调用方负责 CSR 结构预校验（enroll.EnrollmentManager）。"""
    csr = x509.load_pem_x509_csr(csr_pem)
    pub = csr.public_key()
    if not csr.is_signature_valid:   # cryptography ≥42：属性而非方法
        raise ValueError("CSR 自签名校验失败")
    cert, _key = _build_cert(subject_cn, [], [], eku_server_auth=False, days=days,
                              public_key=pub)
    return cert.public_bytes(serialization.Encoding.PEM)


def cert_fingerprint_hex(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def save_pair(cert: x509.Certificate, key, cert_path: Path, key_path: Path) -> None:
    cert_path.parent.mkdir(parents=True, exist_ok=True)
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    key_path.chmod(0o600)


def ensure_server_cert() -> tuple[Path, Path]:
    """服务端证书：缺失/过期（<30 天）则重签。返回 (fullchain, key) 路径。"""
    if not (config.SERVER_FULL.exists() and config.SERVER_KEY.exists()):
        cert, key = issue_server_cert()
        save_pair(cert, key, config.SERVER_FULL, config.SERVER_KEY)
    else:
        c = x509.load_pem_x509_certificate(config.SERVER_FULL.read_bytes())
        remaining = (c.not_valid_after_utc - datetime.datetime.now(datetime.timezone.utc)).days
        if remaining < 30:
            cert, key = issue_server_cert()
            save_pair(cert, key, config.SERVER_FULL, config.SERVER_KEY)
    return config.SERVER_FULL, config.SERVER_KEY


def generate_root_ca(cn: str = "Bitwarden Agent Root CA", days: int = 3650) -> None:
    """开发引导：无 CA 时自动生成自签根（生产部署应先 init-ca 播种阶段 0 CA，手机已信任）。"""
    if ca_present():
        return
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.timezone.utc)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(hours=1))
        .not_valid_after(now + datetime.timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.KeyUsage(
            digital_signature=True, key_cert_sign=True, crl_sign=True,
            content_commitment=False, data_encipherment=False, encipher_only=False,
            decipher_only=False, key_encipherment=False, key_agreement=False), critical=True)
        .sign(private_key=key, algorithm=hashes.SHA256())
    )
    config.CA_DIR.mkdir(parents=True, exist_ok=True)
    config.AGENT_CA_PEM.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    config.AGENT_CA_KEY.write_bytes(key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    config.AGENT_CA_KEY.chmod(0o600)


def ca_fingerprint() -> str:
    cert = x509.load_pem_x509_certificate(config.AGENT_CA_PEM.read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex()


def client_key_pem(agent_name: str, days: int = 3650) -> tuple[bytes, bytes]:
    """签发 agent 客户端证书，返回 (cert_pem, key_pem)。days：有效期（M1 起
    per-agent 证书建议 90 天短有效期 + issue-agent 轮换；默认保持 3650 兼容）。"""
    cert, key = issue_client_cert(agent_name, days=days)
    cert_pem = cert.public_bytes(serialization.Encoding.PEM)
    key_pem = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption())
    return cert_pem, key_pem
