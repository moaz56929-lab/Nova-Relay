"""Private PKI: the Controller is the CA, every node proves identity with mutual TLS 1.3.

Node private keys are generated on the node and never leave it; only a CSR is sent.
"""
from __future__ import annotations

import datetime as dt
import ssl
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .crypto import write_private

_UTC = dt.timezone.utc


def _now() -> dt.datetime:
    return dt.datetime.now(_UTC)


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def cert_pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode()


def load_cert(pem: str | bytes) -> x509.Certificate:
    return x509.load_pem_x509_certificate(pem.encode() if isinstance(pem, str) else pem)


class CertAuthority:
    """Controller-side CA. Persist `key_pem` safely (it is the root of trust)."""

    def __init__(self, key: ec.EllipticCurvePrivateKey, cert: x509.Certificate):
        self.key, self.cert = key, cert

    @classmethod
    def create(cls, network_name: str = "NTM Mesh", years: int = 10) -> "CertAuthority":
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NTM"),
                          x509.NameAttribute(NameOID.COMMON_NAME, f"{network_name} Root CA")])
        cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(_now() - dt.timedelta(minutes=5))
                .not_valid_after(_now() + dt.timedelta(days=365 * years))
                .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                .add_extension(x509.KeyUsage(digital_signature=True, key_cert_sign=True, crl_sign=True,
                                             content_commitment=False, key_encipherment=False,
                                             data_encipherment=False, key_agreement=False,
                                             encipher_only=False, decipher_only=False), critical=True)
                .sign(key, hashes.SHA256()))
        return cls(key, cert)

    @classmethod
    def load(cls, key_pem: bytes, cert_pem_text: str) -> "CertAuthority":
        return cls(serialization.load_pem_private_key(key_pem, None), load_cert(cert_pem_text))

    def key_pem(self) -> bytes:
        return self.key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                      serialization.NoEncryption())

    def sign_node_csr(self, csr_pem: str, node_id: str, days: int = 90) -> x509.Certificate:
        csr = x509.load_pem_x509_csr(csr_pem.encode())
        if not csr.is_signature_valid:
            raise ValueError("CSR signature invalid")
        if not isinstance(csr.public_key(), ec.EllipticCurvePublicKey):
            raise ValueError("Only EC P-256 node keys are accepted")
        builder = (x509.CertificateBuilder()
                   .subject_name(x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "NTM"),
                                            x509.NameAttribute(NameOID.COMMON_NAME, node_id)]))
                   .issuer_name(self.cert.subject).public_key(csr.public_key())
                   .serial_number(x509.random_serial_number())
                   .not_valid_before(_now() - dt.timedelta(minutes=5))
                   .not_valid_after(_now() + dt.timedelta(days=days))
                   .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH,
                                                         ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
                   .add_extension(x509.SubjectAlternativeName(
                       [x509.UniformResourceIdentifier(f"ntm://node/{node_id}")]), critical=False))
        return builder.sign(self.key, hashes.SHA256())


def make_node_tls(node_name: str) -> tuple[bytes, str]:
    """Return (private_key_pem, csr_pem). The private key stays on the node."""
    key = ec.generate_private_key(ec.SECP256R1())
    csr = (x509.CertificateSigningRequestBuilder()
           .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, node_name[:60] or "node")]))
           .sign(key, hashes.SHA256()))
    return (key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                              serialization.NoEncryption()),
            csr.public_bytes(serialization.Encoding.PEM).decode())


def node_id_from_cert(der_or_cert: bytes | x509.Certificate) -> str | None:
    cert = x509.load_der_x509_certificate(der_or_cert) if isinstance(der_or_cert, bytes) else der_or_cert
    try:
        return cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value
    except IndexError:
        return None


def _ctx(purpose: ssl.Purpose, ca_pem: str, cert_pem_text: str, key_pem: bytes) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if purpose == ssl.Purpose.CLIENT_AUTH else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3          # no downgrade, ever
    ctx.check_hostname = False                            # identity = CA-signed cert CN, checked by the app
    ctx.verify_mode = ssl.CERT_REQUIRED                   # mutual authentication on both sides
    ctx.load_verify_locations(cadata=ca_pem)
    # ssl needs files for the key; keep them in a private temp dir only as long as loading takes
    with tempfile.TemporaryDirectory() as tmp:
        cp, kp = Path(tmp) / "c.pem", Path(tmp) / "k.pem"
        cp.write_text(cert_pem_text)
        write_private(kp, key_pem)
        ctx.load_cert_chain(str(cp), str(kp))
    return ctx


def server_context(ca_pem: str, cert_pem_text: str, key_pem: bytes) -> ssl.SSLContext:
    return _ctx(ssl.Purpose.CLIENT_AUTH, ca_pem, cert_pem_text, key_pem)


def client_context(ca_pem: str, cert_pem_text: str, key_pem: bytes) -> ssl.SSLContext:
    return _ctx(ssl.Purpose.SERVER_AUTH, ca_pem, cert_pem_text, key_pem)
