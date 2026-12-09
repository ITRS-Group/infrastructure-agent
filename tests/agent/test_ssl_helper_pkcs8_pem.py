"""
Unit tests for agent.ssl_helper PKCS#8 encrypted PEM private keys (OP-77641).
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import ssl

import pytest

import agent.ssl_helper
from agent.config import TLSConfig


def _make_self_signed_key_cert():
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    private_key = rsa.generate_private_key(65537, 2048, backend=default_backend())
    subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'test.pem')])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .sign(private_key, hashes.SHA256(), backend=default_backend())
    )
    return private_key, cert


def _write_pem_identity(tmp_path, passphrase='secret'):
    from cryptography.hazmat.primitives import serialization

    private_key, cert = _make_self_signed_key_cert()
    key_path = tmp_path / 'key.pem'
    cert_path = tmp_path / 'cert.pem'
    encryption_algorithm = serialization.NoEncryption()
    if passphrase is not None:
        encryption_algorithm = serialization.BestAvailableEncryption(passphrase.encode('utf-8'))
    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm,
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return cert_path, key_path


def test_ssl_helper_get_ssl_context_encrypted_pem_key(tmp_path, mocker, caplog):
    cert_path, key_path = _write_pem_identity(tmp_path, passphrase='secret')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)

    tls_config = TLSConfig(
        cert_file=str(cert_path),
        key_file=str(key_path),
        key_passphrase='secret',
        check_client_cert=False,
    )
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')

    mock_context.load_cert_chain.assert_called_once_with(
        str(cert_path), str(key_path), password='secret'
    )
    assert 'foo: Using configured TLS cert_file and key_file' in caplog.text


def test_ssl_helper_get_ssl_context_encrypted_pem_key_loads(tmp_path):
    cert_path, key_path = _write_pem_identity(tmp_path, passphrase='secret')
    tls_config = TLSConfig(
        cert_file=str(cert_path),
        key_file=str(key_path),
        key_passphrase='secret',
        check_client_cert=False,
    )
    context = agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    assert isinstance(context, ssl.SSLContext)


def test_ssl_helper_get_ssl_context_encrypted_pem_key_bad_passphrase(tmp_path):
    cert_path, key_path = _write_pem_identity(tmp_path, passphrase='secret')
    tls_config = TLSConfig(
        cert_file=str(cert_path),
        key_file=str(key_path),
        key_passphrase='wrong',
        check_client_cert=False,
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='TLS key missing or does not match'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


@pytest.mark.parametrize('key_passphrase', [None, ''], ids=['omitted', 'empty'])
def test_ssl_helper_get_ssl_context_encrypted_pem_key_missing_passphrase(tmp_path, key_passphrase):
    cert_path, key_path = _write_pem_identity(tmp_path, passphrase='secret')
    tls_config = TLSConfig(
        cert_file=str(cert_path),
        key_file=str(key_path),
        key_passphrase=key_passphrase,
        check_client_cert=False,
    )
    with pytest.raises(
        agent.ssl_helper.AgentSSLError,
        match='encrypted TLS private key requires key_passphrase',
    ):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_ssl_helper_get_ssl_context_unencrypted_pem_key_without_passphrase(tmp_path):
    cert_path, key_path = _write_pem_identity(tmp_path, passphrase=None)
    tls_config = TLSConfig(
        cert_file=str(cert_path),
        key_file=str(key_path),
        check_client_cert=False,
    )
    context = agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    assert isinstance(context, ssl.SSLContext)
