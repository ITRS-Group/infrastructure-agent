"""
Infrastructure Agent: Unit tests for agent.ssl_helper (OpenSSL TLS context and policy).
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import os
import socket
import ssl

import pytest
import agent.ssl_helper
from agent.config import TLSConfig
from tests.agent.pkcs11_test_support import patch_get_ssl_context_filesystem


def _expected_ssl_context_settings(tls_config, client_mode):
    """Mirror get_ssl_context protocol and verify_mode for test assertions."""
    protocol = ssl.PROTOCOL_TLS_CLIENT if client_mode else ssl.PROTOCOL_TLS_SERVER
    if client_mode:
        if tls_config.check_server_cert:
            return protocol, ssl.CERT_REQUIRED, None
        return protocol, ssl.CERT_NONE, False
    verify_mode = ssl.CERT_REQUIRED if tls_config.check_client_cert else ssl.CERT_OPTIONAL
    return protocol, verify_mode, None


@pytest.mark.parametrize(
    'tls_config, client_mode, logall, certerr, exception, logexp', [
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', False, False, None, []), False, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Loading system default CA certificates'],
            id="default_CA_server_mode"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', False, False, None, []), True, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Loading system default CA certificates'],
            id="default_CA_client_mode"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', False, True, None, []), True, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Loading system default CA certificates'],
            id="default_CA_client_mode_check_server_cert"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'key', False, False, None, []), False, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="configured_CA_file"),
        pytest.param(
            TLSConfig('notfound', None, 'cert', 'key', False, False, None, []), False,
            False, None, agent.ssl_helper.AgentSSLError,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="configured_CA_file_not_found"),
        pytest.param(
            TLSConfig('noaccess', None, 'cert', 'key', False, False, None, []), False,
            False, None, agent.ssl_helper.AgentSSLError,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="configured_CA_file_no_access"),
        pytest.param(
            TLSConfig(None, 'ca', 'cert', 'key', False, False, None, []), False, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="configured_CA_path"),
        pytest.param(
            TLSConfig(None, 'notfound', 'cert', 'key', False, False, None, []), False,
            False, None, agent.ssl_helper.AgentSSLError,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="configured_CA_path_not_found"),
        pytest.param(
            TLSConfig(None, 'noaccess', 'cert', 'key', False, False, None, []), False,
            False, None, agent.ssl_helper.AgentSSLError,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="configured_CA_path_no_access"),
        pytest.param(
            TLSConfig('ca', None, 'cert', None, False, False, None, []), False, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Using configured TLS cert_file'],
            id="cert"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'key', False, False, None, []), False, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Using configured TLS cert_file and key_file'],
            id="cert_with_key"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'notfound', False, False, None, []), False, False, None,
            agent.ssl_helper.AgentSSLError,
            ['foo: Using OpenSSL version ', 'foo: Using configured TLS cert_file and key_file'],
            id="cert_with_key_not_found"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'noaccess', False, False, None, []), False, False, None,
            agent.ssl_helper.AgentSSLError,
            ['foo: Using OpenSSL version ', 'foo: Using configured TLS cert_file and key_file'],
            id="cert_with_key_no_access"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'key', False, False, None, []), False, True, None, None,
            ['foo: Logging all TLS messages'],
            id="log_all_true"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'key', False, False, None, []), False,
            True, ssl.SSLError, agent.ssl_helper.AgentSSLError,
            ["foo: TLS key missing or does not match the certificate"],
            id="cert_error"),
        pytest.param(
            TLSConfig('ca', None, None, 'key', False, False, None, []), False,
            False, None, agent.ssl_helper.AgentSSLError,
            ["foo: TLS identity is not configured"],
            id="no_cert"),
        pytest.param(
            TLSConfig('ca', None, None, None, False, False, None, []), False,
            False, None, agent.ssl_helper.AgentSSLError,
            ["foo: TLS identity is not configured"],
            id="ca_no_cert_no_key"),
        pytest.param(
            TLSConfig(None, None, None, None, False, False, None, []), False, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Using configured TLS cert_file and key_file'],
            id="self_signed_fallback_when_no_cert_or_key"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', True, False, None, []), False, False, None, None,
            ['foo: Check client certificate'],
            id="check_client_certificate"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', False, False, 'cipher', []), False, False, None, None,
            ['foo: Using configured TLS ciphers'],
            id="ciphers"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', True, False, 'cipher', []), False, False, None, None,
            ['foo: Using configured TLS ciphers', 'foo: Check client certificate'],
            id="ciphers_check_client"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', False, False, None, ['ALL']), False, False, None, None,
            ["foo: Setting Context property 'ssl.OP_ALL'"],
            id="option"),
        pytest.param(
            TLSConfig(None, None, 'cert', 'key', False, False, None, ['foo']), False, False, None, AttributeError,
            ["Invalid foo tls_context_option 'foo' in config"],
            id="bad_option"),
        pytest.param(
            TLSConfig('ca', None, None, None, False, False, None, []), True, False, None, None,
            ['foo: Using OpenSSL version ', 'foo: Using configured CA Certificate'],
            id="client_mode_no_cert"),
        pytest.param(
            TLSConfig('ca', None, 'cert', 'key', True, False, 'cipher', ['ALL']), False, True, None, None,
            [
                'foo: Using OpenSSL',
                'foo: Using configured CA Certificate',
                'foo: Using configured TLS cert_file and key_file',
                'foo: Check client certificate',
                'foo: Using configured TLS ciphers',
                "foo: Setting Context property 'ssl.OP_ALL'",
                'foo: Logging all TLS messages',
            ],
            id="full_context_with_log_all"),
    ])
def test_ssl_helper_get_ssl_context(tls_config, client_mode, logall, certerr, exception, logexp, mocker, caplog):
    tls_config.log_all_messages = logall
    mock_context = mocker.Mock()
    mock_context.load_cert_chain.side_effect = certerr
    mock_context.options = 0
    mock_ssl_context = mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch('agent.ssl_helper.create_self_signed_cert', return_value=('key', 'cert'))
    if not exception:
        agent.ssl_helper.get_ssl_context(tls_config, 'foo', client_mode=client_mode)
    else:
        with pytest.raises(exception):
            agent.ssl_helper.get_ssl_context(tls_config, 'foo', client_mode=client_mode)
    protocol, verify_mode, check_hostname = _expected_ssl_context_settings(tls_config, client_mode)
    mock_ssl_context.assert_called_once_with(protocol)
    assert mock_context.verify_mode == verify_mode
    if check_hostname is False:
        assert mock_context.check_hostname is False
    for text in logexp:
        assert text in caplog.text


def test_ssl_helper_ssl_debug_message_callback(mocker, caplog):
    mock_version = mocker.Mock()
    mock_content = mocker.Mock()
    mock_message = mocker.Mock()
    mock_version.name = 'ver'
    mock_content.name = 'cnt'
    mock_message.name = 'msg'
    agent.ssl_helper.ssl_debug_message_callback(
        None, 'dir', mock_version, mock_content, mock_message, None)
    assert '| tls message dir   | ver     | msg                  | cnt                 \n' in caplog.text


def test_ssl_helper_create_self_signed_cert(tmp_path):
    output_dir = tmp_path / 'var'
    key_file, cert_file = agent.ssl_helper.create_self_signed_cert('server', output_dir)
    assert output_dir.is_dir()
    assert (os.stat(key_file).st_mode & 0o777) == 0o600
    assert (os.stat(cert_file).st_mode & 0o777) == 0o644


def test_ssl_helper_create_self_signed_cert_exists(tmp_path):
    config_name = 'server'
    base_name = f'{socket.gethostname()}-{config_name}'

    output_path = tmp_path / 'var'
    output_path.mkdir(parents=True)
    orig_key_path = (output_path / base_name).with_suffix('.key')
    orig_cert_path = (output_path / base_name).with_suffix('.crt')
    orig_key_path.touch()
    orig_cert_path.touch()
    key_file, cert_file = agent.ssl_helper.create_self_signed_cert(config_name, output_path)
    assert key_file == orig_key_path
    assert cert_file == orig_cert_path
    assert os.path.getsize(key_file) == 0
    assert os.path.getsize(cert_file) == 0
