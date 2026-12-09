"""
Unit tests for agent.ssl_helper host TLS policy (crypto-policies, system ciphers/versions).
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import ssl
import subprocess

import pytest

import agent.ssl_helper
from agent.config import TLSConfig
from tests.agent.pkcs11_test_support import patch_get_ssl_context_filesystem


def test_ssl_helper_cipher_suite_system_applies_host_ciphers(mocker, caplog):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('ECDH+AESGCM:!aNULL', 'TLS_AES_256_GCM_SHA384'),
    )
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.set_ciphers.assert_called_once_with('ECDH+AESGCM:!aNULL')
    mock_context.set_ciphersuites.assert_called_once_with('TLS_AES_256_GCM_SHA384')
    assert 'foo: Using host OpenSSL TLS ciphers' in caplog.text
    assert "foo: Host TLS 1.3 ciphersuites 'TLS_AES_256_GCM_SHA384'" in caplog.text


def test_ssl_helper_cipher_suite_system_skips_empty_tls13(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('ECDH+AESGCM:!aNULL', ''),
    )
    apply_tls13 = mocker.patch('agent.ssl_helper._apply_tls13_ciphersuites')
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.set_ciphers.assert_called_once_with('ECDH+AESGCM:!aNULL')
    apply_tls13.assert_not_called()
    mock_context.set_ciphersuites.assert_not_called()


def test_ssl_helper_cipher_suite_system_skips_empty_tls12(mocker, caplog):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('', 'TLS_AES_256_GCM_SHA384'),
    )
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.set_ciphers.assert_not_called()
    mock_context.set_ciphersuites.assert_called_once_with('TLS_AES_256_GCM_SHA384')
    assert mock_context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert "foo: Host TLS 1.3 ciphersuites 'TLS_AES_256_GCM_SHA384'" in caplog.text
    assert 'Host TLS 1.2 cipher string' not in caplog.text
    assert 'No host TLS 1.2 ciphers; requiring TLS 1.3' in caplog.text


def test_ssl_helper_cipher_suite_system_propagates_agent_error(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        side_effect=agent.ssl_helper.AgentSSLError('openssl not found'),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='openssl not found'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.set_ciphers.assert_not_called()


def test_ssl_helper_cipher_suite_system_wraps_set_ciphers_failure(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mock_context.set_ciphers.side_effect = ssl.SSLError('no cipher match')
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('ECDH+AESGCM:!aNULL', 'TLS_AES_256_GCM_SHA384'),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='failed to apply host TLS ciphers'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_ssl_helper_cipher_suite_system_empty_tls12_clamps_host_min_to_tls13(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    tls_config.context_options = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('', 'TLS_AES_256_GCM_SHA384'),
    )
    mocker.patch(
        'agent.ssl_helper.get_system_tls_versions',
        return_value=(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3),
    )
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.set_ciphers.assert_not_called()
    assert mock_context.minimum_version == ssl.TLSVersion.TLSv1_3
    assert mock_context.maximum_version == ssl.TLSVersion.TLSv1_3


def test_ssl_helper_cipher_suite_system_empty_tls12_fails_without_tls13(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    tls_config.context_options = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('', 'TLS_AES_256_GCM_SHA384'),
    )
    mocker.patch(
        'agent.ssl_helper.get_system_tls_versions',
        return_value=(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2),
    )
    with pytest.raises(
        agent.ssl_helper.AgentSSLError,
        match='host TLS 1.2 cipher list is empty and TLS 1.3 is not enabled',
    ):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_ssl_helper_context_options_system_applies_host_versions(mocker, caplog):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.context_options = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_tls_versions',
        return_value=(ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3),
    )
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    assert mock_context.minimum_version == ssl.TLSVersion.TLSv1_2
    assert mock_context.maximum_version == ssl.TLSVersion.TLSv1_3
    assert 'foo: Using host TLS protocol versions' in caplog.text
    assert 'foo: Host TLS versions TLSv1_2-TLSv1_3' in caplog.text


def test_ssl_helper_context_options_system_propagates_agent_error(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.context_options = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_tls_versions',
        side_effect=agent.ssl_helper.AgentSSLError('could not determine host TLS versions'),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='could not determine host TLS versions'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_ssl_helper_context_options_system_wraps_apply_failure(mocker):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.context_options = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_tls_versions',
        side_effect=RuntimeError('boom'),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='failed to apply host TLS versions'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_get_system_tls_versions_from_crypto_policy(tmp_path, mocker):
    policy = tmp_path / 'opensslcnf.config'
    policy.write_text('MinProtocol = TLSv1.2\nMaxProtocol = TLSv1.3\n')
    mocker.patch('agent.ssl_helper.HOST_CRYPTO_POLICY_OPENSSLCNF', policy)
    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=AssertionError('openssl should not run'))
    assert agent.ssl_helper.get_system_tls_versions() == (
        ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3,
    )


def test_parse_crypto_policy_repeated_protocol_ignores_dtls_values():
    text = (
        'MinProtocol = TLSv1.2\n'
        'MinProtocol = DTLSv1.2\n'
        'MaxProtocol = TLSv1.3\n'
        'MaxProtocol = DTLSv1.2\n'
    )
    assert agent.ssl_helper._parse_crypto_policy_opensslcnf(text) == (
        ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3,
    )


def test_parse_crypto_policy_dtls_only_returns_none():
    assert agent.ssl_helper._parse_crypto_policy_opensslcnf(
        'MinProtocol = DTLSv1.2\nMaxProtocol = DTLSv1.2\n'
    ) is None


def test_parse_crypto_policy_prefixed_keys_ignore_dtls():
    text = (
        'TLS.MinProtocol = TLSv1.2\n'
        'TLS.MaxProtocol = TLSv1.3\n'
        'DTLS.MinProtocol = DTLSv1.2\n'
        'DTLS.MaxProtocol = DTLSv1.2\n'
    )
    assert agent.ssl_helper._parse_crypto_policy_opensslcnf(text) == (
        ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3,
    )


def test_parse_crypto_policy_min_only_defaults_max():
    assert agent.ssl_helper._parse_crypto_policy_opensslcnf('MinProtocol = TLSv1.2\n') == (
        ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3,
    )


def test_parse_crypto_policy_empty():
    assert agent.ssl_helper._parse_crypto_policy_opensslcnf('# comment\nCipherString = DEFAULT\n') is None


def test_parse_crypto_policy_unknown_protocol():
    with pytest.raises(agent.ssl_helper.AgentSSLError, match="unsupported host TLS protocol 'TLSv1.4'"):
        agent.ssl_helper._parse_crypto_policy_opensslcnf('MinProtocol = TLSv1.4\n')


def test_parse_crypto_policy_min_greater_than_max():
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='is greater than MaxProtocol'):
        agent.ssl_helper._parse_crypto_policy_opensslcnf(
            'MinProtocol = TLSv1.3\nMaxProtocol = TLSv1.2\n'
        )


def test_get_system_tls_versions_falls_back_to_openssl(tmp_path, mocker):
    mocker.patch('agent.ssl_helper.HOST_CRYPTO_POLICY_OPENSSLCNF', tmp_path / 'missing')

    def run(cmd, **_kwargs):
        if '-tls1_3' in cmd:
            return _openssl_completed(_OPENSSL_TLS13_STDOUT)
        if '-tls1_2' in cmd:
            return _openssl_completed(_OPENSSL_TLS12_STDOUT)
        return _openssl_completed('', returncode=1, stderr='no ciphers')

    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=run)
    assert agent.ssl_helper.get_system_tls_versions() == (
        ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3,
    )


def test_get_system_tls_versions_unreadable_policy_falls_back(mocker, caplog):
    policy = mocker.Mock()
    policy.read_text.side_effect = OSError('denied')
    mocker.patch('agent.ssl_helper.HOST_CRYPTO_POLICY_OPENSSLCNF', policy)

    def run(cmd, **_kwargs):
        if '-tls1_2' in cmd or '-tls1_3' in cmd:
            return _openssl_completed(_OPENSSL_TLS12_STDOUT if '-tls1_2' in cmd else _OPENSSL_TLS13_STDOUT)
        return _openssl_completed('', returncode=1)

    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=run)
    versions = agent.ssl_helper.get_system_tls_versions()
    assert versions == (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)
    assert 'Host crypto-policies OpenSSL backend unreadable' in caplog.text


def test_get_system_tls_versions_missing_sources(tmp_path, mocker):
    mocker.patch('agent.ssl_helper.HOST_CRYPTO_POLICY_OPENSSLCNF', tmp_path / 'missing')
    mocker.patch(
        'agent.ssl_helper.subprocess.run',
        return_value=_openssl_completed('', returncode=0),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='could not determine host TLS versions'):
        agent.ssl_helper.get_system_tls_versions()


def _openssl_completed(stdout='', returncode=0, stderr=''):
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout, stderr=stderr)


_OPENSSL_TLS12_STDOUT = 'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256\n'


_OPENSSL_TLS13_STDOUT = (
    'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256\n'
)


def test_get_system_cipher_lists_from_openssl(mocker):
    def run(cmd, **_kwargs):
        assert cmd[0] == '/usr/bin/openssl'
        if '-tls1_3' in cmd:
            return _openssl_completed(_OPENSSL_TLS13_STDOUT)
        return _openssl_completed(_OPENSSL_TLS12_STDOUT)

    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=run)
    tls12, tls13 = agent.ssl_helper.get_system_cipher_lists()
    assert tls12 == (
        'ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256'
        ':!aNULL:!MD5:!DSS:!RC4:!3DES'
    )
    assert tls13 == 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256'


def test_get_system_cipher_lists_falls_back_without_policy(mocker):
    def run(cmd, **_kwargs):
        if '-policy' in cmd:
            return _openssl_completed('ciphers: Unknown option: -policy\n', returncode=1)
        if '-tls1_3' in cmd:
            return _openssl_completed(_OPENSSL_TLS13_STDOUT)
        return _openssl_completed(_OPENSSL_TLS12_STDOUT)

    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=run)
    tls12, tls13 = agent.ssl_helper.get_system_cipher_lists()
    assert tls12.startswith('ECDHE-RSA-AES256-GCM-SHA384:')
    assert 'TLS_AES_256_GCM_SHA384' in tls13


def test_get_system_cipher_lists_missing_openssl(mocker):
    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=FileNotFoundError('openssl'))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='/usr/bin/openssl not found'):
        agent.ssl_helper.get_system_cipher_lists()


def test_get_system_cipher_lists_retries_after_timeout(mocker):
    calls = []

    def run(cmd, **_kwargs):
        calls.append(cmd)
        if '-policy' in cmd:
            raise subprocess.TimeoutExpired(cmd, agent.ssl_helper.OPENSSL_CIPHERS_TIMEOUT)
        if '-tls1_3' in cmd:
            return _openssl_completed(_OPENSSL_TLS13_STDOUT)
        return _openssl_completed(_OPENSSL_TLS12_STDOUT)

    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=run)
    tls12, tls13 = agent.ssl_helper.get_system_cipher_lists()
    assert tls12.startswith('ECDHE-RSA-AES256-GCM-SHA384:')
    assert tls13.startswith('TLS_AES_256_GCM_SHA384')
    assert any('-policy' in cmd for cmd in calls)


def test_get_system_cipher_lists_oserror_every_attempt(mocker, caplog):
    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=OSError('exec format error'))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='could not determine host TLS cipher list'):
        agent.ssl_helper.get_system_cipher_lists()
    assert 'Host openssl cipher query failed' in caplog.text


@pytest.mark.parametrize(
    'stdout, expected', [
        pytest.param('', [], id="empty"),
        pytest.param('\n   \n', [], id="blank_lines"),
        pytest.param('ECDHE-RSA-AES256-GCM-SHA384\n', ['ECDHE-RSA-AES256-GCM-SHA384'], id="bare_name"),
        pytest.param(
            'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 - ECDHE-RSA-AES256-GCM-SHA384 TLSv1.2\n',
            ['ECDHE-RSA-AES256-GCM-SHA384'],
            id="stdname_line",
        ),
        pytest.param('some free text line\n', [], id="spaced_text_ignored"),
    ]
)
def test_parse_openssl_cipher_output(stdout, expected):
    assert agent.ssl_helper._parse_openssl_cipher_output(stdout) == expected


def test_system_tls12_cipher_string_keeps_chacha_and_exclusions():
    assert agent.ssl_helper._system_tls12_cipher_string(
        ['ECDHE-RSA-CHACHA20-POLY1305']
    ) == 'ECDHE-RSA-CHACHA20-POLY1305:!aNULL:!MD5:!DSS:!RC4:!3DES'


def test_system_tls12_cipher_string_skips_tls13_names():
    assert agent.ssl_helper._system_tls12_cipher_string(['TLS_AES_256_GCM_SHA384']) == ''


def test_get_system_cipher_lists_empty_output(mocker):
    mocker.patch(
        'agent.ssl_helper.subprocess.run',
        return_value=_openssl_completed('', returncode=0),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='could not determine host TLS cipher list'):
        agent.ssl_helper.get_system_cipher_lists()


def test_get_system_cipher_lists_tls13_only(mocker):
    def run(cmd, **_kwargs):
        if '-tls1_3' in cmd:
            return _openssl_completed(_OPENSSL_TLS13_STDOUT)
        return _openssl_completed('', returncode=0)

    mocker.patch('agent.ssl_helper.subprocess.run', side_effect=run)
    tls12, tls13 = agent.ssl_helper.get_system_cipher_lists()
    assert tls12 == ''
    assert tls13 == 'TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256'


def test_ssl_helper_rejects_schannel_on_windows(mocker):
    mocker.patch('agent.ssl_helper.sys.platform', 'win32')
    tls = TLSConfig(connector='schannel', schannel_cert_name='host.example.com')
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='connector=schannel'):
        agent.ssl_helper.get_ssl_context(tls, 'server')


def test_ssl_helper_skips_ciphers_when_unset(mocker, caplog):
    """Cover get_ssl_context path when cipher_suite is cleared after TLSConfig defaults."""
    tls = TLSConfig(None, None, None, None, False, False, None, [])
    tls.cipher_suite = None
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    mocker.patch('agent.ssl_helper.create_self_signed_cert', return_value=('key', 'cert'))
    mocker.patch('agent.ssl_helper.check_file_access')
    agent.ssl_helper.get_ssl_context(tls, 'foo')
    mock_context.set_ciphers.assert_not_called()
    assert 'Using configured TLS ciphers' not in caplog.text
