"""
Infrastructure Agent: Unit tests for agent.pkcs11 and PKCS#11 TLS load paths.
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import errno
import os
import ssl
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from mock import call

import agent.pkcs11
import agent.ssl_helper
from agent.config import TLSConfig
from tests.agent.pkcs11_test_support import fake_agent_install_root as _fake_agent_install_root


def test_ssl_helper_load_pkcs11_windows(mocker):
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
    )
    mocker.patch('agent.pkcs11.sys.platform', 'win32')
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='only supported on Linux'):
        agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)


def test_ssl_helper_pkcs11_runtime_rejects_untested_python(mocker):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    mocker.patch('agent.pkcs11.sys.version_info', (3, 13, 0))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='CPython 3.14'):
        agent.pkcs11.require_pkcs11_runtime(context)


def test_ssl_helper_pkcs11_runtime_rejects_free_threaded(mocker):
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    mocker.patch('agent.pkcs11.sys._is_gil_enabled', lambda: False)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='free-threaded'):
        agent.pkcs11.require_pkcs11_runtime(context)


def test_redact_pkcs11_secrets_query_and_legacy_path():
    redact = agent.ssl_helper.redact_pkcs11_secrets
    assert redact('pkcs11:object=key?pin-value=1234&pin-source=file:/tmp/pin') == (
        'pkcs11:object=key?pin-value=***&pin-source=***'
    )
    assert redact('pkcs11:object=key?pin-value=1234&module-name=softhsm') == (
        'pkcs11:object=key?pin-value=***&module-name=softhsm'
    )
    assert redact('pkcs11:object=key?pin-source=file:/tmp/a;b&module-name=softhsm') == (
        'pkcs11:object=key?pin-source=***&module-name=softhsm'
    )
    assert redact('pkcs11:object=key;pin-value=1234;type=private') == (
        'pkcs11:object=key;pin-value=***;type=private'
    )
    assert redact('pkcs11:object=key?pin-value=1234;pin-source=file:/tmp/pin') == (
        'pkcs11:object=key?pin-value=***'
    )
    assert redact('pin-source=file:/tmp/pin extra') == 'pin-source=*** extra'
    assert redact("uri 'pkcs11:object=key?pin-value=1234'") == (
        "uri 'pkcs11:object=key?pin-value=***'"
    )


def test_ssl_helper_openssl_errors_redacts_pin_material(mocker):
    openssl = object.__new__(agent.ssl_helper.OpenSSLLibraries)
    openssl.crypto = mocker.Mock()
    openssl.crypto.ERR_get_error.side_effect = [1, 0]

    def error_string(_code, buffer, _size):
        buffer.value = b"uri 'pkcs11:object=key?pin-value=1234&pin-source=file:/tmp/pin'"

    openssl.crypto.ERR_error_string_n.side_effect = error_string
    details = openssl.errors()
    assert '1234' not in details
    assert '/tmp/pin' not in details
    assert 'pin-value=***' in details
    assert 'pin-source=***' in details


def test_ssl_helper_pkcs11_provider_handle_close(mocker):
    openssl = mocker.Mock()
    handle = agent.pkcs11._PKCS11ProviderHandle(openssl, 111)

    handle.close()
    handle.close()  # second call is a no-op once the provider has been released

    openssl.crypto.OSSL_PROVIDER_unload.assert_called_once_with(111)
    assert handle.provider is None


def test_ssl_helper_pkcs11_runtime_rejects_other_implementations(mocker):
    mocker.patch.object(agent.pkcs11.sys, 'implementation', SimpleNamespace(name='pypy'))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='requires CPython'):
        agent.pkcs11.require_pkcs11_runtime(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))


def test_ssl_helper_pkcs11_runtime_requires_ssl_module(mocker):
    mocker.patch.object(agent.pkcs11.sys, 'version_info', agent.pkcs11.PKCS11_REQUIRED_PYTHON + (0,))
    mocker.patch.dict(sys.modules, {'_ssl': None})
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='requires the _ssl module'):
        agent.pkcs11.require_pkcs11_runtime(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))


def test_ssl_helper_pkcs11_runtime_requires_stdlib_context(mocker):
    mocker.patch.object(agent.pkcs11.sys, 'version_info', agent.pkcs11.PKCS11_REQUIRED_PYTHON + (0,))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='requires a stdlib SSLContext'):
        agent.pkcs11.require_pkcs11_runtime(mocker.Mock())


def test_ssl_helper_pkcs11_runtime_accepts_validated_runtime(mocker):
    mocker.patch.object(agent.pkcs11.sys, 'version_info', agent.pkcs11.PKCS11_REQUIRED_PYTHON + (0,))
    agent.pkcs11.require_pkcs11_runtime(ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER))


def test_ssl_helper_get_ssl_ctx_pointer(mocker):
    mock_void_p = mocker.Mock()
    mock_void_p.from_address.return_value = mocker.Mock(value=4321)
    mocker.patch.object(agent.ssl_helper.ctypes, 'c_void_p', mock_void_p)
    context = mocker.Mock()
    context.options = 6
    openssl = mocker.Mock()
    openssl.ssl.SSL_CTX_get_options.side_effect = lambda _ctx: context.options

    assert agent.ssl_helper.get_ssl_ctx_pointer(context, openssl) == 4321
    assert context.options == 6


def test_ssl_helper_get_ssl_ctx_pointer_clears_existing_probe(mocker):
    mock_void_p = mocker.Mock()
    mock_void_p.from_address.return_value = mocker.Mock(value=4321)
    mocker.patch.object(agent.ssl_helper.ctypes, 'c_void_p', mock_void_p)
    probe = ssl.OP_CIPHER_SERVER_PREFERENCE
    context = mocker.Mock()
    context.options = probe | 6
    openssl = mocker.Mock()
    openssl.ssl.SSL_CTX_get_options.side_effect = lambda _ctx: context.options

    assert agent.ssl_helper.get_ssl_ctx_pointer(context, openssl) == 4321
    assert context.options == probe | 6


def test_ssl_helper_get_ssl_ctx_pointer_probe_mismatch(mocker):
    mock_void_p = mocker.Mock()
    mock_void_p.from_address.return_value = mocker.Mock(value=4321)
    mocker.patch.object(agent.ssl_helper.ctypes, 'c_void_p', mock_void_p)
    context = mocker.Mock()
    context.options = 6
    openssl = mocker.Mock()
    openssl.ssl.SSL_CTX_get_options.side_effect = [6, 6]

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='Could not verify the OpenSSL SSL_CTX pointer'):
        agent.ssl_helper.get_ssl_ctx_pointer(context, openssl)


def test_ssl_helper_get_ssl_ctx_pointer_unavailable(mocker):
    mock_void_p = mocker.Mock()
    mock_void_p.from_address.return_value = mocker.Mock(value=None)
    mocker.patch.object(agent.ssl_helper.ctypes, 'c_void_p', mock_void_p)

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='Could not access the OpenSSL SSL_CTX'):
        agent.ssl_helper.get_ssl_ctx_pointer(mocker.Mock(), mocker.Mock())


def test_ssl_helper_get_ssl_ctx_pointer_option_mismatch(mocker):
    mock_void_p = mocker.Mock()
    mock_void_p.from_address.return_value = mocker.Mock(value=4321)
    mocker.patch.object(agent.ssl_helper.ctypes, 'c_void_p', mock_void_p)
    openssl = mocker.Mock()
    openssl.ssl.SSL_CTX_get_options.return_value = 7
    context = mocker.Mock()
    context.options = 0

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='Could not verify the OpenSSL SSL_CTX pointer'):
        agent.ssl_helper.get_ssl_ctx_pointer(context, openssl)


def test_ssl_helper_get_ssl_ctx_pointer_live_context():
    """Sanity-check the CPython 3.14 SSL_CTX layout against a real context.

    Run where packaged OpenSSL libraries are installed; otherwise skipped.
    """
    if sys.implementation.name != 'cpython':
        pytest.skip('CPython only')
    if sys.version_info[:2] != agent.pkcs11.PKCS11_REQUIRED_PYTHON:
        pytest.skip('PKCS#11 SSL_CTX layout is only validated on CPython 3.14')
    crypto_name, ssl_name = agent.ssl_helper._packaged_openssl_libraries()
    if not crypto_name or not ssl_name:
        pytest.skip('Packaged OpenSSL libraries could not be found')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    openssl = agent.ssl_helper.OpenSSLLibraries()
    original = int(context.options)
    ssl_ctx = agent.ssl_helper.get_ssl_ctx_pointer(context, openssl)
    assert ssl_ctx
    assert int(context.options) == original
    assert int(openssl.ssl.SSL_CTX_get_options(ssl_ctx)) == original


@pytest.fixture
def pkcs11_openssl(mocker, tmp_path):
    """Stub the OpenSSL provider/store calls made by load_pkcs11_into_context()."""
    mocker.patch('agent.pkcs11.get_agent_root', return_value=_fake_agent_install_root(tmp_path))
    mocker.patch('agent.pkcs11.require_pkcs11_runtime')
    mocker.patch('agent.ssl_helper.check_file_access')
    mocker.patch('agent.ssl_helper.get_ssl_ctx_pointer', return_value=4321)
    mocker.patch('agent.pkcs11._pkcs11_provider_modules_dir', return_value='/modules')
    mocker.patch.dict(agent.ssl_helper.os.environ, {}, clear=False)

    openssl = mocker.Mock()
    openssl.errors.return_value = ''
    openssl.crypto.OSSL_PROVIDER_load.return_value = 111
    openssl.crypto.OSSL_STORE_open.return_value = 555
    openssl.crypto.OSSL_STORE_eof.return_value = 0
    openssl.crypto.OSSL_STORE_error.return_value = 0
    openssl.crypto.OSSL_STORE_close.return_value = 1
    openssl.crypto.OSSL_STORE_load.return_value = 666
    openssl.crypto.OSSL_STORE_INFO_get_type.return_value = agent.pkcs11.OSSL_STORE_INFO_PKEY
    openssl.crypto.OSSL_STORE_INFO_get1_PKEY.return_value = 222
    openssl.crypto.OSSL_STORE_INFO_get1_CERT.return_value = 333
    openssl.ssl.SSL_CTX_use_certificate_chain_file.return_value = 1
    openssl.ssl.SSL_CTX_use_certificate.return_value = 1
    openssl.ssl.SSL_CTX_use_PrivateKey.return_value = 1
    openssl.ssl.SSL_CTX_check_private_key.return_value = 1
    mocker.patch('agent.ssl_helper.OpenSSLLibraries', return_value=openssl)

    keepalives = agent.pkcs11._PKCS11_PROVIDER_KEEPALIVES
    original = list(keepalives)
    yield openssl
    keepalives[:] = original


def test_ssl_helper_load_pkcs11_without_pin(pkcs11_openssl, mocker):
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
    )
    context = mocker.Mock()

    agent.pkcs11.load_pkcs11_into_context(context, tls_config)

    assert agent.ssl_helper.os.environ.get('OPENSSL_MODULES') != '/modules'
    assert 'PKCS11_PROVIDER_MODULE' not in agent.ssl_helper.os.environ
    pkcs11_openssl.crypto.OSSL_PROVIDER_load.assert_called_once_with(
        None, b'/modules/pkcs11.so'
    )
    pkcs11_openssl.crypto.OSSL_STORE_open.assert_called_once_with(
        b'pkcs11:object=key', None, None, None, None
    )
    handle = agent.pkcs11._PKCS11_PROVIDER_KEEPALIVES[-1]
    assert handle is context._pkcs11_provider_handle
    assert handle.pin_files is not None
    pkcs11_openssl.crypto.EVP_PKEY_free.assert_called_once_with(222)


def test_ssl_helper_load_pkcs11_restores_existing_module_env(pkcs11_openssl, mocker):
    mocker.patch.dict(
        agent.ssl_helper.os.environ,
        {'PKCS11_PROVIDER_MODULE': '/previous/module.so'},
    )
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
    )

    agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)

    assert agent.ssl_helper.os.environ['PKCS11_PROVIDER_MODULE'] == '/previous/module.so'


def _assert_pin_file_removed(store_uri):
    marker = 'pin-source=file:'
    assert marker in store_uri
    pin_path = store_uri.split(marker, 1)[1]
    assert pin_path
    assert not os.path.exists(pin_path)


def test_ssl_helper_load_pkcs11_key_attach_failure_releases_provider(pkcs11_openssl, mocker):
    pkcs11_openssl.ssl.SSL_CTX_use_PrivateKey.return_value = 0
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
        pkcs11_key_pin='1234',
    )

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='attach the PKCS#11 private key'):
        agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)

    pkcs11_openssl.crypto.OSSL_STORE_open.assert_called_once()
    opened = pkcs11_openssl.crypto.OSSL_STORE_open.call_args[0][0].decode('utf-8')
    assert 'pin-value=' not in opened
    assert opened.startswith('pkcs11:object=key?pin-source=file:')
    _assert_pin_file_removed(opened)
    pkcs11_openssl.crypto.OSSL_PROVIDER_unload.assert_called_once_with(111)
    pkcs11_openssl.crypto.EVP_PKEY_free.assert_called_once_with(222)
    crypto_calls = [name for name, *_ in pkcs11_openssl.crypto.method_calls]
    assert crypto_calls.index('EVP_PKEY_free') < crypto_calls.index('OSSL_PROVIDER_unload')
    assert 'PKCS11_PROVIDER_MODULE' not in agent.ssl_helper.os.environ


def test_ssl_helper_load_pkcs11_key_cert_mismatch_releases_provider(pkcs11_openssl, mocker):
    pkcs11_openssl.ssl.SSL_CTX_check_private_key.return_value = 0
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
        pkcs11_key_pin='1234',
    )

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='match the PKCS#11 key and certificate'):
        agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)

    pkcs11_openssl.ssl.SSL_CTX_use_PrivateKey.assert_called_once()
    pkcs11_openssl.ssl.SSL_CTX_check_private_key.assert_called_once()
    opened = pkcs11_openssl.crypto.OSSL_STORE_open.call_args[0][0].decode('utf-8')
    _assert_pin_file_removed(opened)
    pkcs11_openssl.crypto.OSSL_PROVIDER_unload.assert_called_once_with(111)
    pkcs11_openssl.crypto.EVP_PKEY_free.assert_called_once_with(222)
    crypto_calls = [name for name, *_ in pkcs11_openssl.crypto.method_calls]
    assert crypto_calls.index('EVP_PKEY_free') < crypto_calls.index('OSSL_PROVIDER_unload')
    assert 'PKCS11_PROVIDER_MODULE' not in agent.ssl_helper.os.environ


def test_ssl_helper_load_pkcs11_key_load_failure(pkcs11_openssl, mocker):
    pkcs11_openssl.crypto.OSSL_STORE_open.return_value = 0
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
        pkcs11_key_pin='1234',
    )

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='load the PKCS#11 private key'):
        agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)

    opened = pkcs11_openssl.crypto.OSSL_STORE_open.call_args[0][0].decode('utf-8')
    _assert_pin_file_removed(opened)
    pkcs11_openssl.crypto.OSSL_PROVIDER_unload.assert_called_once_with(111)
    pkcs11_openssl.crypto.EVP_PKEY_free.assert_not_called()


@pytest.mark.parametrize(
    'uri,pin,exact,prefix,reject_pin_value_attr',
    [
        pytest.param('pkcs11:object=key', None, 'pkcs11:object=key', None, False, id='no_pin'),
        pytest.param(
            'pkcs11:object=key', '1234', None, 'pkcs11:object=key?pin-source=file:', True,
            id='bind_pin_via_file',
        ),
        pytest.param(
            'pkcs11:object=key;pin-value=9999', '1234', 'pkcs11:object=key;pin-value=9999', None, False,
            id='uri_already_has_pin_value',
        ),
        pytest.param('pkcs11:', '1234', None, 'pkcs11:?pin-source=file:', True, id='uri_ends_with_scheme_only'),
        pytest.param(
            'pkcs11:object=key?module-name=softhsm', '1234', None,
            'pkcs11:object=key?module-name=softhsm&pin-source=file:', True,
            id='append_pin_to_existing_query',
        ),
        pytest.param(
            'pkcs11:object=key?', '1234', None, 'pkcs11:object=key?pin-source=file:', True,
            id='empty_query_component',
        ),
        pytest.param(
            'pkcs11:object=key;pin-source=/tmp/pin', '1234', 'pkcs11:object=key;pin-source=/tmp/pin', None, False,
            id='semicolon_pin_source_unchanged',
        ),
        pytest.param(
            'pkcs11:object=key?pin-source=/tmp/pin', '1234', 'pkcs11:object=key?pin-source=/tmp/pin', None, False,
            id='query_pin_source_unchanged',
        ),
        pytest.param(
            'pkcs11:object=my-pin-value=secret', '1234', None,
            'pkcs11:object=my-pin-value=secret?pin-source=file:', False,
            id='pin_value_substring_not_an_attribute',
        ),
    ],
)
def test_ssl_helper_pkcs11_uri_for_store(uri, pin, exact, prefix, reject_pin_value_attr):
    pin_files = agent.pkcs11._EphemeralPinFiles()
    try:
        got = agent.pkcs11._pkcs11_uri_for_store(uri, pin, pin_files)
        if exact is not None:
            assert got == exact
        if prefix is not None:
            assert got.startswith(prefix)
        if reject_pin_value_attr:
            assert 'pin-value=' not in got
    finally:
        pin_files.close()


def test_ssl_helper_pkcs11_provider_modules_dir(tmp_path, mocker):
    provider_dir = tmp_path / 'lib' / 'ossl-modules'
    provider_dir.mkdir(parents=True)
    (provider_dir / 'pkcs11.so').write_bytes(b'\0')
    mocker.patch('agent.ssl_helper.sys.executable', str(tmp_path / 'python'))
    mocker.patch('agent.ssl_helper.get_agent_root', return_value=tmp_path)
    mocker.patch('agent.ssl_helper.sys.frozen', True, create=True)
    mocker.patch(
        'agent.pkcs11.os.path.isfile',
        side_effect=lambda path: path == str(provider_dir / 'pkcs11.so'),
    )
    assert agent.pkcs11._pkcs11_provider_modules_dir() == str(provider_dir)


def test_pkcs11_provider_modules_dir_from_interpreter_prefix(tmp_path, mocker):
    provider_dir = tmp_path / 'python' / 'lib' / 'ossl-modules'
    provider_dir.mkdir(parents=True)
    (provider_dir / 'pkcs11.so').write_bytes(b'\0')
    mocker.patch('agent.ssl_helper.sys.executable', str(tmp_path / 'venv' / 'bin' / 'python'))
    mocker.patch('agent.ssl_helper.get_agent_root', return_value=tmp_path / 'src')
    mocker.patch('agent.ssl_helper.sys.frozen', False, create=True)
    mocker.patch('agent.ssl_helper.sys.base_prefix', str(tmp_path / 'python'))
    assert agent.pkcs11._pkcs11_provider_modules_dir() == str(provider_dir)


def test_pkcs11_provider_modules_dir_frozen_ignores_interpreter_prefix(tmp_path, mocker):
    provider_dir = tmp_path / 'python' / 'lib' / 'ossl-modules'
    provider_dir.mkdir(parents=True)
    (provider_dir / 'pkcs11.so').write_bytes(b'\0')
    mocker.patch('agent.ssl_helper.sys.executable', str(tmp_path / 'bin' / 'infrastructure-agent'))
    mocker.patch('agent.ssl_helper.get_agent_root', return_value=tmp_path)
    mocker.patch('agent.ssl_helper.sys.frozen', True, create=True)
    mocker.patch('agent.ssl_helper.sys.base_prefix', str(tmp_path / 'python'))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='pkcs11.so was not found'):
        agent.pkcs11._pkcs11_provider_modules_dir()


def test_ssl_helper_ossl_store_skips_until_matching_object(mocker):
    openssl = mocker.Mock()
    openssl.errors.return_value = ''
    openssl.crypto.OSSL_STORE_open.return_value = 555
    openssl.crypto.OSSL_STORE_eof.return_value = 0
    openssl.crypto.OSSL_STORE_load.side_effect = [10, 20, 30]
    openssl.crypto.OSSL_STORE_INFO_get_type.side_effect = [
        99,
        agent.pkcs11.OSSL_STORE_INFO_PKEY,
        agent.pkcs11.OSSL_STORE_INFO_PKEY,
    ]
    openssl.crypto.OSSL_STORE_INFO_get1_PKEY.side_effect = [0, 222]

    found = agent.pkcs11._ossl_store_load_object(
        openssl, 'pkcs11:object=key', agent.pkcs11.OSSL_STORE_INFO_PKEY,
        'OSSL_STORE_INFO_get1_PKEY', 'load the PKCS#11 private key',
    )

    assert found == 222
    assert openssl.crypto.OSSL_STORE_INFO_free.call_args_list == [call(10), call(20), call(30)]
    openssl.crypto.OSSL_STORE_close.assert_called_once_with(555)


def test_ssl_helper_ossl_store_empty_entry_without_error(mocker):
    openssl = mocker.Mock()
    openssl.errors.return_value = ''
    openssl.crypto.OSSL_STORE_open.return_value = 555
    openssl.crypto.OSSL_STORE_eof.return_value = 0
    openssl.crypto.OSSL_STORE_load.return_value = None
    openssl.crypto.OSSL_STORE_error.return_value = 0
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='load the PKCS#11 private key'):
        agent.pkcs11._ossl_store_load_object(
            openssl, 'pkcs11:object=key', agent.pkcs11.OSSL_STORE_INFO_PKEY,
            'OSSL_STORE_INFO_get1_PKEY', 'load the PKCS#11 private key',
        )
    openssl.crypto.OSSL_STORE_close.assert_called_once_with(555)


def test_ssl_helper_ossl_store_empty_entry_with_error(mocker):
    openssl = mocker.Mock()
    openssl.errors.return_value = 'token error'
    openssl.crypto.OSSL_STORE_open.return_value = 555
    openssl.crypto.OSSL_STORE_eof.return_value = 0
    openssl.crypto.OSSL_STORE_load.return_value = None
    openssl.crypto.OSSL_STORE_error.return_value = 1
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='token error'):
        agent.pkcs11._ossl_store_load_object(
            openssl, 'pkcs11:object=key', agent.pkcs11.OSSL_STORE_INFO_PKEY,
            'OSSL_STORE_INFO_get1_PKEY', 'load the PKCS#11 private key',
        )
    openssl.crypto.OSSL_STORE_close.assert_called_once_with(555)


def test_ssl_helper_ossl_store_eof_before_any_object(mocker):
    openssl = mocker.Mock()
    openssl.errors.return_value = ''
    openssl.crypto.OSSL_STORE_open.return_value = 555
    openssl.crypto.OSSL_STORE_eof.return_value = 1
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='load the PKCS#11 private key'):
        agent.pkcs11._ossl_store_load_object(
            openssl, 'pkcs11:object=key', agent.pkcs11.OSSL_STORE_INFO_PKEY,
            'OSSL_STORE_INFO_get1_PKEY', 'load the PKCS#11 private key',
        )
    openssl.crypto.OSSL_STORE_load.assert_not_called()
    openssl.crypto.OSSL_STORE_close.assert_called_once_with(555)


def test_ssl_helper_load_pkcs11_cert_attach_failure_releases_provider(pkcs11_openssl, mocker):
    pkcs11_openssl.crypto.OSSL_STORE_INFO_get_type.side_effect = [
        agent.pkcs11.OSSL_STORE_INFO_PKEY,
        agent.pkcs11.OSSL_STORE_INFO_CERT,
    ]
    pkcs11_openssl.ssl.SSL_CTX_use_certificate.return_value = 0
    tls_config = TLSConfig(
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key;type=private',
        pkcs11_cert_uri='pkcs11:object=key;type=cert',
        check_client_cert=False,
    )

    with pytest.raises(agent.ssl_helper.AgentSSLError, match='attach the PKCS#11 identity certificate'):
        agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)

    pkcs11_openssl.ssl.SSL_CTX_use_certificate.assert_called_once_with(4321, 333)
    pkcs11_openssl.ssl.SSL_CTX_use_PrivateKey.assert_not_called()
    pkcs11_openssl.crypto.X509_free.assert_called_once_with(333)
    pkcs11_openssl.crypto.EVP_PKEY_free.assert_called_once_with(222)
    pkcs11_openssl.crypto.OSSL_PROVIDER_unload.assert_called_once_with(111)
    crypto_calls = [name for name, *_ in pkcs11_openssl.crypto.method_calls]
    unload_index = crypto_calls.index('OSSL_PROVIDER_unload')
    assert crypto_calls.index('X509_free') < unload_index
    assert crypto_calls.index('EVP_PKEY_free') < unload_index


def test_ssl_helper_load_pkcs11_certificate_from_token(pkcs11_openssl, mocker):
    pkcs11_openssl.crypto.OSSL_STORE_INFO_get_type.side_effect = [
        agent.pkcs11.OSSL_STORE_INFO_PKEY,
        agent.pkcs11.OSSL_STORE_INFO_CERT,
    ]
    tls_config = TLSConfig(
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key;type=private',
        pkcs11_cert_uri='pkcs11:object=key;type=cert',
        check_client_cert=False,
    )
    context = mocker.Mock()

    agent.pkcs11.load_pkcs11_into_context(context, tls_config)

    pkcs11_openssl.ssl.SSL_CTX_use_certificate.assert_called_once_with(4321, 333)
    pkcs11_openssl.ssl.SSL_CTX_use_certificate_chain_file.assert_not_called()
    pkcs11_openssl.crypto.X509_free.assert_called_once_with(333)
    assert pkcs11_openssl.crypto.OSSL_STORE_open.call_args_list == [
        call(b'pkcs11:object=key;type=private', None, None, None, None),
        call(b'pkcs11:object=key;type=cert', None, None, None, None),
    ]


def test_ssl_helper_pkcs11_provider_missing(mocker):
    mocker.patch('agent.pkcs11.require_pkcs11_runtime')
    mocker.patch('agent.ssl_helper.check_file_access')
    mocker.patch('agent.pkcs11.os.path.isfile', return_value=False)
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='pkcs11.so was not found'):
        agent.pkcs11.load_pkcs11_into_context(mocker.Mock(), tls_config)


def test_ssl_helper_ephemeral_pin_writes_tempfile(tmp_path, mocker):
    agent_root = _fake_agent_install_root(tmp_path)
    mocker.patch('agent.pkcs11.get_agent_root', return_value=agent_root)
    pin_files = agent.pkcs11._EphemeralPinFiles()
    var_dir = agent_root / 'var'
    try:
        path = pin_files.write('agent-pkcs11-pin', b'test-pin')
        assert path.startswith(str(var_dir))
        assert os.path.isfile(path)
        assert oct(os.stat(path).st_mode & 0o777) == '0o600'
        assert open(path, 'rb').read() == b'test-pin'
    finally:
        pin_files.close()
    assert not os.path.exists(path)


def test_ssl_helper_ephemeral_pin_ignores_close_error_after_failed_write(tmp_path, mocker):
    mocker.patch('agent.pkcs11.get_agent_root', return_value=_fake_agent_install_root(tmp_path))
    mocker.patch.object(agent.pkcs11.os, 'chmod', side_effect=OSError(errno.EPERM, 'denied'))
    mocker.patch.object(agent.pkcs11.os, 'close', side_effect=OSError(errno.EBADF, 'closed'))
    mocker.patch.object(agent.pkcs11.os, 'unlink', side_effect=OSError(errno.ENOENT, 'gone'))

    pin_files = agent.pkcs11._EphemeralPinFiles()
    with pytest.raises(OSError, match='denied'):
        pin_files.write('agent-pkcs11-pin', b'test-pin')
    assert pin_files._paths == []
    pin_files.close()


def test_ssl_helper_ephemeral_pin_cleans_up_unwritable_temp_file(tmp_path, mocker):
    mocker.patch('agent.pkcs11.get_agent_root', return_value=_fake_agent_install_root(tmp_path))
    mocker.patch.object(agent.pkcs11.os, 'chmod', side_effect=OSError(errno.EPERM, 'denied'))
    mocker.patch.object(agent.pkcs11.os, 'unlink', side_effect=OSError(errno.ENOENT, 'gone'))

    pin_files = agent.pkcs11._EphemeralPinFiles()
    with pytest.raises(OSError):
        pin_files.write('agent-pkcs11-pin', b'test-pin')
    assert pin_files._paths == []
    pin_files.close()


def test_ssl_helper_ephemeral_pin_close_ignores_cleanup_errors(tmp_path):
    pin_files = agent.pkcs11._EphemeralPinFiles()
    pin_files._paths.append(str(tmp_path / 'already-removed.pin'))

    pin_files.close()

    assert pin_files._paths == []


def test_ssl_helper_load_pkcs11_pin_file_lives_until_close_pin_files(pkcs11_openssl, mocker):
    tls_config = TLSConfig(
        cert_file='cert.pem',
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
        pkcs11_key_pin='1234',
    )
    context = mocker.Mock()

    agent.pkcs11.load_pkcs11_into_context(context, tls_config)

    handle = agent.pkcs11._PKCS11_PROVIDER_KEEPALIVES[-1]
    assert handle is context._pkcs11_provider_handle
    assert handle.pin_files is not None
    pin_paths = handle.pin_files.paths()
    assert len(pin_paths) == 1
    pin_path = pin_paths[0]
    assert os.path.isfile(pin_path)
    assert '/infrastructure-agent/var/' in pin_path
    opened = pkcs11_openssl.crypto.OSSL_STORE_open.call_args[0][0].decode('utf-8')
    assert f'pin-source=file:{pin_path}' in opened

    provider = handle.provider
    agent.pkcs11.close_pin_files()

    assert not os.path.exists(pin_path)
    assert handle.pin_files is None
    assert handle.provider is provider
    pkcs11_openssl.crypto.OSSL_PROVIDER_unload.assert_not_called()


def test_ssl_helper_close_pin_files_unlinks_without_unloading_provider(tmp_path, mocker):
    mocker.patch('agent.pkcs11.get_agent_root', return_value=_fake_agent_install_root(tmp_path))
    pin_files = agent.pkcs11._EphemeralPinFiles()
    path = pin_files.write(agent.pkcs11.PIN_FILE_NAME, b'test-pin')
    provider = mocker.Mock()
    handle = agent.pkcs11._PKCS11ProviderHandle(mocker.Mock(), provider, pin_files)
    keepalives = agent.pkcs11._PKCS11_PROVIDER_KEEPALIVES
    keepalives.append(handle)
    try:
        agent.pkcs11.close_pin_files()
        assert not os.path.exists(path)
        assert handle.pin_files is None
        assert handle.provider is provider
        provider_unload = handle.openssl.crypto.OSSL_PROVIDER_unload
        provider_unload.assert_not_called()
        agent.pkcs11.close_pin_files()
    finally:
        keepalives.remove(handle)


def test_ssl_helper_remove_stale_pin_files(tmp_path, mocker):
    agent_root = _fake_agent_install_root(tmp_path)
    var_dir = agent_root / 'var'
    stale = var_dir / 'agent-pkcs11-pin-stale'
    stale.write_bytes(b'old-pin')
    other = var_dir / 'startup.log'
    other.write_text('keep')
    (var_dir / 'agent-pkcs11-pin-dir').mkdir()
    mocker.patch('agent.pkcs11.get_agent_root', return_value=agent_root)

    pin_files = agent.pkcs11._EphemeralPinFiles()
    live_path = pin_files.write(agent.pkcs11.PIN_FILE_NAME, b'live-pin')
    handle = agent.pkcs11._PKCS11ProviderHandle(mocker.Mock(), mocker.Mock(), pin_files)
    keepalives = agent.pkcs11._PKCS11_PROVIDER_KEEPALIVES
    keepalives.append(handle)
    try:
        removed = agent.pkcs11.remove_stale_pin_files()
        assert os.path.isfile(live_path)
    finally:
        pin_files.close()
        keepalives.remove(handle)

    assert removed == [str(stale)]
    assert not stale.exists()
    assert other.is_file()
    assert (var_dir / 'agent-pkcs11-pin-dir').is_dir()
    assert not os.path.exists(live_path)


def test_ssl_helper_remove_stale_pin_files_skips_handle_without_files(tmp_path, mocker):
    agent_root = _fake_agent_install_root(tmp_path)
    var_dir = agent_root / 'var'
    stale = var_dir / 'agent-pkcs11-pin-stale'
    stale.write_bytes(b'old-pin')
    mocker.patch('agent.pkcs11.get_agent_root', return_value=agent_root)
    handle = agent.pkcs11._PKCS11ProviderHandle(mocker.Mock(), mocker.Mock(), None)
    keepalives = agent.pkcs11._PKCS11_PROVIDER_KEEPALIVES
    keepalives.append(handle)
    try:
        removed = agent.pkcs11.remove_stale_pin_files()
    finally:
        keepalives.remove(handle)

    assert removed == [str(stale)]
    assert not stale.exists()


def test_ssl_helper_remove_stale_pin_files_missing_directory(tmp_path, mocker):
    mocker.patch('agent.pkcs11.get_agent_root', return_value=Path(tmp_path) / 'no-var-dir')
    assert agent.pkcs11.remove_stale_pin_files() == []


def test_ssl_helper_remove_stale_pin_files_ignores_unlink_error(tmp_path, mocker, caplog):
    agent_root = _fake_agent_install_root(tmp_path)
    stale = agent_root / 'var' / 'agent-pkcs11-pin-stuck'
    stale.write_bytes(b'old-pin')
    mocker.patch('agent.pkcs11.get_agent_root', return_value=agent_root)
    mocker.patch('pathlib.Path.unlink', side_effect=OSError(errno.EPERM, 'denied'))

    assert agent.pkcs11.remove_stale_pin_files() == []
    assert stale.is_file()
    assert 'Failed to remove stale PKCS#11 PIN file' in caplog.text


def test_ssl_helper_ephemeral_pin_removed_on_exit(tmp_path, mocker):
    register = mocker.patch('agent.pkcs11.atexit.register')
    mocker.patch('agent.pkcs11.get_agent_root', return_value=_fake_agent_install_root(tmp_path))
    pin_files = agent.pkcs11._EphemeralPinFiles()
    register.assert_called_once_with(pin_files.close)
    path = pin_files.write('agent-pkcs11-pin', b'test-pin')
    assert os.path.isfile(path)

    pin_files.close()

    assert not os.path.exists(path)
