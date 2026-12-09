"""
Unit tests for agent.ssl_helper packaged OpenSSL (OpenSSLLibraries) and TLS 1.3 attach.
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import ctypes
import ssl
import sys

import pytest

import agent.ssl_helper
from agent.config import TLSConfig
from tests.agent.pkcs11_test_support import patch_get_ssl_context_filesystem


def test_ssl_helper_cipher_suite_system_applies_tls13_via_openssl(mocker, caplog):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.cipher_suite = 'system'
    mock_context = mocker.MagicMock(spec=[
        'options', 'verify_mode', 'check_hostname', 'load_default_certs',
        'load_cert_chain', 'set_ciphers',
    ])
    mock_context.options = 0
    openssl = mocker.Mock()
    openssl.ssl.SSL_CTX_set_ciphersuites.return_value = 1
    openssl.errors.return_value = ''
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=('ECDH+AESGCM:!aNULL', 'TLS_AES_256_GCM_SHA384'),
    )
    mocker.patch('agent.ssl_helper.OpenSSLLibraries', return_value=openssl)
    mocker.patch('agent.ssl_helper.get_ssl_ctx_pointer', return_value=4321)
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.set_ciphers.assert_called_once_with('ECDH+AESGCM:!aNULL')
    openssl.ssl.SSL_CTX_set_ciphersuites.assert_called_once_with(
        4321, b'TLS_AES_256_GCM_SHA384'
    )
    assert "foo: Host TLS 1.3 ciphersuites 'TLS_AES_256_GCM_SHA384'" in caplog.text


def test_ssl_helper_apply_tls13_ciphersuites_openssl_failure(mocker):
    mock_context = mocker.MagicMock(spec=['options'])
    openssl = mocker.Mock()
    openssl.ssl.SSL_CTX_set_ciphersuites.return_value = 0
    openssl.errors.return_value = 'no ciphersuite match'
    mocker.patch('agent.ssl_helper.OpenSSLLibraries', return_value=openssl)
    mocker.patch('agent.ssl_helper.get_ssl_ctx_pointer', return_value=4321)
    with pytest.raises(
        agent.ssl_helper.AgentSSLError,
        match='apply host TLS 1.3 ciphersuites: no ciphersuite match',
    ):
        agent.ssl_helper._apply_tls13_ciphersuites(
            mock_context, 'TLS_AES_256_GCM_SHA384'
        )


def test_ssl_helper_apply_tls13_ciphersuites_live_context():
    """Run on EL/OEL 9, where the packaged OpenSSL libraries are installed; otherwise skipped."""
    if sys.platform == 'win32':
        pytest.skip('freeze OpenSSL attach is Linux-only')
    if sys.implementation.name != 'cpython':
        pytest.skip('CPython only')
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    suites = 'TLS_AES_256_GCM_SHA384:TLS_AES_128_GCM_SHA256'
    if not getattr(context, 'set_ciphersuites', None):
        crypto_name, ssl_name = agent.ssl_helper._packaged_openssl_libraries()
        if not crypto_name or not ssl_name:
            pytest.skip('Packaged OpenSSL libraries could not be found')
    agent.ssl_helper._apply_tls13_ciphersuites(context, suites)
    names = [cipher['name'] for cipher in context.get_ciphers() if cipher['protocol'] == 'TLSv1.3']
    assert names == suites.split(':')
    assert 'TLS_CHACHA20_POLY1305_SHA256' not in names


@pytest.mark.parametrize('mapped', [(None, None), (None, '/lib/libssl.so.3'), ('/lib/libcrypto.so.3', None)])
def test_ssl_helper_openssl_libraries_not_found(mapped, mocker):
    mocker.patch('agent.ssl_helper._packaged_openssl_libraries', return_value=mapped)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='Packaged OpenSSL libraries could not be found'):
        agent.ssl_helper.OpenSSLLibraries()


def _install_packaged_openssl(lib_dir, *, hashed=True, major=3):
    lib_dir.mkdir(parents=True, exist_ok=True)
    suffix = f'-ed7c3029.so.{major}' if hashed else f'.so.{major}'
    crypto = lib_dir / f'libcrypto{suffix}'
    ssl_lib = lib_dir / f'libssl{suffix}'
    crypto.write_bytes(b'')
    ssl_lib.write_bytes(b'')
    return crypto, ssl_lib


def _patch_packaged_openssl_layout(mocker, executable, agent_root, *, frozen=True, base_prefix=None):
    mocker.patch('agent.ssl_helper.sys.executable', executable)
    mocker.patch('agent.ssl_helper.get_agent_root', return_value=agent_root)
    mocker.patch('agent.ssl_helper.ssl.OPENSSL_VERSION_INFO', (3, 5, 0, 8, 0))
    mocker.patch('agent.ssl_helper.sys.frozen', frozen, create=True)
    if base_prefix is not None:
        mocker.patch('agent.ssl_helper.sys.base_prefix', base_prefix)
    # Path selection tests treat every candidate as already mapped. Attach
    # fallback is covered by tests that replace this stub.
    mocker.patch(
        'agent.ssl_helper.OpenSSLLibraries._load_mapped_library',
        return_value=mocker.Mock(),
    )


def test_packaged_openssl_libraries_from_executable_lib(tmp_path, mocker):
    crypto, ssl_lib = _install_packaged_openssl(tmp_path / 'bin' / 'lib')
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(crypto), str(ssl_lib))


def test_packaged_openssl_libraries_from_agent_root(tmp_path, mocker):
    crypto, ssl_lib = _install_packaged_openssl(tmp_path / 'bin' / 'lib')
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'elsewhere' / 'python'), tmp_path,
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(crypto), str(ssl_lib))


def test_packaged_openssl_libraries_prefers_hashed_soname(tmp_path, mocker):
    lib = tmp_path / 'bin' / 'lib'
    hashed, _ = _install_packaged_openssl(lib)
    plain, _ = _install_packaged_openssl(lib, hashed=False)
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )
    crypto_path, ssl_path = agent.ssl_helper._packaged_openssl_libraries()
    assert crypto_path == str(hashed)
    assert ssl_path.endswith('libssl-ed7c3029.so.3')
    assert crypto_path != str(plain)


def test_packaged_openssl_libraries_ignores_wrong_major(tmp_path, mocker):
    _install_packaged_openssl(tmp_path / 'bin' / 'lib', hashed=False, major=1)
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (None, None)


def test_packaged_openssl_libraries_missing(tmp_path, mocker):
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (None, None)


def test_packaged_openssl_lib_dirs_source_without_prefix(tmp_path, mocker):
    _patch_packaged_openssl_layout(
        mocker,
        str(tmp_path / 'venv' / 'bin' / 'python'),
        tmp_path / 'src',
        frozen=False,
        base_prefix='',
    )
    directories = agent.ssl_helper._packaged_openssl_lib_dirs()
    assert directories == (
        str(tmp_path / 'venv' / 'bin' / 'lib'),
        str(tmp_path / 'src' / 'bin' / 'lib'),
        str(tmp_path / 'src' / 'lib'),
    )


def test_packaged_openssl_libraries_from_interpreter_prefix(tmp_path, mocker):
    crypto, ssl_lib = _install_packaged_openssl(tmp_path / 'python' / 'lib', hashed=False)
    _patch_packaged_openssl_layout(
        mocker,
        str(tmp_path / 'venv' / 'bin' / 'python'),
        tmp_path / 'src',
        frozen=False,
        base_prefix=str(tmp_path / 'python'),
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(crypto), str(ssl_lib))


def test_packaged_openssl_libraries_prefix_does_not_override_freeze(tmp_path, mocker):
    freeze_crypto, freeze_ssl = _install_packaged_openssl(tmp_path / 'bin' / 'lib')
    _install_packaged_openssl(tmp_path / 'python' / 'lib', hashed=False)
    _patch_packaged_openssl_layout(
        mocker,
        str(tmp_path / 'elsewhere' / 'python'),
        tmp_path,
        frozen=False,
        base_prefix=str(tmp_path / 'python'),
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(freeze_crypto), str(freeze_ssl))


def test_packaged_openssl_libraries_frozen_ignores_interpreter_prefix(tmp_path, mocker):
    _install_packaged_openssl(tmp_path / 'python' / 'lib', hashed=False)
    _patch_packaged_openssl_layout(
        mocker,
        str(tmp_path / 'bin' / 'infrastructure-agent'),
        tmp_path,
        frozen=True,
        base_prefix=str(tmp_path / 'python'),
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (None, None)


def test_packaged_openssl_libraries_skip_directory_missing_one_library(tmp_path, mocker):
    partial = tmp_path / 'bin' / 'lib'
    partial.mkdir(parents=True)
    (partial / 'libcrypto.so.3').write_bytes(b'')
    crypto, ssl_lib = _install_packaged_openssl(tmp_path / 'lib', hashed=False)
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(crypto), str(ssl_lib))


def test_packaged_openssl_libraries_uses_loaded_soname_when_hash_is_not_mapped(tmp_path, mocker):
    lib = tmp_path / 'bin' / 'lib'
    _install_packaged_openssl(lib)
    plain_crypto, plain_ssl = _install_packaged_openssl(lib, hashed=False)
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )

    def load(name):
        if '-ed7c3029.' in name:
            raise agent.ssl_helper.AgentSSLError(
                f"OpenSSL library '{name}' is not already loaded by this process"
            )
        return mocker.Mock()

    mocker.patch('agent.ssl_helper.OpenSSLLibraries._load_mapped_library', side_effect=load)
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(plain_crypto), str(plain_ssl))


def test_packaged_openssl_libraries_none_when_present_files_are_not_mapped(tmp_path, mocker):
    _install_packaged_openssl(tmp_path / 'bin' / 'lib', hashed=False)
    _patch_packaged_openssl_layout(
        mocker, str(tmp_path / 'bin' / 'infrastructure-agent'), tmp_path,
    )
    mocker.patch(
        'agent.ssl_helper.OpenSSLLibraries._load_mapped_library',
        side_effect=agent.ssl_helper.AgentSSLError(
            "OpenSSL library 'libcrypto.so.3' is not already loaded by this process"
        ),
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (None, None)


def test_mapped_library_uses_realpath(tmp_path, mocker):
    real = tmp_path / 'libcrypto-4a5569f9.so.3'
    real.write_bytes(b'')
    link = tmp_path / 'libcrypto.so.3'
    link.symlink_to(real.name)

    def load(name):
        if name == str(real):
            return mocker.Mock()
        raise agent.ssl_helper.AgentSSLError(
            f"OpenSSL library '{name}' is not already loaded by this process"
        )

    mocker.patch('agent.ssl_helper.OpenSSLLibraries._load_mapped_library', side_effect=load)
    assert agent.ssl_helper._mapped_library([link]) == str(real)


def test_mapped_library_reraises_when_noload_is_unavailable(tmp_path, mocker):
    lib = tmp_path / 'libcrypto.so.3'
    lib.write_bytes(b'')
    mocker.patch(
        'agent.ssl_helper.OpenSSLLibraries._load_mapped_library',
        side_effect=agent.ssl_helper.AgentSSLError(
            "OpenSSL cannot be attached without RTLD_NOLOAD"
        ),
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='RTLD_NOLOAD'):
        agent.ssl_helper._mapped_library([lib])


def test_packaged_openssl_libraries_from_interpreter_lib64(tmp_path, mocker):
    crypto, ssl_lib = _install_packaged_openssl(tmp_path / 'python' / 'lib64', hashed=False)
    _patch_packaged_openssl_layout(
        mocker,
        str(tmp_path / 'venv' / 'bin' / 'python'),
        tmp_path / 'src',
        frozen=False,
        base_prefix=str(tmp_path / 'python'),
    )
    assert agent.ssl_helper._packaged_openssl_libraries() == (str(crypto), str(ssl_lib))


def test_ssl_helper_load_mapped_library(mocker):
    library = mocker.Mock()
    mocker.patch.object(agent.ssl_helper.os, 'RTLD_NOLOAD', 4, create=True)
    mocker.patch.object(agent.ssl_helper.os, 'RTLD_NOW', 2, create=True)
    mock_cdll = mocker.patch('agent.ssl_helper.ctypes.CDLL', return_value=library)

    assert agent.ssl_helper.OpenSSLLibraries._load_mapped_library('libtest.so') is library
    mock_cdll.assert_called_once_with('libtest.so', mode=6)


def test_ssl_helper_load_mapped_library_requires_already_loaded(mocker):
    mocker.patch.object(agent.ssl_helper.os, 'RTLD_NOLOAD', 4, create=True)
    mocker.patch('agent.ssl_helper.ctypes.CDLL', side_effect=OSError('not mapped'))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='not already loaded'):
        agent.ssl_helper.OpenSSLLibraries._load_mapped_library('libtest.so')


def test_ssl_helper_load_mapped_library_requires_noload(mocker):
    mocker.patch.object(agent.ssl_helper.os, 'RTLD_NOLOAD', 0, create=True)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='RTLD_NOLOAD'):
        agent.ssl_helper.OpenSSLLibraries._load_mapped_library('libtest.so')


def test_ssl_helper_load_mapped_library_requires_rtld_now(mocker):
    mocker.patch.object(agent.ssl_helper.os, 'RTLD_NOLOAD', 4, create=True)
    mocker.patch.object(agent.ssl_helper.os, 'RTLD_NOW', 0, create=True)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='RTLD_NOW'):
        agent.ssl_helper.OpenSSLLibraries._load_mapped_library('libtest.so')


def test_ssl_helper_openssl_libraries_declare_required_api(mocker):
    mocker.patch(
        'agent.ssl_helper._packaged_openssl_libraries',
        return_value=('/lib/libcrypto-hash.so.3', '/lib/libssl-hash.so.3'),
    )
    crypto = mocker.Mock()
    ssl_library = mocker.Mock()
    mock_cdll = mocker.patch('agent.ssl_helper.ctypes.CDLL', side_effect=[crypto, ssl_library])

    openssl = agent.ssl_helper.OpenSSLLibraries()

    assert openssl.crypto is crypto
    assert openssl.ssl is ssl_library
    assert mock_cdll.call_args_list[0][0][0] == '/lib/libcrypto-hash.so.3'
    assert mock_cdll.call_args_list[1][0][0] == '/lib/libssl-hash.so.3'
    assert crypto.OSSL_PROVIDER_load.argtypes == [ctypes.c_void_p, ctypes.c_char_p]
    assert crypto.OSSL_PROVIDER_load.restype == ctypes.c_void_p
    assert ssl_library.SSL_CTX_use_PrivateKey.restype == ctypes.c_int
    assert ssl_library.SSL_CTX_set_ciphersuites.argtypes == [ctypes.c_void_p, ctypes.c_char_p]
    assert ssl_library.SSL_CTX_set_ciphersuites.restype == ctypes.c_int


def test_ssl_helper_declare_missing_openssl_api(mocker):
    with pytest.raises(agent.ssl_helper.AgentSSLError, match="required PKCS#11 API 'OSSL_PROVIDER_load'"):
        agent.ssl_helper.OpenSSLLibraries._declare(mocker.Mock(spec=[]), 'OSSL_PROVIDER_load', [], None)


def test_ssl_helper_openssl_errors_drains_queue(mocker):
    openssl = object.__new__(agent.ssl_helper.OpenSSLLibraries)
    openssl.crypto = mocker.Mock()
    openssl.crypto.ERR_get_error.side_effect = [1, 2, 0]

    def error_string(code, buffer, _size):
        buffer.value = f'error {code}'.encode('utf-8')

    openssl.crypto.ERR_error_string_n.side_effect = error_string

    assert openssl.errors() == 'error 1; error 2'


@pytest.mark.parametrize('details, expected', [
    pytest.param('', 'OpenSSL failed to load the key', id="no_details"),
    pytest.param('bad token', 'OpenSSL failed to load the key: bad token', id="with_details"),
])
def test_ssl_helper_openssl_check_raises(details, expected, mocker):
    openssl = mocker.Mock()
    openssl.errors.return_value = details
    with pytest.raises(agent.ssl_helper.AgentSSLError, match=expected):
        agent.ssl_helper.openssl_check(0, openssl, 'load the key')
