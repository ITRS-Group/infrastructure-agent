"""
Shared test helpers for OP-77641 ssl_helper and pkcs11 agent tests.

Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

from __future__ import annotations

import errno
import ssl
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Optional, Tuple

from agent.config import TLSConfig

HOST_CIPHER_LISTS_DEFAULT: Tuple[str, str] = ('ECDH+AESGCM:!aNULL', '')
HOST_TLS_VERSIONS_DEFAULT = (ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3)


def pkcs11_tls(**overrides) -> TLSConfig:
    """Minimal TLSConfig with connector=pkcs11 for ssl_helper and pkcs11 tests."""
    values = dict(
        connector='pkcs11',
        pkcs11_module='token.so',
        pkcs11_key_uri='pkcs11:object=key',
        pkcs11_cert_uri='pkcs11:object=cert',
    )
    values.update(overrides)
    return TLSConfig(**values)


def fake_agent_install_root(tmp_path) -> Path:
    """Opsview-style install root; PKCS#11 PIN files live under var/."""
    root = Path(tmp_path) / 'infrastructure-agent'
    (root / 'var').mkdir(parents=True)
    return root


@contextmanager
def file_check_side_effect(filename):
    """Side effect for mocked open() based on filename prefix."""
    if filename.startswith('notfound'):
        raise OSError(errno.ENOENT, filename)
    if filename.startswith('noaccess'):
        raise OSError(errno.EPERM, filename)
    yield 42


def path_check_side_effect(pathname):
    """Side effect for mocked os.listdir based on pathname prefix."""
    with file_check_side_effect(pathname):
        pass
    return []


def mock_ssl_context(mocker, **attrs):
    context = mocker.Mock()
    context.options = 0
    for name, value in attrs.items():
        setattr(context, name, value)
    return context


def patch_ssl_context(mocker, mock_context=None):
    context = mock_context or mock_ssl_context(mocker)
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=context)
    return context


def patch_host_tls_policy(
        mocker,
        *,
        cipher_lists: Optional[Tuple[str, str]] = None,
        tls_versions=HOST_TLS_VERSIONS_DEFAULT,
):
    mocker.patch(
        'agent.ssl_helper.get_system_cipher_lists',
        return_value=cipher_lists if cipher_lists is not None else HOST_CIPHER_LISTS_DEFAULT,
    )
    mocker.patch(
        'agent.ssl_helper.get_system_tls_versions',
        return_value=tls_versions,
    )


def mock_pkcs11_system_policy(mocker):
    """Stub PKCS#11 load and host TLS policy when exercising get_ssl_context CA paths."""
    mocker.patch('agent.pkcs11.load_pkcs11_into_context')
    patch_host_tls_policy(mocker)


def patch_get_ssl_context_filesystem(
        mocker,
        file_check: Optional[Callable] = file_check_side_effect,
        path_check: Optional[Callable] = path_check_side_effect,
):
    """Patch open/listdir side effects used by file-identity get_ssl_context tests."""
    open_mock = None
    if file_check is not None:
        open_mock = mocker.patch('agent.ssl_helper.open', side_effect=file_check)
    if path_check is not None:
        mocker.patch('agent.ssl_helper.os.listdir', side_effect=path_check)
    return open_mock


def patch_get_ssl_context_pkcs11_integration(mocker, *, load_pkcs11_side_effect=None):
    """get_ssl_context(connector=pkcs11): stub host CA/ciphers and PKCS#11 load."""
    context = patch_ssl_context(mocker)
    mocker.patch('agent.ssl_helper.load_system_ca_certs')
    patch_host_tls_policy(mocker)
    if load_pkcs11_side_effect is not None:
        load = mocker.patch(
            'agent.pkcs11.load_pkcs11_into_context',
            side_effect=load_pkcs11_side_effect,
        )
    else:
        load = mocker.patch('agent.pkcs11.load_pkcs11_into_context')
    return context, load
