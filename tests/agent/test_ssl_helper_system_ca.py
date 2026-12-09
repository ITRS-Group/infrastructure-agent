"""
Unit tests for agent.ssl_helper host system CA trust (OP-77641).
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import pytest
from mock import call

import agent.ssl_helper
from agent.config import TLSConfig
from tests.agent.pkcs11_test_support import mock_pkcs11_system_policy as _mock_pkcs11_system_policy
from tests.agent.pkcs11_test_support import patch_get_ssl_context_filesystem
from tests.agent.pkcs11_test_support import pkcs11_tls as _pkcs11_tls


def test_ssl_helper_system_ca_does_not_open_path(mocker, caplog, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    mock_open = patch_get_ssl_context_filesystem(mocker)
    mocker.patch(
        'agent.ssl_helper.os.path.isfile',
        side_effect=lambda path: path == '/etc/pki/tls/cert.pem',
    )
    mocker.patch('agent.ssl_helper.os.path.isdir', return_value=False)
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with('/etc/pki/tls/cert.pem', None)
    mock_context.load_default_certs.assert_not_called()
    opened = [call.args[0] for call in mock_open.call_args_list]
    assert 'system' not in opened
    assert 'foo: Loading system default CA certificates' in caplog.text


def test_ssl_helper_system_ca_uses_ssl_cert_env(mocker, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.setenv('SSL_CERT_FILE', 'env-ca.pem')
    monkeypatch.setenv('SSL_CERT_DIR', 'env-ca-dir')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    isfile = mocker.patch('agent.ssl_helper.os.path.isfile')
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with('env-ca.pem', 'env-ca-dir')
    isfile.assert_not_called()


def test_ssl_helper_system_ca_ignores_configured_ca_path(mocker, monkeypatch):
    tls_config = _pkcs11_tls(ca_path='extra-ca-dir')
    _mock_pkcs11_system_policy(mocker)
    assert tls_config.ca_path is None
    monkeypatch.setenv('SSL_CERT_FILE', 'env-ca.pem')
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)

    agent.ssl_helper.get_ssl_context(tls_config, 'foo')

    mock_context.load_verify_locations.assert_called_once_with('env-ca.pem', None)


def test_ssl_helper_system_ca_ignores_freeze_ssl_cert_file(mocker, monkeypatch, tmp_path):
    """Ignore bundled OPENSSLDIR in SSL_CERT_FILE and SSL_CERT_DIR when frozen."""
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    agent_root = tmp_path / 'infrastructure-agent'
    freeze_share = agent_root / 'bin' / 'share'
    freeze_share.mkdir(parents=True)
    freeze_bundle = freeze_share / 'certs.pem'
    freeze_bundle.write_text('freeze-ca\n')
    freeze_dir = freeze_share / 'certs'
    freeze_dir.mkdir()
    host_bundle = tmp_path / 'host-ca.pem'
    host_bundle.write_text('host-ca\n')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    mocker.patch('agent.ssl_helper.check_file_access')
    mocker.patch('agent.ssl_helper.get_agent_root', return_value=agent_root)
    monkeypatch.setattr(agent.ssl_helper.sys, 'frozen', True, raising=False)
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_FILES', (str(host_bundle),))
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_DIRS', ())
    mocker.patch('agent.ssl_helper.HOST_CA_ANCHOR_DIRS', ())
    mocker.patch(
        'agent.ssl_helper.os.path.isfile',
        side_effect=lambda path: path in (str(host_bundle), 'cert', 'key'),
    )
    mocker.patch('agent.ssl_helper.os.path.isdir', return_value=False)

    # Bundled OPENSSLDIR file only — must not override host CA bundle.
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    monkeypatch.setenv('SSL_CERT_FILE', str(freeze_bundle))
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with(str(host_bundle), None)

    mock_context.load_verify_locations.reset_mock()
    mock_listdir = mocker.patch('agent.ssl_helper.os.listdir')
    # Bundled OPENSSLDIR directory only — ignore dir and fall back to host bundle.
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.setenv('SSL_CERT_DIR', str(freeze_dir))
    assert agent.ssl_helper._path_is_inside_agent_install(str(freeze_dir)) is True
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with(str(host_bundle), None)
    mock_listdir.assert_not_called()


def test_ssl_helper_system_ca_ignores_symlinked_freeze_ssl_cert_file(mocker, monkeypatch, tmp_path):
    """The package ships bin/share/certs.pem linked to the host bundle (OP-78155); still treat it as the freeze file."""
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    agent_root = tmp_path / 'infrastructure-agent'
    freeze_share = agent_root / 'bin' / 'share'
    freeze_share.mkdir(parents=True)
    host_bundle = tmp_path / 'etc' / 'ca-bundle.pem'
    host_bundle.parent.mkdir()
    host_bundle.write_text('host-ca\n')
    freeze_bundle = freeze_share / 'certs.pem'
    freeze_bundle.symlink_to(host_bundle)
    anchor_dir = tmp_path / 'anchors'
    anchor_dir.mkdir()
    anchor = anchor_dir / 'local-ca.crt'
    anchor.write_text('local-ca\n')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    mocker.patch('agent.ssl_helper.check_file_access')
    mocker.patch('agent.ssl_helper.get_agent_root', return_value=agent_root)
    monkeypatch.setattr(agent.ssl_helper.sys, 'frozen', True, raising=False)
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_FILES', (str(host_bundle),))
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_DIRS', ())
    mocker.patch('agent.ssl_helper.HOST_CA_ANCHOR_DIRS', (str(anchor_dir),))
    real_isfile = agent.ssl_helper.os.path.isfile
    mocker.patch(
        'agent.ssl_helper.os.path.isfile',
        side_effect=lambda path: path in ('cert', 'key') or real_isfile(path),
    )
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    monkeypatch.setenv('SSL_CERT_FILE', str(freeze_bundle))

    assert agent.ssl_helper._path_is_inside_agent_install(str(freeze_bundle)) is True
    # A relative spelling of the same file is also the freeze file.
    monkeypatch.chdir(agent_root)
    assert agent.ssl_helper._path_is_inside_agent_install('bin/share/certs.pem') is True
    # The host bundle itself is not.
    assert agent.ssl_helper._path_is_inside_agent_install(str(host_bundle)) is False

    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    # Host bundle then anchors, not an early return on SSL_CERT_FILE.
    assert mock_context.load_verify_locations.call_args_list == [
        call(str(host_bundle), None),
        call(str(anchor)),
    ]


def test_ssl_helper_system_ca_freeze_ssl_cert_resolve_error(mocker, monkeypatch):
    monkeypatch.setattr(agent.ssl_helper.sys, 'frozen', True, raising=False)
    mocker.patch('agent.ssl_helper.get_agent_root', side_effect=OSError('boom'))
    assert agent.ssl_helper._path_is_inside_agent_install('/etc/ssl/certs') is False


def test_ssl_helper_system_ca_uses_ssl_cert_file_only(mocker, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.setenv('SSL_CERT_FILE', 'env-ca.pem')
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with('env-ca.pem', None)


def test_ssl_helper_system_ca_uses_ssl_cert_dir_only(mocker, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.setenv('SSL_CERT_DIR', 'env-ca-dir')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with(None, 'env-ca-dir')


def test_ssl_helper_system_ca_ssl_cert_env_error(mocker, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.setenv('SSL_CERT_FILE', 'noaccess-ca.pem')
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker, path_check=None)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='noaccess-ca.pem'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_ssl_helper_system_ca_wraps_unexpected_error(mocker):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker, path_check=None)
    mocker.patch('agent.ssl_helper.load_system_ca_certs', side_effect=RuntimeError('boom'))
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='foo: boom'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')


def test_ssl_helper_system_ca_loads_trust_anchors(mocker, monkeypatch, tmp_path):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    bundle = tmp_path / 'bundle.pem'
    bundle.write_text('bundle\n')
    anchors = tmp_path / 'anchors'
    anchors.mkdir()
    (anchors / 'lab-mtls-ca.pem').write_text('anchor\n')
    (anchors / 'ignore.txt').write_text('nope\n')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    mocker.patch('agent.ssl_helper.check_file_access')
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_FILES', (str(bundle),))
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_DIRS', ())
    mocker.patch('agent.ssl_helper.HOST_CA_ANCHOR_DIRS', (str(anchors),))
    mocker.patch(
        'agent.ssl_helper.os.path.isfile',
        side_effect=lambda path: path in (str(bundle), str(anchors / 'lab-mtls-ca.pem'), 'cert', 'key'),
    )
    mocker.patch(
        'agent.ssl_helper.os.path.isdir',
        side_effect=lambda path: path == str(anchors),
    )
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    assert mock_context.load_verify_locations.call_args_list == [
        mocker.call(str(bundle), None),
        mocker.call(str(anchors / 'lab-mtls-ca.pem')),
    ]


def test_ssl_helper_system_ca_missing_host_store(mocker, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker, path_check=None)
    mocker.patch('agent.ssl_helper.os.path.isfile', return_value=False)
    mocker.patch('agent.ssl_helper.os.path.isdir', return_value=False)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='could not find a host CA trust store'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_default_certs.assert_not_called()


def test_ssl_helper_system_ca_uses_host_bundle_dir(mocker, monkeypatch):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker, path_check=None)
    mocker.patch('agent.ssl_helper.HOST_CA_ANCHOR_DIRS', ())
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_FILES', ())
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_DIRS', ('/etc/ssl/certs',))
    mocker.patch('agent.ssl_helper.os.path.isfile', side_effect=lambda path: path in ('cert', 'key'))
    mocker.patch('agent.ssl_helper.os.path.isdir', side_effect=lambda path: path == '/etc/ssl/certs')
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with(None, '/etc/ssl/certs')


def test_ssl_helper_system_ca_skips_unusable_anchors(mocker, monkeypatch, tmp_path):
    tls_config = _pkcs11_tls()
    _mock_pkcs11_system_policy(mocker)
    monkeypatch.delenv('SSL_CERT_FILE', raising=False)
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    bundle = tmp_path / 'bundle.pem'
    bundle.write_text('bundle\n')
    blocked = tmp_path / 'blocked'
    blocked.mkdir()
    usable = tmp_path / 'usable'
    usable.mkdir()
    empty = usable / 'empty.pem'
    empty.write_text('')
    bad = usable / 'bad.pem'
    bad.write_text('bad\n')
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_FILES', (str(bundle),))
    mocker.patch('agent.ssl_helper.HOST_CA_BUNDLE_DIRS', ())
    mocker.patch('agent.ssl_helper.HOST_CA_ANCHOR_DIRS', (str(blocked), str(usable)))

    def isfile(path):
        return path in (str(bundle), str(empty), str(bad), 'cert', 'key')

    def listdir(path):
        if path == str(blocked):
            raise OSError('denied')
        if path == str(usable):
            return ['empty.pem', 'not-a-file.pem', 'bad.pem']
        return []

    def check_access(path):
        if path == str(bad):
            raise OSError('denied')

    mocker.patch('agent.ssl_helper.os.path.isfile', side_effect=isfile)
    mocker.patch('agent.ssl_helper.os.path.isdir', side_effect=lambda path: path in (str(blocked), str(usable)))
    mocker.patch('agent.ssl_helper.os.listdir', side_effect=listdir)
    mocker.patch('agent.ssl_helper.check_file_access', side_effect=check_access)
    agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    mock_context.load_verify_locations.assert_called_once_with(str(bundle), None)


def test_ssl_helper_system_ca_counts_as_configured(mocker):
    tls_config = TLSConfig(None, None, None, None, False, False, None, [])
    tls_config.ca_cert = 'system'
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    create_self_signed = mocker.patch(
        'agent.ssl_helper.create_self_signed_cert', return_value=('key', 'cert')
    )
    with pytest.raises(agent.ssl_helper.AgentSSLError, match='TLS identity is not configured'):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')
    create_self_signed.assert_not_called()
    mock_context.load_verify_locations.assert_not_called()


def test_ssl_helper_system_ca_also_loads_mutated_ca_path(mocker, monkeypatch):
    tls_config = TLSConfig(None, None, 'cert', 'key', False, False, None, [])
    tls_config.ca_cert = 'system'
    tls_config.ca_path = 'extra-ca-dir'
    monkeypatch.setenv('SSL_CERT_FILE', 'env-ca.pem')
    monkeypatch.delenv('SSL_CERT_DIR', raising=False)
    mock_context = mocker.Mock()
    mock_context.options = 0
    mocker.patch('agent.ssl_helper.ssl.SSLContext', return_value=mock_context)
    patch_get_ssl_context_filesystem(mocker)

    agent.ssl_helper.get_ssl_context(tls_config, 'foo')

    assert mock_context.load_verify_locations.call_args_list == [
        call('env-ca.pem', None),
        call(None, 'extra-ca-dir'),
    ]
