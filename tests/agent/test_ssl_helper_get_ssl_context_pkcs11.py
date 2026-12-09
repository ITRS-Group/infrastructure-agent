"""
Unit tests for agent.ssl_helper get_ssl_context with connector=pkcs11 (integration).
Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import pytest

import agent.ssl_helper
from tests.agent.pkcs11_test_support import patch_get_ssl_context_pkcs11_integration
from tests.agent.pkcs11_test_support import pkcs11_tls as _pkcs11_tls


def test_ssl_helper_get_ssl_context_pkcs11(mocker, caplog):
    tls_config = _pkcs11_tls(check_client_cert=False)
    mock_context, mock_load = patch_get_ssl_context_pkcs11_integration(mocker)

    result = agent.ssl_helper.get_ssl_context(tls_config, 'foo')

    assert result == mock_context
    mock_load.assert_called_once_with(mock_context, tls_config)
    mock_context.load_cert_chain.assert_not_called()
    assert 'foo: Using configured TLS PKCS#11 identity' in caplog.text


@pytest.mark.parametrize('error, expected', [
    pytest.param(agent.ssl_helper.AgentSSLError('engine unavailable'), 'engine unavailable', id="agent_error"),
    pytest.param(ValueError('token missing'), 'foo: token missing', id="other_error"),
])
def test_ssl_helper_get_ssl_context_pkcs11_errors(error, expected, mocker):
    patch_get_ssl_context_pkcs11_integration(mocker, load_pkcs11_side_effect=error)
    tls_config = _pkcs11_tls(check_client_cert=False)
    with pytest.raises(agent.ssl_helper.AgentSSLError, match=expected):
        agent.ssl_helper.get_ssl_context(tls_config, 'foo')
