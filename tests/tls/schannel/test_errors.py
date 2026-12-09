"""
Unit tests for tls.schannel.errors.

Copyright (C) 2003-2026 ITRS Group Ltd. All rights reserved
"""

import logging

import pytest

from tls.schannel.errors import SchannelError


def test_schannel_error_carries_winerror():
    err = SchannelError('cannot open store', winerror=5)
    assert isinstance(err, Exception)
    assert err.winerror == 5
    # Must not be ssl.SSLError's default "('msg',)" form — NRPE logs str(ex).
    assert str(err) == 'cannot open store'
    assert 'winerror=5' in repr(err)
    assert repr(SchannelError('plain')) == "SchannelError('plain')"


def teststatus_hex():
    from tls.schannel.errors import status_hex

    assert status_hex(5) == '0x00000005'


def testraise_config_error_with_winerror(caplog):
    from tls.schannel.errors import raise_config_error

    # Schannel operator errors log on the TLS logger.
    with caplog.at_level(logging.ERROR, logger='tls'):
        with pytest.raises(SchannelError):
            raise_config_error('store open failed', winerror=5)
    assert 'winerror=0x00000005' in caplog.text


def testraise_store_open_error_access_denied():
    from tls.schannel.errors import ERROR_ACCESS_DENIED, raise_store_open_error

    with pytest.raises(SchannelError, match='cannot open LocalMachine certificate stores'):
        raise_store_open_error('MY', ERROR_ACCESS_DENIED)


def testraise_store_open_error_invalid_store():
    from tls.schannel.errors import raise_store_open_error

    with pytest.raises(SchannelError, match='usually MY'):
        raise_store_open_error('NOPE', 2)


def testraise_config_error_logs_and_names_keys(caplog):
    from tls.schannel.errors import raise_config_error

    with caplog.at_level(logging.ERROR, logger='tls'):
        with pytest.raises(SchannelError, match='server.tls.schannel.identity_cert_thumbprint') as ei:
            raise_config_error(
                'No certificate with server.tls.schannel.identity_cert_thumbprint=AABB in LocalMachine\\MY',
                winerror=None,
            )
    assert ei.value.winerror is None
    assert str(ei.value).startswith('No certificate with server.tls.schannel.identity_cert_thumbprint')
    assert any('server.tls.schannel.identity_cert_thumbprint' in r.message for r in caplog.records)
