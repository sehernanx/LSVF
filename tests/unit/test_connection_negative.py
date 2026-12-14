from unittest.mock import Mock

import paramiko
import pytest

from core.connection import SSHConnection


@pytest.fixture
def connection():
    return SSHConnection(
        hostname="192.168.56.20",
        username="lsvf",
    )


@pytest.mark.parametrize(
    "exception",
    [
        paramiko.AuthenticationException(
            "Authentication failed"
        ),
        paramiko.SSHException(
            "Unknown host key"
        ),
        ConnectionRefusedError(
            "Connection refused"
        ),
        TimeoutError(
            "Connection timed out"
        ),
    ],
)
def test_connection_failure(
    monkeypatch,
    connection,
    exception,
):
    client = Mock()
    client.connect.side_effect = exception

    monkeypatch.setattr(
        paramiko,
        "SSHClient",
        lambda: client,
    )

    with pytest.raises(type(exception)):
        connection.connect()

    client.close.assert_called_once()

    assert connection.client is None
    assert connection.is_connected() is False


def test_reuse_existing_connection(
    monkeypatch,
    connection,
):
    client = Mock()

    connection.client = client

    monkeypatch.setattr(
        connection,
        "is_connected",
        lambda: True,
    )

    factory = Mock()

    monkeypatch.setattr(
        paramiko,
        "SSHClient",
        factory,
    )

    assert connection.connect() is client

    factory.assert_not_called()


@pytest.mark.parametrize(
    "active,authenticated,expected",
    [
        (True, True, True),
        (True, False, False),
        (False, True, False),
        (False, False, False),
    ],
)
def test_transport_state(
    connection,
    active,
    authenticated,
    expected,
):
    client = Mock()
    transport = Mock()

    transport.is_active.return_value = active
    transport.is_authenticated.return_value = (
        authenticated
    )

    client.get_transport.return_value = transport

    connection.client = client

    assert connection.is_connected() == expected


def test_missing_transport(connection):
    client = Mock()

    client.get_transport.return_value = None

    connection.client = client

    assert not connection.is_connected()


def test_close_active_client(connection):
    client = Mock()

    connection.client = client

    connection.close()

    client.close.assert_called_once()

    assert connection.client is None
