from core.connection import SSHConnection


def test_initial_connection_state():

    connection = SSHConnection(
        hostname="192.168.56.20",
        username="lsvf"
    )

    assert connection.client is None
    assert connection.is_connected() is False


def test_close_inactive_connection():

    connection = SSHConnection(
        hostname="192.168.56.20",
        username="lsvf"
    )

    connection.close()

    assert connection.is_connected() is False
