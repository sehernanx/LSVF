import pytest

from core.executor import CommandResult, RemoteExecutor
from core.connection import SSHConnection


@pytest.mark.parametrize(
    "exit_code, expected",
    [
        (0, True),
        (1, False),
        (2, False),
        (127, False),
        (255, False)
    ]
)
def test_command_result_success(exit_code, expected):

    result = CommandResult(
        command="test",
        stdout="",
        stderr="",
        exit_code=exit_code,
        duration=0.01
    )

    assert result.success == expected


def test_execute_without_connection():

    connection = SSHConnection(
        hostname="192.168.56.20",
        username="lsvf"
    )

    executor = RemoteExecutor(connection)

    with pytest.raises(ConnectionError):
        executor.execute("hostname")
