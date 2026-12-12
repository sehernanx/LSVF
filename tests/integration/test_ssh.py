import pytest
import yaml

from core.connection import SSHConnection
from core.executor import RemoteExecutor


@pytest.fixture(scope="module")
def connection():

    with open("config/inventory.yaml") as file:
        inventory = yaml.safe_load(file)

    target = inventory["targets"]["target"]

    with SSHConnection(
        hostname=target["hostname"],
        username=target["username"],
        port=target["port"],
        timeout=target["timeout"]
    ) as ssh:

        yield ssh


@pytest.fixture
def executor(connection):

    return RemoteExecutor(connection, timeout=10)


def test_ssh_connection(connection):

    assert connection.is_connected()


def test_remote_hostname(executor):

    result = executor.execute("hostname")

    assert result.success
    assert result.stdout == "target"


def test_remote_username(executor):

    result = executor.execute("whoami")

    assert result.success
    assert result.stdout == "lsvf"


def test_nonzero_exit_code(executor):

    result = executor.execute("false")

    assert result.exit_code == 1
    assert not result.success


def test_stderr_capture(executor):

    result = executor.execute(
        "echo 'LSVF error test' >&2"
    )

    assert result.stderr == "LSVF error test"
    assert result.exit_code == 0


def test_execution_duration(executor):

    result = executor.execute("hostname")

    assert result.duration > 0


def test_command_timeout(connection):

    executor = RemoteExecutor(
        connection,
        timeout=2
    )

    with pytest.raises(TimeoutError):
        executor.execute("sleep 5")


def test_connection_after_timeout(executor):

    result = executor.execute("hostname")

    assert result.success
    assert result.stdout == "target"
