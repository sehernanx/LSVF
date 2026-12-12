from dataclasses import dataclass
from time import monotonic, sleep

from core.connection import SSHConnection


@dataclass
class CommandResult:
    """Structured result of a remote command."""

    command: str
    stdout: str
    stderr: str
    exit_code: int
    duration: float

    @property
    def success(self) -> bool:
        return self.exit_code == 0


class RemoteExecutor:
    """Execute commands through an SSH connection."""

    def __init__(
        self,
        connection: SSHConnection,
        timeout: int = 30
    ):
        self.connection = connection
        self.timeout = timeout

    def execute(self, command: str) -> CommandResult:

        if not self.connection.is_connected():
            raise ConnectionError(
                "SSH connection is not active"
            )

        start = monotonic()
        deadline = start + self.timeout

        transport = self.connection.client.get_transport()

        channel = transport.open_session(
            timeout=self.timeout
        )

        stdout = bytearray()
        stderr = bytearray()

        try:
            channel.settimeout(self.timeout)
            channel.exec_command(command)

            while True:

                if monotonic() >= deadline:
                    raise TimeoutError(
                        f"Command timed out: {command}"
                    )

                if channel.recv_ready():
                    stdout.extend(channel.recv(65536))

                if channel.recv_stderr_ready():
                    stderr.extend(
                        channel.recv_stderr(65536)
                    )

                if (
                    channel.exit_status_ready()
                    and not channel.recv_ready()
                    and not channel.recv_stderr_ready()
                ):
                    break

                sleep(0.01)

            exit_code = channel.recv_exit_status()

            return CommandResult(
                command=command,
                stdout=stdout.decode(
                    "utf-8", errors="replace"
                ).strip(),
                stderr=stderr.decode(
                    "utf-8", errors="replace"
                ).strip(),
                exit_code=exit_code,
                duration=round(monotonic() - start, 4)
            )

        finally:
            channel.close()

