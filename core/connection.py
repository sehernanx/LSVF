import paramiko


class SSHConnection:
    """Manage secure SSH connections to remote systems."""

    def __init__(
        self,
        hostname: str,
        username: str,
        port: int = 22,
        timeout: int = 10
    ):
        self.hostname = hostname
        self.username = username
        self.port = port
        self.timeout = timeout
        self.client = None

    def connect(self):
        """Establish an authenticated SSH connection."""

        if self.is_connected():
            return self.client

        self.close()

        client = paramiko.SSHClient()
        client.load_system_host_keys()

        client.set_missing_host_key_policy(
            paramiko.RejectPolicy()
        )

        try:
            client.connect(
                hostname=self.hostname,
                port=self.port,
                username=self.username,
                timeout=self.timeout,
                banner_timeout=self.timeout,
                auth_timeout=self.timeout,
                allow_agent=True,
                look_for_keys=False
            )

            self.client = client
            return self.client

        except Exception:
            client.close()
            raise

    def is_connected(self) -> bool:
        """Verify whether the SSH session is active."""

        if self.client is None:
            return False

        transport = self.client.get_transport()

        return (
            transport is not None
            and transport.is_active()
            and transport.is_authenticated()
        )

    def close(self):
        """Close the SSH connection."""

        if self.client is not None:
            self.client.close()
            self.client = None

    def __enter__(self):
        self.connect()
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        self.close()

