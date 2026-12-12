import yaml

from core.connection import SSHConnection
from core.executor import RemoteExecutor


def main():

    with open("config/inventory.yaml") as file:
        inventory = yaml.safe_load(file)

    target = inventory["targets"]["target"]

    with SSHConnection(
        hostname=target["hostname"],
        username=target["username"],
        port=target["port"],
        timeout=target["timeout"]
    ) as connection:

        print("[PASS] SSH connection established")

        executor = RemoteExecutor(
            connection,
            timeout=target["command_timeout"]
        )

        commands = [
            "hostname",
            "whoami",
            "uname -r",
            "sysctl -n kernel.randomize_va_space",
            "sysctl -n net.ipv4.ip_forward",
            "stat -c '%a %U %G' /etc/passwd",
            "false"
        ]

        for command in commands:

            result = executor.execute(command)

            print("-" * 50)
            print(f"Command: {result.command}")
            print(f"STDOUT: {result.stdout}")
            print(f"STDERR: {result.stderr}")
            print(f"Exit code: {result.exit_code}")
            print(f"Duration: {result.duration} s")
            print(f"Success: {result.success}")

    print("-" * 50)
    print("SSH connection closed")


if __name__ == "__main__":
    main()

