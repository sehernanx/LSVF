
from pathlib import Path
import yaml

from core.connection import SSHConnection
from core.executor import RemoteExecutor
from core.assessment import AssessmentEngine


class Orchestrator:
    """Coordinate framework operations."""

    def __init__(
        self,
        inventory_path="config/inventory.yaml"
    ):
        with Path(inventory_path).open(
            encoding="utf-8"
        ) as file:
            self.inventory = yaml.safe_load(file)

    def assess(
        self,
        target_name,
        controls_path
    ):
        target = self.inventory["targets"][target_name]

        controls = AssessmentEngine.load_controls(
            controls_path
        )

        with SSHConnection(
            hostname=target["hostname"],
            username=target["username"],
            port=target.get("port", 22),
            timeout=target.get("timeout", 10)
        ) as connection:

            executor = RemoteExecutor(
                connection,
                timeout=target.get(
                    "command_timeout", 30
                )
            )

            engine = AssessmentEngine(executor)

            return engine.evaluate_all(controls)

