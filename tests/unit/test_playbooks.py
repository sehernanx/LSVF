from pathlib import Path

import pytest
import yaml


PLAYBOOKS = sorted(Path("playbooks").rglob("*.yaml"))


def walk_nodes(node):
    if isinstance(node, dict):
        yield node

        for value in node.values():
            yield from walk_nodes(value)

    elif isinstance(node, list):
        for item in node:
            yield from walk_nodes(item)


@pytest.mark.parametrize(
    "playbook",
    PLAYBOOKS,
    ids=lambda path: str(path),
)
def test_playbook_argv_types(playbook):
    data = yaml.safe_load(
        playbook.read_text(encoding="utf-8")
    )

    for node in walk_nodes(data):
        if "argv" in node:
            argv = node["argv"]

            assert isinstance(argv, list)

            assert all(
                isinstance(arg, str)
                for arg in argv
            ), f"Invalid argv types in {playbook}: {argv}"
