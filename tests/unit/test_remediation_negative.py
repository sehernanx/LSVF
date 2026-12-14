from pathlib import Path

import pytest

import core.remediation as module


def test_missing_ansible_executable(
    monkeypatch,
    tmp_path,
):
    monkeypatch.setattr(
        module.sys,
        "executable",
        str(tmp_path / "python"),
    )

    with pytest.raises(FileNotFoundError) as error:
        module.AnsibleExecutor()

    assert "ansible-playbook" in str(error.value)
