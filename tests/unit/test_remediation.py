from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
import yaml

import core.remediation as remediation_module

from core.remediation import (
    RemediationDefinition,
    RemediationEngine,
    RemediationExecutionResult,
    AnsibleExecutor,
)


@pytest.fixture
def engine():
    return RemediationEngine()


@pytest.fixture
def temporary_catalog(tmp_path, monkeypatch):
    monkeypatch.setattr(
        remediation_module,
        "PROJECT_ROOT",
        tmp_path,
    )

    playbooks = tmp_path / "playbooks"
    playbooks.mkdir()

    playbook = playbooks / "test.yaml"
    playbook.write_text("---\n[]\n")

    catalog = tmp_path / "catalog.yaml"

    def create(data):
        catalog.write_text(
            yaml.safe_dump(data),
            encoding="utf-8",
        )

        return RemediationEngine(catalog)

    return create


def valid_entry():
    return {
        "playbook": "playbooks/test.yaml",
        "risk": "low",
        "description": "Test remediation",
    }


# REM-CAT-001
def test_catalog_size(engine):
    assert len(engine.catalog) == 10


# REM-CAT-002
def test_catalog_available_control(engine):
    assert engine.is_available("LSVF-005")


# REM-CAT-003
def test_catalog_unavailable_control(engine):
    assert not engine.is_available("LSVF-020")


# REM-CAT-004
def test_get_registered_remediation(engine):
    result = engine.get_remediation("LSVF-005")

    assert isinstance(result, RemediationDefinition)
    assert result.control_id == "LSVF-005"
    assert result.risk == "low"
    assert result.playbook.is_file()


# REM-CAT-005
def test_get_unknown_remediation(engine):
    with pytest.raises(
        KeyError,
        match="No remediation available",
    ):
        engine.get_remediation("LSVF-999")


# REM-CAT-006
def test_sorted_remediation_list(engine):
    ids = [
        item.control_id
        for item in engine.list_remediations()
    ]

    assert ids == sorted(ids)
    assert len(ids) == len(set(ids))


# REM-CAT-007
def test_select_failed_controls(engine):
    results = [
        SimpleNamespace(
            control_id="LSVF-001",
            status="FAIL",
        ),
        SimpleNamespace(
            control_id="LSVF-005",
            status="PASS",
        ),
        SimpleNamespace(
            control_id="LSVF-011",
            status="FAIL",
        ),
        SimpleNamespace(
            control_id="LSVF-014",
            status="ERROR",
        ),
        SimpleNamespace(
            control_id="LSVF-020",
            status="FAIL",
        ),
    ]

    selected = engine.select_failed_controls(results)

    assert [
        item.control_id for item in selected
    ] == ["LSVF-001", "LSVF-011"]


# REM-CAT-008
def test_select_empty_results(engine):
    assert engine.select_failed_controls([]) == []


# REM-CAT-009
def test_load_valid_temporary_catalog(temporary_catalog):
    engine = temporary_catalog({
        "remediations": {
            "TEST-001": valid_entry(),
        },
    })

    assert engine.is_available("TEST-001")


# REM-CAT-010
@pytest.mark.parametrize("data", [
    None,
    [],
    "invalid",
])
def test_invalid_catalog_structure(
    temporary_catalog,
    data,
):
    with pytest.raises(
        ValueError,
        match="Invalid remediation catalog",
    ):
        temporary_catalog(data)


# REM-CAT-011
@pytest.mark.parametrize("data", [
    {},
    {"remediations": {}},
])
def test_empty_catalog(temporary_catalog, data):
    with pytest.raises(
        ValueError,
        match="Empty remediation catalog",
    ):
        temporary_catalog(data)


# REM-CAT-012
def test_invalid_control_id(temporary_catalog):
    with pytest.raises(
        ValueError,
        match="Invalid control ID",
    ):
        temporary_catalog({
            "remediations": {
                123: valid_entry(),
            },
        })


# REM-CAT-013
def test_invalid_entry(temporary_catalog):
    with pytest.raises(
        ValueError,
        match="Invalid remediation:",
    ):
        temporary_catalog({
            "remediations": {
                "TEST-001": "invalid",
            },
        })


# REM-CAT-014
def test_missing_required_field(temporary_catalog):
    entry = valid_entry()
    del entry["description"]

    with pytest.raises(
        ValueError,
        match="Missing remediation fields",
    ):
        temporary_catalog({
            "remediations": {"TEST-001": entry},
        })


# REM-CAT-015
def test_invalid_field_type(temporary_catalog):
    entry = valid_entry()
    entry["description"] = 123

    with pytest.raises(
        ValueError,
        match="Invalid description",
    ):
        temporary_catalog({
            "remediations": {"TEST-001": entry},
        })


# REM-CAT-016
def test_invalid_risk(temporary_catalog):
    entry = valid_entry()
    entry["risk"] = "critical"

    with pytest.raises(
        ValueError,
        match="Invalid risk",
    ):
        temporary_catalog({
            "remediations": {"TEST-001": entry},
        })


# REM-CAT-017
def test_unauthorized_catalog_path(temporary_catalog):
    entry = valid_entry()
    entry["playbook"] = "../unauthorized.yaml"

    with pytest.raises(
        ValueError,
        match="Unauthorized playbook path",
    ):
        temporary_catalog({
            "remediations": {"TEST-001": entry},
        })


# REM-CAT-018
def test_missing_playbook(temporary_catalog):
    entry = valid_entry()
    entry["playbook"] = "playbooks/missing.yaml"

    with pytest.raises(FileNotFoundError):
        temporary_catalog({
            "remediations": {"TEST-001": entry},
        })


# REM-CAT-019
def test_invalid_playbook_extension(
    temporary_catalog,
    tmp_path,
):
    path = tmp_path / "playbooks" / "invalid.txt"
    path.write_text("invalid")

    entry = valid_entry()
    entry["playbook"] = "playbooks/invalid.txt"

    with pytest.raises(
        ValueError,
        match="Invalid playbook extension",
    ):
        temporary_catalog({
            "remediations": {"TEST-001": entry},
        })


@pytest.fixture
def executor():
    return AnsibleExecutor()


@pytest.fixture
def definition(engine):
    return engine.get_remediation("LSVF-005")


# REM-EXEC-001
def test_validate_authorized_target(executor):
    assert executor.validate_target("target")


# REM-EXEC-002
@pytest.mark.parametrize("target", [
    "controller",
    "all",
    "*",
    "unknown",
])
def test_reject_unauthorized_target(executor, target):
    with pytest.raises(
        ValueError,
        match="Unauthorized target",
    ):
        executor.validate_target(target)


# REM-EXEC-003
def test_inventory_mismatch(executor, tmp_path):
    inventory = tmp_path / "inventory.yaml"

    inventory.write_text(yaml.safe_dump({
        "targets": {
            "target": {
                "hostname": "192.168.56.99",
                "username": "lsvf",
                "port": 22,
            },
        },
    }))

    executor.assessment_inventory_path = inventory

    with pytest.raises(
        ValueError,
        match="inventory mismatch",
    ):
        executor.validate_target("target")


# REM-EXEC-004
def test_build_check_command(executor, definition):
    command = executor.build_command(
        definition,
        "target",
        "check",
    )

    assert "--check" in command
    assert "--ask-become-pass" in command
    assert "--inventory" in command
    assert "--limit" in command
    assert command[command.index("--limit") + 1] == "target"


# REM-EXEC-005
def test_build_apply_command(executor, definition):
    command = executor.build_command(
        definition,
        "target",
        "apply",
    )

    assert "--check" not in command
    assert str(definition.playbook) in command


# REM-EXEC-006
def test_invalid_execution_mode(executor, definition):
    with pytest.raises(
        ValueError,
        match="Invalid mode",
    ):
        executor.build_command(
            definition,
            "target",
            "invalid",
        )


# REM-EXEC-007
def test_reject_external_playbook(
    executor,
    definition,
    tmp_path,
):
    fake = replace(
        definition,
        playbook=tmp_path / "unauthorized.yaml",
    )

    with pytest.raises(
        ValueError,
        match="Unauthorized playbook path",
    ):
        executor.build_command(fake, "target")


# REM-EXEC-008
def test_reject_missing_playbook(executor, definition):
    fake = replace(
        definition,
        playbook=(
            executor.project_root
            / "playbooks"
            / "nonexistent.yaml"
        ),
    )

    with pytest.raises(FileNotFoundError):
        executor.build_command(fake, "target")


# REM-EXEC-009
def test_reject_unregistered_remediation(
    executor,
    definition,
):
    fake = replace(
        definition,
        control_id="LSVF-999",
    )

    with pytest.raises(
        ValueError,
        match="Unregistered remediation",
    ):
        executor.build_command(fake, "target")


# REM-EXEC-010
def test_reject_catalog_mismatch(executor, definition):
    fake = replace(
        definition,
        risk="high",
    )

    with pytest.raises(
        ValueError,
        match="Remediation catalog mismatch",
    ):
        executor.build_command(fake, "target")


# REM-EXEC-011
@pytest.mark.parametrize(
    "mode,exit_code,expected",
    [
        ("check", 0, "CHECK_PASSED"),
        ("check", 2, "CHECK_FAILED"),
        ("apply", 0, "APPLY_SUCCEEDED"),
        ("apply", 2, "REMEDIATION_FAILED"),
    ],
)
def test_execution_status(
    executor,
    definition,
    monkeypatch,
    mode,
    exit_code,
    expected,
):
    mocked_run = Mock(
        return_value=SimpleNamespace(
            returncode=exit_code,
        ),
    )

    monkeypatch.setattr(
        remediation_module.subprocess,
        "run",
        mocked_run,
    )

    result = executor.execute(
        definition,
        "target",
        mode,
    )

    assert result.status == expected
    assert result.exit_code == exit_code
    assert result.success == (exit_code == 0)
    assert result.mode == mode.upper()
    assert result.duration >= 0

    mocked_run.assert_called_once()

    kwargs = mocked_run.call_args.kwargs

    assert kwargs["shell"] is False
    assert kwargs["check"] is False
    assert kwargs["cwd"] == executor.project_root


# REM-EXEC-012
def test_execution_os_error(
    executor,
    definition,
    monkeypatch,
):
    mocked_run = Mock(
        side_effect=OSError("Simulated process error"),
    )

    monkeypatch.setattr(
        remediation_module.subprocess,
        "run",
        mocked_run,
    )

    result = executor.execute(
        definition,
        "target",
        "apply",
    )

    assert result.status == "ERROR"
    assert result.exit_code == -1
    assert not result.success
    assert "Simulated process error" in result.error


# REM-EXEC-013
def test_invalid_target_never_executes_process(
    executor,
    definition,
    monkeypatch,
):
    mocked_run = Mock()

    monkeypatch.setattr(
        remediation_module.subprocess,
        "run",
        mocked_run,
    )

    with pytest.raises(ValueError):
        executor.execute(
            definition,
            "controller",
            "apply",
        )

    mocked_run.assert_not_called()


# REM-RESULT-001
@pytest.mark.parametrize(
    "exit_code,expected",
    [
        (0, True),
        (1, False),
        (2, False),
        (-1, False),
    ],
)
def test_remediation_result_success(exit_code, expected):
    result = RemediationExecutionResult(
        control_id="LSVF-005",
        target="target",
        mode="APPLY",
        playbook="test.yaml",
        status="TEST",
        exit_code=exit_code,
        duration=0.1,
    )

    assert result.success is expected
