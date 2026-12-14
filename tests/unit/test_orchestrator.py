from unittest.mock import MagicMock, Mock

import pytest

import core.orchestrator as module


@pytest.fixture
def orchestrator():
    return module.Orchestrator()


@pytest.fixture
def dependencies(monkeypatch):
    connection = MagicMock()
    executor = Mock()
    engine = Mock()

    connection_factory = Mock(
        return_value=connection
    )

    executor_factory = Mock(
        return_value=executor
    )

    engine_factory = Mock(
        return_value=engine
    )

    controls = [{"id": "TEST-001"}]

    engine_factory.load_catalog.return_value = (
        controls
    )

    monkeypatch.setattr(
        module,
        "SSHConnection",
        connection_factory,
    )

    monkeypatch.setattr(
        module,
        "RemoteExecutor",
        executor_factory,
    )

    monkeypatch.setattr(
        module,
        "AssessmentEngine",
        engine_factory,
    )

    return {
        "connection": connection,
        "connection_factory": connection_factory,
        "executor": executor,
        "executor_factory": executor_factory,
        "engine": engine,
        "engine_factory": engine_factory,
        "controls": controls,
    }


def test_successful_assessment(
    orchestrator,
    dependencies,
):
    d = dependencies

    expected = [Mock(status="PASS")]

    d["engine"].evaluate_all.return_value = expected

    results = orchestrator.assess(
        "target",
        "controls/",
    )

    assert results == expected

    d["engine_factory"].load_catalog.assert_called_once_with(
        "controls/"
    )

    d["connection_factory"].assert_called_once()

    d["executor_factory"].assert_called_once()

    d["engine_factory"].assert_called_once_with(
        d["executor"]
    )

    d["engine"].evaluate_all.assert_called_once_with(
        d["controls"]
    )

    d["connection"].__exit__.assert_called_once()


def test_unknown_target(
    orchestrator,
    dependencies,
):
    with pytest.raises(KeyError):
        orchestrator.assess(
            "unknown",
            "controls/",
        )

    dependencies[
        "connection_factory"
    ].assert_not_called()


def test_invalid_catalog(
    orchestrator,
    dependencies,
):
    dependencies[
        "engine_factory"
    ].load_catalog.side_effect = ValueError(
        "Invalid catalog"
    )

    with pytest.raises(
        ValueError,
        match="Invalid catalog",
    ):
        orchestrator.assess(
            "target",
            "invalid.yaml",
        )

    dependencies[
        "connection_factory"
    ].assert_not_called()


def test_connection_failure(
    orchestrator,
    dependencies,
):
    dependencies[
        "connection"
    ].__enter__.side_effect = ConnectionError(
        "Simulated SSH failure"
    )

    with pytest.raises(ConnectionError):
        orchestrator.assess(
            "target",
            "controls/",
        )

    dependencies[
        "executor_factory"
    ].assert_not_called()


def test_assessment_failure_releases_connection(
    orchestrator,
    dependencies,
):
    dependencies[
        "engine"
    ].evaluate_all.side_effect = RuntimeError(
        "Simulated assessment failure"
    )

    with pytest.raises(RuntimeError):
        orchestrator.assess(
            "target",
            "controls/",
        )

    dependencies[
        "connection"
    ].__exit__.assert_called_once()
