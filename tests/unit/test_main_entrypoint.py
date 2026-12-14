import runpy
import sys

import pytest


def test_main_entrypoint_help(monkeypatch, capsys):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "--help"],
    )

    with pytest.raises(SystemExit) as error:
        runpy.run_module(
            "main",
            run_name="__main__",
        )

    assert error.value.code == 0

    output = capsys.readouterr().out

    assert "assess" in output
    assert "remediate" in output


def test_main_entrypoint_invalid_action(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        sys,
        "argv",
        ["main.py", "invalid-action"],
    )

    with pytest.raises(SystemExit) as error:
        runpy.run_module(
            "main",
            run_name="__main__",
        )

    assert error.value.code == 2

    assert "invalid choice" in (
        capsys.readouterr().err
    )
