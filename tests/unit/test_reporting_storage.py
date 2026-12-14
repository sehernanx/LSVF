import hashlib
import json
import os
import stat

import pytest

from core.assessment import AssessmentResult
from core.reporting import ReportingEngine


@pytest.fixture
def engine(tmp_path):
    return ReportingEngine(
        output_dir=tmp_path / "reports"
    )


@pytest.fixture
def result():
    return AssessmentResult(
        control_id="LSVF-001",
        name="Synthetic control",
        category="ssh",
        severity="high",
        status="PASS",
        expected="no",
        actual="no",
        command="echo no",
        duration=0.01,
    )


@pytest.fixture
def report(engine, result):
    return engine.build_assessment_report(
        "target",
        [result],
    )


def test_json_file_created(engine, report):
    path = engine.write_json(report)

    assert path.is_file()
    assert path.suffix == ".json"
    assert path.parent.name == "json"
    assert path.parent.parent.name == "assessment"


def test_json_roundtrip(engine, report):
    path = engine.write_json(report)

    loaded = json.loads(
        path.read_text(encoding="utf-8")
    )

    assert loaded == report


def test_json_unicode(engine, report):
    report["controls"][0]["name"] = (
        "Evaluación de configuración y autenticación"
    )

    path = engine.write_json(report)

    loaded = json.loads(
        path.read_text(encoding="utf-8")
    )

    assert loaded == report


def test_unique_json_paths(engine, report):
    first = engine.write_json(report)
    original = first.read_bytes()

    second = engine.write_json(report)

    assert first != second
    assert first.is_file()
    assert second.is_file()
    assert first.read_bytes() == original


@pytest.mark.parametrize(
    "report_type",
    ["unknown", "", "../outside", "ASSESSMENT"],
)
def test_invalid_report_type(
    engine,
    report,
    report_type,
):
    report["report_type"] = report_type

    with pytest.raises(ValueError):
        engine.write_json(report)


def test_generate_assessment_json(engine, result):
    path = engine.generate_assessment_json(
        "target",
        [result],
    )

    loaded = json.loads(
        path.read_text(encoding="utf-8")
    )

    assert loaded["report_type"] == "assessment"
    assert loaded["summary"]["passed"] == 1
    assert loaded["summary"]["compliance"] == 100.0
    assert engine.verify_checksum(path)


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"LSVF security report",
        b"A" * 65536,
        b"B" * 150000,
    ],
)
def test_sha256_calculation(
    engine,
    tmp_path,
    content,
):
    path = tmp_path / "sample.txt"
    path.write_bytes(content)

    expected = hashlib.sha256(
        content
    ).hexdigest()

    assert engine.calculate_sha256(path) == expected


def test_checksum_created(engine, report):
    path = engine.write_json(report)

    checksum = path.with_name(
        path.name + ".sha256"
    )

    assert checksum.is_file()

    digest, filename = checksum.read_text(
        encoding="utf-8"
    ).split()

    assert digest == hashlib.sha256(
        path.read_bytes()
    ).hexdigest()

    assert filename == path.name


def test_checksum_valid(engine, report):
    path = engine.write_json(report)

    assert engine.verify_checksum(path) is True


def test_checksum_detects_tampering(engine, report):
    path = engine.write_json(report)
    original = path.read_bytes()

    path.write_bytes(original + b"\nmodified")

    assert engine.verify_checksum(path) is False

    path.write_bytes(original)

    assert engine.verify_checksum(path) is True


def test_checksum_missing_report(engine, tmp_path):
    path = tmp_path / "missing.json"

    assert engine.verify_checksum(path) is False


def test_checksum_missing_sidecar(engine, report):
    path = engine.write_json(report)

    checksum = path.with_name(
        path.name + ".sha256"
    )

    checksum.unlink()

    assert engine.verify_checksum(path) is False


@pytest.mark.parametrize(
    "content",
    [
        "",
        "invalid",
        "one two three",
        "invalid_digest incorrect.json",
        "0" * 64 + "  incorrect.json",
    ],
)
def test_malformed_checksum(
    engine,
    report,
    content,
):
    path = engine.write_json(report)

    checksum = path.with_name(
        path.name + ".sha256"
    )

    checksum.write_text(
        content,
        encoding="utf-8",
    )

    assert engine.verify_checksum(path) is False


def test_checksum_wrong_filename(engine, report):
    path = engine.write_json(report)

    checksum = path.with_name(
        path.name + ".sha256"
    )

    digest = engine.calculate_sha256(path)

    checksum.write_text(
        f"{digest}  incorrect.json\n",
        encoding="utf-8",
    )

    assert engine.verify_checksum(path) is False


@pytest.mark.parametrize(
    "mask",
    [0o000, 0o002, 0o022, 0o077],
)
def test_secure_permissions(
    engine,
    report,
    mask,
):
    previous = os.umask(mask)

    try:
        path = engine.write_json(report)
    finally:
        os.umask(previous)

    checksum = path.with_name(
        path.name + ".sha256"
    )

    for file in [path, checksum]:
        assert stat.S_IMODE(
            file.stat().st_mode
        ) == 0o600

    for directory in [
        engine.output_dir,
        path.parent.parent,
        path.parent,
    ]:
        assert stat.S_IMODE(
            directory.stat().st_mode
        ) == 0o700

    assert engine.verify_checksum(path)


@pytest.mark.parametrize(
    "value",
    [
        float("nan"),
        float("inf"),
        float("-inf"),
    ],
)
def test_reject_nonfinite_json(
    engine,
    report,
    value,
):
    report["summary"]["compliance"] = value

    with pytest.raises(ValueError):
        engine.write_json(report)

    assert not list(
        engine.output_dir.rglob("*.json")
    )

    assert not list(
        engine.output_dir.rglob("*.sha256")
    )


def test_reject_unserializable_object(
    engine,
    report,
):
    report["invalid"] = object()

    with pytest.raises(TypeError):
        engine.write_json(report)

    assert not list(
        engine.output_dir.rglob("*.json")
    )


def test_checksum_failure_cleanup(
    engine,
    report,
    monkeypatch,
):
    def fail_checksum(*args, **kwargs):
        raise OSError("Simulated checksum failure")

    monkeypatch.setattr(
        engine,
        "write_checksum",
        fail_checksum,
    )

    with pytest.raises(OSError):
        engine.write_json(report)

    assert not [
        path
        for path in engine.output_dir.rglob("*")
        if path.is_file()
    ]


def test_existing_directory_permissions(engine):
    directory = engine.output_dir
    directory.mkdir(mode=0o755)
    directory.chmod(0o755)

    engine._ensure_private_directory(directory)

    assert stat.S_IMODE(
        directory.stat().st_mode
    ) == 0o700


def test_reject_directory_as_regular_file(engine):
    path = engine.output_dir
    path.write_text("Not a directory")

    with pytest.raises(ValueError):
        engine._ensure_private_directory(path)

    assert path.read_text() == "Not a directory"


def test_reject_directory_symlink(engine, tmp_path):
    destination = tmp_path / "external"
    destination.mkdir()
    destination.chmod(0o755)

    engine.output_dir.symlink_to(
        destination,
        target_is_directory=True,
    )

    with pytest.raises(ValueError):
        engine._ensure_private_directory(
            engine.output_dir
        )

    assert stat.S_IMODE(
        destination.stat().st_mode
    ) == 0o755


def test_reject_unexpected_directory_owner(
    engine,
    monkeypatch,
):
    engine.output_dir.mkdir()

    actual_uid = os.getuid()

    monkeypatch.setattr(
        os,
        "getuid",
        lambda: actual_uid + 1,
    )

    with pytest.raises(PermissionError):
        engine._ensure_private_directory(
            engine.output_dir
        )


@pytest.mark.parametrize(
    "report_type,report_format",
    [
        ("invalid", "json"),
        ("../outside", "json"),
        ("assessment", "xml"),
        ("assessment", "../outside"),
    ],
)
def test_invalid_report_directory(
    engine,
    report_type,
    report_format,
):
    with pytest.raises(ValueError):
        engine._report_directory(
            report_type,
            report_format,
        )

    assert not engine.output_dir.exists()


def test_atomic_write_success(engine, tmp_path):
    path = tmp_path / "report.json"

    result = engine._atomic_write(
        path,
        "LSVF evidence",
    )

    assert result == path
    assert path.read_text() == "LSVF evidence"
    assert stat.S_IMODE(
        path.stat().st_mode
    ) == 0o600

    assert not list(
        tmp_path.glob(".lsvf-*.tmp")
    )


def test_atomic_write_no_overwrite(
    engine,
    tmp_path,
):
    path = tmp_path / "report.json"
    path.write_text("Original evidence")

    with pytest.raises(FileExistsError):
        engine._atomic_write(
            path,
            "Modified evidence",
        )

    assert path.read_text() == "Original evidence"

    assert not list(
        tmp_path.glob(".lsvf-*.tmp")
    )


def test_atomic_write_rejects_symlink(
    engine,
    tmp_path,
):
    original = tmp_path / "original.txt"
    original.write_text("Protected evidence")

    path = tmp_path / "report.json"
    path.symlink_to(original)

    with pytest.raises(FileExistsError):
        engine._atomic_write(
            path,
            "Modified evidence",
        )

    assert original.read_text() == "Protected evidence"
    assert path.is_symlink()

    assert not list(
        tmp_path.glob(".lsvf-*.tmp")
    )


@pytest.mark.parametrize(
    "operation",
    ["fchmod", "fsync", "link"],
)
def test_atomic_write_failure_cleanup(
    engine,
    tmp_path,
    monkeypatch,
    operation,
):
    path = tmp_path / "report.json"

    def simulated_failure(*args, **kwargs):
        raise OSError(
            f"Simulated {operation} failure"
        )

    monkeypatch.setattr(
        os,
        operation,
        simulated_failure,
    )

    with pytest.raises(OSError):
        engine._atomic_write(
            path,
            "Synthetic evidence",
        )

    assert not path.exists()

    assert not list(
        tmp_path.glob(".lsvf-*.tmp")
    )


def test_temporary_file_creation_failure(
    engine,
    tmp_path,
    monkeypatch,
):
    import tempfile

    path = tmp_path / "report.json"

    def simulated_failure(*args, **kwargs):
        raise OSError(
            "Simulated temporary file failure"
        )

    monkeypatch.setattr(
        tempfile,
        "NamedTemporaryFile",
        simulated_failure,
    )

    with pytest.raises(OSError):
        engine._atomic_write(
            path,
            "Synthetic evidence",
        )

    assert not path.exists()
    assert not list(tmp_path.iterdir())


def test_checksum_collision_preserves_existing_file(
    engine,
    tmp_path,
):
    path = tmp_path / "report.json"

    checksum = path.with_name(
        path.name + ".sha256"
    )

    checksum.write_text("Existing checksum")

    with pytest.raises(FileExistsError):
        engine._publish_report(
            path,
            "Synthetic evidence",
        )

    assert not path.exists()

    assert checksum.read_text() == "Existing checksum"

    assert not list(
        tmp_path.glob(".lsvf-*.tmp")
    )


def test_report_collision_preserves_evidence(
    engine,
    tmp_path,
):
    path = tmp_path / "report.json"

    engine._publish_report(
        path,
        "Original evidence",
    )

    checksum = path.with_name(
        path.name + ".sha256"
    )

    original_checksum = checksum.read_bytes()

    with pytest.raises(FileExistsError):
        engine._publish_report(
            path,
            "Modified evidence",
        )

    assert path.read_text() == "Original evidence"
    assert checksum.read_bytes() == original_checksum
    assert engine.verify_checksum(path)
