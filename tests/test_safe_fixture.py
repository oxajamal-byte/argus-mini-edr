"""Tests for the benign file-burst fixture."""

from pathlib import Path

import pytest

from examples import safe_ransomware_fixture as fixture


def test_fixture_refuses_scope_outside_sandbox(tmp_path) -> None:
    sandbox = tmp_path / "data" / "sandbox"
    outside = tmp_path / "outside"

    with pytest.raises(fixture.SafetyError, match="Safety error"):
        fixture.run_fixture(
            files=1,
            rounds=1,
            scope=outside,
            delay=0,
            sandbox_root=sandbox,
            printer=lambda message: None,
        )

    assert not outside.exists()


def test_fixture_creates_dummy_files_inside_sandbox(tmp_path) -> None:
    sandbox = tmp_path / "data" / "sandbox"

    run_directory, dummy_files, modifications = fixture.run_fixture(
        files=3,
        rounds=2,
        scope=sandbox,
        delay=0,
        sandbox_root=sandbox,
        printer=lambda message: None,
    )

    assert run_directory.parent == sandbox.resolve()
    assert len(dummy_files) == 3
    assert modifications == 6
    assert all(path.is_file() and sandbox.resolve() in path.parents for path in dummy_files)


def test_fixture_modifies_only_its_dummy_files_and_does_not_delete(tmp_path) -> None:
    sandbox = tmp_path / "data" / "sandbox"
    sandbox.mkdir(parents=True)
    existing_file = sandbox / "existing.txt"
    existing_file.write_text("preserve this content\n", encoding="utf-8")
    outside_file = tmp_path / "outside.txt"
    outside_file.write_text("outside content\n", encoding="utf-8")

    _, dummy_files, _ = fixture.run_fixture(
        files=2,
        rounds=2,
        scope=sandbox,
        delay=0,
        sandbox_root=sandbox,
        printer=lambda message: None,
    )

    assert existing_file.read_text(encoding="utf-8") == "preserve this content\n"
    assert outside_file.read_text(encoding="utf-8") == "outside content\n"
    assert existing_file.exists()
    assert outside_file.exists()
    assert all(path.exists() for path in dummy_files)
    assert all(
        path.read_text(encoding="utf-8").count("Safe modification round") == 2
        for path in dummy_files
    )
