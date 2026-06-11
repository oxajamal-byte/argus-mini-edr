"""Benign file-burst fixture for validating Argus Mini EDR safely.

This fixture creates and appends harmless text only within ``data/sandbox/``.
It does not encrypt, delete, or rename files.
"""

import argparse
import time
from pathlib import Path
from typing import Callable, Sequence
from uuid import uuid4

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SANDBOX_ROOT = (PROJECT_ROOT / "data" / "sandbox").resolve()


class SafetyError(ValueError):
    """Raised when a requested fixture operation violates its safety boundary."""


def resolve_safe_scope(scope: Path | str, sandbox_root: Path = SANDBOX_ROOT) -> Path:
    """Resolve and validate a scope contained by the allowed sandbox root."""

    allowed_root = sandbox_root.resolve()
    requested_scope = Path(scope)
    if not requested_scope.is_absolute():
        requested_scope = PROJECT_ROOT / requested_scope
    resolved_scope = requested_scope.resolve()

    if resolved_scope != allowed_root and allowed_root not in resolved_scope.parents:
        raise SafetyError(
            f"Safety error: scope must resolve inside {allowed_root}. "
            f"Refusing requested scope: {resolved_scope}"
        )

    return resolved_scope


def run_fixture(
    files: int = 30,
    rounds: int = 3,
    scope: Path | str = Path("data/sandbox"),
    delay: float = 0.02,
    *,
    sandbox_root: Path = SANDBOX_ROOT,
    printer: Callable[[str], None] = print,
) -> tuple[Path, list[Path], int]:
    """Create and safely modify dummy files within the validated sandbox."""

    if files < 0 or rounds < 0 or delay < 0:
        raise ValueError("files, rounds, and delay must be non-negative")

    resolved_scope = resolve_safe_scope(scope, sandbox_root=sandbox_root)
    resolved_scope.mkdir(parents=True, exist_ok=True)
    run_directory = resolved_scope / f"argus-safe-fixture-{uuid4().hex}"
    run_directory.mkdir()

    printer("Argus safe file-burst fixture: benign test activity only.")
    printer(f"Validated scope: {resolved_scope}")
    printer(f"Created fixture run directory: {run_directory}")

    dummy_files: list[Path] = []
    for index in range(1, files + 1):
        dummy_file = run_directory / f"dummy-{index:04d}.txt"
        printer(f"Creating dummy file: {dummy_file}")
        dummy_file.write_text(
            "Argus safe fixture dummy file. This content is not encrypted.\n",
            encoding="utf-8",
        )
        dummy_files.append(dummy_file)

    modifications = 0
    for round_number in range(1, rounds + 1):
        for dummy_file in dummy_files:
            printer(f"Appending harmless text, round {round_number}: {dummy_file}")
            with dummy_file.open("a", encoding="utf-8") as file_handle:
                file_handle.write(f"Safe modification round {round_number}.\n")
            modifications += 1
            if delay:
                time.sleep(delay)

    printer(f"Created {len(dummy_files)} dummy files.")
    printer(f"Performed {modifications} safe modifications.")
    printer(f"Scope: {scope}.")
    return run_directory, dummy_files, modifications


def build_parser() -> argparse.ArgumentParser:
    """Build the safe fixture command-line parser."""

    parser = argparse.ArgumentParser(
        description=(
            "Run a benign file-burst fixture that only creates and appends "
            "harmless text inside data/sandbox/."
        )
    )
    parser.add_argument("--files", type=int, default=30, metavar="N")
    parser.add_argument("--rounds", type=int, default=3, metavar="N")
    parser.add_argument("--scope", default="data/sandbox")
    parser.add_argument("--delay", type=float, default=0.02, metavar="FLOAT")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run the fixture from the command line."""

    args = build_parser().parse_args(argv)
    try:
        run_fixture(
            files=args.files,
            rounds=args.rounds,
            scope=args.scope,
            delay=args.delay,
        )
    except (SafetyError, ValueError) as exc:
        print(exc)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
