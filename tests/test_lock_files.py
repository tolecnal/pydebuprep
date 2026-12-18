"""The pinned tool lists, which Dependabot updates."""

from __future__ import annotations

from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


@pytest.mark.parametrize(("name", "python"), [("audit", "3.12"), ("dev", "3.10"), ("docs", "3.12")])
def test_lock_header_keeps_dependabot_from_dropping_packages(name: str, python: str) -> None:
    # Dependabot reruns these with pip-compile and the options it finds in the header. Its
    # default unsafe packages (pip among them) go to a closing section that it then deletes,
    # so the header names an unsafe package that no file needs.
    command = (
        f"uv pip compile --python-version {python} --strip-extras --unsafe-package distribute"
        f" requirements-{name}.in -o requirements-{name}.txt"
    )
    _, header, body = (ROOT / f"requirements-{name}.txt").read_text().split("\n", 2)
    assert header == f"#    {command}"
    assert command in (ROOT / f"requirements-{name}.in").read_text()
    assert "distribute" not in body


def test_audit_lock_pins_what_pip_audit_needs() -> None:
    text = (ROOT / "requirements-audit.txt").read_text()
    assert "\npip==" in text and "\ntyping-extensions==" in text
