from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

from fakes import FROZEN_NOW, FakeSystem
from pydebuprep import __version__, checks, cli
from pydebuprep.checks.base import Check, Context
from pydebuprep.cli import main, resolve_output_path
from pydebuprep.model import Finding, Severity

OS_RELEASE = 'ID=debian\nVERSION_ID="13"\nVERSION_CODENAME=trixie\nPRETTY_NAME="Debian 13"\n'


class Warn(Check):
    id = "warn-check"
    title = "Warn check"
    category = "packages"

    def run(self, ctx: Context) -> list[Finding]:
        return [
            Finding(Severity.WARNING, "a warning", remediation=["fix it"]),
            Finding(Severity.INFO, "an info note"),
        ]

    def collect_baseline(self, ctx: Context) -> Any:
        return {"seen": True}

    def compare(self, ctx: Context, before: Any) -> list[Finding]:
        return [Finding(Severity.INFO, "compared with baseline")]


class RootCrit(Check):
    id = "root-crit"
    title = "Root critical"
    category = "boot"
    requires_root = True

    def run(self, ctx: Context) -> list[Finding]:
        return [Finding(Severity.CRITICAL, "critical thing")]


@pytest.fixture(autouse=True)
def _registry(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(checks, "ALL_CHECKS", [Warn, RootCrit])


def fake(**kw: Any) -> FakeSystem:
    return FakeSystem(
        files={"/etc/os-release": OS_RELEASE},
        commands={("uname", "-r"): "6.12.0-1-amd64\n"},
        **kw,
    )


def run(args: list[str], **kw: Any) -> int:
    return main(args, system=fake(**kw))


def test_default_is_text_report_to_stdout(capsys: pytest.CaptureFixture[str]) -> None:
    rc = run(["--no-baseline"])
    out = capsys.readouterr().out
    assert "pydebuprep report" in out
    assert "critical thing" in out
    assert rc == 2


def test_json_format_parses(capsys: pytest.CaptureFixture[str]) -> None:
    rc = run(["report", "--format", "json", "--no-baseline"])
    data = json.loads(capsys.readouterr().out)
    assert data["summary"]["exit_code"] == rc == 2
    assert data["host"]["kernel"] == "6.12.0-1-amd64"
    assert data["host"]["codename"] == "trixie"
    assert "machine_id" not in data["host"]  # the fake host has no /etc/machine-id


def test_report_carries_the_hashed_machine_id(capsys: pytest.CaptureFixture[str]) -> None:
    system = fake()
    system.files["/etc/machine-id"] = "0123456789abcdef0123456789abcdef\n"
    main(["report", "--format", "json", "--no-baseline"], system=system)
    assert json.loads(capsys.readouterr().out)["host"]["machine_id"] == (
        "97550a10b77649e0b7a4f6565cb35289"
    )


def test_output_dir_writes_timestamped_file(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(["report", "--format", "markdown", "--output-dir", str(tmp_path), "--no-baseline"])
    f = tmp_path / "pydebuprep-testhost-20261028T120000Z.md"
    assert f.exists()
    assert f.read_text().startswith("# pydebuprep report")
    captured = capsys.readouterr()
    assert captured.out == ""
    assert str(f) in captured.err


def test_resolve_output_path(tmp_path: Path) -> None:
    assert resolve_output_path(None, None, "h", "json", FROZEN_NOW) is None
    p = resolve_output_path(None, str(tmp_path), "h", "yaml", FROZEN_NOW)
    assert p == tmp_path / "pydebuprep-h-20261028T120000Z.yaml"
    new = tmp_path / "r.json"
    assert resolve_output_path(str(new), None, "h", "json", FROZEN_NOW) == new
    new.write_text("old")
    assert resolve_output_path(str(new), None, "h", "json", FROZEN_NOW) == (
        tmp_path / "r-20261028T120000Z.json"
    )
    dangling = tmp_path / "dangling.json"
    dangling.symlink_to(tmp_path / "nonexistent")
    assert resolve_output_path(str(dangling), None, "h", "json", FROZEN_NOW) == (
        tmp_path / "dangling-20261028T120000Z.json"
    )


def test_output_file_existing_gets_timestamp(tmp_path: Path) -> None:
    existing = tmp_path / "report.txt"
    existing.write_text("old")
    run(["--output", str(existing), "--no-baseline"])
    assert existing.read_text() == "old"
    assert (tmp_path / "report-20261028T120000Z.txt").exists()


def test_reports_written_in_the_same_second_get_numbers(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # The fake clock stands still, so every run wants the same file name.
    names = [f"pydebuprep-testhost-20261028T120000Z{n}.txt" for n in ("", "-1", "-2")]
    for name in names:
        assert run(["--output-dir", str(tmp_path), "--no-baseline"]) != 3
        assert f"Report written to {tmp_path / name}" in capsys.readouterr().err
    assert sorted(p.name for p in tmp_path.iterdir()) == sorted(names)


def test_a_planted_link_is_not_written_through(tmp_path: Path) -> None:
    victim = tmp_path / "victim"
    out = tmp_path / "out"
    out.mkdir()
    (out / "pydebuprep-testhost-20261028T120000Z.txt").symlink_to(victim)
    assert run(["--output-dir", str(out), "--no-baseline"]) != 3
    assert not victim.exists()
    assert (out / "pydebuprep-testhost-20261028T120000Z-1.txt").is_file()


def test_gives_up_when_every_name_is_taken(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("pydebuprep.cli.MAX_SAME_NAME", 2)
    for expected in (False, False, True):
        assert (run(["--output-dir", str(tmp_path), "--no-baseline"]) == 3) is expected
    assert "File exists" in capsys.readouterr().err


def test_unwritable_output_dir_exits_3(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--output-dir", str(tmp_path / "missing"), "--no-baseline"]) == 3
    assert "pydebuprep: error:" in capsys.readouterr().err


def test_unknown_check_exits_3(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--checks", "nope", "--no-baseline"]) == 3
    assert "unknown check: nope" in capsys.readouterr().err


def test_bad_baseline_exits_3(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{")
    assert run(["--baseline", str(bad)]) == 3
    assert "not valid JSON" in capsys.readouterr().err


def test_bad_argument_exits_3(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--format", "pdf"]) == 3
    assert run(["--baseline", "x", "--no-baseline"]) == 3


def test_report_as_non_root_exits_cleanly(capsys: pytest.CaptureFixture[str]) -> None:
    rc = run(["--no-baseline"], root=False)
    out = capsys.readouterr().out
    assert "requires root" in out
    assert "Traceback" not in out
    assert rc == 1


def test_min_severity_filters_display_not_exit_code(
    capsys: pytest.CaptureFixture[str],
) -> None:
    rc = run(["--min-severity", "warning", "--no-baseline"], root=False)
    out = capsys.readouterr().out
    assert "an info note" not in out
    assert "a warning" in out
    assert rc == 1


def test_auto_baseline_used(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["snapshot", "--snapshot-dir", str(tmp_path)]) == 0
    assert "20261028T120000Z.json" in capsys.readouterr().out
    run(["--format", "json", "--snapshot-dir", str(tmp_path)])
    data = json.loads(capsys.readouterr().out)
    assert data["baseline"]["path"].endswith("20261028T120000Z.json")
    warn = next(r for r in data["results"] if r["id"] == "warn-check")
    assert warn["baseline_diff"][0]["title"] == "compared with baseline"


def test_no_baseline_flag(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    run(["snapshot", "--snapshot-dir", str(tmp_path)])
    capsys.readouterr()
    run(["--format", "json", "--snapshot-dir", str(tmp_path), "--no-baseline"])
    assert json.loads(capsys.readouterr().out)["baseline"] is None


def test_snapshot_error_exits_3(tmp_path: Path) -> None:
    blocker = tmp_path / "f"
    blocker.write_text("")
    assert run(["snapshot", "--snapshot-dir", str(blocker / "x")]) == 3


def test_list_checks_prints_ids(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["list-checks"]) == 0
    out = capsys.readouterr().out
    assert "warn-check" in out
    assert "root-crit" in out


def test_version(capsys: pytest.CaptureFixture[str]) -> None:
    assert run(["--version"]) == 0
    assert f"pydebuprep {__version__}" in capsys.readouterr().out


def test_color_only_on_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "_stdout_is_tty", lambda: True)
    monkeypatch.delenv("NO_COLOR", raising=False)
    assert cli.use_color(no_color_flag=False)
    assert not cli.use_color(no_color_flag=True)
    monkeypatch.setenv("NO_COLOR", "1")
    assert not cli.use_color(no_color_flag=False)


def test_list_checks_uses_report_category_order(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(checks, "ALL_CHECKS", [RootCrit, Warn])
    run(["list-checks"])
    out = capsys.readouterr().out
    assert out.index("warn-check") < out.index("root-crit")


def test_surrogate_in_output_file_does_not_crash(tmp_path: Path) -> None:
    class Weird(Check):
        id = "weird"
        title = "Weird"
        category = "packages"

        def run(self, ctx: Context) -> list[Finding]:
            return [Finding(Severity.WARNING, "w", evidence=["/etc/a\udcff.dpkg-old"])]

    checks.ALL_CHECKS = [Weird]
    rc = run(["--format", "json", "--output-dir", str(tmp_path), "--no-baseline"])
    assert rc == 1
    (f,) = tmp_path.iterdir()
    assert "/etc/a" in f.read_text(encoding="utf-8")


def test_broken_pipe_is_quiet(monkeypatch: pytest.MonkeyPatch) -> None:
    class Closed:
        def write(self, _: str) -> int:
            raise BrokenPipeError

        def flush(self) -> None:
            raise BrokenPipeError

        def isatty(self) -> bool:
            return False

        def fileno(self) -> int:
            raise OSError

    monkeypatch.setattr("sys.stdout", Closed())
    assert run(["--no-baseline"], root=False) == 1


class Slow(Warn):
    id = "slow"
    requires_root = True
    slow_note = "this takes long"


def test_a_slow_check_is_announced_at_a_terminal(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(checks, "ALL_CHECKS", [Warn, Slow])
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    run(["report", "--no-baseline"])
    assert "pydebuprep: this takes long" in capsys.readouterr().err


def test_a_check_that_can_not_run_is_not_announced(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(checks, "ALL_CHECKS", [Slow])
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    run(["report", "--no-baseline"], root=False)
    assert "this takes long" not in capsys.readouterr().err


def test_a_slow_check_is_not_announced_in_scripts(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr(checks, "ALL_CHECKS", [Slow])
    run(["report", "--no-baseline"])
    assert "this takes long" not in capsys.readouterr().err


def test_debsums_says_it_is_slow() -> None:
    from pydebuprep.checks.debsums import DebsumsCheck

    assert "many minutes" in (DebsumsCheck.slow_note or "")


def _snapshot_of(tmp_path: Path) -> dict[str, Any]:
    (path,) = tmp_path.glob("*.json")
    data: dict[str, Any] = json.loads(path.read_text())
    return data


def test_a_snapshot_records_findings(tmp_path: Path) -> None:
    assert run(["snapshot", "--snapshot-dir", str(tmp_path)]) == 0
    assert [f["title"] for f in _snapshot_of(tmp_path)["findings"]["warn-check"]] == [
        "a warning",
        "an info note",
    ]


def test_no_findings_leaves_them_out(tmp_path: Path) -> None:
    assert run(["snapshot", "--no-findings", "--snapshot-dir", str(tmp_path)]) == 0
    assert "findings" not in _snapshot_of(tmp_path)


def test_a_config_can_leave_them_out(tmp_path: Path) -> None:
    config = tmp_path / "config.yaml"
    config.write_text("report:\n  snapshot_findings: false\n")
    snaps = tmp_path / "snaps"
    snaps.mkdir()
    args = ["snapshot", "--config", str(config), "--snapshot-dir", str(snaps)]
    assert run(args) == 0
    assert "findings" not in _snapshot_of(snaps)


def test_no_findings_means_no_slow_note(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    monkeypatch.setattr(checks, "ALL_CHECKS", [Slow])
    monkeypatch.setattr(sys.stderr, "isatty", lambda: True)
    run(["snapshot", "--no-findings", "--snapshot-dir", str(tmp_path)])
    assert "this takes long" not in capsys.readouterr().err
    run(["snapshot", "--snapshot-dir", str(tmp_path)])
    assert "this takes long" in capsys.readouterr().err


def test_a_report_after_a_snapshot_labels_findings(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    run(["snapshot", "--snapshot-dir", str(tmp_path)])
    capsys.readouterr()
    run(["report", "--format", "json", "--snapshot-dir", str(tmp_path)])
    found = json.loads(capsys.readouterr().out)["results"]
    labels = {f["since_snapshot"] for r in found if r["id"] == "warn-check" for f in r["findings"]}
    assert labels == {"pre-existing"}
