"""Helpers for checks that query systemd."""

from __future__ import annotations

from collections.abc import Sequence

from pydebuprep.checks.base import CheckSkipped, CommandFailed, Context
from pydebuprep.system import MAX_UNITS, SHOW_UNITS, UNIT_NAME, CommandResult

LIST = ("systemctl", "list-units", "--no-legend", "--plain", "--no-pager")
ACTIVE_SERVICES = (*LIST[:2], "--type=service", "--state=active", *LIST[2:])
ENABLED_SERVICES = (
    "systemctl",
    "list-unit-files",
    "--type=service",
    "--state=enabled",
    "--no-legend",
    "--no-pager",
)
# Unit file states that satisfy "enabled": static, generated and alias units can't be
# enabled, and indirect ones are enabled through another unit.
ENABLED_STATES = {"enabled", "enabled-runtime", "static", "indirect", "generated", "alias"}
UnitState = dict[str, str]
NOT_SYSTEMD_MARKERS = ("not been booted with systemd", "Failed to connect to bus")


def not_systemd(res: CommandResult) -> bool:
    return not res.ok and any(m in res.stderr for m in NOT_SYSTEMD_MARKERS)


def run_systemctl(ctx: Context, argv: Sequence[str]) -> CommandResult:
    res = ctx.system.run(argv)
    if res.timed_out:
        raise CommandFailed(f"{argv[0]} timed out")
    if not_systemd(res):
        raise CheckSkipped("systemd is not running on this system")
    if not res.ok and not res.stdout:
        first = res.stderr.strip().splitlines()[:1]
        raise CommandFailed(first[0] if first else f"{argv[0]} exited with {res.returncode}")
    return res


def unit_rows(text: str) -> list[list[str]]:
    rows = []
    for line in text.splitlines():
        fields = line.replace("●", " ").split()
        if fields:
            rows.append(fields)
    return rows


def active_services(ctx: Context) -> set[str] | None:
    """Names of active services, or None when systemd isn't running (e.g. a container)."""
    try:
        return {row[0] for row in unit_rows(run_systemctl(ctx, ACTIVE_SERVICES).stdout)}
    except CheckSkipped:
        return None


def plain_unit(name: str) -> bool:
    return not name.startswith("-") and bool(UNIT_NAME.match(name))


def template(name: str) -> bool:
    """A template such as getty@.service: `systemctl show` rejects it, aborting the call."""
    return "@." in name


def queryable(name: str) -> bool:
    return plain_unit(name) and not template(name)


def parse_show(text: str) -> list[UnitState]:
    """`systemctl show` output for several units: one KEY=VALUE block per unit, in order."""
    blocks: list[UnitState] = []
    current: UnitState = {}
    for line in text.splitlines():
        if not line.strip():
            if current:
                blocks.append(current)
                current = {}
            continue
        key, _, value = line.partition("=")
        current[key] = value
    if current:
        blocks.append(current)
    return blocks


def unit_states(ctx: Context, units: Sequence[str]) -> dict[str, UnitState]:
    """Properties of each unit, keyed by the name asked for (an alias keeps its name)."""
    states: dict[str, UnitState] = {}
    for start in range(0, len(units), MAX_UNITS):
        chunk = list(units[start : start + MAX_UNITS])
        blocks = parse_show(run_systemctl(ctx, (*SHOW_UNITS, *chunk)).stdout)
        if not blocks:
            return {}  # no output at all: nothing is known about any unit
        if len(blocks) != len(chunk):
            raise CommandFailed(f"systemctl show returned {len(blocks)} units for {len(chunk)}")
        states.update(zip(chunk, blocks, strict=True))
    return states
