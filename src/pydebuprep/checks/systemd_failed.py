from __future__ import annotations

import fnmatch
from typing import Any

from pydebuprep.checks._systemd import (
    ACTIVE_SERVICES,
    ENABLED_SERVICES,
    ENABLED_STATES,
    LIST,
    UnitState,
    queryable,
    run_systemctl,
    unit_rows,
    unit_states,
)
from pydebuprep.checks.base import Check, Context, Option, count
from pydebuprep.model import Finding, Severity, truncate_evidence

FAILED = (*LIST[:2], "--state=failed", *LIST[2:])
__all__ = ["ACTIVE_SERVICES", "ENABLED_SERVICES", "FAILED", "SystemdFailedCheck"]
GROUP_ABOVE = 5
# Services a release moved to socket activation: Ubuntu starts sshd on the first connection
# since 22.10. Only these: elsewhere a listening socket doesn't make up for a stopped
# service (with only docker.socket, no container runs).
ON_DEMAND = {"ssh.service": "ssh.socket"}
# Services of systemd that run on the first boot after /usr was updated
# (ConditionNeedsUpdate=) and have nothing to do on the others. Only these: another unit's
# condition may name a file the upgrade moved, and then the service is really lost.
FIRST_BOOT = {
    "ldconfig.service",
    "systemd-hwdb-update.service",
    "systemd-journal-catalog-update.service",
    "systemd-sysusers.service",
    "systemd-update-done.service",
}


class SystemdFailedCheck(Check):
    id = "systemd-failed"
    title = "Failed systemd units"
    category = "services"
    requires_commands = ("systemctl",)
    options = (Option("ignore_units", [], "Units to leave out (shell-style patterns)"),)

    def _ignored(self, unit: str) -> bool:
        return any(fnmatch.fnmatchcase(unit, p) for p in self.opt("ignore_units"))

    def run(self, ctx: Context) -> list[Finding]:
        rows = unit_rows(run_systemctl(ctx, FAILED).stdout)
        return [
            Finding(
                Severity.CRITICAL,
                f"Unit {row[0]} failed",
                detail=" ".join(row[4:]),
                remediation=[f"systemctl status {row[0]}", f"journalctl -u {row[0]} -b"],
            )
            for row in rows
            if not self._ignored(row[0])
        ]

    def _units(self, ctx: Context, argv: tuple[str, ...]) -> list[str]:
        return sorted(row[0] for row in unit_rows(run_systemctl(ctx, argv).stdout))

    def collect_baseline(self, ctx: Context) -> Any:
        return {
            "active": self._units(ctx, ACTIVE_SERVICES),
            "enabled": self._units(ctx, ENABLED_SERVICES),
        }

    def compare(self, ctx: Context, before: Any) -> list[Finding]:
        if isinstance(before, list):  # snapshots from 0.1.0 stored active units only
            before = {"active": before, "enabled": []}
        active, enabled = before.get("active", []), before.get("enabled", [])
        lost_active = self._lost(active, self._units(ctx, ACTIVE_SERVICES))
        lost_enabled = self._lost(enabled, self._units(ctx, ENABLED_SERVICES)) if enabled else []
        lost = dict.fromkeys((*lost_active, *lost_enabled))
        names = [*lost, *(ON_DEMAND[u] for u in lost if u in ON_DEMAND)]
        names = [u for u in names if queryable(u)]
        states = unit_states(ctx, names) if names else {}

        def socket(unit: str, key: str) -> str | None:
            return states.get(ON_DEMAND.get(unit, ""), {}).get(key)

        on_demand = {u for u in lost_active if socket(u, "ActiveState") == "active"}
        at_boot = {u for u in lost_enabled if socket(u, "UnitFileState") in ENABLED_STATES}
        # Nobody enabled these, so nobody chose them: they came and went with systemd.
        dropped = [
            u
            for u in lost_active
            if enabled and u not in enabled and u.startswith("systemd-") and _gone(states, u)
        ]
        explained = {*on_demand, *dropped, *(u for u in lost_active if _nothing_to_do(states, u))}
        lost_active = [u for u in lost_active if u not in explained]
        lost_enabled = [u for u in lost_enabled if u not in at_boot]
        return [
            *self._report(lost_active, "active", states),
            *self._report(lost_enabled, "enabled", states),
            *(
                Finding(
                    Severity.INFO,
                    f"{u} now starts on demand, through {ON_DEMAND[u]}",
                    detail="This release starts it when a connection arrives, instead of at boot.",
                )
                for u in sorted((on_demand | at_boot) - {*lost_active, *lost_enabled})
            ),
            *self._dropped(dropped),
        ]

    def _lost(self, before: list[str], now: list[str]) -> list[str]:
        return sorted(u for u in set(before) - set(now) if not self._ignored(u))

    @staticmethod
    def _dropped(units: list[str]) -> list[Finding]:
        if not units:
            return []
        services = count(len(units), "service")
        return [
            Finding(
                Severity.INFO,
                f"{services} of systemd's own {'is' if len(units) == 1 else 'are'} gone "
                "from this release",
                detail="Active before the upgrade, but never enabled by anyone: the new "
                "release's systemd does without.",
                evidence=truncate_evidence(units),
            )
        ]

    @staticmethod
    def _report(lost: list[str], state: str, states: dict[str, UnitState]) -> list[Finding]:
        if len(lost) > GROUP_ABOVE:
            return [
                Finding(
                    Severity.WARNING,
                    f"{len(lost)} services were {state} before the upgrade but are not now",
                    evidence=truncate_evidence(lost),
                    remediation=[
                        "Check each: systemctl status UNIT",
                        "Start the ones you need: sudo systemctl enable --now UNIT",
                    ],
                )
            ]
        findings = []
        for unit in lost:
            title = f"{unit} was {state} before the upgrade but is not now"
            if _gone(states, unit):
                findings.append(
                    Finding(
                        Severity.WARNING,
                        title,
                        detail="It no longer exists: the upgrade may have renamed or removed it.",
                        remediation=[f"systemctl list-unit-files '{unit.rsplit('.', 1)[0]}*'"],
                    )
                )
            else:
                fix = [f"systemctl status {unit}", f"sudo systemctl enable --now {unit}"]
                findings.append(Finding(Severity.WARNING, title, remediation=fix))
        return findings


def _gone(states: dict[str, UnitState], unit: str) -> bool:
    return states.get(unit, {}).get("LoadState") == "not-found"


def _nothing_to_do(states: dict[str, UnitState], unit: str) -> bool:
    """Whether systemd looked at a first-boot service this boot and skipped it."""
    state = states.get(unit, {})
    return (
        unit in FIRST_BOOT
        and state.get("ActiveState") == "inactive"
        and state.get("ConditionResult") == "no"
        and bool(state.get("ConditionTimestamp"))  # else the condition was never looked at
    )
