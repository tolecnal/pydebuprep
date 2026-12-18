from __future__ import annotations

import fnmatch
import re
from typing import Any

from pydebuprep.checks._listeners import listening_sockets, unit_listeners
from pydebuprep.checks._systemd import (
    ENABLED_SERVICES,
    ENABLED_STATES,
    UnitState,
    queryable,
    run_systemctl,
    template,
    unit_rows,
    unit_states,
)
from pydebuprep.checks.base import Check, Context, Option
from pydebuprep.model import Finding, Severity

BUILTIN = ("ssh.service", "cron.service", "systemd-journald.service")
TRANSITIONAL = {"activating", "deactivating", "reloading"}
PROCESS_NOTE = "An active unit shows the process is running, not that the service works."

# NAME[@INSTANCE].TYPE, as systemd accepts it (max 255 characters).
UNIT_FORMAT = re.compile(
    r"[A-Za-z0-9_.:\\-]+(@[A-Za-z0-9_.:\\-]*)?"
    r"\.(service|socket|target|mount|automount|swap|timer|path|slice|scope|device)"
)


def well_formed(name: str) -> bool:
    return len(name) <= 255 and not name.startswith("-") and bool(UNIT_FORMAT.fullmatch(name))


def _words(state: UnitState, key: str) -> list[str]:
    return [u for u in state.get(key, "").split() if queryable(u)]


def _finding(severity: Severity, title: str, remediation: list[str], detail: str = "") -> Finding:
    return Finding(severity, title, detail=detail, remediation=remediation)


class SystemdCriticalCheck(Check):
    id = "systemd-critical-services"
    title = "Critical systemd units"
    category = "services"
    requires_commands = ("systemctl",)
    options = (
        Option("required_active", [], "Units that must be running (or socket-activated)"),
        Option("required_enabled", [], "Units that must be enabled"),
        Option("builtin", True, "Also require ssh, cron and journald where installed"),
        Option("ignore_units", [], "Units to leave out (shell-style patterns)"),
    )

    def validate(self) -> None:
        for name in ("required_active", "required_enabled"):
            bad = [u for u in self.opt(name) if not well_formed(u)]
            if bad:
                raise ValueError(
                    f"{name}: not a unit name (NAME.service, NAME.socket, ...): {', '.join(bad)}"
                )
            templates = [u for u in self.opt(name) if template(u)]
            if templates:
                raise ValueError(
                    f"{name}: {', '.join(templates)} is a template; name an instance, "
                    "e.g. getty@tty1.service"
                )

    def _ignored(self, unit: str) -> bool:
        return any(fnmatch.fnmatchcase(unit, p) for p in self.opt("ignore_units"))

    def effective_units(self) -> list[str]:
        builtin = BUILTIN if self.opt("builtin") else ()
        units = (*builtin, *self.opt("required_active"), *self.opt("required_enabled"))
        return [u for u in dict.fromkeys(units) if not self._ignored(u)]

    def run(self, ctx: Context) -> list[Finding]:
        units = self.effective_units()
        if not units:
            return []
        states = unit_states(ctx, units)
        if not states:
            return []
        configured = {*self.opt("required_active"), *self.opt("required_enabled")}
        builtin = set(BUILTIN) if self.opt("builtin") else set()
        need_active = {*builtin, *self.opt("required_active")}
        need_enabled = {*builtin, *self.opt("required_enabled")}
        checked = [
            u
            for u in units
            if (u in configured or u in builtin)
            and (u in configured or states[u].get("LoadState") != "not-found")
        ]
        related = self._related(ctx, [states[u] for u in checked])
        findings: list[Finding] = []
        for u in checked:
            st = states[u]
            load = st.get("LoadState", "")
            if load == "not-found":
                stem = u.rsplit(".", 1)[0]
                findings.append(
                    _finding(
                        Severity.CRITICAL,
                        f"{u} does not exist",
                        [f"systemctl list-unit-files '{stem}*'"],
                        "It is required here; the upgrade may have renamed or removed it.",
                    )
                )
            elif load == "masked":
                findings.append(
                    _finding(Severity.CRITICAL, f"{u} is masked", [f"sudo systemctl unmask {u}"])
                )
            elif load != "loaded":
                findings.append(
                    _finding(
                        Severity.CRITICAL,
                        f"{u} can't be loaded ({load})",
                        [f"systemctl status {u}", f"systemd-analyze verify {u}"],
                    )
                )
            else:
                if u in need_active:
                    findings.extend(self._active(u, st, related))
                if u in need_enabled:
                    findings.extend(self._enabled(u, st, related))
        return findings

    def _related(self, ctx: Context, states: list[UnitState]) -> dict[str, UnitState]:
        names = sorted(
            {
                d
                for st in states
                for key in ("TriggeredBy", "Requires", "BindsTo")
                for d in _words(st, key)
            }
        )
        return unit_states(ctx, names) if names else {}

    @staticmethod
    def _active(u: str, st: UnitState, related: dict[str, UnitState]) -> list[Finding]:
        active = st.get("ActiveState", "")
        if active == "failed":
            return []  # systemd-failed reports every failed unit
        if active == "active":
            deps = [
                d
                for d in (*_words(st, "Requires"), *_words(st, "BindsTo"))
                if related.get(d, {}).get("ActiveState") in ("inactive", "failed")
            ]
            return [
                _finding(
                    Severity.WARNING,
                    f"{u} is running but needs {d}, which is {related[d]['ActiveState']}",
                    [f"systemctl list-dependencies {u}", f"systemctl status {d}"],
                    PROCESS_NOTE,
                )
                for d in deps
            ]
        if active in TRANSITIONAL:
            return [_finding(Severity.WARNING, f"{u} is {active}", [f"systemctl status {u}"])]
        if st.get("ConditionResult") == "no" and st.get("ConditionTimestamp"):
            # Skipped by a condition (e.g. not in a container): by design. Without a
            # timestamp the condition was never evaluated: the unit was never started.
            return []
        triggers = _words(st, "TriggeredBy")
        if any(related.get(t, {}).get("ActiveState") == "active" for t in triggers):
            return []  # socket-activated: starts on the first connection
        if triggers:
            return [
                _finding(
                    Severity.CRITICAL,
                    f"{u} is socket-activated but {triggers[0]} isn't listening",
                    [f"sudo systemctl start {triggers[0]}"],
                )
            ]
        return [_finding(Severity.CRITICAL, f"{u} is not running", [f"sudo systemctl start {u}"])]

    @staticmethod
    def _enabled(u: str, st: UnitState, related: dict[str, UnitState]) -> list[Finding]:
        if st.get("UnitFileState") in ENABLED_STATES:
            return []
        if any(
            related.get(t, {}).get("UnitFileState") in ENABLED_STATES
            for t in _words(st, "TriggeredBy")
        ):
            return []
        return [
            _finding(
                Severity.WARNING,
                f"{u} is not enabled",
                [f"sudo systemctl enable {u}"],
                f"Its unit file state is {st.get('UnitFileState') or 'unknown'}, so it won't "
                "start at boot.",
            )
        ]

    # --- snapshot comparison -------------------------------------------------------------
    # Enablement and active state changes are systemd-failed's; this adds units that were
    # masked or removed, and ports a critical unit stopped listening on.

    def collect_baseline(self, ctx: Context) -> Any:
        enabled = [r[0] for r in unit_rows(run_systemctl(ctx, ENABLED_SERVICES).stdout)]
        critical = self.effective_units()
        units = [u for u in dict.fromkeys((*critical, *enabled)) if queryable(u)]
        states = unit_states(ctx, units)
        return {
            "units": {
                u: {
                    "load": st.get("LoadState", ""),
                    "active": st.get("ActiveState", ""),
                    "file": st.get("UnitFileState", ""),
                }
                for u, st in states.items()
            },
            "listeners": self._listeners(ctx, {u: states[u] for u in critical if u in states}),
        }

    @staticmethod
    def _listeners(ctx: Context, states: dict[str, UnitState]) -> dict[str, list[str]]:
        if not ctx.is_root:
            return {}  # other users' /proc/<pid>/fd links can't be read
        sockets = listening_sockets(ctx.system)
        return {
            u: unit_listeners(ctx.system, st.get("ControlGroup", ""), sockets)
            for u, st in states.items()
            if st.get("ActiveState") == "active"
        }

    def _socket_listens(self, ctx: Context, state: UnitState) -> bool:
        related = self._related(ctx, [state])
        return any(
            related.get(t, {}).get("ActiveState") == "active" for t in _words(state, "TriggeredBy")
        )

    def compare(self, ctx: Context, before: Any) -> list[Finding]:
        if not isinstance(before, dict):
            return []
        units, listeners = before.get("units"), before.get("listeners")
        units = units if isinstance(units, dict) else {}
        listeners = listeners if isinstance(listeners, dict) else {}
        loaded = [
            u
            for u, v in units.items()
            if isinstance(v, dict)
            and v.get("load") == "loaded"
            and queryable(u)
            and not self._ignored(u)
        ]
        heard = {
            u: [p for p in v if isinstance(p, str)]
            for u, v in listeners.items()
            if isinstance(v, list) and queryable(u) and not self._ignored(u)
        }
        now = unit_states(ctx, list(dict.fromkeys((*loaded, *heard))))
        findings: list[Finding] = []
        for u in loaded:
            load = now.get(u, {}).get("LoadState")
            if load == "masked":
                findings.append(
                    Finding(
                        Severity.CRITICAL,
                        f"{u} was loaded before the upgrade and is now masked",
                        remediation=[f"sudo systemctl unmask {u}"],
                    )
                )
            elif load == "not-found":
                findings.append(
                    Finding(
                        Severity.WARNING,
                        f"{u} existed before the upgrade and is gone",
                        detail="The upgrade may have renamed or removed it.",
                        remediation=[f"systemctl list-unit-files '{u.rsplit('.', 1)[0]}*'"],
                    )
                )
        listening = self._listeners(ctx, {u: now[u] for u in heard if u in now})
        if ctx.is_root:
            for u, ports in heard.items():
                lost = sorted(set(ports) - set(listening.get(u, [])))
                if lost and self._socket_listens(ctx, now.get(u, {})):
                    # systemd holds the port now, and starts the unit on a connection.
                    lost = sorted(set(lost) - set(listening_sockets(ctx.system).values()))
                if lost:
                    findings.append(
                        Finding(
                            Severity.WARNING,
                            f"{u} listened on {', '.join(lost)} before the upgrade, not now",
                            detail=PROCESS_NOTE,
                            remediation=[f"systemctl status {u}", "ss -tulpn"],
                        )
                    )
        return findings
