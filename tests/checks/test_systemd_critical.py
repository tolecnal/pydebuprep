from __future__ import annotations

from collections.abc import Sequence
from typing import Any

import pytest

from fakes import FakeSystem
from pydebuprep.checks._listeners import listening_sockets, unit_listeners
from pydebuprep.checks._systemd import ENABLED_SERVICES, parse_show
from pydebuprep.checks.base import Context
from pydebuprep.checks.systemd_critical import SystemdCriticalCheck
from pydebuprep.model import Severity, Status
from pydebuprep.osinfo import detect_os
from pydebuprep.runner import run_check
from pydebuprep.system import SHOW_UNITS, CommandResult

from .helpers import OS_RELEASES, titles

NOT_FOUND = {
    "LoadState": "not-found",
    "ActiveState": "inactive",
    "SubState": "dead",
    "UnitFileState": "",
    "ConditionResult": "no",
}


def unit(**props: str) -> dict[str, str]:
    return {
        "LoadState": "loaded",
        "ActiveState": "active",
        "SubState": "running",
        "UnitFileState": "enabled",
        "ConditionResult": "yes",
        "ConditionTimestamp": "Thu 2026-10-29 12:00:00 UTC",
        **props,
    }


HEALTHY = {
    "ssh.service": unit(),
    "cron.service": unit(),
    "systemd-journald.service": unit(UnitFileState="static"),
    "systemd-timesyncd.service": unit(),
}


def block(name: str, props: dict[str, str]) -> str:
    full = {
        "Id": name,
        "Names": name,
        "TriggeredBy": "",
        "Requires": "",
        "BindsTo": "",
        "ControlGroup": f"/system.slice/{name}",
        **props,
    }
    return "\n".join(f"{k}={v}" for k, v in full.items()) + "\n"


class UnitsSystem(FakeSystem):
    """Answers SHOW_UNITS from a table of units; anything not in it is not-found."""

    def __init__(self, units: dict[str, dict[str, str]], **kw: Any) -> None:
        super().__init__(**kw)
        self.units = units

    def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
        args = tuple(argv)
        if args[: len(SHOW_UNITS)] != SHOW_UNITS:
            return super().run(argv, timeout)
        self.calls.append(args)
        names = args[len(SHOW_UNITS) :]
        text = "\n".join(block(n, self.units.get(n, NOT_FOUND)) for n in names)
        return CommandResult(args, 0, text, "")


def ctx(units: dict[str, dict[str, str]] | None = None, **kw: Any) -> Context:
    files = {"/etc/os-release": OS_RELEASES["trixie"], **kw.pop("files", {})}
    system = UnitsSystem({**HEALTHY, **(units or {})}, files=files, **kw)
    return Context(system, detect_os(system))


def findings(units: dict[str, dict[str, str]] | None = None, **opts: Any) -> list[Any]:
    return SystemdCriticalCheck(opts).run(ctx(units))


def test_parse_show_blocks_in_order() -> None:
    text = "\nId=a.service\nLoadState=loaded\n\n\nId=b.service\nLoadState=not-found\nNames=\n"
    assert parse_show(text) == [
        {"Id": "a.service", "LoadState": "loaded"},
        {"Id": "b.service", "LoadState": "not-found", "Names": ""},
    ]


def test_all_builtin_units_healthy_no_findings() -> None:
    assert findings() == []


def test_builtin_units_not_installed_are_ignored() -> None:
    assert findings({"ssh.service": NOT_FOUND, "cron.service": NOT_FOUND}) == []


def test_configured_unit_not_found_is_critical() -> None:
    (f,) = findings(required_active=["nginx.service"])
    assert (f.severity, f.title) == (Severity.CRITICAL, "nginx.service does not exist")
    assert f.remediation == ["systemctl list-unit-files 'nginx*'"]


def test_masked_unit_is_critical_with_unmask() -> None:
    (f,) = findings(
        {"ssh.service": unit(LoadState="masked", ActiveState="inactive", UnitFileState="masked")}
    )
    assert (f.severity, f.title) == (Severity.CRITICAL, "ssh.service is masked")
    assert f.remediation == ["sudo systemctl unmask ssh.service"]


def test_unit_that_fails_to_load_is_critical() -> None:
    (f,) = findings({"cron.service": unit(LoadState="bad-setting", ActiveState="inactive")})
    assert (f.severity, f.title) == (
        Severity.CRITICAL,
        "cron.service can't be loaded (bad-setting)",
    )


def test_inactive_required_unit_is_critical() -> None:
    (f,) = findings({"cron.service": unit(ActiveState="inactive", SubState="dead")})
    assert (f.severity, f.title) == (Severity.CRITICAL, "cron.service is not running")
    assert f.remediation == ["sudo systemctl start cron.service"]


def test_socket_activated_service_is_fine() -> None:
    units = {
        "ssh.service": unit(
            ActiveState="inactive",
            SubState="dead",
            UnitFileState="disabled",
            TriggeredBy="ssh.socket",
        ),
        "ssh.socket": unit(SubState="listening"),
    }
    assert findings(units) == []


def test_socket_not_listening_is_critical() -> None:
    units = {
        "ssh.service": unit(ActiveState="inactive", SubState="dead", TriggeredBy="ssh.socket"),
        "ssh.socket": unit(ActiveState="inactive", SubState="dead"),
    }
    (f,) = findings(units)
    assert (f.severity, f.title) == (
        Severity.CRITICAL,
        "ssh.service is socket-activated but ssh.socket isn't listening",
    )
    assert f.remediation == ["sudo systemctl start ssh.socket"]


def test_transitional_state_is_warning() -> None:
    (f,) = findings({"cron.service": unit(ActiveState="activating", SubState="start")})
    assert (f.severity, f.title) == (Severity.WARNING, "cron.service is activating")


def test_running_with_inactive_dependency_warns() -> None:
    units = {
        "cron.service": unit(Requires="sysinit.target -.mount data.mount"),
        "sysinit.target": unit(SubState="active"),
        "data.mount": unit(ActiveState="inactive", SubState="dead"),
    }
    (f,) = findings(units)
    assert (f.severity, f.title) == (
        Severity.WARNING,
        "cron.service is running but needs data.mount, which is inactive",
    )


def test_disabled_required_enabled_unit_warns() -> None:
    (f,) = findings({"cron.service": unit(UnitFileState="disabled")})
    assert (f.severity, f.title) == (Severity.WARNING, "cron.service is not enabled")
    assert f.remediation == ["sudo systemctl enable cron.service"]
    for state in ("static", "indirect", "enabled-runtime", "generated", "alias"):
        assert findings({"cron.service": unit(UnitFileState=state)}) == [], state


def test_configured_lists_are_separate() -> None:
    units = {
        "nginx.service": unit(UnitFileState="disabled"),
        "backup.service": unit(ActiveState="inactive", SubState="dead"),
    }
    # Only required running: disabled is fine. Only required enabled: inactive is fine.
    assert findings(units, required_active=["nginx.service"]) == []
    assert findings(units, required_enabled=["backup.service"]) == []
    assert titles(findings(units, required_enabled=["nginx.service"])) == [
        "nginx.service is not enabled"
    ]


def test_condition_skipped_unit_is_not_a_finding() -> None:
    # e.g. systemd-timesyncd in a container (ConditionVirtualization=!container)
    units = {
        "systemd-timesyncd.service": unit(
            ActiveState="inactive", SubState="dead", ConditionResult="no"
        )
    }
    assert findings(units, required_active=["systemd-timesyncd.service"]) == []


def test_duplicate_units_reported_once() -> None:
    c = ctx({"cron.service": unit(ActiveState="inactive", SubState="dead")})
    check = SystemdCriticalCheck(
        {"required_active": ["cron.service", "cron.service"], "required_enabled": ["cron.service"]}
    )
    assert titles(check.run(c)) == ["cron.service is not running"]
    first_query = c.system.calls[0][len(SHOW_UNITS) :]  # type: ignore[attr-defined]
    assert first_query.count("cron.service") == 1


def test_invalid_unit_name_rejected() -> None:
    with pytest.raises(ValueError, match="required_active"):
        SystemdCriticalCheck({"required_active": ["ssh; rm"]})
    with pytest.raises(ValueError, match="required_enabled"):
        SystemdCriticalCheck({"required_enabled": ["-H"]})


def test_without_systemd_is_skipped() -> None:
    files = {"/etc/os-release": OS_RELEASES["trixie"]}
    no_systemd = CommandResult((), 1, "", "System has not been booted with systemd\n")

    class NoSystemd(FakeSystem):
        def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
            return no_systemd

    system = NoSystemd(files=files)
    assert run_check(SystemdCriticalCheck(), Context(system, detect_os(system))).status is (
        Status.SKIPPED
    )


def test_builtin_false_and_ignore_units() -> None:
    broken = {
        "cron.service": unit(ActiveState="inactive", SubState="dead"),
        "ssh.service": unit(ActiveState="inactive", SubState="dead"),
    }
    assert titles(findings(broken)) == ["ssh.service is not running", "cron.service is not running"]
    assert titles(findings(broken, ignore_units=["ssh.*"])) == ["cron.service is not running"]
    assert findings(broken, builtin=False) == []
    assert titles(findings(broken, builtin=False, required_active=["cron.service"])) == [
        "cron.service is not running"
    ]


def test_active_wording_is_process_state() -> None:
    note = "An active unit shows the process is running, not that the service works."
    units = {
        "cron.service": unit(Requires="data.mount"),
        "data.mount": unit(ActiveState="inactive", SubState="dead"),
    }
    (f,) = findings(units)
    assert f.detail.endswith(note)
    # Only said about running units: a masked or stopped unit isn't "active".
    (f,) = findings({"cron.service": unit(LoadState="masked", ActiveState="inactive")})
    assert note not in f.detail
    (f,) = findings({"cron.service": unit(ActiveState="inactive", SubState="dead")})
    assert note not in f.detail


def test_unexpected_show_output_is_an_error() -> None:
    class Short(UnitsSystem):
        def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
            return CommandResult(tuple(argv), 0, "Id=ssh.service\nLoadState=loaded\n", "")

    system = Short(HEALTHY, files={"/etc/os-release": OS_RELEASES["trixie"]})
    result = run_check(SystemdCriticalCheck(), Context(system, detect_os(system)))
    assert result.status is Status.ERROR


def test_empty_show_output_means_nothing_known() -> None:
    class Empty(UnitsSystem):
        def run(self, argv: Sequence[str], timeout: float = 30.0) -> CommandResult:
            return CommandResult(tuple(argv), 0, "", "")

    system = Empty(HEALTHY, files={"/etc/os-release": OS_RELEASES["trixie"]})
    assert SystemdCriticalCheck().run(Context(system, detect_os(system))) == []


# --- snapshot: listeners, masked and missing units ------------------------------------

TCP_HEAD = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
TCP = TCP_HEAD + (
    "   0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 12345 1 0 100 0 0 10 0\n"
    "   1: 0100007F:01BB 0100007F:D431 01 00000000:00000000 00:00000000 00000000     0        0 222 1 0 100 0 0 10 0\n"
)
TCP6 = TCP_HEAD + (
    "   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 333 1 0 100 0 0 10 0\n"
)
UDP6 = TCP_HEAD + (
    "  10: 00000000000000000000000000000000:007B 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 444 2 0 0\n"
    # A connected UDP socket is ESTABLISHED (01), so it isn't counted.
    "  11: 00000000000000000000FFFF0100007F:A001 00000000000000000000FFFF0100007F:0035 01 00000000:00000000 00:00000000 00000000     0        0 555 2 0 0\n"
)
PROC_NET = {
    "/proc/net/tcp": TCP,
    "/proc/net/tcp6": TCP6,
    "/proc/net/udp": TCP_HEAD,
    "/proc/net/udp6": UDP6,
}


def listener_ctx(units: dict[str, dict[str, str]] | None = None, **kw: Any) -> Context:
    files = {
        **PROC_NET,
        "/sys/fs/cgroup/system.slice/ssh.service/cgroup.procs": "100\n",
        "/sys/fs/cgroup/system.slice/nginx.service/cgroup.procs": "200\n201\n",
        **kw.pop("files", {}),
    }
    links = {
        "/proc/100/fd/3": "socket:[12345]",
        "/proc/100/fd/4": "/dev/null",
        "/proc/200/fd/6": "socket:[333]",
        "/proc/201/fd/7": "socket:[999]",  # a connection, not a listener
        **kw.pop("links", {}),
    }
    enabled = kw.pop("enabled", "ssh.service enabled enabled\nnginx.service enabled enabled\n")
    return ctx(
        {"nginx.service": unit(), **(units or {})},
        files=files,
        links=links,
        commands={ENABLED_SERVICES: enabled},
        **kw,
    )


def test_listening_sockets_parses_proc_net() -> None:
    system = FakeSystem(files=PROC_NET)
    assert listening_sockets(system) == {"12345": "tcp/22", "333": "tcp/443", "444": "udp/123"}


def test_unit_listeners_follow_cgroup_pids() -> None:
    c = listener_ctx()
    sockets = listening_sockets(c.system)
    assert unit_listeners(c.system, "/system.slice/nginx.service", sockets) == ["tcp/443"]
    assert unit_listeners(c.system, "/system.slice/ssh.service", sockets) == ["tcp/22"]


def test_unit_listeners_cgroup_v1_fallback() -> None:
    files = {"/sys/fs/cgroup/systemd/system.slice/x.service/cgroup.procs": "100\n", **PROC_NET}
    system = FakeSystem(files=files, links={"/proc/100/fd/3": "socket:[12345]"})
    assert unit_listeners(system, "/system.slice/x.service", listening_sockets(system)) == [
        "tcp/22"
    ]


def test_baseline_records_units_and_listeners() -> None:
    check = SystemdCriticalCheck({"required_active": ["nginx.service"]})
    base = check.collect_baseline(listener_ctx())
    assert base["units"]["nginx.service"] == {
        "load": "loaded",
        "active": "active",
        "file": "enabled",
    }
    assert "chrony.service" not in base["units"]  # time sync is the time-sync check's
    assert base["listeners"] == {
        "cron.service": [],
        "nginx.service": ["tcp/443"],
        "ssh.service": ["tcp/22"],
        "systemd-journald.service": [],
    }


def test_compare_reports_newly_masked_and_missing_units() -> None:
    before = SystemdCriticalCheck().collect_baseline(listener_ctx())
    now = listener_ctx(
        {
            "nginx.service": NOT_FOUND,
            "cron.service": unit(LoadState="masked", ActiveState="inactive"),
        }
    )
    fs = SystemdCriticalCheck().compare(now, before)
    assert [(f.severity, f.title) for f in fs] == [
        (Severity.CRITICAL, "cron.service was loaded before the upgrade and is now masked"),
        (Severity.WARNING, "nginx.service existed before the upgrade and is gone"),
    ]


def test_compare_reports_lost_listeners() -> None:
    check = SystemdCriticalCheck({"required_active": ["nginx.service"]})
    before = check.collect_baseline(listener_ctx())
    after = listener_ctx(links={"/proc/200/fd/6": "/dev/null"})
    (f,) = check.compare(after, before)
    assert (f.severity, f.title) == (
        Severity.WARNING,
        "nginx.service listened on tcp/443 before the upgrade, not now",
    )


def socket_activated_ssh(**socket: str) -> dict[str, dict[str, str]]:
    """SSH after an upgrade from Ubuntu 22.04 to 24.04: systemd listens, sshd isn't running."""
    return {
        "ssh.service": unit(
            ActiveState="inactive", UnitFileState="disabled", TriggeredBy="ssh.socket"
        ),
        "ssh.socket": unit(SubState="listening", **socket),
    }


def test_compare_port_taken_over_by_the_units_socket_is_not_lost() -> None:
    before = SystemdCriticalCheck().collect_baseline(listener_ctx())
    assert SystemdCriticalCheck().compare(listener_ctx(socket_activated_ssh()), before) == []


def test_compare_port_nobody_listens_on_is_lost_despite_a_socket() -> None:
    before = SystemdCriticalCheck().collect_baseline(listener_ctx())
    now = listener_ctx(socket_activated_ssh(), files={"/proc/net/tcp": TCP_HEAD})
    assert titles(SystemdCriticalCheck().compare(now, before)) == [
        "ssh.service listened on tcp/22 before the upgrade, not now"
    ]


def test_compare_port_is_lost_when_the_units_socket_is_down() -> None:
    # Something else holds the port: SSH itself doesn't answer.
    before = SystemdCriticalCheck().collect_baseline(listener_ctx())
    now = listener_ctx(socket_activated_ssh(ActiveState="inactive"))
    assert titles(SystemdCriticalCheck().compare(now, before)) == [
        "ssh.service listened on tcp/22 before the upgrade, not now"
    ]


def test_compare_leaves_enablement_to_systemd_failed() -> None:
    before = SystemdCriticalCheck().collect_baseline(listener_ctx())
    now = listener_ctx({"nginx.service": unit(UnitFileState="disabled")})
    assert SystemdCriticalCheck().compare(now, before) == []


def test_listeners_need_root() -> None:
    check = SystemdCriticalCheck({"required_active": ["nginx.service"]})
    assert check.collect_baseline(listener_ctx(root=False))["listeners"] == {}
    before = check.collect_baseline(listener_ctx())
    assert check.compare(listener_ctx(root=False), before) == []


def test_vanished_process_is_ignored() -> None:
    files = {"/sys/fs/cgroup/system.slice/nginx.service/cgroup.procs": "200\nnot-a-pid\n"}
    c = listener_ctx(files=files, links={"/proc/200/fd/6": "/dev/null"})
    sockets = listening_sockets(c.system)
    assert unit_listeners(c.system, "/system.slice/nginx.service", sockets) == []
    assert unit_listeners(c.system, "/system.slice/gone.service", sockets) == []
    assert unit_listeners(c.system, "", sockets) == []


def test_compare_ignores_other_baselines() -> None:
    assert SystemdCriticalCheck().compare(listener_ctx(), ["old", "format"]) == []


def test_never_started_unit_is_not_condition_skipped() -> None:
    # systemd reports ConditionResult=no for units whose conditions were never evaluated.
    units = {
        "ssh.service": unit(
            ActiveState="inactive",
            SubState="dead",
            ConditionResult="no",
            ConditionTimestamp="",
            TriggeredBy="ssh.socket",
        ),
        "ssh.socket": unit(ActiveState="inactive", SubState="dead"),
    }
    assert titles(findings(units)) == [
        "ssh.service is socket-activated but ssh.socket isn't listening"
    ]


def test_template_units_are_never_queried() -> None:
    c = listener_ctx(enabled="getty@.service enabled enabled\nssh.service enabled enabled\n")
    base = SystemdCriticalCheck().collect_baseline(c)
    assert "getty@.service" not in base["units"]
    assert all("getty@.service" not in call for call in c.system.calls)  # type: ignore[attr-defined]
    with pytest.raises(ValueError, match="template"):
        SystemdCriticalCheck({"required_active": ["getty@.service"]})
    SystemdCriticalCheck({"required_active": ["getty@tty1.service"]})


# --- final review fixes --------------------------------------------------------------


def test_running_time_sync_with_a_dependency_warning_is_running() -> None:
    units = {
        "systemd-timesyncd.service": unit(Requires="oneshot.service"),
        "oneshot.service": unit(ActiveState="inactive", SubState="dead"),
    }
    assert "No time synchronisation service is running" not in titles(findings(units))


def test_failed_and_no_time_sync_are_left_to_other_checks() -> None:
    # systemd-failed reports every failed unit; time-sync reports a missing time service.
    units = {
        "cron.service": unit(ActiveState="failed", SubState="failed"),
        "systemd-timesyncd.service": unit(ActiveState="inactive", SubState="dead"),
    }
    assert findings(units) == []


@pytest.mark.parametrize("name", ["@foo.service", "foo@bar", "nosuffix", "a" * 300 + ".service"])
def test_malformed_unit_names_rejected(name: str) -> None:
    with pytest.raises(ValueError, match="required_active"):
        SystemdCriticalCheck({"required_active": [name]})


@pytest.mark.parametrize(
    "before",
    [
        {"units": ["x"], "listeners": {}},
        {"units": {"x.service": "loaded"}, "listeners": []},
        {"units": {}, "listeners": {"getty@.service": ["tcp/1"], "-x": ["tcp/2"]}},
        {"units": {}, "listeners": {"nginx.service": "tcp/443"}},
    ],
)
def test_compare_tolerates_odd_baselines(before: Any) -> None:
    assert SystemdCriticalCheck().compare(listener_ctx(), before) == []


def test_ephemeral_udp_ports_are_not_listeners() -> None:
    udp = TCP_HEAD + (
        "   3: 00000000:B021 00000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 777 2 0 0\n"
    )
    files = {
        **PROC_NET,
        "/proc/net/udp": udp,
        "/proc/sys/net/ipv4/ip_local_port_range": "32768\t60999\n",
    }
    sockets = listening_sockets(FakeSystem(files=files))
    assert "777" not in sockets  # udp/45089: a random port, new on every restart
    assert sockets["444"] == "udp/123"
