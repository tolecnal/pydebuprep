"""systemd-failed against a snapshot: what an upgrade stopped, and what it only moved."""

from __future__ import annotations

from typing import Any

from pydebuprep.checks._systemd import ACTIVE_SERVICES, ENABLED_SERVICES
from pydebuprep.checks.base import Context
from pydebuprep.checks.systemd_failed import SystemdFailedCheck
from pydebuprep.model import Finding, Severity
from pydebuprep.osinfo import detect_os

from .helpers import OS_RELEASES, titles
from .test_systemd_critical import UnitsSystem, unit

STOPPED = unit(ActiveState="inactive", SubState="dead")


def compare(
    before: Any,
    units: dict[str, dict[str, str]] | None = None,
    active: str = "",
    enabled: str = "",
    **opts: Any,
) -> list[Finding]:
    """What the check says with UNITS as they are now; a unit not in them doesn't exist."""
    system = UnitsSystem(
        units or {},
        files={"/etc/os-release": OS_RELEASES["trixie"]},
        commands={ACTIVE_SERVICES: active, ENABLED_SERVICES: enabled},
    )
    return SystemdFailedCheck(opts).compare(Context(system, detect_os(system)), before)


def test_service_no_longer_active() -> None:
    (f,) = compare(
        ["cron.service", "postgresql@15-main.service"],
        {"postgresql@15-main.service": STOPPED},
        active="cron.service loaded active running Regular background program processing daemon\n",
    )
    assert (f.severity, f.title) == (
        Severity.WARNING,
        "postgresql@15-main.service was active before the upgrade but is not now",
    )
    assert f.remediation[-1] == "sudo systemctl enable --now postgresql@15-main.service"


def test_service_no_longer_enabled() -> None:
    fs = compare(
        {"active": [], "enabled": ["backup.service", "cron.service"]},
        {"backup.service": unit(UnitFileState="disabled")},
        enabled="cron.service enabled enabled\n",
    )
    assert [(f.severity, f.title) for f in fs] == [
        (Severity.WARNING, "backup.service was enabled before the upgrade but is not now")
    ]


def test_many_services_are_grouped() -> None:
    names = [f"s{i}.service" for i in range(7)]
    assert titles(compare(names, dict.fromkeys(names, STOPPED))) == [
        "7 services were active before the upgrade but are not now"
    ]


def test_nothing_lost_asks_systemd_nothing_more() -> None:
    row = "cron.service loaded active running x\n"
    assert compare(["cron.service"], active=row) == []


def test_service_that_no_longer_exists_is_not_to_be_enabled() -> None:
    (f,) = compare({"active": ["nginx.service"], "enabled": ["cron.service"]},
                   enabled="cron.service enabled enabled\n")  # fmt: skip
    assert f.severity is Severity.WARNING
    assert f.title == "nginx.service was active before the upgrade but is not now"
    assert "no longer exists" in f.detail
    assert f.remediation == ["systemctl list-unit-files 'nginx*'"]


# --- units systemd itself dropped ------------------------------------------------------


def test_units_systemd_dropped_are_only_information() -> None:
    # Debian 13 and Ubuntu 26.04 have no systemd-update-utmp.service.
    (f,) = compare(
        {"active": ["systemd-update-utmp.service"], "enabled": ["cron.service"]},
        enabled="cron.service enabled enabled\n",
    )
    assert (f.severity, f.title) == (
        Severity.INFO,
        "1 service of systemd's own is gone from this release",
    )
    assert f.evidence == ["systemd-update-utmp.service"]
    assert f.remediation == []


def test_enabled_systemd_service_that_is_gone_is_still_a_warning() -> None:
    # Someone relied on it: systemd-resolved is a package of its own since Debian 12.
    both = ["systemd-resolved.service"]
    fs = compare({"active": both, "enabled": both})
    assert [f.severity for f in fs] == [Severity.WARNING, Severity.WARNING]


def test_gone_systemd_service_warns_if_the_snapshot_lacks_enabled_services() -> None:
    (f,) = compare(["systemd-resolved.service"])
    assert f.severity is Severity.WARNING


def test_stopped_systemd_service_is_still_a_warning() -> None:
    (f,) = compare(
        {"active": ["systemd-networkd.service"], "enabled": ["cron.service"]},
        {"systemd-networkd.service": STOPPED},
        enabled="cron.service enabled enabled\n",
    )
    assert f.severity is Severity.WARNING


# --- services that run only on the first boot after /usr was updated ---------------------

FIRST_BOOT = (
    "ldconfig.service",
    "systemd-hwdb-update.service",
    "systemd-journal-catalog-update.service",
    "systemd-sysusers.service",
    "systemd-update-done.service",
)
SKIPPED = {**STOPPED, "UnitFileState": "static", "ConditionResult": "no"}


def test_first_boot_services_that_systemd_skipped_are_not_lost() -> None:
    assert compare([*FIRST_BOOT], dict.fromkeys(FIRST_BOOT, SKIPPED)) == []


def test_first_boot_service_that_is_stopped_otherwise_is_a_warning() -> None:
    # Started, or never tried: systemd didn't decide that it has nothing to do.
    for state in ({**SKIPPED, "ConditionResult": "yes"}, {**SKIPPED, "ConditionTimestamp": ""}):
        (f,) = compare(["ldconfig.service"], {"ldconfig.service": state})
        assert f.severity is Severity.WARNING


def test_other_services_skipped_by_a_condition_still_warn() -> None:
    # Its condition may name a file that the upgrade moved.
    (f,) = compare(["backup.service"], {"backup.service": SKIPPED})
    assert f.severity is Severity.WARNING


# --- SSH through a socket (Ubuntu 22.04 to 24.04) --------------------------------------

SSH = {"active": ["ssh.service"], "enabled": ["ssh.service"]}
SSH_ON_DEMAND = unit(ActiveState="inactive", UnitFileState="disabled", TriggeredBy="ssh.socket")


def test_ssh_moved_to_its_socket_is_only_information() -> None:
    (f,) = compare(SSH, {"ssh.service": SSH_ON_DEMAND, "ssh.socket": unit()})
    assert (f.severity, f.title) == (
        Severity.INFO,
        "ssh.service now starts on demand, through ssh.socket",
    )
    assert f.remediation == []


def test_ssh_with_its_socket_down_is_a_warning() -> None:
    fs = compare(SSH, {"ssh.service": SSH_ON_DEMAND, "ssh.socket": STOPPED})
    assert [(f.severity, f.title) for f in fs] == [
        (Severity.WARNING, "ssh.service was active before the upgrade but is not now")
    ]


def test_ssh_with_a_socket_that_wont_start_at_boot_is_a_warning() -> None:
    socket = unit(UnitFileState="disabled")
    fs = compare(SSH, {"ssh.service": SSH_ON_DEMAND, "ssh.socket": socket})
    assert [(f.severity, f.title) for f in fs] == [
        (Severity.WARNING, "ssh.service was enabled before the upgrade but is not now")
    ]


def test_other_services_behind_a_socket_still_warn() -> None:
    # docker.socket answers, but no container runs until something asks Docker.
    (f,) = compare(
        ["docker.service"],
        {
            "docker.service": unit(ActiveState="inactive", TriggeredBy="docker.socket"),
            "docker.socket": unit(),
        },
    )
    assert f.severity is Severity.WARNING


def test_ignored_units_are_left_out_of_the_comparison() -> None:
    assert compare(["a.service"], {"a.service": STOPPED}, ignore_units=["a.*"]) == []
