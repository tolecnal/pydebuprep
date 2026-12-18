# systemd-failed — Failed systemd units

The first thing to look at after any upgrade: units systemd tried to start and
couldn't.

<!-- facts: systemd-failed -->

## What it checks

- Units in the `failed` state.
- With a snapshot: services that were **active** or **enabled** before and aren't
  now. Two changes a release makes on purpose are told apart: SSH started through
  `ssh.socket` (Ubuntu 22.10 and later), and systemd's own services that the new
  release no longer has, such as `systemd-update-utmp.service`. Services of systemd
  that run only on the first boot after `/usr` was updated (`ldconfig.service`,
  `systemd-sysusers.service` and the like) aren't reported when systemd skipped them
  for having nothing to do.

## Findings

| Severity | Finding | What to do |
|---|---|---|
| critical | Unit *name* failed | `systemctl status UNIT`, `journalctl -u UNIT -b`. |
| warning | *service* was active / enabled before the upgrade but is not now | `systemctl status SERVICE`; `sudo systemctl enable --now SERVICE` if you still need it. If the unit no longer exists, `systemctl list-unit-files 'NAME*'`: it may have a new name. More than five are grouped into one finding. |
| info | `ssh.service` now starts on demand, through `ssh.socket` | Nothing: the socket listens and is enabled. |
| info | *N* services of systemd's own are gone from this release | Nothing. Only services that weren't enabled before; an enabled one that is gone is a warning. |

## Compared with a snapshot

The snapshot records active and enabled services.

## Commands it runs

```sh
systemctl list-units --state=failed --no-legend --plain --no-pager
systemctl list-units --type=service --state=active --no-legend --plain --no-pager
systemctl list-unit-files --type=service --state=enabled --no-legend --no-pager
systemctl show --property=Id,Names,LoadState,ActiveState,SubState,UnitFileState,ConditionResult,ConditionTimestamp,TriggeredBy,Requires,BindsTo,ControlGroup -- UNIT...
```

The last only for services that were active or enabled before and aren't now.

## Limitations

- A service that was stopped on purpose shows up in the comparison: the check can't
  know your intentions. Use `ignore_units` for units that are expected to come and
  go.
- Other services that wait behind a socket still show up when they stop: a listening
  `docker.socket` starts no containers until something asks Docker.
- Without systemd (for example in a container) the check is skipped.
- A unit can be active without working; see
  [`systemd-critical-services`](systemd-critical-services.md).

<!-- options: systemd-failed -->
