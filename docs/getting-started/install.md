# Install

pydebuprep ships as a Debian package (`Architecture: all`) that works on every
[supported release](../index.md#supported-systems). Releases are published on
[GitHub](https://github.com/tolecnal/pydebuprep/releases) with a `SHA256SUMS` file
and a signed build-provenance attestation.

## With the GitHub CLI (recommended)

Download the latest release, check its checksum and provenance, and install it:

```sh
gh release download -R tolecnal/pydebuprep --pattern '*.deb' --pattern SHA256SUMS
sha256sum -c SHA256SUMS
gh attestation verify pydebuprep_*_all.deb -R tolecnal/pydebuprep
sudo apt install ./pydebuprep_*_all.deb
```

!!! note "Versions: 0.14.0 is followed by 0.15.1"
    There is no pydebuprep 0.15.0: its tag `v0.15.0` exists, but a test stopped its package
    from building, so nothing was published, and tags can't be moved. 0.15.1 holds what it
    was meant to.

`gh attestation verify` proves the package was built by this repository's release
workflow from a release tag, and not modified since. See
[Security and releases](../about/security.md).

## Without the GitHub CLI

```sh
VERSION=0.17.2
base=https://github.com/tolecnal/pydebuprep/releases/download/v$VERSION
wget $base/pydebuprep_${VERSION}_all.deb $base/SHA256SUMS
sha256sum -c SHA256SUMS && sudo apt install ./pydebuprep_${VERSION}_all.deb
```

Install with `apt` (not `dpkg -i`) so it pulls in `python3-yaml`.

## Recommended packages

| Package | Used by | Without it |
|---|---|---|
| `debsums` | [`debsums`](../checks/debsums.md) | that check is skipped |
| `needrestart` | [`needrestart`](../checks/needrestart.md) | that check is skipped |

Both are `Recommends:` of the package, so apt installs them by default.

!!! note "Ubuntu 26.04: install pending upgrades first"
    apt on 26.04 leaves recommended packages out, and only lists them, when installing them
    would also upgrade a package you have. Run `sudo apt update && sudo apt upgrade` before
    installing pydebuprep, or add them afterwards with
    `sudo apt install debsums needrestart`.

Other checks use the tool they inspect (`docker`, `pg_lsclusters`, `sshd`, …) and are
skipped on hosts where it isn't installed.

## Shell completion

The package installs tab completion for **bash**
(`/usr/share/bash-completion/completions/pydebuprep`, active when the
`bash-completion` package is installed) and **zsh**
(`/usr/share/zsh/vendor-completions/_pydebuprep`). Without the package, add one of
these to your shell's startup file:

=== "bash (~/.bashrc)"

    ```sh
    source <(pydebuprep completion bash)
    ```

=== "zsh (~/.zshrc, after compinit)"

    ```sh
    source <(pydebuprep completion zsh)
    ```

## What gets installed

| Path | Contents |
|---|---|
| `/usr/bin/pydebuprep` | the command |
| `/usr/share/man/man1/pydebuprep.1.gz` | the manual page |
| `/usr/share/doc/pydebuprep/examples/pydebuprep.conf` | a commented [example configuration](../configuration/index.md) |
| `/var/lib/pydebuprep/snapshots/` | where snapshots go (mode 0700, root only) |

pydebuprep reads `/etc/pydebuprep.conf` if you create one; the package doesn't
install it.

## Uninstall

```sh
sudo apt purge pydebuprep    # also removes /var/lib/pydebuprep and its snapshots
```

`apt remove` keeps the snapshots.
