# Operator guide

[Public guide and downloads](https://simple-help.com/tools/agent-sudo). Releases 1.0.4 and later print this guide URL in help and terminal handoffs. Earlier 1.0.3 handoffs use a compatibility forwarding URL.

Run `agent-sudo --help` or `agent-sudo -h` for a terminal guide for agents and administrators.

## Trust and support

This grants full root authority to a trusted operator. No saved administrator password. Tokens are bearer credentials bound to a Linux account, host and current boot. Other processes using that UID may inspect token input/memory; separate accounts improve operational separation. Future command admissions stop at expiry, revocation and reboot. Existing root commands, descendants and root shells continue, and root can establish permanent access. Existing sudo permissions/caches are independent. There is no network service or command allowlist.

agent-sudo runs on Linux amd64 with systemd, using traditional sudo or sudo-rs. It needs `/usr/bin/sudo`, `/usr/sbin/visudo`, `/usr/sbin/runuser`, `/usr/bin/systemctl` and `/etc/machine-id`, and the main sudoers file must include `/etc/sudoers.d` (Arch Linux ships that line commented out; the installer refuses and rolls back if the managed rule is not applied). From 1.0.5 there is no distribution or release check, no sudo version allowlist and no check of other sudoers content: sudo security updates and unrelated policy edits do not disable agent-sudo or existing grants. Traditional sudo uses a command-scoped I/O logging exemption for the helper; all other audit and sudo permissions are retained. sudo-rs 0.2.13 has no I/O logger and rejects its configuration options. Host tracing, PAM customizations, eBPF/audit capture and privileged debugging remain outside the tool's secrecy guarantee. If you deliberately add a later sudoers rule that re-enables I/O logging for the helper, tokens are recorded in root-only sudo I/O logs.

## For administrators: install and grant

Use only the offline versioned package from a trusted build. Verify its archive checksum through a trusted channel; a checksum delivered with untrusted code is not a signature. Start in disposable VMs and keep an independent administrator session open.

```sh
sha256sum -c agent-sudo-1.0.5-linux-amd64.tar.gz.sha256
tar -xzf agent-sudo-1.0.5-linux-amd64.tar.gz
sudo ./install.sh
```

Installation is machine-wide with no recipient options. An administrator subsequently selects an existing non-root account using `agent-sudo USERNAME MINUTES`; no prior registration is needed. Give the resulting token privately to that account. Installer requires normal root authorization, freezes payload bytes, validates file ownership/ACLs, detects unmanaged/modified files, disables admissions and invalidates grants under the stable maintenance lock, atomically replaces managed files, validates actual sudoers and probes transport, starts the cleanup timer and commits a new generation last. The only passwordless rule permits four exact recipient helper operations for local accounts; each independently requires a live grant before READY, and execution additionally requires its secret token. No administrative operation is granted by this rule. Run `agent-sudo update` (1.0.5 and later) or the same installer for upgrades; **all existing grants become unusable**. `agent-sudo update` downloads the published bootstrap once into a private temporary directory, compares its pinned `agent_sudo_version` with the installed version and runs that same file only when it is newer; `agent-sudo update --check` reports without changing anything. Nothing updates automatically. Detectable failed installations restore prior managed files/configuration, without resurrecting old grants. A power loss may leave installation disabled or a partial set requiring manual recovery; do not treat this as a cross-file atomic filesystem transaction.

The helper is a root-owned compiled executable, never a script loaded from a checkout. It is mode 0755, without setuid. The tool does not modify SSH or unrelated sudoers files.

## For administrators: issue access

```sh
agent-sudo agent 60                   # Existing recipient, 1–1440 minutes
agent-sudo agent                      # Prompts for minutes (default 10)
agent-sudo                            # Prompts; Enter accepts current account and 10 minutes
agent-sudo grant --user agent --minutes 60  # Compatible explicit syntax
```

The grant requests fresh sudo authentication using `sudo -k` with a command; the app does not prompt for, handle or save an administrator password. Passwordless administrator policy may not challenge. Token stdout is intentionally secret; do not redirect to logs, paste into shell commands, or capture terminal output in a recording session. Metadata/revocation instructions go to stderr. The grant output shows the account, local expiry time with timezone and administrative revocation command. In a terminal it says `Copy and paste this line to your agent:` followed by a single 53-character line: `simple-help.com/agent-sudo TOKEN`. The actual token replaces `TOKEN`; the first word is the guide URL. Agents should fetch only that URL and never put the token in a URL or web request. Releases 1.0.4–1.0.5 print `see: https://simple-help.com/tools/agent-sudo | TOKEN`. The internal machine-id is available in status metadata. When stdout is redirected, it contains only the token plus a newline; explanations go to stderr. Blank prompted values select the calling account (resolved from the real UID) and 10 minutes. The hidden run prompt is `Access token (hidden):`.

## For agents: use granted access

Receive the token privately from your administrator; you never need the administrator password.

```sh
agent-sudo run -- /usr/bin/id </dev/null
agent-sudo run -- /bin/cat < input.bin > output.bin
agent-sudo run -- /bin/sh -c 'explicit shell command' </dev/null
agent-sudo status
agent-sudo revoke GRANT-ID
agent-sudo revoke --all
agent-sudo admin list
agent-sudo admin revoke GRANT-ID
agent-sudo revoke all  # Revoke grants issued by the calling administrator
```

Run has no PTY or terminal emulation; redirect command stdin. Its hidden prompt uses `/dev/tty`. A nonsecret preflight checks active identity-bound grant/policy before asking for a token. The actual run checks again before receiving the token, avoiding a privileged helper waiting while a human types. `--key-fd N` reads one newline-terminated (or EOF-terminated) token, closes that descriptor before actual run sudo, and keeps command stdin independent. No positional key, token environment variable, automatic plaintext key file, fallback elevation, user-selected root environment or cwd.

Root programs get real/effective/saved UID/GID 0, empty supplementary groups, `/root` cwd, umask 077, fixed HOME/USER/LOGNAME/SHELL/PATH/LANG, core limit zero, and only intended stdin/stdout/stderr. Executables must be absolute. Arguments must be UTF-8 without NUL (<=256, <=4096 bytes each, <=32768 bytes total, also subject to 64 KiB encoded header). Shell expansion occurs only when an explicit shell is requested.

Streams are binary and bounded, with backpressure. SIGINT/TERM/HUP to the frontend forward through sudo to the foreground child process group. A framed signal request is also supported by the helper. Foreground disconnect triggers best-effort termination; deliberately detached root work cannot be contained. After the leader exits, idle inherited output pipes close after a two-second grace period; buffered output still drains under backpressure. Continuously writing descendants may keep streams active; background jobs should redirect their streams. Full terminal apps/editors/GUI programs are unsupported.

Child exits propagate, signals map to 128+signal; tool errors return 125. Because an actual child may also exit 125, automation should use `--result-fd N`. That separate descriptor receives exactly one final JSON object: `{"kind":"exit","code":125,"signal":null}` versus `{"kind":"error","message":"..."}`. Child stdout/stderr never enter it. The descriptor must differ from `--key-fd` and be >=3. `--json-result` writes a convenience final object to stderr; arbitrary child stderr can resemble it, so it is not the unambiguous automation channel. Loss of the final helper frame or a sudo failure is never command success.

## SSH token delivery (tested)

Python owns the token in memory; shell history, command arguments, environment and files never contain it. SSH host-key/authentication policy must already be configured. This needs no extra descriptor preserved by sudo:

```sh
python3 - <<'PY'
import getpass, subprocess
key = getpass.getpass('Agent token: ')
subprocess.run([
    'ssh', 'agent@backup-host',
    'exec agent-sudo run --key-fd 3 -- /usr/bin/id 3<&0 </dev/null'
], input=(key + '\n').encode(), check=True)
PY
```

The remote shell duplicates SSH input to frontend fd 3 and uses `/dev/null` for command stdin. The frontend consumes/closes fd 3; the helper receives a framed request over normal sudo stdin. Do not embed the key in `ssh` command strings or shell variables under `set -x`. This example intentionally uses no command input; sending a token and separate binary stdin over one SSH stream would need a separate trusted framing wrapper.

## State and lifecycle

`/run/agent-sudo` is root 0700; grant records are 0600 with single links, no symlinks/extended ACLs. Only a SHA-256 verifier is stored. New tokens (1.0.6+) are 26 characters of lowercase Crockford base32 (`0-9` and `a-z` without `i`, `l`, `o`, `u`), each chosen uniformly at random: a 130-bit secret. Input is case-insensitive and maps `o` to `0` and `i`/`l` to `1`. The token carries no grant ID; the nonsecret 128-bit grant ID is derived as the first 16 bytes of SHA-256(`agent-sudo grant id v3\0` + token), so the helper finds the grant directly. `v2.` tokens (64 unpadded Base64url characters encoding a 16-byte ID and 32-byte secret, 67 characters total) and legacy `v1.ID.SECRET` tokens from earlier releases are still accepted. Account UID/GID/name/installation generation, machine ID, boot ID and CLOCK_BOOTTIME expiry are checked on admission. Suspension counts; wall time affects display only. Same-name/same-UID/GID account recreation is not reliably detectable: revoke all grants before account changes.

An exclusive stable lock orders admission, issuance, revocation, cleanup and maintenance. Admission ordered before revoke/expiry may start later or continue; later admissions fail. No command-lifetime lock. A five-second header deadline applies only once the helper is ready; <=32 pending helpers globally, <=4 per UID bucket (UID modulo 128, colliding UIDs share capacity), <=128 grants, bounded listings and 10/min denial audit messages. Under concurrent load an operation, including revocation, may return busy/tool failure before admission; retry or use the independent administrator path. Once revocation succeeds, later admissions fail. Sudo's own launch/authentication resource use is still subject to OS limits, not a complete DoS defense. New grants never extend or invalidate unrelated grants. Registration is represented by live grant records, so there is no persistent recipient list to grow stale. Account deletion or changes to name/UID/GID cause denial; cleanup removes observed invalid records. Identical identity recreation between checks cannot be detected: revoke before account deletion/reuse. After the last live grant ends, recipient status/revocation operations are denied; administrators can still list/revoke. Stop cleanup if needed: expiry enforcement does not depend on it.

The frontend acknowledges successful token output. Detectable write failure or missing acknowledgment revokes the grant. A crash after acknowledgment or uncertain delivery may leave a live grant; list/revoke it (or revoke-all). Lost secrets cannot be recovered. Token/verifier deletion is not secure erasure. RAM can be captured by root; key buffers are zeroized where practical, core dumps disabled, but swap/privileged debugging cannot be ruled out.

Audit events contain operation, grant ID, actor/recipient UID, timestamps and executable path; not argv or streams. Denial logs are rate limited and do not describe submitted secrets. Routine logs contain no raw tokens or verifiers. Operators must inspect external recording/tracing policy separately.

## Remove and independent recovery

```sh
sudo ./uninstall.sh
# or:
sudo /usr/local/libexec/agent-sudo-helper uninstall
```

Removal disables control and the recipient rule first, validates remaining sudoers, stops/disables cleanup, removes runtime state and only owned managed files. It retains a root-only disabled `/var/lib/agent-sudo` control/lock tombstone: never unlink the live lock while old helpers may exist. Other sudo access is preserved.

If files were modified, normal removal/upgrade deliberately refuses to overwrite them. From an **independent administrator session**, remove `/etc/sudoers.d/agent-sudo` first, run the installed `visudo -c`, disable/stop `agent-sudo-cleanup.timer`, mark `/var/lib/agent-sudo/config` disabled (or remove config), remove `/run/agent-sudo`, then remove the managed binaries, units and tmpfiles config below and run `systemctl daemon-reload`. Preserve `/var/lib/agent-sudo/lock` and its directory until every old helper has exited. Do not delete unrelated sudoers policy or replace `/etc/sudoers`.

Managed paths: `/usr/local/bin/agent-sudo`, `/usr/local/libexec/agent-sudo-helper`, `/etc/sudoers.d/agent-sudo`, `/etc/systemd/system/agent-sudo-cleanup.{service,timer}`, `/etc/tmpfiles.d/agent-sudo.conf`; control/manifest/lock under `/var/lib/agent-sudo`. If root work created persistence, removing this application does not revoke that independent access.

`agent-sudo revoke all` requests fresh sudo authorization and revokes every stored grant whose creator UID matches the calling account, across all recipients. It works even if you have no grant yourself and succeeds if there are no matching grants. Grants issued by other administrators remain valid, including those issued to you. Use it without a leading `sudo` to retain your own issuer identity; `sudo agent-sudo revoke all` selects root-issued grants. Creator identity uses the recorded numeric UID; revoke before reusing administrator UIDs. The existing `agent-sudo revoke --all` retains its separate recipient meaning: relinquish grants issued **to** your account. Already admitted commands can continue. Upgrading invalidates existing grants.
