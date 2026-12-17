# Validation — agent-sudo 1.0.6

Date: 2026-12-17. Release 1.0.6 shortens grant tokens to 26 lowercase base32 characters (130-bit secret, grant ID derived from the token) and the terminal handoff line to `simple-help.com/agent-sudo TOKEN` (53 characters). v2 and v1 tokens remain accepted. Everything else is unchanged from 1.0.5, which stopped treating sudo updates as a policy violation, removed the Ubuntu-only installation check and added `agent-sudo update`. Testing uses actual installed static binaries in disposable QEMU/KVM VMs, with no host filesystem mounts or development-host installation. This is implementer testing, not an independent audit.

## Exact tested binaries

```
agent-sudo        95b0ca6bd3c25fb46808b5a4b1b78e1167641dded727ea3aa12f0ad500c9c98e
agent-sudo-helper a9f8e9a9f322acfa424c817877128254c3b3b159eff3dba89f09c67669bcdde4
```

Both binaries reproduced byte-for-byte from a relocated source directory with an independent target directory, locked offline dependencies, Rust 1.97.1 and the x86_64-unknown-linux-musl target. Release packaging enforces these exact hashes. Archive hashes are recorded alongside the archives.

## Installed-binary checks

| Suite | Ubuntu 24.04.5 | Ubuntu 26.04.1 | Debian 13.8 | Fedora 45 |
|---|---:|---:|---:|---:|
| sudo | 1.9.15p5-3ubuntu5.24.04.5 | sudo-rs 0.2.13-0ubuntu1.3 | 1.9.16p2-3+deb13u5 | 1.9.17p2 (SELinux enforcing) |
| Core | 66 pass | 66 pass | 66 pass | 66 pass |
| Creator-scoped revocation | 11 pass | 11 pass | 11 pass | 11 pass |
| Extended | 21 pass | 21 pass | 21 pass | 21 pass |
| Dynamic workflow / migration | 15 pass | 15 pass | 12 pass | 12 pass |
| Lifecycle | 2 pass | 2 pass | 2 pass | 2 pass |
| Total | 115 | 115 | 112 | 112 |

454 checks passed against the exact binaries above; stored results verify the installed binary hashes for every suite. The three upgrade-from-earlier-release checks run only on Ubuntu, because releases before 1.0.5 refuse to install elsewhere.

The real SSH, reboot and removal suite (`tests/vm/reboot_ssh.py`) also passed 40/40 across the four VMs: token delivery over a new SSH session on descriptor 3 with no token in argv, environment, history, journal or files; a new session still needing the token; real reboots dropping grants; a preboot record restored after reboot still denied; tokens denied on another host; and uninstall serialization and preservation of unrelated sudo policy. It derives grant IDs from the new short tokens.

Token-format checks: the core suite admits a fresh 26-character token in lower and upper case, rejects it for another account and rejects malformed variants (extra or missing character, `u`, `-`, `_`, `v3.` and `see:` prefixes). Root then installs a grant record for a v2 token with the existing verifier; both its v2 and v1 spellings admit, another account is denied, malformed v2 variants are rejected, and revoking that ID stops both. The dynamic suite parses the real PTY grant output, asserts the single 53-character `simple-help.com/agent-sudo TOKEN` line and no `see:`, and asserts redirected output is exactly 26 characters plus a newline.

The sudo packages are those that disabled 1.0.4 installations, as in the 1.0.5 run (24.04 sudo `…24.04.5`; 26.04 sudo-rs `0.2.13-0ubuntu1.3`). Existing checks cover actual sudo authentication, strict helper parsing, binary streams and descriptor hygiene, identity/state gates, revocation and maintenance races, delivery failure, rollback, logging exemptions and blocked readers. Root-injected state/ACL/link faults and malformed requests are deliberate fixtures. Real elapsed-expiry and ACPI suspend suites from earlier releases were not rerun; no new evidence for those suites is claimed.

## Native and build checks

Ten Rust tests passed, including a fixed SHA-256 vector for the derived grant ID, case and Crockford-alias normalization, malformed short tokens, the fixed Base64url vector, v1/v2 verifier equivalence, 20,000 deterministic protocol mutations and update version parsing. Formatting and clippy with warnings denied passed, and the crate builds with Rust 1.88 (the declared minimum); packaging uses Rust 1.97.1. `cargo audit` reported zero advisories for the locked dependencies on 2026-12-17. The existing musl libc time_t deprecation warning remains; the tested amd64 ABI is unchanged.

`agent-sudo update` was exercised against the live 1.0.4 bootstrap (nothing to do) and against a stub curl for newer, same and older versions, an unreadable version line, a download failure, exit-status propagation and temporary-directory cleanup. 1.0.6 is the first release that a published 1.0.5 can update to; that real update is recorded with the public delivery evidence.

## Public delivery

Publish immutable package, matching allowlisted source, checksum and user-facing guides before changing the pinned HTTPS bootstrap. Public command tests are recorded separately after publication in docs/publication/1.0.6-*; this frozen report describes prepublication checks only. Earlier versioned assets remain unchanged. Installation and upgrades invalidate existing grants.

Public source and package documentation exclude internal publication history and local working/debug logs. No private credentials, runtime tokens, VM keys/images or build directories are release inputs. No independent security audit, exhaustive power-cut recovery or support for other architectures is claimed. See OPERATOR.md and SECURITY_REVIEW.md for the trust boundary and recovery instructions.
