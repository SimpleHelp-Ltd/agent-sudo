# Validation — agent-sudo 1.0.5

Date: 2026-12-17. Release 1.0.5 stops treating sudo updates as a policy violation, removes the Ubuntu-only installation check, adds `agent-sudo update`, shows administrators the helper's actual failure reason, and updates serde/serde_json for RUSTSEC-2026-0649, -0650 and -0659. Grant tokens and the helper protocol are unchanged. Testing uses actual installed static binaries in disposable QEMU/KVM VMs, with no host filesystem mounts or development-host installation. This is implementer testing, not an independent audit.

## Exact tested binaries

```
agent-sudo        2ed1f0ef42015ce85502c69912cc41eb63a0748d3a12cdfda201e62ee6c41dfa
agent-sudo-helper c0ca066916489807ba28b8459ca46a19780bc962009e42a805ec706704dccd7d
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

Both Ubuntu VMs run the sudo security updates that disabled 1.0.4 installations (24.04 sudo `…24.04.4` → `.5`; 26.04 sudo-rs `0.2.13-0ubuntu1.2` → `.3`). Before the final run, 1.0.4 was reproduced failing after those updates with the misleading recipient message; 1.0.5 continued to issue grants and run commands after the update, after adding an unrelated sudoers file and after reinstalling sudo. A core check now asserts that grants keep working after a sudo policy change, and another that an administrator sees the helper's reason when an administrative operation fails. On Debian, commenting out the `/etc/sudoers.d` include made installation refuse with a message naming the cause and restore the previous working installation.

Existing checks cover actual sudo authentication, strict helper parsing, binary streams and descriptor hygiene, identity/state gates, revocation and maintenance races, delivery failure, rollback, logging exemptions and blocked readers. Root-injected state/ACL/link faults and malformed requests are deliberate fixtures. Real elapsed-expiry, ACPI suspend and SSH/reboot suites from earlier releases were not rerun for 1.0.5; no new evidence for those suites is claimed.

## Native and build checks

Nine Rust tests passed, including the fixed Base64url vector, v1/v2 verifier equivalence, malformed tokens, 20,000 deterministic protocol mutations and update version parsing. Formatting and clippy with warnings denied passed, and the crate builds with Rust 1.88 (the declared minimum); packaging uses Rust 1.97.1. `cargo audit` reported zero advisories for the locked dependencies on 2026-12-17 after updating serde 1.0.230 and serde_json 1.0.157. The existing musl libc time_t deprecation warning remains; the tested amd64 ABI is unchanged.

`agent-sudo update` was exercised against the live 1.0.4 bootstrap (nothing to do) and against a stub curl for newer, same and older versions, an unreadable version line, a download failure, exit-status propagation and temporary-directory cleanup. A real update between two published releases can only be tested after a release newer than 1.0.5 exists.

## Public delivery

Publish immutable package, matching allowlisted source, checksum and user-facing guides before changing the pinned HTTPS bootstrap. Public command tests are recorded separately after publication in docs/publication/1.0.5-*; this frozen report describes prepublication checks only. Earlier versioned assets remain unchanged. Installation and upgrades invalidate existing grants.

Public source and package documentation exclude internal publication history and local working/debug logs. No private credentials, runtime tokens, VM keys/images or build directories are release inputs. No independent security audit, exhaustive power-cut recovery or support for other architectures is claimed. See OPERATOR.md and SECURITY_REVIEW.md for the trust boundary and recovery instructions.
