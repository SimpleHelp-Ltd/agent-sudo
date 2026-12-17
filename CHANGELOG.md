# Changelog

## 1.0.6 — 2026-12-17

- Published six immutable downloads and updated the checksum-pinned bootstrap on tools.simplehelp.io under its previous hash, after the website owner added the `simple-help.com/agent-sudo` short-link redirect. 84 actual public checks passed (21 each on Ubuntu 24.04/26.04, Debian 13, Fedora 45), including a new public-suite check of a real `agent-sudo update` from the published 1.0.5 package to published 1.0.6. Receipts and results in docs/publication/1.0.6-*.
- Mirrored the release on GitHub (`v1.0.6`, assets hash-matched to tools.simplehelp.io) and updated the simple-help.com agent-sudo guide, temporary-sudo guide and llms-full.txt for the new handoff line and 1.0.6 downloads (website commit 40c9058).
- Docs fix after freezing: the 1.0.6 package's README still said "Current release: 1.0.5" and the operator guide's install example named the 1.0.5 archive; corrected in the checkout for the next release.
- Shorter handoff line. Terminal grant output is now `simple-help.com/agent-sudo TOKEN`, 53 characters, so it fits on one line of a 59-column phone terminal (1.0.5 printed 115 characters: `see: https://simple-help.com/tools/agent-sudo | v2.…`). The `simple-help.com/agent-sudo` short URL redirects to the guide. Redirected stdout is still the token alone.
- New 26-character tokens: lowercase Crockford base32 (`0-9a-z` without `i`, `l`, `o`, `u`; no `-` or `_` for terminals to break on), each character uniformly random, giving a 130-bit secret. Input is case-insensitive and accepts Crockford's `o`→`0`, `i`/`l`→`1` aliases. The token no longer carries the grant ID: the helper derives it as the first 16 bytes of SHA-256(`agent-sudo grant id v3\0` + token), so lookup stays direct. Verifier, grant record format, revocation by ID and audit logging are unchanged. v2 and legacy v1 tokens are still accepted.
- Tests: new native known-answer test for the derived ID, aliases and malformed inputs (10 native tests). VM tests parse the new handoff line, assert its 53-character length and the absence of `see:`, check case-insensitive admission, and install a v2 grant record as root to prove v2 and v1 tokens still admit and revoke together. The SSH/reboot suite derives grant IDs from short tokens.

## 1.0.5 — 2026-12-17

- Published six immutable downloads and updated the checksum-pinned bootstrap on tools.simplehelp.io under its previous hash; all public hashes verified. 76 actual public-install checks passed (19 each on Ubuntu 24.04/26.04, Debian 13, Fedora 45). Receipts and results in docs/publication/1.0.5-*.
- Mirrored the release on GitHub (`v1.0.5`, assets hash-matched to tools.simplehelp.io) and updated the simple-help.com agent-sudo guide, tools hub and temporary-sudo guide for 1.0.5 and Linux-wide support.
- Stop failing after sudo updates. 1.0.4 hashed sudo, visudo and every sudoers file at install and refused all grants and commands whenever any of them changed, so a routine Ubuntu sudo security update (for example 1.9.15p5-3ubuntu5.24.04.4 → .5) disabled every installation until an administrator reinstalled. Sudo is now treated as a maintained interface that is not under attack: removed the sudo version allowlist, the sudoers content scan and the runtime policy seal. Install still runs `visudo -c` and the nonsecret transport probe. Config schema is now 3; installing 1.0.5 invalidates earlier grants as usual.
- Removed the Ubuntu 24.04/26.04 restriction from the installer and the bootstrap. Install now checks only what agent-sudo uses: running systemd, `/usr/bin/sudo`, `/usr/sbin/visudo`, `/usr/sbin/runuser`, `/usr/bin/systemctl` and `/etc/machine-id`, naming any missing one. It also confirms with `sudo -l -U nobody` that sudo applies the managed rule to an ordinary account, because the root-run transport probe passes even when the main sudoers file does not include `/etc/sudoers.d` (as on a default Arch install); otherwise it rolls back. Linux amd64 remains a requirement of the published binaries.
- Added `agent-sudo update` and `agent-sudo update --check`. Run as an administrator, it downloads the published bootstrap from https://tools.simplehelp.io/agent-sudo/install.sh into a private temporary directory, reads its single `agent_sudo_version=X.Y.Z` line and, only if that is newer than the installed version, runs that same downloaded file. The bootstrap verifies the pinned package hash and invokes the offline installer through sudo, exactly as the one-line install does, so existing grants are invalidated. Same, older or unreadable published versions change nothing. agent-sudo still never updates itself or checks for updates automatically. `update` is now a reserved word: an account literally named `update` needs `agent-sudo grant --user update --minutes N`. Releases before 1.0.5 lack the command; update them with the one-line installer.
- Updated serde 1.0.229 → 1.0.230 (1.0.229 was yanked) and serde_json 1.0.154 → 1.0.157 for RUSTSEC-2026-0649, RUSTSEC-2026-0650 and RUSTSEC-2026-0659, published 2026-12-06. The helper parses client requests with serde_json into strict typed structs within a 64 KiB frame. Third-party notices updated; licence texts are unchanged. `cargo audit` is clean and the crate still builds with Rust 1.88.
- Administrators now see the helper's actual reason when a grant or admin command fails (for example `Administrative operation failed: installation disabled or invalid`) instead of the recipient message "Your grant may have expired or been revoked". Recipient operations keep the generic message.
- VM tests: reproduced the failure with 1.0.4 after the real pending Ubuntu sudo / sudo-rs updates on 24.04 and 26.04, verified 1.0.5 after the update, after an unrelated sudoers edit and after a sudo reinstall. Replaced the policy-change-denies check with one asserting grants keep working, removed the two install-rejects-recording-policy checks and the check that the helper refuses after its own sudoers rule is deleted while the account has separate `NOPASSWD: ALL` (such an account is already root), and added an admin error-reason check. All five installed-binary suites (core, revoke_created, extended, dynamic, lifecycle) pass: 115/115 on Ubuntu 24.04 with updated sudo 1.9.15p5-3ubuntu5.24.04.5, 115/115 on Ubuntu 26.04 with updated sudo-rs 0.2.13-0ubuntu1.3, and 112/112 on each of Debian 13.8 (sudo 1.9.16p2) and Fedora 45 (sudo 1.9.17p2, SELinux enforcing). The three upgrade-from-old-release checks run only on Ubuntu, because releases before 1.0.5 refuse to install elsewhere. VM tests now find the administrator group (`sudo` or `wheel`) instead of assuming GID 27, and the lab can boot Debian and Fedora images. A manual Debian check confirmed install refuses with the new message and restores the previous installation when `/etc/sudoers.d` is not included. The public-bootstrap check that refused non-Ubuntu systems now asserts they pass the platform checks. Nine native tests (including version and bootstrap-version parsing) and clippy pass. `agent-sudo update` was exercised against the live bootstrap (1.0.4 published: nothing to do) and against a stub curl for newer/same/older versions, an unreadable version line, a download failure, exit-status propagation and temporary-directory cleanup.

## 1.0.4 — 2026-11-16

- Publish six immutable downloads and the checksum-pinned bootstrap on tools.simplehelp.io; verify all public hashes and pass 38 actual public-install/grant/failure checks in the two Ubuntu VMs. Preserve older release files and mirror this release on GitHub.

- Validate the exact static binaries with eight native tests, 230 installed-VM checks, lint, dependency audit and identical relocated-source reproduction. Update release harness versions and operator examples.

- Refresh the README with prominent SimpleHelp guide/download links, an administrator/recipient quick start, current-release distinctions and local build instructions; correct stale operator archive examples and generalise private operational references.

- Retire the old tools-host information page with a verified minimal forwarding page so existing handoff URLs reach the new guide.
- Point terminal handoffs, CLI help and current documentation to https://simple-help.com/tools/agent-sudo; keep installers and versioned downloads on tools.simplehelp.io. Existing 1.0.3 binaries retain their historical URL until upgraded.

- Applied Apache-2.0 to the current original source/documentation with SimpleHelp attribution, source licence headers, and licence/attribution/dependency notices in release archives; existing releases remain unchanged.
- Reviewed reachable Git history, tracked files and public release inputs; detailed review records remain local.

## Website — 2026-11-04

- Redesigned `website/agent-sudo.html` for readability: administrator/agent entry choices, numbered steps, command tables, a prominent root-access warning and collapsible secondary details. Same install command, copy behavior, downloads, hash and SimpleHelp styling; local and live browser checks pass. Published to tools.simplehelp.io on 2026-11-04 (receipt `docs/publication/1.0.3-page-redesign-receipt.json`).

## 1.0.3 — 2026-11-04

- Terminal grant output says `Copy and paste this line to your agent:` followed by `see: https://tools.simplehelp.io/agent-sudo.html | TOKEN`. Redirected stdout remains token-only.
- Issue compact 67-character v2 Base64url tokens, preserving 128-bit grant IDs, 256-bit secrets and all authorization checks. Accept existing v1 tokens with the same verifier; installation still invalidates prior grants.
- Passed 230 installed-binary VM checks, eight native/parser tests, lint/MSRV/dependency checks and identical relocated-source reproduction. Publish reviewed user-facing documentation with internal publication history excluded from new archives; clear generated staging contents before packaging to prevent stale files.
- Update the optional SSH/reboot harness to decode v2 grant IDs. This test-only follow-up is later than the frozen release source snapshot.
- Published the immutable release, pinned installer and page through SH Website. Passed 38 actual public installation checks plus live browser/clipboard/layout/download verification; earlier versioned assets remain unchanged.

## 1.0.2 — 2026-11-03

- Expand command-line help with agent and administrator instructions, safe token input, examples and automation options; add the `-h` shortcut. Passed 128 core VM checks and installed help checks. The public installer selects 1.0.2; public installation checks passed in both Ubuntu VMs. See docs/PUBLISHING.md.

## 1.0.1 — 2026-11-02

- Add `agent-sudo revoke all` to revoke grants issued by the calling administrator across all recipients, with fresh sudo authorization and a readable count. Preserve other administrators’ grants and existing recipient `revoke --all` behavior.
- Serialize batch revocation against issuance, admission and maintenance; retain per-grant auditing and bounded parsing.
- Passed 254 installed-binary VM checks, 38 actual public installation checks, seven native/parser tests, lint/MSRV/dependency checks and identical relocated-source reproduction. Truncated downloads preserve installations. Publication evidence is recorded under docs/publication/1.0.1-*.

## 1.0.0 — 2026-11-02

- Default prompted username to the calling account and duration to 10 minutes.
- Replace dense grant output with readable account, local expiry/timezone, private token and administrative revocation instructions. Preserve token-only stdout when redirected.
- Clarify hidden token input and actionable access-denial messages; keep authorization and grant lifetime rules unchanged.
- Release validation and tools.simplehelp.io publication recorded in docs/publication/1.0.0-*; previous versioned assets remain immutable.
- Passed 230 installed-binary VM checks, 36 public installation checks, native/parser tests, lint/MSRV/dependency checks and identical relocated-source reproduction. Public failures/truncation preserve existing installations.


## 0.1.0 — 2026-11-02 (local development build)

### Added
- Initialized the agent-sudo repository with project documentation and local working-log exclusions.
- Recorded privilege/data flow, versioned framed protocol, exact draft policy, independent enrollment/policy gates, maintenance ordering, limits and crash-delivery semantics before implementation.
- Implemented bounded framed protocols, helper enrollment/policy gates, boot-bound verifier records, serialized maintenance, root command streaming, frontend CLI and private token input.
- Proved byte-transparent sudo transport in Ubuntu VMs with traditional sudo 1.9.15p5 and sudo-rs 0.2.13; used distinct policies for their logging capabilities.
- Added token-delivery acknowledgments, separate result descriptors, policy revalidation, private record integrity checks, serialized upgrades/removal, cleanup timer and offline installer.
- Added actual installed-VM acceptance tests, parser mutation tests, local artifact packaging and dependency auditing.
- Review fixes: keep exited child unreaped while group signaling is possible, restore installation manifest on rollback, reject unsupported sudo continuations/plugins/tags, and prune obsolete per-account slots.
- Fixed descendant-pipe timeout to drain buffered output correctly under slow-reader backpressure; added actual installed-helper delayed-reader regression.
- Reject external command-scoped sudo Defaults and recording tags that could override secret-safe transport; retain unrelated policy unchanged.
- Fixed frontend stdin-error handling, safe interrupted startup and strict installation-manifest validation.
- Prevented stalled control-output readers from holding the maintenance lock; bounded control writes and nonblocking denial handling.
- Used verified directory descriptors for grant creation/removal and lock/slot/denial state access.
- Completed 202 compiled-binary checks across actual Ubuntu 24.04.5/traditional sudo 1.9.15p5 and Ubuntu 26.04.1/sudo-rs 0.2.13 VMs, including ACPI suspend, PAM/cache, SSH, reboot and clean removal; four initial transport checks and native/parser/dependency checks also passed.
- Documented final security review, exact artifact hashes, reproducible relocated-source build, operator recovery and remaining limits. No push, publication or host installation.

## Public preview website — 2026-11-02

- Added tools.simplehelp.io preview page and HTTPS bootstrap using the exact VM-tested 0.1.0 package and pinned SHA-256.
- Require explicit existing recipient selection, preserve terminal sudo authentication, and verify downloads before invoking the offline installer.
- Documented immutable release publication ordering and public VM bootstrap validation; No production-host installation or GitHub release was performed.
- Verified all eight public downloads and exact hashes; 30 public bootstrap/installation/grant/removal VM checks passed across both supported sudo implementations.
- Published the responsive HTML page through SH Website and verified live HTML MIME/rendering, desktop/tablet/mobile layouts, real clipboard copying and denied-copy fallback; recorded checksum-guarded metadata update and sanitized publication receipts.

## Short public installation command draft — 2026-11-02

- Simplified the page, copy button, command file and documentation to `curl -fsSL https://tools.simplehelp.io/agent-sudo/install.sh | sh`.
- Guarded bootstrap execution with a complete shell compound command so a truncated script cannot begin installation. The initial recipient-prompt draft was superseded by the 0.2.0 machine-wide workflow before publication.
- Kept 0.1.0 immutable while preparing the new preview; download verification, temporary files and cleanup stay inside the bootstrap.

## 0.2.0 — 2026-11-02

- Machine-wide installation without recipient selection; positional and prompted administrative grants dynamically authorize existing non-root recipients.
- Preserve private tokens, exact recipient-only sudo dispatch, independent administrative policy checks, bounded state, maintenance invalidation and separate binary streams.
- Simplify public installation to a piped hosted bootstrap guarded against truncated scripts; separate administrator and agent guides, using inspected SimpleHelp styles.
- Bound helper slots before maintenance-lock waiting; verified 222 installed-binary VM checks, native/parser tests, clean dependency audit, and identical relocated builds.
- Verified seven immutable public downloads and 36 actual public-command VM checks; the 2,598 proper prefixes of the final hosted script cannot begin installation. Fault cases are identified as VM-local injections.
- Published the guarded installer and SimpleHelp guide; live browser, keyboard, clipboard, 13 URL/MIME/hash checks and unchanged 0.1.0 archives verified. Saved sanitized receipts and stopped the test VMs.
