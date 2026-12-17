// Copyright 2026 SimpleHelp
// SPDX-License-Identifier: Apache-2.0

use crate::{CONTROL, RUNTIME, Result, fail, security as s};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    io::{Read, Write},
    os::fd::AsRawFd,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub v: u32,
    pub enabled: bool,
    pub generation: String,
}
#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub v: u32,
    pub id: String,
    pub creator: u32,
    pub uid: u32,
    pub gid: u32,
    pub user: String,
    pub host: String,
    pub boot: String,
    pub generation: String,
    pub created: u64,
    pub expires: u64,
    pub deadline: u64,
    pub verifier: String,
}
impl Grant {
    pub fn metadata(&self) -> serde_json::Value {
        serde_json::json!({"id":self.id,"creator_uid":self.creator,"recipient_uid":self.uid,"recipient":self.user,"host":self.host,"created_utc":utc(self.created),"expires_utc":utc(self.expires),"expired":s::boottime().map(|n|n>=self.deadline).unwrap_or(true)})
    }
}
pub fn utc(sec: u64) -> String {
    let t = sec as libc::time_t;
    let mut tm = std::mem::MaybeUninit::<libc::tm>::uninit();
    if unsafe { libc::gmtime_r(&t, tm.as_mut_ptr()) }.is_null() {
        return "invalid-time".into();
    }
    let tm = unsafe { tm.assume_init() };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}
pub fn ensure_dir(path: &str) -> Result<()> {
    match std::fs::create_dir(path) {
        Ok(()) => {
            std::fs::set_permissions(path, std::os::unix::fs::PermissionsExt::from_mode(0o700))?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e.into()),
    };
    s::open(path, true, true)?;
    Ok(())
}
pub fn file_rw(path: &str, create: bool) -> Result<File> {
    let p = std::path::Path::new(path);
    let parent = p
        .parent()
        .and_then(|p| p.to_str())
        .ok_or("invalid protected path")?;
    let name = p
        .file_name()
        .and_then(|p| p.to_str())
        .ok_or("invalid protected name")?;
    let d = s::open(parent, true, true)?;
    s::child(
        &d,
        name,
        libc::O_RDWR | if create { libc::O_CREAT } else { 0 },
        0o600,
    )
}
pub struct Lock(File);
impl Drop for Lock {
    fn drop(&mut self) {
        unsafe {
            libc::flock(self.0.as_raw_fd(), libc::LOCK_UN);
        }
    }
}
pub fn lock() -> Result<Lock> {
    s::open(CONTROL, true, true)?;
    let f = file_rw(&format!("{CONTROL}/lock"), false)?;
    let end = Instant::now() + Duration::from_secs(5);
    loop {
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Lock(f));
        }
        if Instant::now() >= end {
            return fail("maintenance busy");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}
pub fn try_lock() -> Result<Lock> {
    s::open(CONTROL, true, true)?;
    let f = file_rw(&format!("{CONTROL}/lock"), false)?;
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return fail("lock busy");
    }
    Ok(Lock(f))
}
pub fn config() -> Result<Config> {
    let c: Config = serde_json::from_slice(&s::read(&format!("{CONTROL}/config"), 131072, true)?)?;
    if c.v != 3 || !c.enabled {
        return fail("installation disabled or invalid");
    }
    Ok(c)
}
pub fn identity(path: &str) -> Result<String> {
    let b = std::fs::read_to_string(path)?;
    let b = b.trim();
    if b.is_empty() || b.len() > 64 || !b.bytes().all(|c| c.is_ascii_hexdigit() || c == b'-') {
        return fail("invalid machine/boot identity");
    }
    Ok(b.into())
}
pub fn gate(actor: &s::Account, op: &str) -> Result<Config> {
    s::installed()?;
    let c = config()?;
    s::open(RUNTIME, true, true)?;
    if matches!(op, "run" | "status" | "revoke" | "revoke-all")
        && !ids()?.iter().any(|id| {
            read_grant(id).is_ok_and(|g| {
                g.uid == actor.uid
                    && g.user == actor.name
                    && live(&g, &c, s::boottime().unwrap_or(u64::MAX)).is_ok()
            })
        })
    {
        return fail("account has no active grant");
    }
    if matches!(
        op,
        "grant" | "admin-list" | "admin-revoke" | "admin-revoke-created"
    ) {
        crate::maintenance::authorize_admin(actor, op)?;
    }
    Ok(c)
}
pub fn pending(actor: &s::Account) -> Result<Vec<File>> {
    s::open(RUNTIME, true, true)?;
    let mut locks = Vec::new();
    for (prefix, max) in [
        ("slot-global".to_owned(), 32),
        (format!("slot-uid-{}", actor.uid % 128), 4),
    ] {
        let mut found = None;
        for i in 0..max {
            let f = file_rw(&format!("{RUNTIME}/{prefix}-{i}"), true)?;
            if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                found = Some(f);
                break;
            }
        }
        match found {
            Some(f) => locks.push(f),
            None => return fail("pending helper limit exceeded"),
        }
    }
    Ok(locks)
}
pub fn valid_id(id: &str) -> Result<()> {
    if id.len() != 32
        || !id
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return fail("invalid grant ID");
    }
    Ok(())
}
pub fn verifier(id: &str, secret: &str) -> String {
    let mut h = Zeroizing::new(String::from("agent-sudo token verifier v1\0"));
    h.push_str(id);
    h.push('\0');
    h.push_str(secret);
    s::hash(h.as_bytes())
}
/// Alphabet for current tokens: Crockford base32 in lowercase (no i, l, o, u).
const ALPHABET: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Current tokens are 26 characters of 5 bits each: a 130-bit secret.
pub const TOKEN_LEN: usize = 26;
/// Grant ID derived from a current token. It is a public, one-way label, so a
/// grant can be found from the token alone while the token stays short.
fn derived_id(secret: &str) -> String {
    let mut h = Zeroizing::new(String::from("agent-sudo grant id v3\0"));
    h.push_str(secret);
    s::hash(h.as_bytes())[..32].to_owned()
}
/// Normalize a current token: case-insensitive, with Crockford's look-alike
/// aliases (o -> 0, i/l -> 1) so a retyped token still works.
fn short_secret(t: &str) -> Option<Zeroizing<String>> {
    if t.len() != TOKEN_LEN {
        return None;
    }
    let mut out = Zeroizing::new(String::with_capacity(TOKEN_LEN));
    for c in t.bytes() {
        let c = match c.to_ascii_lowercase() {
            b'o' => b'0',
            b'i' | b'l' => b'1',
            c => c,
        };
        if !ALPHABET.contains(&c) {
            return None;
        }
        out.push(c as char);
    }
    Some(out)
}
pub fn token(t: &str) -> Result<(String, Zeroizing<String>)> {
    if let Some(secret) = short_secret(t) {
        return Ok((derived_id(&secret), secret));
    }
    if let Some(encoded) = t.strip_prefix("v2.") {
        if encoded.len() != 64 {
            return fail("invalid token");
        }
        let mut bytes = Zeroizing::new([0u8; 48]);
        if URL_SAFE_NO_PAD.decode_slice(encoded, &mut *bytes).ok() != Some(48) {
            return fail("invalid token");
        }
        return Ok((s::hex(&bytes[..16]), Zeroizing::new(s::hex(&bytes[16..]))));
    }
    let parts: Vec<_> = t.split('.').collect();
    if parts.len() != 3 || parts[0] != "v1" {
        return fail("invalid token");
    }
    valid_id(parts[1])?;
    if parts[2].len() != 64
        || !parts[2]
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return fail("invalid token");
    }
    Ok((parts[1].to_owned(), Zeroizing::new(parts[2].to_owned())))
}
fn path(id: &str) -> Result<String> {
    valid_id(id)?;
    Ok(format!("{RUNTIME}/g-{id}"))
}
pub fn read_grant(id: &str) -> Result<Grant> {
    let g: Grant = serde_json::from_slice(&s::read(&path(id)?, 4096, true)?)?;
    if g.v != 1 || g.id != id || g.verifier.len() != 64 {
        return fail("invalid grant record");
    }
    Ok(g)
}
pub fn ids() -> Result<Vec<String>> {
    s::open(RUNTIME, true, true)?;
    let mut v = Vec::new();
    let mut count = 0;
    for e in std::fs::read_dir(RUNTIME)? {
        count += 1;
        if count > 1024 {
            return fail("runtime inventory exceeds bound");
        }
        let n = e?
            .file_name()
            .into_string()
            .map_err(|_| "invalid state name")?;
        if let Some(id) = n.strip_prefix("g-") {
            valid_id(id)?;
            v.push(id.into());
            if v.len() > 128 {
                return fail("grant limit exceeded");
            }
        }
    }
    v.sort();
    Ok(v)
}
pub fn issue(
    c: &Config,
    actor: &s::Account,
    user: &str,
    minutes: u32,
) -> Result<(Grant, Zeroizing<String>)> {
    let a = s::account(user)?;
    if a.uid == 0 {
        return fail("recipient must be non-root");
    }
    if !(1..=1440).contains(&minutes) {
        return fail("minutes must be 1..1440");
    }
    if ids()?.len() >= 128 {
        return fail("grant limit reached; revoke or clean expired records");
    }
    // 256 is a multiple of 32, so masking each random byte is uniform.
    let mut bytes = Zeroizing::new([0u8; TOKEN_LEN]);
    getrandom::fill(&mut *bytes).map_err(|_| "OS randomness failed")?;
    let mut secret = Zeroizing::new(String::with_capacity(TOKEN_LEN));
    for b in bytes.iter() {
        secret.push(ALPHABET[(b & 31) as usize] as char);
    }
    let id = derived_id(&secret);
    let now = s::walltime();
    let g = Grant {
        v: 1,
        id: id.clone(),
        creator: actor.uid,
        uid: a.uid,
        gid: a.gid,
        user: a.name,
        host: identity("/etc/machine-id")?,
        boot: identity("/proc/sys/kernel/random/boot_id")?,
        generation: c.generation.clone(),
        created: now,
        expires: now + minutes as u64 * 60,
        deadline: s::boottime()? + minutes as u64 * 60 * 1_000_000_000,
        verifier: verifier(&id, &secret),
    };
    let d = s::open(RUNTIME, true, true)?;
    let name = format!("g-{id}");
    let mut f = s::child(
        &d,
        &name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL,
        0o600,
    )?;
    let result = (|| {
        f.write_all(&serde_json::to_vec(&g)?)?;
        f.sync_all()?;
        d.sync_all()?;
        Ok(())
    })();
    if let Err(e) = result {
        let _ = s::unlink(&d, &name);
        return Err(e);
    }
    s::audit_recipient("grant", actor.uid, Some(g.uid), &id, None);
    Ok((g, secret))
}
pub fn before_deadline(now: u64, deadline: u64) -> bool {
    now < deadline
}
pub fn live(g: &Grant, c: &Config, now: u64) -> Result<()> {
    if g.generation != c.generation
        || g.boot != identity("/proc/sys/kernel/random/boot_id")?
        || g.host != identity("/etc/machine-id")?
        || !before_deadline(now, g.deadline)
    {
        return fail("grant expired or invalidated");
    }
    let a = s::account(&g.user)?;
    if a.uid != g.uid || a.gid != g.gid {
        return fail("recipient identity changed");
    }
    Ok(())
}
pub fn admit(c: &Config, actor: &s::Account, t: &str, exe: &str) -> Result<String> {
    let (id, secret) = token(t)?;
    let g = read_grant(&id)?;
    if g.uid != actor.uid || g.user != actor.name {
        return fail("grant belongs to another account");
    }
    let v = Zeroizing::new(verifier(&id, &secret));
    if !bool::from(v.as_bytes().ct_eq(g.verifier.as_bytes())) {
        return fail("invalid token");
    }
    live(&g, c, s::boottime()?)?;
    s::audit_recipient("admit", actor.uid, Some(g.uid), &id, Some(exe));
    Ok(id)
}
pub fn revoke(id: &str, actor: &s::Account, admin: bool) -> Result<()> {
    let p = path(id)?;
    let g = match read_grant(id) {
        Ok(g) => g,
        Err(e) => {
            if std::fs::symlink_metadata(&p)
                .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                return Ok(());
            }
            return Err(e);
        }
    };
    if !admin && (g.uid != actor.uid || g.user != actor.name) {
        return fail("cannot revoke another account's grant");
    }
    let d = s::open(RUNTIME, true, true)?;
    s::unlink(&d, &format!("g-{id}"))?;
    s::audit_recipient("revoke", actor.uid, Some(g.uid), id, None);
    Ok(())
}
pub fn invalidate() -> Result<()> {
    if std::fs::symlink_metadata(RUNTIME).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Ok(());
    }
    for id in ids()? {
        let p = path(&id)?;
        s::open(&p, false, true)?;
        let d = s::open(RUNTIME, true, true)?;
        s::unlink(&d, &format!("g-{id}"))?;
    }
    s::open(RUNTIME, true, true)?.sync_all()?;
    Ok(())
}
pub fn denial(actor: u32) {
    let result = (|| -> Result<()> {
        let _l = try_lock()?;
        let p = format!("{RUNTIME}/denials");
        let mut f = file_rw(&p, true)?;
        let mut b = String::new();
        (&mut f).take(128).read_to_string(&mut b)?;
        let parts: Vec<_> = b.split_whitespace().collect();
        let minute = s::boottime()? / 60_000_000_000;
        let count = if parts.first().and_then(|x| x.parse::<u64>().ok()) == Some(minute) {
            parts
                .get(1)
                .and_then(|x| x.parse::<u32>().ok())
                .unwrap_or(10)
        } else {
            0
        };
        if count < 10 {
            use std::io::{Seek, SeekFrom};
            f.set_len(0)?;
            f.seek(SeekFrom::Start(0))?;
            write!(f, "{minute} {}", count + 1)?;
            s::audit("denied", actor, "-", None);
        }
        Ok(())
    })();
    let _ = result;
}

/// Drop obsolete per-account admission slots during maintenance. Global slots remain
/// stable; stale helpers still consume a global slot and cannot pass generation checks.
pub fn prune_slots() -> Result<()> {
    for e in std::fs::read_dir(RUNTIME)? {
        let p = e?.path();
        let n = p
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or("invalid runtime name")?;
        if let Some(rest) = n.strip_prefix("slot-uid-") {
            let (uid, index) = rest.rsplit_once('-').ok_or("invalid slot name")?;
            let uid: u32 = uid.parse()?;
            let index: u32 = index.parse()?;
            if index >= 4 {
                return fail("invalid slot index");
            }
            if uid != 0 {
                s::open(p.to_str().ok_or("runtime path")?, false, true)?;
                std::fs::remove_file(p)?;
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tokens() {
        assert!(token("v1...x").is_err());
        let id = "a".repeat(32);
        let s = "b".repeat(64);
        let t = format!("v1.{id}.{s}");
        let (parsed_id, parsed_secret) = token(&t).unwrap();
        assert_eq!(parsed_id, id);
        assert_eq!(*parsed_secret, s);
        assert_ne!(verifier(&id, &s), verifier(&id, &"c".repeat(64)));
    }
    #[test]
    fn compact_tokens() {
        // Independent RFC 4648 vector: consecutive bytes 0..47, no padding.
        let encoded = "v2.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v";
        let (id, secret) = token(encoded).unwrap();
        assert_eq!(encoded.len(), 67);
        assert_eq!(id, "000102030405060708090a0b0c0d0e0f");
        assert_eq!(
            *secret,
            "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
        );
        let (old_id, old_secret) = token(&format!("v1.{id}.{}", *secret)).unwrap();
        assert_eq!(verifier(&id, &secret), verifier(&old_id, &old_secret));
        for invalid in [
            encoded.to_owned() + "=",
            encoded[..66].to_owned(),
            encoded.replace("v2.", "v3."),
            encoded.replace('A', "+"),
            encoded.replace('A', "/"),
            encoded.replace('A', " "),
            encoded.replace('A', "é"),
            encoded.to_owned() + "\n",
        ] {
            assert!(token(&invalid).is_err());
        }
        let bytes = [255u8; 48];
        let (id, secret) = token(&format!("v2.{}", URL_SAFE_NO_PAD.encode(bytes))).unwrap();
        assert_eq!(id, "ff".repeat(16));
        assert_eq!(*secret, "ff".repeat(32));
    }
    #[test]
    fn short_tokens() {
        let t = "0123456789abcdefghjkmnpqrs";
        assert_eq!(t.len(), TOKEN_LEN);
        let (id, secret) = token(t).unwrap();
        assert_eq!(*secret, t);
        assert_eq!(id.len(), 32);
        assert!(valid_id(&id).is_ok());
        // Fixed vector: SHA-256("agent-sudo grant id v3\0" + token), first 16 bytes.
        assert_eq!(id, "583d75ae6a5e230e3959d9a841f54fbc");
        // Case-insensitive, with Crockford aliases; all map to the same grant.
        for alias in [
            "0123456789ABCDEFGHJKMNPQRS",
            "o123456789abcdefghjkmnpqrs",
            "0i23456789abcdefghjkmnpqrs",
            "0L23456789abcdefghjkmnpqrs",
        ] {
            let (aid, asecret) = token(alias).unwrap();
            assert_eq!(aid, id);
            assert_eq!(*asecret, t);
        }
        let changed = token("0123456789abcdefghjkmnpqrt").unwrap();
        assert_ne!(changed.0, id);
        for invalid in [
            &t[..25],
            &format!("{t}0"),
            &t.replace('s', "u"),
            &t.replace('s', "-"),
            &t.replace('s', "_"),
            &t.replace('s', " "),
            &format!("{}\n", &t[..25]),
            &format!("{}é", &t[..24]),
        ] {
            assert!(token(invalid).is_err(), "{invalid:?}");
        }
        // Never the same grant ID as a v1/v2 token for the same bytes.
        let (v1_id, _) = token(&format!("v1.{id}.{}", "0".repeat(64))).unwrap();
        assert_eq!(v1_id, id);
        assert_ne!(verifier(&id, &secret), verifier(&v1_id, &"0".repeat(64)));
    }
    #[test]
    fn exact_deadline() {
        assert!(before_deadline(99, 100));
        assert!(!before_deadline(100, 100));
        assert!(!before_deadline(101, 100));
    }
    #[test]
    fn utc_date() {
        assert_eq!(utc(0), "1970-01-01T00:00:00Z");
    }
}
