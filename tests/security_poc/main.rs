//! Security PoCs for SECURITY_FINDINGS.md (audited at 979a888, `dev`).
//!
//! Tests are named `poc_sec_NN_<slug>`, where `SEC-NN` is the finding ID in
//! SECURITY_FINDINGS.md. They are split into two modules by convention:
//!
//! - `fails_until_fixed`: each test asserts the SECURE behaviour, so it is expected to
//!   FAIL while the finding is open. A pass means the finding is fixed.
//! - `passes_on_audited_commit`: each test asserts the behaviour documented for the
//!   audited commit (979a888), so it is expected to PASS. A failure means the code
//!   changed or the documented behaviour is wrong.
//!
//! Run everything:        cargo test --all-features --test security_poc -- --test-threads=1
//! Run one finding:       cargo test --all-features --test security_poc -- --test-threads=1 poc_sec_08_
//! `poc_sec_08_dek_length_below_isize_max_aborts` re-runs this binary to observe an abort.

use cocoon::{Cocoon, MiniCocoon};
use redact::Secret;
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::Cursor,
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use storage_backend::{
    error::StorageError,
    key::StorageKey,
    storage::Storage,
    storage_config::StorageConfig,
};
use uuid::Uuid;

/// All satisfy the default PasswordPolicy (len>=12, 3 upper, 3 digits, 3 special).
const PW: &str = "Aa1!Bb2@Cc3#xyz";
const PW2: &str = "Zz9!Yy8@Xx7#abc";
const BACKUP_PW: &str = "Qq5!Ww6@Ee7#bkp";

/// Removes the given paths when dropped. Declare it BEFORE any Storage so it drops last.
struct Cleanup(Vec<PathBuf>);
impl Drop for Cleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_dir_all(p);
            let _ = fs::remove_file(p);
        }
    }
}

fn tmp(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("poc_{}_{}", tag, Uuid::new_v4()))
}

fn cfg(path: &Path, pw: Option<&str>) -> StorageConfig {
    StorageConfig::new(
        path.to_string_lossy().to_string(),
        pw.map(|p| Secret::from(p.to_string())),
    )
}

fn k(s: &str) -> StorageKey {
    StorageKey::from_joined(s).unwrap()
}

fn secret(s: &str) -> Secret<String> {
    Secret::from(s.to_string())
}

fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for e in fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        fs::copy(e.path(), to.join(e.file_name())).unwrap();
    }
}

/// Unencrypted source store with 2000 x ~200-byte values (~13 age STREAM chunks), backed up.
fn multi_chunk_backup(src: &Path, bak: &Path, dek: &Path) {
    let s = Storage::new(&cfg(src, None)).unwrap();
    let filler = "x".repeat(200);
    for i in 0..2000 {
        s.set(k(&format!("k{i:05}")), &filler, None).unwrap();
    }
    s.backup(bak, dek, secret(BACKUP_PW)).unwrap();
}

/// Flushes 20,000 random entries into one SST.
fn write_20k_entries(path: &Path) {
    let mut opts = rocksdb::Options::default();
    opts.create_if_missing(true);
    let raw = rocksdb::DB::open(&opts, path).unwrap();
    for i in 0..20000u32 {
        let v: Vec<u8> = (0..12).flat_map(|_| *Uuid::new_v4().as_bytes()).collect();
        raw.put(format!("k{i:06}"), v).unwrap();
    }
    raw.flush().unwrap();
}

/// Flips 256 bytes a third of the way into the largest SST (simulated bit-rot).
fn corrupt_largest_sst(path: &Path) {
    let sst = fs::read_dir(path)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().is_some_and(|x| x == "sst"))
        .max_by_key(|p| fs::metadata(p).unwrap().len())
        .expect("sst file");
    let mut b = fs::read(&sst).unwrap();
    let mid = b.len() / 3;
    for x in &mut b[mid..mid + 256] {
        *x ^= 0xFF;
    }
    fs::write(&sst, b).unwrap();
}

// ===========================================================================
// Tests that assert the SECURE behaviour: expected to FAIL until the finding is fixed.
// ===========================================================================
mod fails_until_fixed {
    use super::*;

    // -----------------------------------------------------------------------
    // SEC-01: internal "DEK" record shares the namespace with user keys
    // -----------------------------------------------------------------------

    /// A user key equal to the reserved name "DEK" overwrites the wrapped data-encryption
    /// key. The write succeeds; on the next open the correct password is rejected and
    /// every encrypted value becomes permanently unreadable.
    #[test]
    fn poc_sec_01_set_dek_key_bricks_encrypted_db() {
        let path = tmp("sec01a");
        let _c = Cleanup(vec![path.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("wallet/secret"), "funds-key", None).unwrap();
            let user_key = StorageKey::try_from("DEK").unwrap();
            s.set(user_key, "attacker-chosen", None).unwrap();
        }
        let reopened = Storage::open(&cfg(&path, Some(PW)));
        match reopened {
            Ok(s) => assert_eq!(
                s.get::<String>(k("wallet/secret"), None).unwrap(),
                Some("funds-key".to_string())
            ),
            Err(e) => panic!(
                "writing user key \"DEK\" bricked the encrypted DB: reopen with the correct password failed: {e:?}"
            ),
        }
    }

    /// Removing user key "DEK" deletes the wrapped DEK; the next open silently generates
    /// a fresh DEK and every existing value fails to decrypt.
    #[test]
    fn poc_sec_01_remove_dek_key_loses_all_data() {
        let path = tmp("sec01b");
        let _c = Cleanup(vec![path.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("wallet/secret"), "funds-key", None).unwrap();
            s.remove(StorageKey::try_from("DEK").unwrap(), None).unwrap();
        }
        let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
        let r = s.get::<String>(k("wallet/secret"), None);
        assert!(
            matches!(r, Ok(Some(ref v)) if v == "funds-key"),
            "removing user key \"DEK\" destroyed all encrypted data: {r:?}"
        );
    }

    /// The internal DEK record is exposed through keys()/is_empty() and makes any prefix
    /// scan that covers it fail on an encrypted store.
    #[test]
    fn poc_sec_01_dek_record_leaks_into_user_api() {
        let path = tmp("sec01c");
        let _c = Cleanup(vec![path.clone()]);
        let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
        let empty = s.is_empty(None).unwrap();
        let keys = s.keys(None).unwrap();
        s.set(k("Data/x"), "v", None).unwrap();
        let scan = s.partial_compare::<serde_json::Value>("D", None);
        let ok = empty && !keys.contains(&"DEK".to_string()) && scan.is_ok();
        assert!(
            ok,
            "fresh encrypted store: is_empty={empty}, keys={keys:?}, partial_compare(\"D\")={scan:?}"
        );
    }

    // -----------------------------------------------------------------------
    // SEC-02: opening an encrypted DB without a password succeeds and writes plaintext
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_02_open_without_password_writes_plaintext() {
        let path = tmp("sec02");
        let _c = Cleanup(vec![path.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("wallet/secret"), "funds-key", None).unwrap();
        }
        // e.g. password missing from config / env var unset
        let r = Storage::open(&cfg(&path, None));
        let Ok(s) = r else { return }; // secure behaviour: refuse to open
        s.set(k("wallet/new_secret"), "PLAINTEXT-SECRET", None)
            .unwrap();
        drop(s);
        let raw = rocksdb::DB::open_default(&path).unwrap();
        let v = raw.get(b"wallet/new_secret").unwrap().unwrap();
        panic!(
            "encrypted DB opened with password=None; new secret stored in clear on disk: {:?}",
            String::from_utf8_lossy(&v)
        );
    }

    // -----------------------------------------------------------------------
    // SEC-05: restore_backup into an encrypted store desynchronises persisted vs in-memory DEK
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_05_post_restore_writes_lost_after_restart() {
        let src = tmp("sec06src");
        let dst = tmp("sec06dst");
        let bak = tmp("sec06bak");
        let dek = tmp("sec06dek");
        let _c = Cleanup(vec![src.clone(), dst.clone(), bak.clone(), dek.clone()]);

        {
            let s = Storage::new(&cfg(&src, Some(PW))).unwrap();
            s.set(k("a/restored"), "old", None).unwrap();
            s.backup(&bak, &dek, Secret::from(PW.to_string())).unwrap();
        }

        let in_session_read;
        {
            // same storage password, fresh node
            let s = Storage::new(&cfg(&dst, Some(PW))).unwrap();
            s.restore_backup(&bak, &dek, Secret::from(PW.to_string()))
                .unwrap();
            in_session_read = format!("{:?}", s.get::<String>(k("a/restored"), None));
            s.set(k("b/after_restore"), "new-state", None).unwrap();
        }

        let s = Storage::open(&cfg(&dst, Some(PW))).unwrap();
        let after = s.get::<String>(k("b/after_restore"), None);
        assert!(
            matches!(after, Ok(Some(ref v)) if v == "new-state"),
            "write acknowledged after restore is unreadable after restart: {after:?} \
             (in-session read of restored key was {in_session_read})"
        );
    }

    // -----------------------------------------------------------------------
    // SEC-07: ciphertexts are not bound to their key and have no freshness
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_07_ciphertext_swap_between_keys_accepted() {
        let path = tmp("sec08a");
        let _c = Cleanup(vec![path.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("payout/alice"), "bc1q-alice", None).unwrap();
            s.set(k("payout/mallory"), "bc1q-mallory", None).unwrap();
        }
        {
            // disk-level attacker: copy one encrypted value over another
            let raw = rocksdb::DB::open_default(&path).unwrap();
            let m = raw.get(b"payout/mallory").unwrap().unwrap();
            raw.put(b"payout/alice", m).unwrap();
        }
        let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
        let r = s.get::<String>(k("payout/alice"), None);
        assert!(
            r.is_err(),
            "ciphertext moved from payout/mallory to payout/alice decrypted without error: {r:?}"
        );
    }

    #[test]
    fn poc_sec_07_ciphertext_rollback_accepted() {
        let path = tmp("sec08b");
        let _c = Cleanup(vec![path.clone()]);
        let old_ct;
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("protocol/state"), "round-1", None).unwrap();
            drop(s);
            let raw = rocksdb::DB::open_default(&path).unwrap();
            old_ct = raw.get(b"protocol/state").unwrap().unwrap();
        }
        {
            let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
            s.set(k("protocol/state"), "round-2", None).unwrap();
        }
        {
            let raw = rocksdb::DB::open_default(&path).unwrap();
            raw.put(b"protocol/state", old_ct).unwrap();
        }
        let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
        let r = s.get::<String>(k("protocol/state"), None);
        assert!(
            r.is_err(),
            "stale ciphertext replayed for protocol/state was accepted: {r:?}"
        );
    }

    // -----------------------------------------------------------------------
    // SEC-08: crafted/corrupted Cocoon length header -> unbounded allocation -> panic/abort
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_08_crafted_dek_file_panics_restore() {
        let src = tmp("sec09src");
        let bak = tmp("sec09bak");
        let dek = tmp("sec09dek");
        let _c = Cleanup(vec![src.clone(), bak.clone(), dek.clone()]);
        let s = Storage::new(&cfg(&src, None)).unwrap();
        s.set(k("a"), "b", None).unwrap();
        s.backup(&bak, &dek, Secret::from(PW.to_string())).unwrap();

        // Cocoon v1 header: magic(3) ver(1) cfg(4) salt(16) nonce(12) len(8 BE) -> bytes 36..44
        let mut d = fs::read(&dek).unwrap();
        d[36..44].copy_from_slice(&u64::MAX.to_be_bytes());
        fs::write(&dek, d).unwrap();

        let r = catch_unwind(AssertUnwindSafe(|| {
            s.restore_backup(&bak, &dek, Secret::from(PW.to_string()))
        }));
        assert!(
            matches!(r, Ok(Err(_))),
            "crafted DEK file must yield an error, but restore_backup panicked"
        );
    }

    #[test]
    fn poc_sec_08_corrupted_dek_record_panics_open() {
        let path = tmp("sec09db");
        let _c = Cleanup(vec![path.clone()]);
        drop(Storage::new(&cfg(&path, Some(PW))).unwrap());
        {
            let raw = rocksdb::DB::open_default(&path).unwrap();
            let mut d = raw.get(b"DEK").unwrap().unwrap();
            d[36..44].copy_from_slice(&u64::MAX.to_be_bytes());
            raw.put(b"DEK", d).unwrap();
        }
        let r = catch_unwind(|| Storage::open(&cfg(&path, Some(PW))).map(|_| ()));
        assert!(
            matches!(r, Ok(Err(_))),
            "corrupted DEK record must yield an error, but Storage::open panicked"
        );
    }

    /// Same root cause on the hot read path: MiniCocoon::unwrap computes
    /// `MINI_PREFIX_SIZE + data_length` with an untrusted length (bytes 12..20).
    #[test]
    fn poc_sec_08_corrupted_value_header_panics_read() {
        let path = tmp("sec09val");
        let _c = Cleanup(vec![path.clone()]);
        drop({
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("a"), "b", None).unwrap();
            s
        });
        {
            let raw = rocksdb::DB::open_default(&path).unwrap();
            let mut v = raw.get(b"a").unwrap().unwrap();
            v[12..20].copy_from_slice(&u64::MAX.to_be_bytes());
            raw.put(b"a", v).unwrap();
        }
        let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
        let r = catch_unwind(AssertUnwindSafe(|| s.get::<String>(k("a"), None)));
        assert!(
            matches!(r, Ok(Err(_))),
            "corrupted value header must yield an error, but get() panicked"
        );
    }

    // -----------------------------------------------------------------------
    // SEC-09: backup + DEK files are created with default (umask) permissions
    // -----------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn poc_sec_09_backup_files_not_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let src = tmp("sec10");
        let bak = tmp("sec10bak");
        let dek = tmp("sec10dek");
        let _c = Cleanup(vec![src.clone(), bak.clone(), dek.clone()]);
        let s = Storage::new(&cfg(&src, Some(PW))).unwrap();
        s.set(k("a"), "b", None).unwrap();
        s.backup(&bak, &dek, Secret::from(PW2.to_string())).unwrap();
        let m_bak = fs::metadata(&bak).unwrap().permissions().mode() & 0o777;
        let m_dek = fs::metadata(&dek).unwrap().permissions().mode() & 0o777;
        assert!(
            m_bak & 0o077 == 0 && m_dek & 0o077 == 0,
            "backup mode {m_bak:o}, dek mode {m_dek:o}: readable by group/other"
        );
    }

    // -----------------------------------------------------------------------
    // SEC-13: prefix-scan API takes raw &str; the StorageKey boundary is not enforced
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_13_prefix_scan_matches_sibling_namespace() {
        let path = tmp("sec14");
        let _c = Cleanup(vec![path.clone()]);
        let s = Storage::new(&cfg(&path, None)).unwrap();
        s.set(StorageKey::new(["program", "1", "state"]).unwrap(), "mine", None)
            .unwrap();
        s.set(StorageKey::new(["program", "12", "state"]).unwrap(), "other", None)
            .unwrap();
        // The natural call a caller writes with a StorageKey: its joined() form.
        let scope = StorageKey::new(["program", "1"]).unwrap();
        let got: Vec<String> = s.partial_get(&scope.joined(), None).unwrap();
        assert_eq!(
            got,
            vec!["mine".to_string()],
            "scan of program/1 leaked program/12"
        );
    }
}

// ===========================================================================
// Tests that assert the documented behaviour of the audited commit: expected to PASS.
// ===========================================================================
mod passes_on_audited_commit {
    use super::*;

    // -----------------------------------------------------------------------
    // SEC-02: the failure is loud for pre-existing data; the plaintext write breaks later
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_02_existing_values_fail_and_plaintext_write_breaks_later() {
        let path = tmp("sec02b");
        let _c = Cleanup(vec![path.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("wallet/secret"), "funds-key", None).unwrap();
        }
        {
            let s = Storage::open(&cfg(&path, None)).unwrap();
            assert!(matches!(
                s.get::<String>(k("wallet/secret"), None),
                Err(StorageError::ConversionError)
            ));
            s.set(k("wallet/new"), "plain", None).unwrap();
        }
        let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
        assert_eq!(
            s.get::<String>(k("wallet/secret"), None).unwrap(),
            Some("funds-key".to_string())
        );
        assert!(matches!(
            s.get::<String>(k("wallet/new"), None),
            Err(StorageError::FailedToDecryptData { .. })
        ));
    }

    // -----------------------------------------------------------------------
    // SEC-03: change_password does not rotate the DEK
    // -----------------------------------------------------------------------

    /// A copy of the DB from before the change (or any older backup) plus the OLD password
    /// decrypts data written AFTER the change.
    #[test]
    fn poc_sec_03_password_change_does_not_rotate_dek() {
        let (path, old_copy) = (tmp("sec03"), tmp("sec03_old"));
        let _c = Cleanup(vec![path.clone(), old_copy.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("a/before"), "s1", None).unwrap();
        }
        copy_dir(&path, &old_copy);
        {
            let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
            s.change_password(secret(PW), secret(PW2)).unwrap();
            s.set(k("b/after"), "written-after-password-change", None)
                .unwrap();
        }
        let ct = {
            let raw = rocksdb::DB::open_default(&path).unwrap();
            raw.get(b"b/after").unwrap().unwrap()
        };
        {
            let raw = rocksdb::DB::open_default(&old_copy).unwrap();
            raw.put(b"b/after", &ct).unwrap();
        }
        let s = Storage::open(&cfg(&old_copy, Some(PW))).unwrap();
        assert_eq!(
            s.get::<String>(k("b/after"), None).unwrap(),
            Some("written-after-password-change".to_string())
        );
    }

    /// Even without an older copy: after change_password + a normal restart, the OLD-password
    /// wrap of the DEK is still in an older SST in the live DB directory.
    #[test]
    fn poc_sec_03_old_wrapped_dek_survives_on_disk() {
        let path = tmp("sec03b");
        let _c = Cleanup(vec![path.clone()]);
        {
            let s = Storage::new(&cfg(&path, Some(PW))).unwrap();
            s.set(k("a/x"), "v", None).unwrap();
        }
        // A restart: WAL recovery flushes the DEK record into an L0 SST.
        drop(Storage::open(&cfg(&path, Some(PW))).unwrap());
        {
            let s = Storage::open(&cfg(&path, Some(PW))).unwrap();
            s.change_password(secret(PW), secret(PW2)).unwrap();
            s.set(k("b/after"), "s2", None).unwrap();
        }
        // Normal restart with the new password.
        drop(Storage::open(&cfg(&path, Some(PW2))).unwrap());

        // Someone who knows only the OLD password scans the current files.
        let mut recovered = None;
        let mut found_in = String::new();
        for e in fs::read_dir(&path).unwrap() {
            let p = e.unwrap().path();
            let bytes = fs::read(&p).unwrap();
            for i in 0..bytes.len().saturating_sub(92) {
                if bytes[i..i + 4] == [0x7f, 0xc0, b'\n', 1] {
                    if let Ok(d) = Cocoon::new(PW.as_bytes()).unwrap(&bytes[i..i + 92]) {
                        recovered = Some(d);
                        found_in = p.file_name().unwrap().to_string_lossy().to_string();
                    }
                }
            }
        }
        let dek = recovered.expect("old-password-wrapped DEK found in the live DB directory");
        let ct = {
            let raw = rocksdb::DB::open_default(&path).unwrap();
            raw.get(b"b/after").unwrap().unwrap()
        };
        let pt = MiniCocoon::from_key(&dek, &[0u8; 32]).unwrap(&ct).unwrap();
        assert_eq!(pt, b"\"s2\"");
        println!("old-password DEK wrap recovered from {found_in}");
    }

    // -----------------------------------------------------------------------
    // SEC-04: a failed backup destroys the last good one
    // -----------------------------------------------------------------------

    #[test]
    fn poc_sec_04_failed_backup_destroys_last_good_backup() {
        let (path, bak, dek, r1, r2) = (
            tmp("sec05"),
            tmp("sec05bak"),
            tmp("sec05dek"),
            tmp("sec05r1"),
            tmp("sec05r2"),
        );
        let _c = Cleanup(vec![
            path.clone(),
            bak.clone(),
            dek.clone(),
            r1.clone(),
            r2.clone(),
        ]);
        write_20k_entries(&path);

        // Routine backup while healthy.
        {
            let s = Storage::open(&cfg(&path, None)).unwrap();
            s.backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
        }
        let good_len = fs::metadata(&bak).unwrap().len();
        {
            let s = Storage::new(&cfg(&r1, None)).unwrap();
            s.restore_backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
            assert_eq!(s.keys(None).unwrap().len(), 20000);
        }

        // Bit-rot, then the next routine backup to the same paths. The failure is reported,
        // but both files were already truncated before the first entry was read.
        corrupt_largest_sst(&path);
        let backup = {
            let s = Storage::open(&cfg(&path, None)).unwrap();
            s.backup(&bak, &dek, secret(BACKUP_PW))
        };
        assert!(
            matches!(backup, Err(StorageError::ReadError(_))),
            "backup of corrupted DB: {backup:?}"
        );
        let bad_len = fs::metadata(&bak).unwrap().len();
        assert!(bad_len < good_len, "backup file is {bad_len} bytes");

        // Nothing usable is left at the backup paths.
        let s = Storage::new(&cfg(&r2, None)).unwrap();
        let restore = s.restore_backup(&bak, &dek, secret(BACKUP_PW));
        let n = match restore {
            Ok(()) => s.keys(None).unwrap().len(),
            Err(_) => 0,
        };
        assert!(n < 20000, "restored {n}");
        println!(
            "backup() -> Err(ReadError); good backup {good_len} bytes replaced by {bad_len} bytes; \
             restore from it -> {restore:?}, {n} keys"
        );
    }

    // -----------------------------------------------------------------------
    // SEC-05: what is and is not lost on restore into an encrypted store
    // -----------------------------------------------------------------------

    /// The restored data itself is NOT lost: it is unreadable only in the restoring session.
    #[test]
    fn poc_sec_05_restored_data_readable_after_restart() {
        let (src, dst, bak, dek) = (
            tmp("sec06a_src"),
            tmp("sec06a_dst"),
            tmp("sec06a_bak"),
            tmp("sec06a_dek"),
        );
        let _c = Cleanup(vec![src.clone(), dst.clone(), bak.clone(), dek.clone()]);
        {
            let s = Storage::new(&cfg(&src, Some(PW))).unwrap();
            s.set(k("a/restored"), "old", None).unwrap();
            s.backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
        }
        {
            let s = Storage::new(&cfg(&dst, Some(PW))).unwrap();
            s.restore_backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
            assert!(matches!(
                s.get::<String>(k("a/restored"), None),
                Err(StorageError::FailedToDecryptData { .. })
            ));
        }
        let s = Storage::open(&cfg(&dst, Some(PW))).unwrap();
        assert_eq!(
            s.get::<String>(k("a/restored"), None).unwrap(),
            Some("old".to_string())
        );
    }

    /// With different storage passwords the target is silently re-keyed to the SOURCE password.
    #[test]
    fn poc_sec_05_target_switches_to_source_storage_password() {
        let (src, dst, bak, dek) = (
            tmp("sec06b_src"),
            tmp("sec06b_dst"),
            tmp("sec06b_bak"),
            tmp("sec06b_dek"),
        );
        let _c = Cleanup(vec![src.clone(), dst.clone(), bak.clone(), dek.clone()]);
        {
            let s = Storage::new(&cfg(&src, Some(PW))).unwrap();
            s.set(k("a/restored"), "old", None).unwrap();
            s.backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
        }
        {
            let s = Storage::new(&cfg(&dst, Some(PW2))).unwrap();
            s.restore_backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
            s.set(k("b/after_restore"), "new", None).unwrap();
        }
        assert!(matches!(
            Storage::open(&cfg(&dst, Some(PW2))),
            Err(StorageError::WrongPassword)
        ));
        let s = Storage::open(&cfg(&dst, Some(PW))).unwrap();
        assert_eq!(
            s.get::<String>(k("a/restored"), None).unwrap(),
            Some("old".to_string())
        );
        assert!(matches!(
            s.get::<String>(k("b/after_restore"), None),
            Err(StorageError::FailedToDecryptData { .. })
        ));
    }

    /// What the CLI's `restore-backup` actually does: open with password=None (SEC-10),
    /// restore, exit. No in-memory DEK and no post-restore writes, so nothing is lost.
    #[test]
    fn poc_sec_05_cli_style_restore_loses_nothing() {
        let (src, dst, bak, dek) = (
            tmp("sec06c_src"),
            tmp("sec06c_dst"),
            tmp("sec06c_bak"),
            tmp("sec06c_dek"),
        );
        let _c = Cleanup(vec![src.clone(), dst.clone(), bak.clone(), dek.clone()]);
        {
            let s = Storage::new(&cfg(&src, Some(PW))).unwrap();
            s.set(k("a/restored"), "old", None).unwrap();
            s.backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
        }
        drop(Storage::new(&cfg(&dst, Some(PW2))).unwrap());
        {
            let s = Storage::open(&cfg(&dst, None)).unwrap();
            s.restore_backup(&bak, &dek, secret(BACKUP_PW)).unwrap();
        }
        let s = Storage::open(&cfg(&dst, Some(PW))).unwrap();
        assert_eq!(
            s.get::<String>(k("a/restored"), None).unwrap(),
            Some("old".to_string())
        );
    }

    // -----------------------------------------------------------------------
    // SEC-06: failed restore leaks a transaction holding row locks
    // -----------------------------------------------------------------------

    /// Only keys staged before the failure are locked; the lock is RocksDB's 1 s lock timeout;
    /// a retry with a GOOD backup also fails; nothing was committed; a restart clears it all.
    #[test]
    fn poc_sec_06_failed_restore_leaks_locked_transaction() {
        let (src, dst) = (tmp("sec07_src"), tmp("sec07_dst"));
        let (bak, good, dek) = (tmp("sec07_bak"), tmp("sec07_good"), tmp("sec07_dek"));
        let _c = Cleanup(vec![
            src.clone(),
            dst.clone(),
            bak.clone(),
            good.clone(),
            dek.clone(),
        ]);
        multi_chunk_backup(&src, &bak, &dek);
        fs::copy(&bak, &good).unwrap();
        let mut bytes = fs::read(&bak).unwrap();
        let n = bytes.len();
        bytes[n - 40] ^= 0x01;
        fs::write(&bak, bytes).unwrap();

        {
            let s = Storage::new(&cfg(&dst, None)).unwrap();
            assert!(s.restore_backup(&bak, &dek, secret(BACKUP_PW)).is_err());

            let t = Instant::now();
            s.set(k("unrelated/key"), "v", None).unwrap();
            assert!(t.elapsed() < Duration::from_millis(500));

            let t = Instant::now();
            let r = s.set(k("k00000"), "fresh", None);
            let waited = t.elapsed();
            assert!(matches!(r, Err(StorageError::WriteError)), "{r:?}");
            assert!(waited >= Duration::from_millis(900), "waited {waited:?}");

            // Retrying with the intact backup in the same process fails on the same locks.
            assert!(s.restore_backup(&good, &dek, secret(BACKUP_PW)).is_err());
        }

        let s = Storage::open(&cfg(&dst, None)).unwrap();
        assert_eq!(s.get::<String>(k("k00000"), None).unwrap(), None);
        s.restore_backup(&good, &dek, secret(BACKUP_PW)).unwrap();
        assert_eq!(s.keys(None).unwrap().len(), 2001); // 2000 restored + unrelated/key
    }

    /// A wrong-password restore leaks a transaction but it holds no locks.
    #[test]
    fn poc_sec_06_wrong_password_leak_holds_no_locks() {
        let (src, dst, bak, dek) = (
            tmp("sec07w_src"),
            tmp("sec07w_dst"),
            tmp("sec07w_bak"),
            tmp("sec07w_dek"),
        );
        let _c = Cleanup(vec![src.clone(), dst.clone(), bak.clone(), dek.clone()]);
        multi_chunk_backup(&src, &bak, &dek);
        let s = Storage::new(&cfg(&dst, None)).unwrap();
        assert!(matches!(
            s.restore_backup(&bak, &dek, secret(PW2)),
            Err(StorageError::WrongPassword)
        ));
        let t = Instant::now();
        s.set(k("k00000"), "fresh", None).unwrap();
        assert!(t.elapsed() < Duration::from_millis(500));
    }

    // -----------------------------------------------------------------------
    // SEC-08: a length check alone does not stop the panic; the abort path is real
    // -----------------------------------------------------------------------

    /// Checking only that the wrapped DEK is 92 bytes and calling Cocoon::unwrap does not
    /// help: the crafted blob is 92 bytes, and Cocoon::unwrap does the same unchecked add
    /// (cocoon lib.rs:795).
    #[test]
    fn poc_sec_08_length_check_alone_still_panics() {
        let mut cur = Cursor::new(Vec::new());
        let mut c = Cocoon::new(PW.as_bytes());
        c.dump(vec![7u8; 32], &mut cur).unwrap();
        let mut blob = cur.into_inner();
        assert_eq!(blob.len(), 92);
        blob[36..44].copy_from_slice(&u64::MAX.to_be_bytes());
        assert_eq!(blob.len(), 92, "passes a length-only check");

        let r = catch_unwind(|| Cocoon::new(PW.as_bytes()).unwrap(&blob));
        assert!(r.is_err(), "expected Cocoon::unwrap to panic");
    }

    /// Child half of the abort test. Ignored so it only runs when spawned by the parent.
    #[test]
    #[ignore]
    fn poc_sec_08_abort_child() {
        let path = PathBuf::from(std::env::var("POC_SEC_08_DB").unwrap());
        let _ = Storage::open(&cfg(&path, Some(PW)));
    }

    /// A DEK-record length of 2^62 (< isize::MAX) makes cocoon's `vec![0; len]` fail inside the
    /// allocator: the process ABORTS (SIGABRT), which catch_unwind cannot stop.
    #[cfg(unix)]
    #[test]
    fn poc_sec_08_dek_length_below_isize_max_aborts() {
        use std::os::unix::process::ExitStatusExt;
        let path = tmp("sec09abort");
        let _c = Cleanup(vec![path.clone()]);
        drop(Storage::new(&cfg(&path, Some(PW))).unwrap());
        {
            let raw = rocksdb::DB::open_default(&path).unwrap();
            let mut d = raw.get(b"DEK").unwrap().unwrap();
            d[36..44].copy_from_slice(&(1u64 << 62).to_be_bytes());
            raw.put(b"DEK", d).unwrap();
        }
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "passes_on_audited_commit::poc_sec_08_abort_child",
                "--exact",
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("POC_SEC_08_DB", &path)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert_eq!(
            out.status.signal(),
            Some(6),
            "status={:?} stderr={stderr}",
            out.status
        );
        assert!(stderr.contains("memory allocation of"), "stderr={stderr}");
        let line = stderr
            .lines()
            .find(|l| l.contains("memory allocation of"))
            .unwrap_or("");
        println!("child: {:?}, stderr: {line}", out.status);
    }

    // -----------------------------------------------------------------------
    // SEC-11: interleaved transactions can lose updates
    // -----------------------------------------------------------------------

    #[derive(Serialize, Deserialize, Clone)]
    struct Counter {
        n: u64,
    }

    /// Transactions have no snapshot and reads take no lock, so T2's read-modify-write based
    /// on a stale read commits over T1's update without any error.
    #[test]
    fn poc_sec_11_interleaved_transactions_lose_updates() {
        let path = tmp("sec13");
        let _c = Cleanup(vec![path.clone()]);
        let s = Storage::new(&cfg(&path, None)).unwrap();
        s.set(k("ctr"), Counter { n: 0 }, None).unwrap();

        let t1 = s.begin_transaction();
        let t2 = s.begin_transaction();
        let c1: Counter = s.get(k("ctr"), Some(t1)).unwrap().unwrap();
        let c2: Counter = s.get(k("ctr"), Some(t2)).unwrap().unwrap();
        s.set(k("ctr"), Counter { n: c1.n + 1 }, Some(t1)).unwrap();
        s.commit_transaction(t1).unwrap();
        s.set(k("ctr"), Counter { n: c2.n + 1 }, Some(t2)).unwrap();
        s.commit_transaction(t2).unwrap();

        let c: Counter = s.get(k("ctr"), None).unwrap().unwrap();
        assert_eq!(c.n, 1, "two committed increments, one survived");
        Storage::delete_db_files(s).unwrap();
    }
}
