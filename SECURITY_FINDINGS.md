# Security findings — rust-bitvmx-storage-backend

> **Handling.** This report and `tests/security_poc/` describe working attacks on the encrypted store
> (SEC-01, SEC-02, SEC-07, SEC-08). Keep both out of any public branch until the fixes land.

---

## 1. Scope

| Item | Value |
|---|---|
| Repository | `rust-bitvmx-storage-backend` (crate `rust-bitvmx-storage-backend` 0.8.11, lib `storage_backend`) |
| Commit | `979a888` (`dev`) |
| Build | Every BitVMX repository at its `dev` head, linked through the workspace `paths` overrides |
| Date | 2026-12-04 |

**Security assumption.** L2 is trusted. In `rust-bitvmx-client`, L2 authenticates to the broker as
`components.l2`, and a request from L2 is assumed to be correct. The "Impact on bitvmx-client" notes
follow that assumption; "client SEC-NN" refers to `rust-bitvmx-client/SECURITY_FINDINGS.md`.

---

## 2. Summary

| ID | Severity | Title |
|---|---|---|
| SEC-01 | Medium | Internal `"DEK"` record shares the user key namespace: one `set`/`remove` permanently destroys all encrypted data |
| SEC-02 | Medium | An encrypted DB opened without a password opens successfully and writes new values in plaintext (fail-open) |
| SEC-03 | Medium | `change_password` does not rotate the DEK; the old-password wrap stays on disk |
| SEC-04 | Medium | A failed backup destroys the last good backup |
| SEC-05 | Low | Restoring into an open encrypted store desynchronises the persisted and in-memory DEK |
| SEC-06 | Low | `restore_backup` error paths skip rollback; the leaked transaction keeps row locks until the process restarts |
| SEC-07 | Low | Ciphertexts are not bound to their key and have no freshness: a disk attacker can swap values between keys or roll them back |
| SEC-08 | Low | Unauthenticated Cocoon length header → panic or process abort on a corrupted value, DEK record or DEK file |
| SEC-09 | Low | Backup, DEK, CLI dump and TUI export files are created with umask defaults (0644) |
| SEC-10 | Low | CLI: duplicate `-p`/`password` args, default backup password `"password"`, secrets on argv |
| SEC-11 | Low | Interleaved transactions can lose updates (no snapshot, no locking reads) |
| SEC-12 | Low | `change_backup_password` overwrites the only DEK file non-atomically |
| SEC-13 | Info | Prefix scans take a raw `&str`; the `StorageKey` boundary (`to_scan_prefix`) is optional |
| SEC-14 | Info | PBKDF2-SHA256 at 100k iterations protects both the storage and backup DEKs |
| SEC-15 | Info | Secrets are not zeroized |
| SEC-16 | Info | Keys are stored in plaintext in encrypted mode |
| SEC-17 | Info | Restore and open semantics footguns |
| SEC-18 | Info | Dependency advisories and no lockfile |
| SEC-19 | Info | CI reusable workflow is pinned to a branch and inherits all secrets |

Totals: Critical 0, High 0, Medium 4, Low 8, Info 7.

---

## 3. Findings

### SEC-01 — Medium — Internal `"DEK"` record shares the user key namespace

**Status:** CONFIRMED (library PoC)
**Location:**
- `src/storage.rs:23` (`const DEK_KEY: &str = "DEK"`), read and created by `open_db` at `:118-150`;
- `get`/`set`/`remove`/`has_key` use `StorageKey::joined()` as the raw RocksDB key: `src/storage.rs:821`, `:836`, `:852`, `:721`;
- `src/key.rs:46-58` (`validate_segment` reserves nothing), `src/key.rs:72-78` (`TryFrom<&str>` accepts `"DEK"`);
- `src/storage.rs:136-148` (a missing record silently generates a new DEK on open);
- `src/storage.rs:454` (`is_empty`), `:477` (`keys`), `:620-720` (scans) include the record;
- `src/cli.rs` `list-keys`, `delete`, `dump`.

**Description.** The wrapped DEK is stored under the raw key `DEK` in the default column family, the
same namespace as user data. `StorageKey` validation does not reserve it, so
`StorageKey::try_from("DEK")` and `StorageKey::new(["DEK"])` are valid. A joined multi-segment key
always contains `/`, so only a single-segment key can collide.
- `set(StorageKey("DEK"), v)` replaces the Cocoon-wrapped DEK with a `MiniCocoon` blob. Every later
  `open` with the correct password returns `WrongPassword`, and **all values in the DB are permanently
  undecryptable**.
- `remove(StorageKey("DEK"))` deletes it. The damage is silent until the next restart: the next `open`
  generates a **new** DEK, and every existing value fails with `FailedToDecryptData`.
- `update(StorageKey("DEK"))` does not damage the record: its internal `get` fails to decrypt the
  Cocoon blob (`TooShort`) and never writes.
- The record also leaks through the API. On a fresh encrypted store, `is_empty()` is `false` and
  `keys()` is `["DEK"]`. A `partial_compare`/`partial_get` over any prefix covering `DEK` (`""`, `"D"`,
  `"DE"`) tries to decrypt the wrapped DEK with itself and fails. CLI `dump` therefore **always fails
  on encrypted databases**, and the TUI lists `DEK` as a user key.

No copy of the DEK exists outside the store and its backups, so the loss is total and permanent.

**Attack scenario.** The realistic trigger needs no attacker: an operator using the crate's own CLI.
On an encrypted DB, `list-keys` shows `DEK` as an ordinary key, `dump` fails *because of it*, and
`delete -k DEK` is accepted without warning. From the next open, the store is permanently
undecryptable. A caller that builds a single-segment key from external input (a peer ID, program
name or config-supplied namespace) where an attacker can choose `"DEK"` would let that attacker
destroy the node's whole encrypted store, including key-manager material, with a single write. No
BitVMX consumer builds such a key today.

**PoC.** `poc_sec_01_set_dek_key_bricks_encrypted_db`, `poc_sec_01_remove_dek_key_loses_all_data`,
`poc_sec_01_dek_record_leaks_into_user_api` (all fail):
```
writing user key "DEK" bricked the encrypted DB: reopen with the correct password failed: WrongPassword
removing user key "DEK" destroyed all encrypted data: Err(FailedToDecryptData { error: Cryptography })
fresh encrypted store: is_empty=false, keys=["DEK"], partial_compare("D")=Err(FailedToDecryptData { error: TooShort })
```

**Impact on bitvmx-client.** Not reachable. Client key segments are fixed names, UUIDs and hashes;
`SetVar` names cannot contain `/`; every client scan uses `to_scan_prefix`.

**Fix.**
1. Move internal metadata out of the user namespace: a dedicated RocksDB column family (`meta`), or a
   prefix byte that no `StorageKey` can produce and that `validate_segment` rejects.
2. Filter internal keys out of `keys`, `is_empty`, `partial_*` and the logical backup output.
3. Migrate on `open`: if `"DEK"` exists in the default CF and the meta location is empty, move it
   atomically in one `WriteBatch`.
4. Reserve the name: reject `"DEK"` as a first segment in `StorageKey::new` and refuse `set`/`remove`
   on it.

Ship steps 4 and 2 together as the immediate patch.

---

### SEC-02 — Medium — Encrypted DB opened without a password writes plaintext (fail-open)

**Status:** CONFIRMED (library PoC)
**Location:** `src/storage.rs:118-154` (when `config.password` is `None`, `dek = None` and the
existing `"DEK"` record is never checked); `src/storage.rs:389-400` (`write` then stores plaintext);
`src/storage_config.rs` (`StorageConfig.password` is an `Option` with `#[derive(Deserialize)]`).

**Description.** `Storage::open` with `password: None` on a database that contains a wrapped DEK
succeeds. Every pre-existing value fails to read (`ConversionError`), so the misconfiguration is loud
for reads. But **writes succeed and are stored in cleartext** next to encrypted data. After the store
is reopened with the password, those plaintext records fail to decrypt (`FailedToDecryptData`), so the
store is also corrupted.

**Attack scenario.** A missing secret (an unset env var, or a missing or misspelled `password` key in
a YAML config, which deserialises to `None`) silently downgrades confidentiality for any caller that
writes before it reads. The BitVMX key manager reads first and fails at startup. Because of SEC-10,
the CLI's `backup`, `restore-backup` and `change-backup-password` **always** run in this no-password
mode.

**PoC.** `poc_sec_02_open_without_password_writes_plaintext` (fails):
```
encrypted DB opened with password=None; new secret stored in clear on disk: "\"PLAINTEXT-SECRET\""
```
`poc_sec_02_existing_values_fail_and_plaintext_write_breaks_later` (passes): pre-existing values
return `ConversionError` without the password; after reopening with it, the record written without it
returns `FailedToDecryptData`.

**Impact on bitvmx-client.** The client does not check for a missing keystore password (client
SEC-04). An existing encrypted `keys.db` opened without one fails at startup, so these plaintext
writes do not happen there.

**Fix.** In `open_db`, if `password.is_none()` and `DEK_KEY` exists, return
`Err(StorageError::PasswordRequired)`. If a password is given, `DEK_KEY` is missing and the DB is
non-empty, return an error unless an explicit "encrypt existing DB" migration is requested. Better
still, persist an explicit format/encryption marker in the metadata CF (SEC-01) and validate it on
every open.

**Ship together with SEC-10's fix.** The CLI's `backup`, `restore-backup` and
`change-backup-password` cannot pass a storage password, so they depend on this fail-open.

---

### SEC-03 — Medium — `change_password` does not rotate the DEK; the old-password wrap stays on disk

**Status:** CONFIRMED (library PoC)
**Location:** `src/storage.rs:166-208`. The stored DEK is parsed with the old password and the *same
bytes* are re-wrapped. There is no new DEK, no re-encryption and no compaction.

**Description.** Changing the storage password only re-wraps the existing DEK. Anything wrapped under
the old password therefore keeps decrypting all data, including data written after the change:
- every earlier copy of the DB directory or volume snapshot;
- every earlier backup (it carries the raw `DEK` record wrapped under the storage password of the time);
- **the live DB directory itself.** RocksDB is an LSM tree, so the previous `DEK` version survives in
  an older SST until a compaction rewrites it, and a key store writes rarely.

**Attack scenario.** The storage password leaks (a config file, a CI log). The operator rotates it.
An attacker who later obtains the DB directory, a snapshot or an old copy recovers the DEK with the
old password and decrypts everything, including private keys created after the rotation.

**PoC.** `poc_sec_03_password_change_does_not_rotate_dek` (passes: a pre-change copy plus the old
password decrypts a value written after the change) and `poc_sec_03_old_wrapped_dek_survives_on_disk`
(passes: after the change and a normal restart, scanning the live directory with only the old password
yields `old-password DEK wrap recovered from 000010.sst`, and that DEK decrypts the post-change value).

**Impact on bitvmx-client.** Part of client SEC-01: an old copy of `keys.db` stays decryptable.

**Fix.**
1. In `change_password`, generate a new DEK and re-encrypt every value under it in one transaction,
   then write the new wrap.
2. Run `compact_range(None::<&[u8]>, None::<&[u8]>)` so old versions leave the SSTs (no guarantee of
   physical erasure).
3. Document that copies and backups taken before a change remain decryptable with the old password.

---

### SEC-04 — Medium — A failed backup destroys the last good backup

**Status:** CONFIRMED (library PoC)
**Location:**
- `src/storage.rs:311-312`: `File::create` truncates **both** existing files before a single entry is read;
- `src/storage.rs:324`: the DEK file is rewritten with a new backup DEK before the database is iterated;
- `src/storage.rs:328-329`: an iterator error aborts the backup with `StorageError::ReadError`, after both files were truncated;
- fixed default paths `backup`/`dek` (`src/cli.rs:38-42`);
- caller-chosen paths over the client API (`rust-bitvmx-client/src/bitvmx/api.rs:1131-1132`).

**Description.** `backup()` reports a read error on a corrupted database, but it opens both output
paths with `File::create` before reading anything, and writes the new DEK file before iterating. Any
backup run that fails part-way (corruption, an I/O error, a crash) leaves an unfinished age stream at
the backup path and a DEK file for a different backup key. Restore rejects it (`age file is
truncated`), and the previous good backup at those paths is gone. The error is reported after the
damage is done.

**Attack scenario.** No attacker is needed. A node runs a nightly backup to the default path. A disk
block rots. The next run fails with `ReadError`, but it has already overwritten the only complete
backup. The operator is left with a corrupted database and no usable backup.

**PoC.** `poc_sec_04_failed_backup_destroys_last_good_backup` (passes). A healthy backup is taken and
verified (20,000 keys restore). After corruption, the second backup to the same paths returns
`Err(ReadError)`, and the paths no longer hold a usable backup:
```
backup() -> Err(ReadError); good backup 8002134 bytes replaced by 2360038 bytes; restore from it -> Err(IoError(Custom { kind: UnexpectedEof, error: "age file is truncated" })), 0 keys
```

**Impact on bitvmx-client.** Triggered by L2's routine `Backup` requests (client SEC-02); no attacker
is needed.

**Fix.** Write the backup and DEK to temporary files, fsync, then `rename` over the targets only after
the backup has completed (as in SEC-12's fix), so a failed run never touches the previous backup.
Use `create_new` unless overwrite is explicit.

---

### SEC-05 — Low — Restoring into an open encrypted store desynchronises the persisted and in-memory DEK

**Status:** CONFIRMED (library PoC)
**Location:** `src/storage.rs:299-360` (backup copies raw bytes, including `DEK`), `:244-297` (restore
writes raw bytes, including `DEK`), `:118-154` (`self.dek` is set only in `open_db` and never updated),
`:397` (`write` encrypts with `self.dek`).

**Description.** `backup()` serialises raw RocksDB bytes, which include the source store's wrapped DEK
and its already-encrypted values. `restore_backup()` writes them back verbatim. When the target store
is encrypted, `Storage::new(...password)` has already created and persisted its own DEK_B, and
`self.dek = DEK_B`. Restore overwrites the persisted `"DEK"` with wrap(DEK_A), but `self.dek` stays
DEK_B. As a result:
- every restored value is unreadable **in the restoring session**; after a restart it reads back correctly;
- every write between the in-process restore and the next restart is encrypted under DEK_B, which **is
  no longer persisted anywhere**. After the restart those writes are permanently lost, even though
  each `set` returned `Ok`;
- the target silently adopts the **source** storage password. If the passwords differ, the target can
  no longer be opened with its own password (`WrongPassword`). The README says only the backup password
  is needed.

Restoring an unencrypted backup into an encrypted store, or the reverse, writes values in the wrong
format, and nothing checks for it.

**Reachability.** No consumer calls `restore_backup` outside tests; the client exposes only `Backup`.
The only shipped restore path is the CLI. Because of SEC-10, `restore-backup` always opens the target
with `password = None`, restores and exits, so nothing is lost there.

**Attack/impact scenario.** The natural use of the public API is to restore into a `Storage` opened
with its password, then keep using it. A node recovered that way appears to work, writes new protocol
state and then restarts; all of that state is unreadable, which can lead to equivocation, missed
challenge windows or loss of funds. Low today only because nothing restores in-process.

**PoC.** `poc_sec_05_post_restore_writes_lost_after_restart` (fails):
```
write acknowledged after restore is unreadable after restart: Err(FailedToDecryptData { error: Cryptography }) (in-session read of restored key was Err(FailedToDecryptData { error: Cryptography }))
```
`poc_sec_05_restored_data_readable_after_restart`, `poc_sec_05_target_switches_to_source_storage_password`
and `poc_sec_05_cli_style_restore_loses_nothing` pass.

**Impact on bitvmx-client.** No client caller of `restore_backup`.

**Fix.** Make backups logical, not physical:
- **Backup:** skip internal keys; decrypt each value with the source DEK and write `(key, plaintext)`
  into the age stream, which is already authenticated and encrypted under the backup key.
- **Restore:** require an empty target (or an explicit `overwrite` flag) and re-encrypt each value
  under the target's DEK through the normal `write` path.

Interim fix: make `restore_backup` refuse when `self.dek.is_some()` or the store is non-empty, and
refuse a restore whose encryption mode differs from the target's.

---

### SEC-06 — Low — Failed `restore_backup` leaks a transaction that keeps row locks

**Status:** CONFIRMED (library PoC)
**Location:** `src/storage.rs:244-297`. A transaction is opened at `:254`. Inside the
`let result = { ... }` block (`:255-289`), every fallible call uses `?`. In a block expression, `?`
returns from the **function**, not the block, so the rollback arm at `:290-291` is unreachable on
those errors. `TransactionDBOptions::default()` (`:105`) gives RocksDB's 1000 ms lock timeout, and a
non-transactional write must take the row lock.

**Description.** Any error after `begin_transaction` returns early: wrong password, bad DEK length, an
age header or chunk authentication failure, an I/O error, or a hex decode error. The transaction stays
in `self.transactions` until `Storage` is dropped. If the error comes after some `tx.put` calls (the
age stream authenticates the first chunks but a later chunk is tampered or truncated), the
pessimistic `TransactionDB` keeps **row locks** on every key already staged:
- unrelated keys write immediately;
- a staged key blocks for the 1 s lock timeout, then fails with `WriteError`, for the rest of the process lifetime;
- a retry with an intact backup in the same process fails on the same locks;
- after a restart nothing from the failed restore is committed, and the intact restore succeeds.

A wrong-password failure leaks only an empty transaction (no locks). The effect exists only inside a
long-running process that calls `restore_backup`; today only the CLI does, and it exits immediately.

**Attack scenario.** Someone who can tamper with a backup file at rest cannot forge content, but by
flipping one byte near the end they make a restore fail in a way that leaves a long-running process
unable to write the restored keys, or retry the restore, until it restarts.

**PoC.** `poc_sec_06_failed_restore_leaks_locked_transaction` (passes: 2000 entries, 1 byte flipped
near the end; restore returns `Err`; writing a staged key waits ≥ 900 ms and returns `WriteError`;
retry with the intact backup fails; after reopen nothing is committed and the intact restore yields
2001 keys) and `poc_sec_06_wrong_password_leak_holds_no_locks` (passes).

**Impact on bitvmx-client.** No client caller of `restore_backup`.

**Fix.** Run the fallible body in a helper or an immediately-invoked closure and roll back on `Err`.
Better: parse and authenticate the DEK file and the age header **before** `begin_transaction`, and use
an RAII guard that rolls back on drop unless committed.

---

### SEC-07 — Low — Values not bound to keys and no freshness: swap and rollback

**Status:** CONFIRMED (library PoC)
**Location:** `src/dek.rs:7-20` (`MiniCocoon::wrap/unwrap`; the AEAD associated data is only
MiniCocoon's own header, `cocoon-0.5.0/src/mini.rs:273`, `:420`), `src/storage.rs:397`, `:442`, `:705`.

**Description.** Each value is sealed with ChaCha20-Poly1305 under the single DEK, and the storage key
is not part of the associated data. A ciphertext is therefore valid under **any** key and at **any**
time. Someone with write access to the DB directory can:
- **swap** values between keys, e.g. copy `payout/mallory` over `payout/alice`;
- **roll back** any individual key to an older ciphertext captured earlier;
- **move** a value into another namespace, or delete keys selectively.

Every one of these decrypts cleanly and is returned as authentic. Keys themselves are plaintext (SEC-16).

The precondition is write access to the DB directory. In the shipped layout that is the node's OS
account, which also owns the config and the process memory where the DEK sits un-zeroized (SEC-15).
If the threat model includes a write-capable attacker without code execution (shared or network
storage, snapshot tampering), this finding warrants Medium.

**Attack scenario.** Rolling back protocol or signing state (a "nonce used" or "already signed"
marker, the current dispute round) can induce equivocation or nonce reuse in calling crates. Swapping
addresses or keys between entries can redirect outputs.

**PoC.** `poc_sec_07_ciphertext_swap_between_keys_accepted`, `poc_sec_07_ciphertext_rollback_accepted` (both fail):
```
ciphertext moved from payout/mallory to payout/alice decrypted without error: Ok(Some("bc1q-mallory"))
stale ciphertext replayed for protocol/state was accepted: Ok(Some("round-1"))
```

**Impact on bitvmx-client.** Applies to `keys.db`: restoring an older copy re-arms used
one-time-signature indices (client SEC-01).

**Fix.**
- Bind each ciphertext to its key: AEAD associated data = `b"bitvmx-storage/v1\0" || u32_be(key.len()) || key`.
  `cocoon` has no AAD API, so use `chacha20poly1305::XChaCha20Poly1305` directly; its 192-bit nonce
  also removes the long-lived-DEK nonce budget concern. This stops swaps and moves.
- Key binding does **not** stop rollback. Rollback and deletion resistance needs state-level
  authentication: a monotonic DB version counter covered by a MAC or Merkle root over all entries,
  ideally anchored outside the disk. If that is out of scope, document that encryption gives
  confidentiality plus per-value integrity only, not freshness.

---

### SEC-08 — Low — Unauthenticated Cocoon length header → panic or abort

**Status:** CONFIRMED (library PoC, debug and release)
**Location:**
- `src/dek.rs:15-20` → `cocoon-0.5.0/src/mini.rs:313` (`MINI_PREFIX_SIZE + header.data_length()`
  overflows; in release it wraps, then `Vec::with_capacity(usize::MAX)`);
- `src/storage.rs:129-139` (`open_db`), `:188` (`change_password`), `:226` (`change_backup_password`),
  `:260` (`restore_backup`) → `cocoon-0.5.0/src/lib.rs:838` (`vec![0; header.data_length()]` before
  authentication);
- `cocoon-0.5.0/src/lib.rs:795` (`Cocoon::unwrap` performs the same unchecked addition).

**Description.** Cocoon reads an 8-byte length from the unauthenticated header and allocates or adds
with it before any MAC check. A length of `u64::MAX` panics (`attempt to add with overflow` in debug,
`capacity overflow` in release). A length just below `isize::MAX` (e.g. 2^62) makes the allocator call
`handle_alloc_error`, which **aborts** the process with SIGABRT; `catch_unwind` cannot stop it.
Reachable from:
- `get`/`partial_*` on a corrupted or tampered value (encrypted mode);
- `Storage::open` on a corrupted `"DEK"` record, so a node with such corruption crash-loops instead of reporting an error;
- `restore_backup` / `change_backup_password` with a crafted DEK file.

**Attack scenario.** Anyone who can supply a DEK file to a restore crashes the restoring process. A
single corrupted byte range in the `DEK` record turns a recoverable error into a node that aborts on
every start.

**PoC.** `poc_sec_08_crafted_dek_file_panics_restore`, `poc_sec_08_corrupted_dek_record_panics_open`,
`poc_sec_08_corrupted_value_header_panics_read` (all fail):
```
poc_sec_08_corrupted_value_header_panics_read: panicked at cocoon-0.5.0/src/mini.rs:313:30: attempt to add with overflow
poc_sec_08_corrupted_dek_record_panics_open:   panicked at alloc/src/raw_vec/mod.rs:28:5: capacity overflow
poc_sec_08_crafted_dek_file_panics_restore:    panicked at alloc/src/raw_vec/mod.rs:28:5: capacity overflow
```
`poc_sec_08_length_check_alone_still_panics` (passes: a crafted 92-byte wrapped DEK still panics inside
`Cocoon::unwrap`) and `poc_sec_08_dek_length_below_isize_max_aborts` (passes: the child process exits
with signal 6, `memory allocation of 4611686018427387904 bytes failed`).

**Fix.** Check lengths before calling cocoon:
- **Wrapped DEK:** require `len == 92` (60-byte prefix + 32) **and** bytes `36..44` (big-endian length
  field) `== 32`. A length check alone is not enough: the crafted blob is exactly 92 bytes.
- **Values:** check `ct.len() >= 36`, then `u64::from_be_bytes(ct[12..20]) == ct.len() - 36`, before
  `MiniCocoon::unwrap`.

Moving to `chacha20poly1305` directly (SEC-07) removes this parser entirely. Consider reporting the
overflow upstream to cocoon.

---

### SEC-09 — Low — Sensitive files created with default permissions

**Status:** CONFIRMED (library PoC, umask 022)
**Location:** `src/storage.rs:311-312` (backup and DEK files), `:238` (DEK file rewrite),
`src/cli.rs:422` (`dump`, which writes **decrypted** values as JSON), `src/tui.rs:549` (export,
**decrypted** JSON). The DB directory and its files use RocksDB defaults (0755 dir, 0644 files), which
exposes the plaintext keys (SEC-16).

**Description.** Backup, DEK, dump and export files are created with `File::create` and get the umask
default (0644 at umask 022).

**Attack scenario.** A world-readable DEK file allows offline password guessing by any local user
(with SEC-14's PBKDF2 parameters). TUI exports of encrypted stores put plaintext secrets on disk with
mode 0644. CLI `dump` fails on encrypted DBs (SEC-01), so its 0644 output today only affects
unencrypted DBs; it will matter once SEC-01 is fixed.

**PoC.** `poc_sec_09_backup_files_not_owner_only` (fails):
```
backup mode 644, dek mode 644: readable by group/other
```

**Impact on bitvmx-client.** The files are created by L2's `Backup` requests.

**Fix.** Use `OpenOptions::new().write(true).create_new(true).mode(0o600)` for every secret-bearing
output, create the DB directory with 0700, and refuse to overwrite existing files unless the caller
explicitly allows it.

---

### SEC-10 — Low — CLI argument conflicts and secret handling

**Status:** CONFIRMED (debug binary; release behaviour by reading)
**Location:** `src/cli.rs:22-28` (`password` and `password_policy_config` both take `short`, so both
are `-p`); `:38-47` (`BackupSettings.password` has the same id `password` as the flattened
`StorageSettings.password`, and `default_value = "password"`); `:91`, `:97` (`new_password` on argv);
the read commands print values to stdout.

**Description.**
- Debug build: **every** command using `StorageSettings` panics (exit 101):
  `Command list-keys: Short option names must be unique for each argument, but '-p' is in use by both 'password' and 'password_policy_config'`
- Release build: `backup --help` lists three `-p` lines, `backup -p P -p Q` is rejected (`the argument
  '--password <PASSWORD>' cannot be used multiple times`), and on an encrypted DB `backup` runs with
  the storage opened password-less (SEC-02). The CLI has no way to pass the storage password to
  `backup`, `restore-backup` or `change-backup-password`.
- Passwords on argv are visible to other local users via `ps` and end up in shell history. The default
  backup password `"password"` is rejected by the default policy for `backup`, but it is silently used
  as the old password for `change-backup-password`.

**Attack scenario.** A local user reads the storage or backup password from `ps` output or shell
history. An operator backing up an encrypted store through the CLI is forced into SEC-02's
no-password mode.

**PoC.** None in the test suite. Reproduced with the debug binary:
`rust-bitvmx-storage-backend list-keys -s <path>` panics with the message above.

**Fix.** Use distinct ids and shorts (`--backup-password`, `-P/--password-policy`), remove
`default_value = "password"`, read secrets from a prompt, stdin, an env var or a file, add a CI step
that runs `Cli::command().debug_assert()`, and don't echo values. Ship together with SEC-02's fix.

---

### SEC-11 — Low — Interleaved transactions can lose updates

**Status:** CONFIRMED (library PoC)
**Location:** `src/storage.rs:794` (`transaction_opt(&write_options, &Default::default())`, so
transactions have no snapshot); `:431` and `:733` (reads go through `tx.get`, never
`get_for_update`); `:863` (`update` is a read-modify-write).

**Description.** In a pessimistic `TransactionDB`, locks are taken only on write. Without a snapshot
there is no write-conflict validation, and plain reads take no lock. T2 can read, T1 can write and
commit, and T2 can then write a value derived from its stale read and commit with **no error**. The
crate exposes neither `get_for_update` nor a snapshot option, so callers cannot build a serializable
read-modify-write, `update()` included.

**Attack scenario.** A counter, index, or nonce or one-time-key allocation done as get+set (or
`update`) in two transactions open at the same time, for example an explicit transaction alongside the
global one. Both commit; one increment is lost, and the same index or nonce can be handed out twice.

**PoC.** `poc_sec_11_interleaved_transactions_lose_updates` (passes: two committed increments of `ctr`,
final value `n == 1`).

**Fix.** Create transactions with `TransactionOptions::set_snapshot(true)` (the conflicting `put` then
fails with `Busy`, which should map to a retryable error). Read with `get_for_update` inside
`update()` and expose it.

---

### SEC-12 — Low — `change_backup_password` overwrites the only DEK file non-atomically

**Status:** SUSPECTED (defect verified in the code; the crash window was not reproduced)
**Location:** `src/storage.rs:238-241` (`File::create(dek_path)` truncates, then `write_all`; no
`sync_all`, no rename). `backup()` (`:311-312`, `:324`) does not fsync the backup or DEK file before
returning `Ok` either.

**Description.** `change_backup_password` rewrites the backup's DEK file in place: it truncates the
file, then writes the new wrap, with no fsync and no atomic rename. The backup DEK is random and stored
nowhere else.

**Attack scenario.** A crash, power loss or ENOSPC between the truncate and the write leaves the DEK
file empty or partial. The backup DEK is lost, the backup is permanently unrecoverable, and the old
password does not help.

**PoC.** None: a crash or ENOSPC between truncate and write needs fault or power-loss injection.

**Fix.** Write to `dek_path.tmp` (created with `create_new` and mode 0600), `sync_all`, `rename` over
the original, then fsync the parent directory. Do the same for `backup()` outputs (SEC-04).

---

### SEC-13 — Info — Prefix scans bypass the `StorageKey` boundary

**Status:** CONFIRMED (library PoC)
**Location:** `src/storage.rs:490-580` (`partial_compare*`, `partial_get*` take `key: &str`);
`src/key.rs:39` (`to_scan_prefix` is opt-in); `src/storage.rs:638`, `:702` (raw `starts_with`).

**Description.** `StorageKey` makes point keys unambiguous, but scans take an arbitrary string. The
natural call `partial_get(&key.joined(), None)` for scope `program/1` also returns `program/12/*`,
`program/1x/*`, and so on. Nothing pushes callers to `to_scan_prefix()`. Every BitVMX consumer scan
uses `to_scan_prefix()` and segments cannot contain `/`, so this is an API hazard rather than a live
issue.

**Attack scenario.** If a caller scans with a raw prefix built from attacker-influenced IDs, one
program or peer can read into another's namespace.

**PoC.** `poc_sec_13_prefix_scan_matches_sibling_namespace` (fails: `scan of program/1 leaked program/12`).

**Impact on bitvmx-client.** Not reachable; every client scan uses `to_scan_prefix`.

**Fix.** Change the `partial_*` signatures to take a `StorageKey` scope and always scan
`to_scan_prefix()`. Keep raw string scans, if still needed, as clearly named `*_raw_prefix` methods.

---

### SEC-14 — Info — PBKDF2-SHA256 at 100k iterations

**Status:** CONFIRMED (by reading)
**Location:** every `Cocoon::new` in `src/storage.rs` (`:129`, `:140`, `:188`, `:198`, `:226`, `:232`,
`:260`, `:319`); cocoon's default is PBKDF2-SHA256 with 100,000 iterations
(`cocoon-0.5.0/src/header.rs:92`, `cocoon-0.5.0/src/lib.rs:200`).

**Description.** The default password policy gives reasonable entropy, but 100k PBKDF2 iterations is
below current guidance (OWASP: 600k for PBKDF2-SHA256) and is not memory-hard.

**Attack scenario.** Combined with SEC-09, a world-readable DEK file is an offline password-guessing target.

**Fix.** Wrap the DEK with Argon2id (or scrypt, already in-tree via `age`).

---

### SEC-15 — Info — Secrets not zeroized

**Status:** CONFIRMED (by reading)
**Location:** `Cargo.toml` (`redact` without its `zeroize` feature); `src/dek.rs` (`Dek([u8;32])` has
no zeroizing `Drop`); DEK copies returned by `cocoon.parse` in `src/storage.rs`; `src/backup_io.rs:16`,
`:47` (`hex::encode(dek)`).

**Description.** `redact` is used with only the `serde` feature, so `Secret<String>` is never
zeroized. `Dek` has no zeroizing `Drop`. DEK copies returned by `cocoon.parse` and the
`hex::encode(dek)` strings remain in freed memory.

**Attack scenario.** A memory disclosure (core dump, swap, a later heap read bug) exposes passwords and
DEKs after they are no longer in use.

**Fix.** Derive `Zeroize, ZeroizeOnDrop` on `Dek`, wrap cocoon outputs in `Zeroizing<Vec<u8>>`, and use
`secrecy::SecretString` for passwords.

---

### SEC-16 — Info — Plaintext keys in encrypted mode

**Status:** CONFIRMED (the SEC-02 and SEC-07 PoCs read raw records by their plaintext key)
**Location:** `src/storage.rs:389-400` (keys are passed to RocksDB as-is); `backup` (keys are
hex-encoded inside the age stream, not encrypted separately).

**Description.** Keys are stored and backed up as-is. On disk they reveal the namespace structure,
program and peer IDs, counts and access patterns. This is a design choice, but the README does not
say so.

**Attack scenario.** Anyone who can read the DB directory (0755/0644 by default, SEC-09) learns which
programs, peers and keys the node holds without knowing the password.

**Fix.** Document it. Alternatively, HMAC the keys (which conflicts with prefix scans).

---

### SEC-17 — Info — Restore and open semantics footguns

**Status:** CONFIRMED (by reading)
**Location:** `src/storage.rs:244-297` (restore), `:136-148` (open with a password on a DB without a DEK).

**Description.**
- `restore_backup` merges into whatever is already in the DB; keys deleted after the backup survive,
  giving a mixed state.
- The entire backup is staged in one RocksDB transaction, so memory is proportional to backup size,
  with no upper bound.
- `read_until(b';')` (`:268`) can grow its buffer without bound on a well-authenticated but huge
  record (this needs the backup key).
- Records without `,` are silently skipped; harmless today because the stream is authenticated.
- Opening a plaintext DB with a password silently writes a new DEK and makes existing values
  unreadable (fail-closed for reads, but it mutates the DB).

**Attack scenario.** A restore into a non-empty store yields a silently mixed state; a very large
backup exhausts memory during restore.

**Fix.** See the SEC-05 and SEC-02 fixes (empty-target restore, explicit encryption marker).

---

### SEC-18 — Info — Dependency advisories and no lockfile

**Status:** CONFIRMED (`cargo audit` on a lockfile resolved on 2026-12-04; paths from `cargo tree -i`)
**Location:** `Cargo.toml`; `.cargo/audit.toml`.

The repository does not commit a `Cargo.lock` (`.gitignore` lists it), so the CLI binary's dependency
versions are whatever resolves at build time. `cargo audit` on a freshly resolved lockfile:

| Crate | Version | Advisory | Path | Relevance |
|---|---|---|---|---|
| curve25519-dalek | 4.1.3 | RUSTSEC-2026-0620 (AVX-512 backend arithmetic bug) | age → x25519-dalek | Not exercised: only scrypt recipients are used. Not listed in `.cargo/audit.toml`, so `cargo audit` fails. |
| crypto-bigint | 0.5.5 | RUSTSEC-2026-0387 (timing variability) | age → p256 / hpke | Ignored in `.cargo/audit.toml` with an accurate rationale (only the scrypt identity is used). |
| basic-toml | 0.1.10 | RUSTSEC-2026-0374 unmaintained | age → i18n-embed-fl (proc-macro) | Build-time only. |
| unsafe-libyaml | 0.2.11 | RUSTSEC-2024-0449 unmaintained | serde_yaml (`ui` feature only) | Parses a local, operator-supplied file. |

**Attack scenario.** None of the advisories is exercised by this crate's code. Without a lockfile, a
release build can pick up a newly published dependency version that was never tested or audited.

**Fix.** Commit `Cargo.lock` for the binary (or publish the CLI from a crate that does), add
RUSTSEC-2026-0620 to `.cargo/audit.toml` with its rationale or wait for `age` to move to
curve25519-dalek 5, and replace `serde_yaml`. `clap` is a **library** dependency although only the
binary uses it; move it behind a `cli` feature.

---

### SEC-19 — Info — CI reusable workflow pinned to a branch and inherits all secrets

**Status:** CONFIRMED (by reading)
**Location:** `.github/workflows/test.yml:23` (`uses: FairgateLabs/BitVMX-CI/...@main`), `:30`
(`secrets: inherit`), `:15` (`pull-requests: write`).

**Description.** The reusable workflow is referenced by branch, not by commit, and receives every
repository secret.

**Attack scenario.** Any commit to `BitVMX-CI@main` runs with this repo's secrets.

**Impact on bitvmx-client.** The client's `test.yml` uses the same pattern.

**Fix.** Pin to a commit SHA and pass only the secrets that are needed.

---

## 4. PoC tests

All PoCs are in one integration-test target, `tests/security_poc/main.rs`, named `poc_sec_NN_<slug>`
after their finding. They use the public API, plus the raw `rocksdb` and `cocoon` crates to simulate
disk-level tampering. Tests in `fails_until_fixed` assert the secure behaviour, so they fail while the
finding is present. Tests in `passes_on_audited_commit` assert the behaviour documented above, so a
failure there means the code changed.

```
cargo test --all-features --test security_poc -- --test-threads=1
```

Result at `979a888`: 12 failed (all in `fails_until_fixed`), 12 passed (all in
`passes_on_audited_commit`), 1 ignored (`poc_sec_08_abort_child`, spawned by the abort test).
