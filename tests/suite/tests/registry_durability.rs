//! Registry crash-safety and concurrency: atomic replacement, stale temp
//! recovery, object integrity on load, format-version gating and writer lock.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use lbm_core::Hash256;
use lbm_registry::{
    LOCK_FILE, OBJECTS_DIR, REGISTRY_FILE, Registry, RegistryError, RegistryLock, TEMP_SUFFIX,
};

fn default_policy() -> lbm_verifier::VerifyPolicy {
    lbm_verifier::VerifyPolicy::default()
}

fn temp_dir(tag: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("lbm-registry-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn sample_registry() -> Registry {
    let mut registry = Registry::new();
    let arith = canonical(&example_module("arithmetic"));
    let branch = canonical(&example_module("branch"));
    registry
        .register("arith", &arith, &default_policy())
        .unwrap();
    registry
        .register("branch", &branch, &default_policy())
        .unwrap();
    registry
}

fn object_path(dir: &Path, hash: Hash256) -> PathBuf {
    dir.join(OBJECTS_DIR).join(format!("{}.lbm", hash.to_hex()))
}

fn names_in(dir: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

#[test]
fn save_is_atomic_and_leaves_no_temporary_or_lock_files() {
    let dir = temp_dir("durable-clean");
    let registry = sample_registry();
    registry.save_to_dir(&dir).unwrap();

    assert_eq!(
        names_in(&dir),
        vec!["objects".to_string(), REGISTRY_FILE.to_string()],
        "only the index and objects directory remain after a save"
    );
    for name in names_in(&dir.join(OBJECTS_DIR)) {
        assert!(
            !name.ends_with(TEMP_SUFFIX),
            "object directory keeps a temporary file: {name}"
        );
    }
    assert!(!dir.join(LOCK_FILE).exists(), "writer lock is released");

    let loaded = Registry::load_from_dir(&dir).unwrap();
    assert_eq!(loaded, registry);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn partial_temp_write_never_damages_the_previous_registry() {
    let dir = temp_dir("durable-partial");
    let registry = sample_registry();
    registry.save_to_dir(&dir).unwrap();
    let committed = std::fs::read(dir.join(REGISTRY_FILE)).unwrap();
    let arith_hash = canonical(&example_module("arithmetic")).module_hash();

    // Simulate a writer that crashed after writing part of its temp file and
    // before the atomic rename: the committed index is untouched.
    std::fs::write(
        dir.join(format!("{REGISTRY_FILE}{TEMP_SUFFIX}")),
        &committed[..committed.len() / 2],
    )
    .unwrap();
    std::fs::write(
        dir.join(OBJECTS_DIR)
            .join(format!("{}.lbm{TEMP_SUFFIX}", arith_hash.to_hex())),
        b"partial object bytes",
    )
    .unwrap();

    let loaded = Registry::load_from_dir(&dir).unwrap();
    assert_eq!(loaded, registry);
    assert_eq!(std::fs::read(dir.join(REGISTRY_FILE)).unwrap(), committed);

    // The next committed save sweeps the stale temp files.
    loaded.save_to_dir(&dir).unwrap();
    assert!(!dir.join(format!("{REGISTRY_FILE}{TEMP_SUFFIX}")).exists());
    assert!(
        !dir.join(OBJECTS_DIR)
            .join(format!("{}.lbm{TEMP_SUFFIX}", arith_hash.to_hex()))
            .exists()
    );
    assert_eq!(Registry::load_from_dir(&dir).unwrap(), registry);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn missing_or_altered_object_files_are_rejected_on_load() {
    let dir = temp_dir("durable-objects");
    let registry = sample_registry();
    registry.save_to_dir(&dir).unwrap();
    let arith_hash = canonical(&example_module("arithmetic")).module_hash();
    let path = object_path(&dir, arith_hash);
    let good = std::fs::read(&path).unwrap();

    // Truncated object.
    std::fs::write(&path, &good[..good.len() - 1]).unwrap();
    assert!(matches!(
        Registry::load_from_dir(&dir),
        Err(RegistryError::CorruptObject { module_hash, .. }) if module_hash == arith_hash
    ));

    // Altered object of the right length.
    let mut altered = good.clone();
    altered[0] ^= 0x01;
    std::fs::write(&path, &altered).unwrap();
    assert!(matches!(
        Registry::load_from_dir(&dir),
        Err(RegistryError::CorruptObject { module_hash, .. }) if module_hash == arith_hash
    ));

    // Missing object.
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        Registry::load_from_dir(&dir),
        Err(RegistryError::CorruptObject { module_hash, .. }) if module_hash == arith_hash
    ));

    // Restored object loads again; an unreferenced extra object (the residue
    // of a crash between object write and index rename) is ignored.
    std::fs::write(&path, &good).unwrap();
    std::fs::write(
        dir.join(OBJECTS_DIR)
            .join(format!("{}.lbm", "0".repeat(64))),
        b"not a module",
    )
    .unwrap();
    assert_eq!(Registry::load_from_dir(&dir).unwrap(), registry);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn truncated_and_unknown_format_versions_are_rejected() {
    let dir = temp_dir("durable-version");
    let registry = sample_registry();
    registry.save_to_dir(&dir).unwrap();
    let image = std::fs::read(dir.join(REGISTRY_FILE)).unwrap();

    // Truncated index.
    assert!(matches!(
        Registry::decode(&image[..image.len() - 1]),
        Err(RegistryError::MalformedRegistry(_))
    ));
    assert!(matches!(
        Registry::decode(&image[..20]),
        Err(RegistryError::MalformedRegistry(_))
    ));
    assert!(matches!(
        Registry::decode(&image[..4]),
        Err(RegistryError::MalformedRegistry(_))
    ));

    // A newer minor format is rejected instead of being half-parsed.
    let mut newer = image.clone();
    newer[8..10].copy_from_slice(&2u16.to_le_bytes());
    let error = Registry::decode(&newer).unwrap_err();
    assert!(
        matches!(&error, RegistryError::MalformedRegistry(message) if message.contains("newer")),
        "unexpected error: {error}"
    );

    // Version 0 is below the oldest published format.
    let mut older = image.clone();
    older[8..10].copy_from_slice(&0u16.to_le_bytes());
    let error = Registry::decode(&older).unwrap_err();
    assert!(
        matches!(&error, RegistryError::MalformedRegistry(message) if message.contains("unsupported registry version 0")),
        "unexpected error: {error}"
    );
    assert!(matches!(
        lbm_registry::migrate_image(0, &older),
        Err(RegistryError::MalformedRegistry(_))
    ));

    // A corrupted index on disk fails the load rather than being repaired.
    std::fs::write(
        dir.join(REGISTRY_FILE),
        &image[..image.len().saturating_sub(1)],
    )
    .unwrap();
    assert!(matches!(
        Registry::load_from_dir(&dir),
        Err(RegistryError::MalformedRegistry(_))
    ));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn writer_lock_rejects_concurrent_writers_and_is_released_on_drop() {
    let dir = temp_dir("durable-lock");
    let registry = sample_registry();
    registry.save_to_dir(&dir).unwrap();
    let committed = std::fs::read(dir.join(REGISTRY_FILE)).unwrap();

    let lock = RegistryLock::acquire(&dir).unwrap();
    assert!(lock.path().ends_with(LOCK_FILE));

    // A second writer cannot take the lock.
    assert!(matches!(
        RegistryLock::acquire(&dir),
        Err(RegistryError::Locked { .. })
    ));

    // Nor can a non-cooperating saver overwrite the files.
    let other = Registry::new();
    assert!(matches!(
        other.save_to_dir(&dir),
        Err(RegistryError::Locked { .. })
    ));
    assert_eq!(std::fs::read(dir.join(REGISTRY_FILE)).unwrap(), committed);

    drop(lock);
    assert!(!dir.join(LOCK_FILE).exists(), "drop releases the lock");

    // An orphaned lock file (crashed writer) fails closed until removed.
    std::fs::write(dir.join(LOCK_FILE), b"pid=0\n").unwrap();
    assert!(matches!(
        registry.save_to_dir(&dir),
        Err(RegistryError::Locked { .. })
    ));
    std::fs::remove_file(dir.join(LOCK_FILE)).unwrap();
    registry.save_to_dir(&dir).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn read_modify_write_holds_one_lock_across_load_and_save() {
    let dir = temp_dir("durable-rmw");
    sample_registry().save_to_dir(&dir).unwrap();

    let lock = RegistryLock::acquire(&dir).unwrap();
    let mut registry = Registry::load_from_dir(&dir).unwrap();
    let emit = canonical(&example_module("emit"));
    // Rejected registration is still part of the audit history.
    assert!(matches!(
        registry.register("emit", &emit, &default_policy()),
        Err(RegistryError::VerificationFailed { .. })
    ));
    registry.save_to_dir_locked(&dir, &lock).unwrap();

    // While the guard is held no other writer can enter.
    assert!(matches!(
        RegistryLock::acquire(&dir),
        Err(RegistryError::Locked { .. })
    ));
    // The committed state is complete before the lock is released.
    let loaded = Registry::load_from_dir(&dir).unwrap();
    assert_eq!(loaded, registry);
    assert_eq!(loaded.records().len(), 3);

    drop(lock);
    assert_eq!(Registry::load_from_dir(&dir).unwrap(), registry);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn lock_contention_from_another_thread_is_rejected() {
    let dir = temp_dir("durable-thread");
    let lock = RegistryLock::acquire(&dir).unwrap();
    let thread_dir = dir.clone();
    let handle = std::thread::spawn(move || {
        let result = RegistryLock::acquire(&thread_dir);
        assert!(matches!(result, Err(RegistryError::Locked { .. })));
    });
    handle.join().unwrap();
    drop(lock);

    // Once released, another thread can acquire and release the lock.
    let thread_dir = dir.clone();
    let handle = std::thread::spawn(move || {
        let lock = RegistryLock::acquire(&thread_dir).unwrap();
        assert!(lock.path().exists());
        drop(lock);
    });
    handle.join().unwrap();
    assert!(!dir.join(LOCK_FILE).exists());
    let _ = std::fs::remove_dir_all(&dir);
}
