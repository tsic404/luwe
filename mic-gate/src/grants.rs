use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use crate::catalog::{CatalogError, CatalogSnapshot};
use crate::config::{read_protected_bytes, ConfigError};

pub const CATALOG_FILE_MODE: u32 = 0o644;

fn catalog_from_bytes(bytes: &[u8]) -> Result<CatalogSnapshot, ConfigError> {
    CatalogSnapshot::from_json(bytes).map_err(|error| match error {
        CatalogError::Json(message) => ConfigError::Json(message),
        CatalogError::Invalid { field, reason } => ConfigError::Invalid { field, reason },
    })
}

/// The protected catalog copy at `grants_path` is always a complete v2
/// snapshot. A v1 grant record does not satisfy this parser and is never
/// treated as evidence.
pub fn load_protected_catalog(
    path: &Path,
    expected_owner_uid: u32,
) -> Result<CatalogSnapshot, ConfigError> {
    let bytes = read_protected_bytes(path, expected_owner_uid)?;
    catalog_from_bytes(&bytes)
}

fn verify_catalog_parent(path: &Path, expected_owner_uid: u32) -> Result<(), ConfigError> {
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::Io("catalog path has no parent directory".into()))?;
    let metadata = fs::symlink_metadata(parent).map_err(|err| ConfigError::Io(err.to_string()))?;
    if !metadata.is_dir() {
        return Err(ConfigError::Io("catalog parent is not a directory".into()));
    }
    if metadata.uid() != expected_owner_uid {
        return Err(ConfigError::ParentWrongOwner {
            expected: expected_owner_uid,
            actual: metadata.uid(),
        });
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(ConfigError::WritableByOthers(metadata.mode() & 0o7777));
    }
    Ok(())
}

/// Atomically replace the whole catalog copy. Only the grant authority calls
/// this; the protected file is a readback copy, not a substitute for the
/// authenticated live exchange.
pub fn write_protected_catalog(
    path: &Path,
    expected_owner_uid: u32,
    snapshot: &CatalogSnapshot,
) -> Result<(), ConfigError> {
    verify_catalog_parent(path, expected_owner_uid)?;
    let parent = path
        .parent()
        .ok_or_else(|| ConfigError::Io("catalog path has no parent directory".into()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| ConfigError::Io("catalog path has no file name".into()))?
        .to_string_lossy()
        .into_owned();
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let temporary = parent.join(format!(".{file_name}.tmp-{}-{nonce}", std::process::id()));
    let mut payload = serde_json::to_vec_pretty(snapshot)
        .map_err(|error| ConfigError::Json(error.to_string()))?;
    payload.push(b'\n');

    let write_result = (|| -> Result<(), ConfigError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(CATALOG_FILE_MODE)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temporary)
            .map_err(|err| ConfigError::Io(err.to_string()))?;
        file.write_all(&payload)
            .map_err(|err| ConfigError::Io(err.to_string()))?;
        file.sync_all()
            .map_err(|err| ConfigError::Io(err.to_string()))?;
        let metadata = file
            .metadata()
            .map_err(|err| ConfigError::Io(err.to_string()))?;
        if !metadata.file_type().is_file() {
            return Err(ConfigError::NotRegularFile);
        }
        if metadata.uid() != expected_owner_uid {
            return Err(ConfigError::WrongOwner {
                expected: expected_owner_uid,
                actual: metadata.uid(),
            });
        }
        fs::set_permissions(&temporary, fs::Permissions::from_mode(CATALOG_FILE_MODE))
            .map_err(|err| ConfigError::Io(err.to_string()))?;
        fs::rename(&temporary, path).map_err(|err| ConfigError::Io(err.to_string()))?;
        let directory = fs::File::open(parent).map_err(|err| ConfigError::Io(err.to_string()))?;
        directory
            .sync_all()
            .map_err(|err| ConfigError::Io(err.to_string()))?;
        Ok(())
    })();

    if write_result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    write_result
}

/// Remove the catalog copy after the grant authority withdraws the current
/// snapshot. A missing file is already fail-closed and is not an error.
pub fn remove_protected_catalog(path: &Path, expected_owner_uid: u32) -> Result<(), ConfigError> {
    verify_catalog_parent(path, expected_owner_uid)?;
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ConfigError::Io(error.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::catalog::CardEntry;
    use crate::catalog::GraphKey;
    use crate::ids::{OpaqueId, Reference};
    use std::path::PathBuf;

    fn id(text: &str) -> OpaqueId {
        OpaqueId::parse(text).expect("identifier")
    }

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "luwe-catalog-file-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("time")
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).expect("mode");
        dir
    }

    fn snapshot(revision: u64) -> CatalogSnapshot {
        CatalogSnapshot {
            group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
            graph_revision: 3,
            revision,
            cards: vec![CardEntry {
                card_ref: Reference::audio_card(
                    id("11111111111111111111111111111111"),
                    id("22222222222222222222222222222222"),
                ),
                graph_card: GraphKey {
                    group_generation: id("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"),
                    instance: id("33333333333333333333333333333333"),
                },
                grant: id("44444444444444444444444444444444"),
            }],
            endpoints: Vec::new(),
        }
    }

    #[test]
    fn protected_catalog_round_trips_and_atomic_replace_keeps_one_valid_snapshot() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("catalog.json");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        write_protected_catalog(&path, owner, &snapshot(1)).expect("write first");
        assert_eq!(
            load_protected_catalog(&path, owner).expect("load"),
            snapshot(1)
        );
        write_protected_catalog(&path, owner, &snapshot(2)).expect("replace");
        assert_eq!(
            load_protected_catalog(&path, owner).expect("load"),
            snapshot(2)
        );
        let metadata = fs::metadata(&path).expect("metadata");
        assert_eq!(metadata.mode() & 0o7777, CATALOG_FILE_MODE);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn v1_grant_record_is_rejected_when_loading_the_catalog_copy() {
        let dir = temp_dir("v1");
        let path = dir.join("catalog.json");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        fs::write(&path, b"{\"v\":1,\"grants\":[]}").expect("write v1");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("mode");
        assert!(load_protected_catalog(&path, owner).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn writable_parent_or_wrong_owner_is_rejected_before_writing() {
        let dir = temp_dir("protected");
        let path = dir.join("catalog.json");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        assert!(write_protected_catalog(&path, owner + 1, &snapshot(1)).is_err());
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o777)).expect("mode");
        assert!(write_protected_catalog(&path, owner, &snapshot(1)).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn removing_a_missing_catalog_copy_is_idempotent() {
        let dir = temp_dir("remove");
        let path = dir.join("catalog.json");
        let owner = fs::metadata(&dir).expect("metadata").uid();
        remove_protected_catalog(&path, owner).expect("missing is fine");
        write_protected_catalog(&path, owner, &snapshot(1)).expect("write");
        remove_protected_catalog(&path, owner).expect("remove");
        assert!(!path.exists());
        let _ = fs::remove_dir_all(&dir);
    }
}
