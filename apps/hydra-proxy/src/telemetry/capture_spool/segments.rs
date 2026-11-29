//! Capture-spool directory and segment files.
//!
//! The spool directory is private (0700), owned by the Proxy user and never a
//! symlink target. Segment files are 0600 and are created only by the single
//! writer thread. `segments/` is enumerated in numeric order; any other entry is
//! ignored (a stale `.tmp` from a crash is removed by the caller).

use super::format;
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

/// Ensure `path` is a private, owned directory and return its canonical path.
pub fn ensure_dir(path: &Path) -> io::Result<PathBuf> {
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        if ancestor.exists() && fs::symlink_metadata(ancestor)?.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "capture spool symlink ancestor",
            ));
        }
    }
    if !path.exists() {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        // The parent must know the new directory entry is durable.
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            format::sync_dir(parent)?;
        }
    }
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.is_dir()
        || metadata.uid() != fs::metadata("/proc/self")?.uid()
        || metadata.mode() & 0o077 != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "capture spool directory must be private and owned",
        ));
    }
    path.canonicalize()
}

/// Ensure `segments/` exists and is private.
pub fn ensure_segments_dir(dir: &Path) -> io::Result<PathBuf> {
    let segments = dir.join("segments");
    if !segments.exists() {
        fs::DirBuilder::new().mode(0o700).create(&segments)?;
        format::sync_dir(dir)?;
    }
    let metadata = fs::symlink_metadata(&segments)?;
    if !metadata.is_dir() || metadata.uid() != fs::metadata("/proc/self")?.uid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "capture spool segments must be a private directory",
        ));
    }
    Ok(segments)
}

/// Sorted `(index, path)` for every regular `.seg` file, lowest index first.
pub fn list_segments(dir: &Path) -> io::Result<Vec<(u64, PathBuf)>> {
    let segments = dir.join("segments");
    let mut found = Vec::new();
    let entries = match fs::read_dir(&segments) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(found),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some(index) = format::parse_segment_name(name) else {
            continue;
        };
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "capture spool segment is not a regular file",
            ));
        }
        found.push((index, path));
    }
    found.sort_by_key(|(index, _)| *index);
    Ok(found)
}

/// Create a new empty segment, refusing to reuse an existing name.
///
/// Opened in **append** mode on purpose: every segment handle the writer holds
/// must place writes at end-of-file, so truncating a segment can never leave the
/// handle's file position ahead of the data (which silently produced a sparse
/// zero hole and unreadable records).
pub fn create_segment(dir: &Path, index: u64) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .create_new(true)
        .mode(0o600)
        .open(format::segment_path(dir, index))
}

/// Open an existing segment for append plus rollback (`set_len`).
pub fn open_segment_append(dir: &Path, index: u64) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .append(true)
        .open(format::segment_path(dir, index))
}

/// Open an existing segment read-only for replay/recovery.
pub fn open_segment_read(dir: &Path, index: u64) -> io::Result<File> {
    File::open(format::segment_path(dir, index))
}

/// Create or open the current segment and return it with its length.
pub fn open_current(dir: &Path, index: u64) -> io::Result<(File, u64)> {
    match open_segment_append(dir, index) {
        Ok(file) => {
            let len = file.metadata()?.len();
            Ok((file, len))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let file = create_segment(dir, index)?;
            format::sync_dir(&dir.join("segments"))?;
            Ok((file, 0))
        }
        Err(error) => Err(error),
    }
}

/// Unlink one segment and fsync the directory entry.
pub fn remove_segment(dir: &Path, index: u64) -> io::Result<()> {
    match fs::remove_file(format::segment_path(dir, index)) {
        Ok(()) => format::sync_dir(&dir.join("segments")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

/// Rename the spool directory aside so a corrupt epoch never renumbers silently.
///
/// Returns the quarantine path. The caller creates a fresh directory afterwards.
pub fn quarantine(path: &Path) -> io::Result<PathBuf> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("capture-spool");
    let stamp = format::now_ms();
    for attempt in 0..1000 {
        let suffix = if attempt == 0 {
            format!("{name}.quarantine-{stamp}")
        } else {
            format!("{name}.quarantine-{stamp}-{attempt}")
        };
        let target = parent.join(suffix);
        if target.exists() {
            continue;
        }
        fs::rename(path, &target)?;
        format::sync_dir(parent)?;
        return Ok(target);
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not choose a capture spool quarantine name",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn path() -> PathBuf {
        std::env::temp_dir().join(format!("hydra-capture-spool-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn ensure_dir_is_private_and_canonical() {
        let dir = path();
        let canonical = ensure_dir(&dir).unwrap();
        let metadata = fs::metadata(&canonical).unwrap();
        assert_eq!(metadata.mode() & 0o777, 0o700);
        assert!(canonical.is_absolute());
        fs::remove_dir_all(canonical).unwrap();
    }

    #[test]
    fn a_public_directory_is_refused() {
        let dir = path();
        fs::create_dir_all(&dir).unwrap();
        fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o755)).unwrap();
        assert!(ensure_dir(&dir).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn segment_listing_is_numeric_and_ignores_other_files() {
        let dir = path();
        ensure_dir(&dir).unwrap();
        ensure_segments_dir(&dir).unwrap();
        for index in [10, 2, 1] {
            create_segment(&dir, index).unwrap();
        }
        fs::write(dir.join("segments").join("notes.txt"), b"x").unwrap();
        let names: Vec<u64> = list_segments(&dir)
            .unwrap()
            .into_iter()
            .map(|(index, _)| index)
            .collect();
        assert_eq!(names, vec![1, 2, 10]);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn segment_names_are_not_reused() {
        let dir = path();
        ensure_dir(&dir).unwrap();
        ensure_segments_dir(&dir).unwrap();
        create_segment(&dir, 1).unwrap();
        assert!(create_segment(&dir, 1).is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
