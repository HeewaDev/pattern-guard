//! The state files on disk: where they are, the check of `persistence.path`, the atomic
//! write, the streamed read, and the warning that keeps an unusable file aside.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter};
use std::path::{Path, PathBuf};

use crate::config::GatewayConfig;

/// The engine's file next to `path`.
pub(crate) fn engine_path(path: &Path) -> PathBuf {
    sibling(path, ".engine")
}

/// The inventory's file next to `path`.
pub(crate) fn inventory_path(path: &Path) -> PathBuf {
    sibling(path, ".inventory")
}
/// `[bola]`'s file next to `path`.
pub(crate) fn bola_path(path: &Path) -> PathBuf {
    sibling(path, ".bola")
}

/// Checks `persistence.path` against the file system (once relative paths are
/// resolved, so not in `GatewayConfig::validate`): its directory must exist, and the
/// state files, where they exist, must be regular files.
pub(crate) fn check_path(cfg: &GatewayConfig) -> Result<(), String> {
    let Some(path) = &cfg.persistence.path else {
        return Ok(());
    };
    let dir = parent(path);
    if !dir.is_dir() {
        return Err(format!(
            "persistence.path: directory {} does not exist",
            dir.display()
        ));
    }
    for f in [
        path.clone(),
        engine_path(path),
        inventory_path(path),
        bola_path(path),
    ] {
        if fs::symlink_metadata(&f).is_ok_and(|m| !m.is_file()) {
            return Err(format!(
                "persistence.path: {} exists and is not a regular file",
                f.display()
            ));
        }
    }
    Ok(())
}

/// Streams `write` into `<path>.tmp` (mode 0600), fsyncs it, renames it over `path` and
/// fsyncs the directory. Returns the file's size. On any failure the temporary file is
/// removed (it may hold the HMAC key).
pub(super) fn write_atomic(
    path: &Path,
    write: impl FnOnce(&mut BufWriter<File>) -> io::Result<()>,
) -> io::Result<u64> {
    let tmp = sibling(path, ".tmp");
    let written = (|| -> io::Result<u64> {
        let mut opts = OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let file = opts.open(&tmp)?;
        #[cfg(unix)]
        {
            // `mode` applies only when the file is created; a leftover one keeps its own
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(fs::Permissions::from_mode(0o600))?;
        }
        let mut w = BufWriter::with_capacity(1 << 20, file);
        write(&mut w)?;
        let file = w.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        let bytes = file.metadata()?.len();
        drop(file);
        fs::rename(&tmp, path)?;
        Ok(bytes)
    })();
    match written {
        Ok(bytes) => {
            #[cfg(unix)]
            File::open(parent(path))?.sync_all()?; // the rename itself
            Ok(bytes)
        }
        Err(e) => {
            // only ever our own regular file
            if fs::symlink_metadata(&tmp).is_ok_and(|m| m.is_file()) {
                let _ = fs::remove_file(&tmp);
            }
            Err(e)
        }
    }
}

fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

pub(super) fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_owned();
    s.push(suffix);
    PathBuf::from(s)
}

pub(super) enum Read<T> {
    Missing,
    /// Why, and whether the file should be kept as `.bad`.
    Bad(String, bool),
    Ok(T),
}

/// Parses `path` as a stream, without a copy of the file in memory.
pub(super) fn read<T: serde::de::DeserializeOwned>(path: &Path) -> Read<T> {
    match File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Read::Missing,
        Err(e) => Read::Bad(format!("cannot read it ({e})"), false),
        Ok(f) => match serde_json::from_reader(BufReader::with_capacity(1 << 20, f)) {
            Ok(v) => Read::Ok(v),
            Err(e) => Read::Bad(format!("not a valid state file ({e})"), true),
        },
    }
}

/// The one warning line for a state file that can't be (fully) used; with `keep`, the
/// file is renamed to `<file>.bad` so the next save doesn't overwrite it. Only a regular
/// file is ever renamed.
pub(super) fn warn(path: &Path, why: &str, keep: bool, then: &str) {
    let bad = sibling(path, ".bad");
    let kept = if !keep {
        "left in place".into()
    } else if !fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
        "not a regular file, left in place".into()
    } else {
        match fs::rename(path, &bad) {
            Ok(()) => format!("kept as {}", bad.display()),
            Err(e) => format!("could not keep it as {} ({e})", bad.display()),
        }
    };
    eprintln!(
        "pattern-guard-gateway: WARNING: saved state {}: {why}; {kept}; {then}",
        path.display()
    );
}
