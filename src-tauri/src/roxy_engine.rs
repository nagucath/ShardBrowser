use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const CONFIG: &str = "lumi.conf";
pub(crate) const IMPORT: &str = "Default/LumiLogin";
pub(crate) const RETAINED_IMPORT: &str = "Default/LumiLogin.shard-retained";

/// RoxyChrome reads this vendor-generated file from its own user-data directory.
pub(crate) fn has_config(udd: &Path) -> Result<bool> {
    match fs::symlink_metadata(udd.join(CONFIG)) {
        Ok(meta) if meta.is_file() && meta.len() > 0 => Ok(true),
        Ok(_) => bail!("RoxyChrome startup configuration is empty or is not a regular file"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).context("inspect RoxyChrome startup configuration"),
    }
}

/// Only the major version travels with the profile. The executable comes from
/// a local Roxy installation, never from an executable path in a session.
pub(crate) fn resolve(major: u16, udd: &Path) -> Result<PathBuf> {
    if !cfg!(target_os = "macos") {
        bail!("This profile uses RoxyChrome {major} for macOS");
    }
    if !has_config(udd)? {
        bail!("Missing lumi.conf for RoxyChrome {major}: restore this profile's startup configuration");
    }
    let support = dirs::data_local_dir().context("macOS Application Support is unavailable")?;
    let exe = installed(&support, major)?;
    preserve_password_notes(udd)?;
    Ok(exe)
}

/// RoxyChrome imports LumiLogin again on startup. The import rebuilds logins
/// and deletes their password_notes. A database that already has notes is the
/// authoritative store. Retain the opaque import beside it for recovery.
fn preserve_password_notes(udd: &Path) -> Result<()> {
    let source = udd.join(IMPORT);
    let retained = udd.join(RETAINED_IMPORT);
    if !regular_file(&source)? {
        return Ok(());
    }
    if crate::reset::lock_is_live(udd) {
        bail!("Close the RoxyChrome profile before preparing its login database");
    }
    for name in ["Default/Login Data", "Default/Login Data For Account"] {
        let path = udd.join(name);
        if !regular_file(&path)? {
            continue;
        }
        let db = rusqlite::Connection::open_with_flags(
            &path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .with_context(|| format!("open {name} to check for password notes"))?;
        let table: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='password_notes')",
            [], |r| r.get(0),
        ).with_context(|| format!("read {name} schema"))?;
        if table
            && db.query_row("SELECT EXISTS(SELECT 1 FROM password_notes)", [], |r| {
                r.get::<_, bool>(0)
            })?
        {
            regular_file(&retained)?;
            fs::rename(&source, &retained)
                .context("retain LumiLogin before reopening saved password notes")?;
            break;
        }
    }
    Ok(())
}

fn regular_file(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => bail!("Expected a regular file at {}", path.display()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspect {}", path.display())),
    }
}

fn installed(support: &Path, major: u16) -> Result<PathBuf> {
    for app in ["RoxyBrowser-local", "RoxyBrowser"] {
        let exe = support
            .join(app)
            .join("chrome-bin")
            .join(major.to_string())
            .join("RoxyChrome.app/Contents/MacOS/RoxyChrome");
        if exe.is_file() {
            return Ok(exe);
        }
    }
    bail!("RoxyChrome {major} is not installed on this Mac")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notes_keep_the_native_database_and_preserve_the_vendor_import() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::create_dir(p.join("Default")).unwrap();
        fs::write(p.join(IMPORT), b"opaque first snapshot").unwrap();
        preserve_password_notes(p).unwrap();
        assert!(p.join(IMPORT).exists());
        let db = rusqlite::Connection::open(p.join("Default/Login Data For Account")).unwrap();
        db.execute_batch("CREATE TABLE password_notes(value TEXT);")
            .unwrap();
        preserve_password_notes(p).unwrap();
        assert!(p.join(IMPORT).exists());
        db.execute("INSERT INTO password_notes VALUES ('synthetic note')", [])
            .unwrap();
        drop(db);
        preserve_password_notes(p).unwrap();
        assert!(!p.join(IMPORT).exists());
        assert_eq!(
            fs::read(p.join(RETAINED_IMPORT)).unwrap(),
            b"opaque first snapshot"
        );
        preserve_password_notes(p).unwrap();
        fs::write(p.join(IMPORT), b"opaque newer snapshot").unwrap();
        preserve_password_notes(p).unwrap();
        assert_eq!(
            fs::read(p.join(RETAINED_IMPORT)).unwrap(),
            b"opaque newer snapshot"
        );
    }

    #[test]
    fn unreadable_login_db_keeps_the_original_import_and_fails_the_launch() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::create_dir(p.join("Default")).unwrap();
        fs::write(p.join(IMPORT), b"native import").unwrap();
        fs::write(p.join("Default/Login Data"), b"not a database").unwrap();
        assert!(preserve_password_notes(p).is_err());
        assert_eq!(fs::read(p.join(IMPORT)).unwrap(), b"native import");
        assert!(!p.join(RETAINED_IMPORT).exists());
    }

    #[test]
    fn roxy_migration_selects_only_the_pinned_major() {
        let support = tempfile::tempdir().unwrap();
        let exe = support
            .path()
            .join("RoxyBrowser-local/chrome-bin/150/RoxyChrome.app/Contents/MacOS/RoxyChrome");
        fs::create_dir_all(exe.parent().unwrap()).unwrap();
        fs::write(&exe, b"fixture").unwrap();
        assert_eq!(installed(support.path(), 150).unwrap(), exe);
        assert!(installed(support.path(), 151).is_err());
        assert!(!has_config(support.path()).unwrap());
        fs::write(support.path().join(CONFIG), []).unwrap();
        assert!(has_config(support.path()).is_err());
    }
}
