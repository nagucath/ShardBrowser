use anyhow::{bail, Context, Result};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) const CONFIG: &str = "lumi.conf";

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
    installed(&support, major)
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
