use crate::space::proxy::ProxyEntry;
use aes_gcm::{aead::Aead, Aes256Gcm, KeyInit};
use anyhow::{bail, Context, Result};
use base64::Engine;
use std::fs;
use std::io::Write;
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
pub(crate) fn resolve(major: u16, udd: &Path, proxy: Option<&ProxyEntry>) -> Result<PathBuf> {
    if !cfg!(target_os = "macos") {
        bail!("This profile uses RoxyChrome {major} for macOS");
    }
    if !has_config(udd)? {
        bail!("Missing lumi.conf for RoxyChrome {major}: restore this profile's startup configuration");
    }
    let support = dirs::data_local_dir().context("macOS Application Support is unavailable")?;
    let exe = installed(&support, major)?;
    apply_proxy(udd, proxy)?;
    preserve_password_store(udd)?;
    Ok(exe)
}

// Codec used by the installed RoxyBrowser 4.0.5 native configuration writer.
// These are vendor format constants, not a user's secret or an archive key.
const CONFIG_KEY: &[u8; 32] = b"402ead7d23b43b6d1e0528d4f99c59bd";
const CONFIG_NONCE: &[u8; 12] = b"3a105229aa31";

fn open_config(bytes: &[u8]) -> Result<serde_json::Map<String, serde_json::Value>> {
    let text =
        std::str::from_utf8(bytes).context("Native Roxy configuration is not base64 text")?;
    let data = base64::engine::general_purpose::STANDARD
        .decode(text.trim())
        .context("Unsupported native Roxy configuration encoding")?;
    let cipher = Aes256Gcm::new_from_slice(CONFIG_KEY).expect("fixed vendor config key length");
    let clear = cipher
        .decrypt(aes_gcm::Nonce::from_slice(CONFIG_NONCE), data.as_slice())
        .map_err(|_| anyhow::anyhow!("Native Roxy configuration authentication failed"))?;
    serde_json::from_slice(&clear).context("Unsupported native Roxy configuration object")
}

fn seal_config(config: &serde_json::Map<String, serde_json::Value>) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(CONFIG_KEY).expect("fixed vendor config key length");
    let clear = serde_json::to_vec(config)?;
    let data = cipher
        .encrypt(aes_gcm::Nonce::from_slice(CONFIG_NONCE), clear.as_slice())
        .map_err(|_| anyhow::anyhow!("Could not encode native Roxy configuration"))?;
    Ok(base64::engine::general_purpose::STANDARD
        .encode(data)
        .into_bytes())
}

/// RoxyChrome uses fproxy from lumi.conf, ignoring Chromium's --proxy-server.
/// Apply the bound proxy on every launch, including starts after a sync restore.
fn apply_proxy(udd: &Path, proxy: Option<&ProxyEntry>) -> Result<()> {
    if !has_config(udd)? || crate::reset::lock_is_live(udd) {
        bail!("Close the RoxyChrome profile before preparing its native configuration");
    }
    let path = udd.join(CONFIG);
    let before = fs::read(&path).context("Read native Roxy configuration")?;
    let mut config = open_config(&before)?;
    let wanted = match proxy {
        Some(p) => {
            if p.host.trim().is_empty() || p.port == 0 {
                bail!("The bound Roxy proxy requires a host and a nonzero port");
            }
            let mut value = match config.get("fproxy") {
                Some(serde_json::Value::Object(existing)) => existing.clone(),
                None | Some(serde_json::Value::Null) => serde_json::Map::new(),
                _ => bail!("Unsupported native Roxy proxy object"),
            };
            value.insert("type".into(), serde_json::to_value(&p.kind)?);
            value.insert("host".into(), serde_json::json!(p.host));
            value.insert("port".into(), serde_json::json!(p.port));
            value.insert("username".into(), serde_json::json!(p.username));
            value.insert("password".into(), serde_json::json!(p.password));
            Some(serde_json::Value::Object(value))
        }
        None => None,
    };
    if config.get("fproxy") == wanted.as_ref() {
        return Ok(());
    }
    match wanted {
        Some(value) => {
            config.insert("fproxy".into(), value);
        }
        None => {
            config.remove("fproxy");
        }
    }
    let bytes = seal_config(&config)?;
    let mut staged = tempfile::NamedTempFile::new_in(udd)?;
    staged.write_all(&bytes)?;
    staged.as_file().sync_all()?;
    if fs::read(&path)? != before {
        bail!("Native Roxy configuration changed during launch preparation");
    }
    staged
        .persist(&path)
        .context("Save native Roxy proxy configuration")?;
    Ok(())
}

/// A copied native login database is the authoritative snapshot, including
/// its form variants and deletions. Roxy's portable importer rebuilds that
/// database, so retain its input when a native store is already present.
fn preserve_password_store(udd: &Path) -> Result<()> {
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
        let native_store: bool = db.query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='logins')",
            [],
            |r| r.get(0),
        )?;
        let authoritative = native_store
            && (name == "Default/Login Data"
                || db.query_row("SELECT EXISTS(SELECT 1 FROM logins)", [], |r| {
                    r.get::<_, bool>(0)
                })?);
        let has_notes = table
            && db.query_row("SELECT EXISTS(SELECT 1 FROM password_notes)", [], |r| {
                r.get::<_, bool>(0)
            })?;
        if authoritative || has_notes {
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
    fn native_codec_matches_the_original_browser_writer() {
        let bytes = b"SyWcwuB//+Tdh2yYY+mSfpJuq9ZxRSz3C4Iws/MQHYgWKt4N162ykg==";
        let expected = serde_json::json!({"windowName":"fixture"});
        assert_eq!(open_config(bytes).unwrap(), *expected.as_object().unwrap());
        assert_eq!(seal_config(expected.as_object().unwrap()).unwrap(), bytes);
    }

    fn proxy_fixture() -> ProxyEntry {
        serde_json::from_value(serde_json::json!({
            "name":"fixture", "kind":"socks5", "host":"127.0.0.1", "port":34567,
            "username":"test user", "password":"test-only-password"
        }))
        .unwrap()
    }

    #[test]
    fn native_proxy_changes_preserve_the_entire_fingerprint_and_repeat_safely() {
        let dir = tempfile::tempdir().unwrap();
        let original = serde_json::json!({
            "canvasContext":{"noise":17},"windowName":"synthetic","navigator":{"language":"en-US"},
            "fproxy":{"type":"http","host":"old.invalid","port":8080,"username":"before", "password":"before", "proxyByPassList":"internal.invalid"}
        });
        fs::write(
            dir.path().join(CONFIG),
            seal_config(original.as_object().unwrap()).unwrap(),
        )
        .unwrap();
        let proxy = proxy_fixture();
        apply_proxy(dir.path(), Some(&proxy)).unwrap();
        let bytes = fs::read(dir.path().join(CONFIG)).unwrap();
        let changed = open_config(&bytes).unwrap();
        assert_eq!(changed["fproxy"]["type"], "socks5");
        assert_eq!(changed["fproxy"]["host"], "127.0.0.1");
        assert_eq!(changed["fproxy"]["port"], 34567);
        assert_eq!(changed["fproxy"]["username"], "test user");
        assert_eq!(changed["fproxy"]["password"], "test-only-password");
        assert_eq!(changed["fproxy"]["proxyByPassList"], "internal.invalid");
        let mut other = changed.clone();
        other.remove("fproxy");
        let mut expected = original.as_object().unwrap().clone();
        expected.remove("fproxy");
        assert_eq!(other, expected);
        apply_proxy(dir.path(), Some(&proxy)).unwrap();
        assert_eq!(fs::read(dir.path().join(CONFIG)).unwrap(), bytes);
        apply_proxy(dir.path(), None).unwrap();
        assert_eq!(
            open_config(&fs::read(dir.path().join(CONFIG)).unwrap()).unwrap(),
            expected
        );
    }

    #[test]
    fn corrupt_native_config_and_invalid_proxy_never_get_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(CONFIG);
        let encoded =
            seal_config(serde_json::json!({"name":"fixture"}).as_object().unwrap()).unwrap();
        let mut corrupt = encoded.clone();
        corrupt[0] = if corrupt[0] == b'A' { b'B' } else { b'A' };
        fs::write(&path, &corrupt).unwrap();
        assert!(apply_proxy(dir.path(), Some(&proxy_fixture())).is_err());
        assert_eq!(fs::read(&path).unwrap(), corrupt);
        fs::write(&path, &encoded).unwrap();
        let mut p = proxy_fixture();
        p.port = 0;
        assert!(apply_proxy(dir.path(), Some(&p)).is_err());
        assert_eq!(fs::read(&path).unwrap(), encoded);
    }

    #[test]
    fn notes_keep_the_native_database_and_preserve_the_vendor_import() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::create_dir(p.join("Default")).unwrap();
        fs::write(p.join(IMPORT), b"opaque first snapshot").unwrap();
        preserve_password_store(p).unwrap();
        assert!(p.join(IMPORT).exists());
        let db = rusqlite::Connection::open(p.join("Default/Login Data For Account")).unwrap();
        db.execute_batch("CREATE TABLE password_notes(value TEXT);")
            .unwrap();
        preserve_password_store(p).unwrap();
        assert!(p.join(IMPORT).exists());
        db.execute("INSERT INTO password_notes VALUES ('synthetic note')", [])
            .unwrap();
        drop(db);
        preserve_password_store(p).unwrap();
        assert!(!p.join(IMPORT).exists());
        assert_eq!(
            fs::read(p.join(RETAINED_IMPORT)).unwrap(),
            b"opaque first snapshot"
        );
        preserve_password_store(p).unwrap();
        fs::write(p.join(IMPORT), b"opaque newer snapshot").unwrap();
        preserve_password_store(p).unwrap();
        assert_eq!(
            fs::read(p.join(RETAINED_IMPORT)).unwrap(),
            b"opaque newer snapshot"
        );
    }

    #[test]
    fn existing_native_logins_and_explicit_deletions_are_not_reimported() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::create_dir(p.join("Default")).unwrap();
        let db = rusqlite::Connection::open(p.join("Default/Login Data")).unwrap();
        db.execute_batch(
            "CREATE TABLE logins(id INTEGER PRIMARY KEY); INSERT INTO logins VALUES(1);",
        )
        .unwrap();
        drop(db);
        fs::write(p.join(IMPORT), b"native import with one login").unwrap();
        preserve_password_store(p).unwrap();
        assert!(!p.join(IMPORT).exists());
        let db = rusqlite::Connection::open(p.join("Default/Login Data")).unwrap();
        db.execute("DELETE FROM logins", []).unwrap();
        drop(db);
        fs::write(p.join(IMPORT), b"stale import before deletion").unwrap();
        preserve_password_store(p).unwrap();
        assert!(!p.join(IMPORT).exists());
        assert_eq!(
            fs::read(p.join(RETAINED_IMPORT)).unwrap(),
            b"stale import before deletion"
        );
        let db = rusqlite::Connection::open(p.join("Default/Login Data")).unwrap();
        assert_eq!(
            db.query_row("SELECT COUNT(*) FROM logins", [], |r| r.get::<_, i64>(0))
                .unwrap(),
            0
        );
    }

    #[test]
    fn unreadable_login_db_keeps_the_original_import_and_fails_the_launch() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path();
        fs::create_dir(p.join("Default")).unwrap();
        fs::write(p.join(IMPORT), b"native import").unwrap();
        fs::write(p.join("Default/Login Data"), b"not a database").unwrap();
        assert!(preserve_password_store(p).is_err());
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
    #[test]
    fn native_configuration_keeps_floating_fingerprint_bits() {
        // A real native parameter whose least significant bit drifted when
        // the default JSON parser read it before a proxy rewrite.
        let raw = br#"{"clientRects":{"clientRectsNoiseFactorX":-0.43938498533260684}}"#;
        let cfg: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(raw).unwrap();
        let expected = (-0.43938498533260684_f64).to_bits();
        assert_eq!(cfg["clientRects"]["clientRectsNoiseFactorX"].as_f64().unwrap().to_bits(), expected);
        let opened = open_config(&seal_config(&cfg).unwrap()).unwrap();
        assert_eq!(opened["clientRects"]["clientRectsNoiseFactorX"].as_f64().unwrap().to_bits(), expected);
    }

}
