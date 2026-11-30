use crate::crypto::{self, CryptoError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tempfile::Builder as TempBuilder;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

#[cfg(unix)]
use std::fs::Permissions;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

pub const DEFAULT_DIR_NAME: &str = ".airgapvault";
pub const DEFAULT_FILE_NAME: &str = "vault.agv";
pub const ENV_VAULT_FILE: &str = "AIRGAPVAULT_FILE";

#[derive(Debug, Error)]
pub enum VaultError {
    #[error("vault not found: {0}")]
    VaultNotFound(PathBuf),

    #[error("vault already exists at {0} (use --force to overwrite)")]
    VaultExists(PathBuf),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("{0}")]
    InvalidInput(String),

    #[error("cannot determine home directory")]
    NoHomeDir,

    #[error(transparent)]
    Crypto(#[from] CryptoError),

    #[error("failed to parse vault JSON: {0}")]
    Json(#[from] serde_json::Error),

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("failed to persist vault file: {0}")]
    Persist(#[from] tempfile::PersistError),
}

/// Decrypted JSON structure of the vault.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VaultData {
    pub version: u32,
    #[serde(default)]
    pub projects: BTreeMap<String, Project>,
}

/// Holds environments and their key-value secrets for a single project.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct Project {
    #[serde(default)]
    pub environments: BTreeMap<String, BTreeMap<String, String>>,
}

impl Drop for Project {
    fn drop(&mut self) {
        for secrets in self.environments.values_mut() {
            for val in secrets.values_mut() {
                val.zeroize();
            }
        }
    }
}

impl Drop for VaultData {
    fn drop(&mut self) {
        self.projects.clear();
    }
}

impl Default for VaultData {
    fn default() -> Self {
        Self::new()
    }
}

impl VaultData {
    pub fn new() -> Self {
        Self {
            version: 2,
            projects: BTreeMap::new(),
        }
    }

    pub fn set(
        &mut self,
        project: &str,
        env: &str,
        key: &str,
        value: &str,
    ) -> Result<(), VaultError> {
        if project.is_empty() || env.is_empty() || key.is_empty() {
            return Err(VaultError::InvalidInput(
                "project, env, and key must not be empty".to_string(),
            ));
        }
        if project.contains('/') || env.contains('/') {
            return Err(VaultError::InvalidInput(
                "project and env names must not contain '/'".to_string(),
            ));
        }

        let proj = self.projects.entry(project.to_string()).or_default();
        let env_map = proj.environments.entry(env.to_string()).or_default();
        if let Some(existing) = env_map.get_mut(key) {
            existing.zeroize();
            existing.push_str(value);
        } else {
            env_map.insert(key.to_string(), value.to_string());
        }
        Ok(())
    }

    pub fn get(&self, project: &str, env: &str, key: &str) -> Option<&str> {
        self.projects
            .get(project)?
            .environments
            .get(env)?
            .get(key)
            .map(String::as_str)
    }

    pub fn get_env(&self, project: &str, env: &str) -> Option<&BTreeMap<String, String>> {
        self.projects.get(project)?.environments.get(env)
    }

    pub fn delete_key(&mut self, project: &str, env: &str, key: &str) -> bool {
        let Some(proj) = self.projects.get_mut(project) else {
            return false;
        };
        let Some(env_map) = proj.environments.get_mut(env) else {
            return false;
        };
        if let Some(mut old) = env_map.remove(key) {
            old.zeroize();
            true
        } else {
            false
        }
    }

    pub fn delete_env(&mut self, project: &str, env: &str) -> bool {
        let Some(proj) = self.projects.get_mut(project) else {
            return false;
        };
        if let Some(mut env_map) = proj.environments.remove(env) {
            for v in env_map.values_mut() {
                v.zeroize();
            }
            true
        } else {
            false
        }
    }

    pub fn delete_project(&mut self, project: &str) -> bool {
        self.projects.remove(project).is_some()
    }
}

/// Determines the vault file path from `--vault`, `AIRGAPVAULT_FILE`, or `~/.airgapvault/vault.agv`.
pub fn resolve_path(flag_path: Option<&Path>) -> Result<PathBuf, VaultError> {
    if let Some(p) = flag_path
        && !p.as_os_str().is_empty()
    {
        return Ok(p.to_path_buf());
    }
    if let Some(env_path) = std::env::var_os(ENV_VAULT_FILE)
        && !env_path.is_empty()
    {
        return Ok(PathBuf::from(env_path));
    }
    let home = dirs::home_dir().ok_or(VaultError::NoHomeDir)?;
    Ok(home.join(DEFAULT_DIR_NAME).join(DEFAULT_FILE_NAME))
}

/// Splits `<project>/<env>` into project and environment names.
pub fn parse_target(target: &str) -> Result<(&str, &str), VaultError> {
    let mut parts = target.split('/');
    match (parts.next(), parts.next(), parts.next()) {
        (Some(p), Some(e), None) if !p.is_empty() && !e.is_empty() => Ok((p, e)),
        _ => Err(VaultError::InvalidInput(format!(
            "invalid target {target:?}: expected <project>/<env>"
        ))),
    }
}

/// Reads and decrypts a vault file into memory.
pub fn load(path: &Path, secret: &[u8]) -> Result<VaultData, VaultError> {
    let raw = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return Err(VaultError::VaultNotFound(path.to_path_buf()));
        }
        Err(e) => return Err(VaultError::Io(e)),
    };

    let plaintext = crypto::decrypt(&raw, secret)?;
    let data: VaultData = serde_json::from_slice(&plaintext)?;
    Ok(data)
}

/// Encrypts and atomically writes the vault to disk using a temp file + sync + rename.
pub fn save(path: &Path, data: &VaultData, secret: &[u8]) -> Result<(), VaultError> {
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    create_secure_dir_all(dir)?;

    let plaintext = Zeroizing::new(serde_json::to_vec(data)?);
    let encrypted = crypto::encrypt(&plaintext, secret)?;

    let mut tmp = TempBuilder::new()
        .prefix(".vault-")
        .suffix(".tmp")
        .tempfile_in(dir)?;

    set_file_mode_0600(tmp.as_file())?;
    tmp.write_all(&encrypted)?;
    tmp.as_file().sync_all()?;
    tmp.persist(path)?;
    Ok(())
}

fn create_secure_dir_all(dir: &Path) -> Result<(), io::Error> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn set_file_mode_0600(file: &fs::File) -> Result<(), io::Error> {
    #[cfg(unix)]
    {
        file.set_permissions(Permissions::from_mode(0o600))
    }
    #[cfg(not(unix))]
    {
        let _ = file;
        Ok(())
    }
}

/// Reads a keyfile from disk and strips trailing CR/LF.
pub fn read_keyfile(path: &Path) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut data = Zeroizing::new(fs::read(path)?);
    while matches!(data.last(), Some(b'\r' | b'\n')) {
        data.pop();
    }
    if data.is_empty() {
        return Err(VaultError::InvalidInput("keyfile is empty".to_string()));
    }
    Ok(data)
}

/// Returns the master secret from keyfile (if provided) or a masked terminal prompt.
pub fn resolve_auth(
    keyfile: Option<&Path>,
    prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    if let Some(kf) = keyfile {
        return read_keyfile(kf);
    }
    prompt_passphrase(prompt)
}

/// Reads a passphrase without echoing to the terminal.
pub fn prompt_passphrase(prompt: &str) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let mut stderr = io::stderr();
    stderr.write_all(prompt.as_bytes())?;
    stderr.flush()?;

    let pw = Zeroizing::new(rpassword::read_password().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("cannot prompt for passphrase (use --keyfile if non-interactive): {e}"),
        )
    })?);

    if pw.is_empty() {
        return Err(VaultError::InvalidInput(
            "passphrase must not be empty".to_string(),
        ));
    }

    Ok(Zeroizing::new(pw.as_bytes().to_vec()))
}

/// Prompts twice for a new passphrase and ensures both match.
pub fn prompt_new_passphrase(
    prompt: &str,
    confirm_prompt: &str,
) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    let pw1 = prompt_passphrase(prompt)?;
    let pw2 = prompt_passphrase(confirm_prompt)?;

    if *pw1 != *pw2 {
        return Err(VaultError::InvalidInput(
            "passphrases do not match".to_string(),
        ));
    }
    Ok(pw1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vault_save_load_and_atomic_write() {
        let dir = tempfile::tempdir().unwrap();
        let vault_path = dir.path().join("sub").join("vault.agv");
        let pass = b"test-passphrase";

        let mut v = VaultData::new();
        v.set("myapp", "prod", "DB_PASS", "s3cr3t").unwrap();
        v.set("myapp", "dev", "DEBUG", "true").unwrap();

        save(&vault_path, &v, pass).unwrap();

        #[cfg(unix)]
        {
            let meta = fs::metadata(&vault_path).unwrap();
            assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        }

        for entry in fs::read_dir(vault_path.parent().unwrap()).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(
                !name.to_string_lossy().ends_with(".tmp"),
                "found leftover temp file: {:?}",
                name
            );
        }

        let loaded = load(&vault_path, pass).unwrap();
        assert_eq!(loaded.get("myapp", "prod", "DB_PASS"), Some("s3cr3t"));
        assert_eq!(loaded.get("myapp", "dev", "DEBUG"), Some("true"));
    }

    #[test]
    fn parse_target_validation() {
        assert_eq!(parse_target("app/prod").unwrap(), ("app", "prod"));
        assert!(parse_target("app").is_err());
        assert!(parse_target("app/").is_err());
        assert!(parse_target("/prod").is_err());
        assert!(parse_target("a/b/c").is_err());
    }

    #[test]
    fn read_keyfile_trims_newlines_and_rejects_empty() {
        let dir = tempfile::tempdir().unwrap();
        let kf = dir.path().join("master.key");
        fs::write(&kf, "secret-key-material\r\n").unwrap();

        let bytes = read_keyfile(&kf).unwrap();
        assert_eq!(&*bytes, b"secret-key-material");

        let empty_kf = dir.path().join("empty.key");
        fs::write(&empty_kf, "\n\r\n").unwrap();
        assert!(read_keyfile(&empty_kf).is_err());
    }
}
