//! One ACL file per registry and one stable advisory lock across replacements.
//! Its directory is a local administrative trust boundary, as is the registry.
use super::{Config, State};
use anyhow::{Context, Result, ensure};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    path::Path,
};
use tempfile::NamedTempFile;

const ACL: &str = "accounts-v1.json";
const MAX_BYTES: usize = 1 << 20;

fn private(meta: &fs::Metadata) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        ensure!(
            meta.permissions().mode() & 0o077 == 0,
            "account storage must be private"
        );
    }
    ensure!(!meta.is_symlink(), "account paths must not be symlinks");
    Ok(())
}

impl Config {
    pub(super) fn lock(&self, exclusive: bool) -> Result<File> {
        let directory = fs::symlink_metadata(&self.directory)?;
        private(&directory)?;
        ensure!(directory.is_dir(), "expected account directory");
        let path = self.directory.join("accounts.lock");
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                private(&meta)?;
                ensure!(meta.is_file(), "expected regular account lock");
            }
            Err(e) if exclusive && e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        let mut options = OpenOptions::new();
        options.read(true).write(exclusive).create(exclusive);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        private(&file.metadata()?)?;
        if exclusive {
            fs2::FileExt::try_lock_exclusive(&file)
        } else {
            fs2::FileExt::try_lock_shared(&file)
        }
        .context("account storage busy")?;
        Ok(file)
    }

    pub(super) fn load(&self, database: &Path) -> Result<State> {
        let path = self.directory.join(ACL);
        let meta = fs::symlink_metadata(&path)?;
        private(&meta)?;
        ensure!(meta.is_file(), "expected regular account file");
        let bytes = crate::signed_update::read_bounded(&path, MAX_BYTES)?;
        let state: State =
            serde_json::from_slice(&bytes).map_err(|_| anyhow::anyhow!("invalid account file"))?;
        ensure!(
            state.version == 1
                && state.database == database.canonicalize()?
                && state.users.len() <= 64
                && state.grants.len() <= 256
                && state.tokens.len() <= 256
                && state.audit.len() <= 128
                && super::check_component(&state.instance, 22),
            "invalid or mismatched account file"
        );
        state.active(&state.admin)?;
        Ok(state)
    }

    pub(super) fn save(&self, state: &State, create: bool) -> Result<()> {
        ensure!(
            state.users.len() <= 64 && state.grants.len() <= 256 && state.tokens.len() <= 256,
            "account quota exceeded"
        );
        let bytes = zeroize::Zeroizing::new(serde_json::to_vec(state)?);
        ensure!(bytes.len() <= MAX_BYTES, "account file too large");
        let path = self.directory.join(ACL);
        let mut file = NamedTempFile::new_in(&self.directory)?;
        file.write_all(&bytes)?;
        file.as_file().sync_all()?;
        if create {
            file.persist_noclobber(path)?;
        } else {
            file.persist(path)?;
        }
        #[cfg(unix)]
        File::open(&self.directory)?.sync_all()?;
        Ok(())
    }
}
