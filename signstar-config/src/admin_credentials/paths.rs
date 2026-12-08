//! Data and functions for using administrative credentials on a Signstar host.

use std::{
    fs::{DirBuilder, read_to_string},
    os::unix::fs::DirBuilderExt,
    path::{MAIN_SEPARATOR_STR, Path, PathBuf},
};

use log::warn;
use signstar_common::common::{CREDENTIALS_DIR_MODE, chown_between_dirs, get_data_home};
use signstar_crypto::AdministrativeSecretHandling;

use crate::config::Config;

/// Helper for creating, modifying and retrieving directories for administrative credentials
#[derive(Debug)]
pub struct AdminCredentialsPaths<'config> {
    config: &'config Config,
}

impl<'config> AdminCredentialsPaths<'config> {
    /// File name of plaintext administrative credentials.
    const PLAINTEXT_CREDENTIALS_FILE: &str = "admin-credentials.toml";

    /// File name of systemd-creds encrypted administrative credentials.
    const SYSTEMD_CREDS_CREDENTIALS_FILE: &str = "admin-credentials.creds";

    /// The directory for administrative credentials (encrypted and unencrypted).
    const CREDENTIALS_DIR: &str = "creds/";

    /// The directory for (encrypted) downloadable administrative credentials.
    const CREDENTIALS_DOWNLOAD_DIR: &str = "creds-download/";

    /// The directory for single (encrypted) downloadable administrative credentials.
    const CREDENTIALS_SINGLE_DOWNLOAD_DIR: &str = "single/";

    /// The directory for (encrypted) shares of downloadable administrative credentials.
    const CREDENTIALS_SSS_DOWNLOAD_DIR: &str = "sss/";

    /// Creates a new [`AdminCredentialsDirs`].
    pub fn new(config: &'config Config) -> Self {
        Self { config }
    }

    /// Returns the path of the directory in which administrative credentials reside.
    pub fn credentials_dir() -> PathBuf {
        get_data_home().join(Self::CREDENTIALS_DIR)
    }

    /// Returns the path of the directory from which administrative credentials can be downloaded.
    pub fn credentials_download_dir() -> PathBuf {
        get_data_home().join(Self::CREDENTIALS_DOWNLOAD_DIR)
    }

    /// Returns the path of the directory from which single administrative credentials can be
    /// downloaded.
    pub fn single_credentials_download_dir() -> PathBuf {
        get_data_home()
            .join(Self::CREDENTIALS_DOWNLOAD_DIR)
            .join(Self::CREDENTIALS_SINGLE_DOWNLOAD_DIR)
    }

    /// Returns the path of the directory from which shares of administrative credentials can be
    /// downloaded.
    pub fn sss_credentials_download_dir() -> PathBuf {
        get_data_home()
            .join(Self::CREDENTIALS_DOWNLOAD_DIR)
            .join(Self::CREDENTIALS_SSS_DOWNLOAD_DIR)
    }

    /// Returns the file path for plaintext administrative credentials.
    pub fn plaintext_credentials_file() -> PathBuf {
        Self::credentials_dir().join(Self::PLAINTEXT_CREDENTIALS_FILE)
    }

    /// Returns the file path for systemd-creds encrypted administrative credentials.
    pub fn systemd_creds_credentials_file() -> PathBuf {
        Self::credentials_dir().join(Self::SYSTEMD_CREDS_CREDENTIALS_FILE)
    }

    /// Creates the directory for administrative credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if
    ///
    /// - the data home directory or one of its parents do not exist and cannot be created
    /// - the ownership of paths between root and the data home directory cannot be changed to root
    /// - the credentials directory or one of its parents do not exist and cannot be created
    /// - the ownership of paths between the data home directory and the credentials directory
    ///   cannot be changed to root
    pub fn create_credentials_dir() -> Result<(), crate::Error> {
        // Ensure, that the data directory exists.
        let data_home = get_data_home();
        DirBuilder::new()
            .recursive(true)
            .mode(0o0755)
            .create(&data_home)
            .map_err(|source| crate::Error::IoPath {
                path: data_home.clone(),
                context: "creating the directory",
                source,
            })?;
        chown_between_dirs(Path::new(MAIN_SEPARATOR_STR), &data_home, 0, 0)?;

        // Ensure, that the credentials directory exists.
        let credentials_dir = Self::credentials_dir();
        DirBuilder::new()
            .recursive(true)
            .mode(CREDENTIALS_DIR_MODE)
            .create(&credentials_dir)
            .map_err(|source| crate::Error::IoPath {
                path: credentials_dir.clone(),
                context: "creating the directory",
                source,
            })?;
        chown_between_dirs(&data_home, &credentials_dir, 0, 0)?;

        Ok(())
    }

    /// Sets up the directory used for downloading credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if
    ///
    /// - the data home directory or one of its parents do not exist and cannot be created
    /// - the ownership of paths between root and the data home directory cannot be changed to root
    /// - the credentials directory or one of its parents do not exist and cannot be created
    /// - the ownership of paths between the data home directory and the credentials directory
    ///   cannot be changed to root
    pub fn create_credentials_download_dirs(&self) -> Result<(), crate::Error> {
        // Ensure, that the credentials download directory exists.
        let credentials_download_dir = Self::credentials_download_dir();
        DirBuilder::new()
            .recursive(true)
            .mode(0o0755)
            .create(&credentials_download_dir)
            .map_err(|source| crate::Error::IoPath {
                path: credentials_download_dir.clone(),
                context: "creating the directory",
                source,
            })?;
        chown_between_dirs(
            Path::new(MAIN_SEPARATOR_STR),
            &credentials_download_dir,
            0,
            0,
        )?;

        // Emit a warning, if credentials download dir is not on tmpfs.
        let mount_data = {
            let proc_mounts = PathBuf::from("/proc/mounts");
            let mounts = proc_mounts
                .canonicalize()
                .map_err(|source| crate::Error::IoPath {
                    path: proc_mounts,
                    context: "canonicalizing the path",
                    source,
                })?;
            read_to_string(&mounts).map_err(|source| crate::Error::IoPath {
                path: mounts,
                context: "reading the file to string",
                source,
            })?
        };

        {
            let mut on_tmpfs = false;
            for line in mount_data.lines() {
                if line.starts_with(&format!(
                    "tmpfs {} tmpfs",
                    credentials_download_dir.as_os_str().to_string_lossy()
                )) {
                    on_tmpfs = true;
                }
            }

            if !on_tmpfs {
                warn!(
                    "The download directory for administrative credentials {credentials_download_dir:?} is not on tmpfs!"
                );
            }
        }

        // Ensure, that the directory for single file and SSS downloads exists, if it is configured.
        match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => {
                let single_credentials_download_dir = Self::single_credentials_download_dir();
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o0755)
                    .create(&single_credentials_download_dir)
                    .map_err(|source| crate::Error::IoPath {
                        path: credentials_download_dir.clone(),
                        context: "creating the directory",
                        source,
                    })?;
                chown_between_dirs(
                    &credentials_download_dir,
                    &single_credentials_download_dir,
                    0,
                    0,
                )?;
            }
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => {
                let sss_credentials_download_dir = Self::sss_credentials_download_dir();
                DirBuilder::new()
                    .recursive(true)
                    .mode(0o0755)
                    .create(&sss_credentials_download_dir)
                    .map_err(|source| crate::Error::IoPath {
                        path: credentials_download_dir.clone(),
                        context: "creating the directory",
                        source,
                    })?;
                chown_between_dirs(
                    &credentials_download_dir,
                    &sss_credentials_download_dir,
                    0,
                    0,
                )?;
            }
        }

        Ok(())
    }
}
