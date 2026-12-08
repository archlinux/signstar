//! Data and functions for using administrative credentials on a Signstar host.

use std::{
    fs::{DirBuilder, read_to_string},
    os::unix::fs::DirBuilderExt,
    path::{MAIN_SEPARATOR_STR, Path, PathBuf},
};

use log::warn;
use nix::unistd::User;
use signstar_common::common::{CREDENTIALS_DIR_MODE, chown_between_dirs, get_data_home};
use signstar_crypto::AdministrativeSecretHandling;

use super::Error;
use crate::{config::Config, system::SystemUserMapping, system_user::SystemUserId};

/// Helper for creating, modifying and retrieving directories for administrative credentials.
///
/// # Note
///
/// When retrieving paths for a specific purpose, these are not checked for existence.
///
/// ## Directory structure
///
/// This helper can work with a set of different directory structures, depending on the
/// [`AdministrativeSecretHandling`] used in the [`Config`] that it is used with.
///
/// ### Plaintext
///
/// When using [`AdministrativeSecretHandling::Plaintext`], a single user (see
/// [`SystemUserMapping::AdminCredsHolder`]) can upload and download a number of versions of
/// administrative credentials.
/// The unencrypted uploaded files are only available temporarily.
/// Downloadable files are encrypted using the OpenPGP certificate of the user and may be stored
/// longer term on the host.
///
/// A single, unencrypted administrative credentials file is used on the system.
///
/// ```text
/// /var
/// └── lib
///     └── signstar
///         └── admin-creds
///             ├── download
///             │   └── admin-creds-holder
///             │       ├── signstar-1-admin-credentials.conf.pgp
///             │       └── signstar-2-admin-credentials.conf.pgp
///             ├── system
///             │   └── admin-credentials.conf
///             └── upload
///                 └── admin-creds-holder
///                     └── signstar-2-admin-credentials.conf
/// ```
///
/// ### Shamir's Secret Sharing
///
/// When using [`AdministrativeSecretHandling::ShamirsSecretSharing`], a set of users (see
/// [`SystemUserMapping::ShareHolder`]) can upload and download a number of versions of
/// shares of administrative credentials.
/// The unencrypted uploaded files are only available temporarily.
/// Downloadable files are encrypted using the OpenPGP certificate of the respective user and may be
/// stored longer term on the host.
///
/// The administrative credentials are never stored directly on the system and are only assembled on
/// the fly, using the uploaded shares, provided by the shareholders.
///
/// ```text
/// /var
/// └── lib
///     └── signstar
///         └── admin-creds
///             ├── download
///             │   ├── shareholder1
///             │   │   ├── signstar-1-admin-credentials.conf.share.pgp
///             │   │   └── signstar-2-admin-credentials.conf.share.pgp
///             │   ├── shareholder2
///             │   │   ├── signstar-1-admin-credentials.conf.share.pgp
///             │   │   └── signstar-2-admin-credentials.conf.share.pgp
///             │   ├── shareholder3
///             │   │   ├── signstar-1-admin-credentials.conf.share.pgp
///             │   │   └── signstar-2-admin-credentials.conf.share.pgp
///             │   ├── shareholder4
///             │   │   ├── signstar-1-admin-credentials.conf.share.pgp
///             │   │   └── signstar-2-admin-credentials.conf.share.pgp
///             │   ├── shareholder5
///             │   │   ├── signstar-1-admin-credentials.conf.share.pgp
///             │   │   └── signstar-2-admin-credentials.conf.share.pgp
///             │   └── shareholder6
///             │       ├── signstar-1-admin-credentials.conf.share.pgp
///             │       └── signstar-2-admin-credentials.conf.share.pgp
///             ├── system
///             └── upload
///                 ├── shareholder1
///                 ├── shareholder2
///                 │   └── signstar-2-admin-credentials.conf.share
///                 ├── shareholder3
///                 │   └── signstar-2-admin-credentials.conf.share
///                 ├── shareholder4
///                 ├── shareholder5
///                 └── shareholder6
///                     └── signstar-2-admin-credentials.conf.share
/// ```
///
/// ### Systemd-creds
///
/// When using [`AdministrativeSecretHandling::SystemdCreds`], a single user (see
/// [`SystemUserMapping::AdminCredsHolder`]) can upload and download a number of versions of
/// administrative credentials.
/// The unencrypted uploaded files are only available temporarily.
/// Downloadable files are encrypted using the OpenPGP certificate of the user and may be stored
/// longer term on the host.
///
/// A single, encrypted (ideally using the TPM of the host) administrative credentials file is used
/// on the system.
///
/// ```text
/// /var
/// └── lib
///     └── signstar
///         └── admin-creds
///             ├── download
///             │   └── admin-creds-holder
///             │       ├── signstar-1-admin-credentials.conf.pgp
///             │       └── signstar-2-admin-credentials.conf.pgp
///             ├── system
///             │   └── admin-credentials.conf.creds
///             └── upload
///                 └── admin-creds-holder
///                     └── signstar-2-admin-credentials.conf
/// ```
#[derive(Debug)]
pub struct AdminCredentialsPaths<'config> {
    config: &'config Config,
}

impl<'config> AdminCredentialsPaths<'config> {
    /// File name of plaintext administrative credentials.
    const PLAINTEXT_CREDENTIALS_FILE: &str = "admin-credentials.conf";

    /// File suffix for systemd-creds encrypted files.
    const SYSTEMD_CREDS_FILE_SUFFIX: &str = "creds";

    /// File suffix for Shamir's Secret Sharing share files.
    const SHARE_FILE_SUFFIX: &str = "share";

    /// File suffix for encrypted files.
    const ENCRYPTED_FILE_SUFFIX: &str = "pgp";

    /// The directory for all administrative credentials (encrypted and unencrypted).
    const CREDENTIALS_BASE_DIR: &str = "admin-creds/";

    /// The upload directory for all administrative credentials types.
    const UPLOAD_DIR: &str = "upload/";

    /// The download directory for all encrypted administrative credentials.
    const DOWNLOAD_DIR: &str = "download/";

    /// The directory for the administrative credentials currently used on the system.
    const SYSTEM_DIR: &str = "system/";

    /// Creates a new [`AdminCredentialsPaths`] for a [`Config`] reference.
    pub fn new(config: &'config Config) -> Self {
        Self { config }
    }

    /// Returns the path of the base directory in which all administrative credentials reside.
    pub fn credentials_base_dir() -> PathBuf {
        get_data_home().join(Self::CREDENTIALS_BASE_DIR)
    }

    /// Returns the path of the system directory in which administrative credentials reside.
    pub fn credentials_system_dir() -> PathBuf {
        Self::credentials_base_dir().join(Self::SYSTEM_DIR)
    }

    /// Returns the path of the directory from which (shares of) administrative credentials can be
    /// downloaded.
    pub fn credentials_download_dir() -> PathBuf {
        Self::credentials_base_dir().join(Self::DOWNLOAD_DIR)
    }

    /// Returns the path of the directory into which (shares of) administrative credentials can be
    /// uploaded.
    pub fn credentials_upload_dir() -> PathBuf {
        Self::credentials_base_dir().join(Self::UPLOAD_DIR)
    }

    /// Returns the path of the administrative credentials of the current system.
    ///
    /// Returns [`None`], when [`AdministrativeSecretHandling::ShamirsSecretSharing`] is used, as
    /// the administrative credentials are always assembled on the fly in that case.
    pub fn system_file_path(&self) -> Option<PathBuf> {
        match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext => {
                Some(Self::credentials_system_dir().join(Self::PLAINTEXT_CREDENTIALS_FILE))
            }
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => None,
            AdministrativeSecretHandling::SystemdCreds => {
                Some(Self::credentials_system_dir().join(format!(
                    "{}.{}",
                    Self::PLAINTEXT_CREDENTIALS_FILE,
                    Self::SYSTEMD_CREDS_FILE_SUFFIX
                )))
            }
        }
    }

    /// Returns the download path of (a share of) the administrative credentials for a `user`.
    ///
    /// All files at the respective paths are considered to be OpenPGP encrypted, based on the
    /// OpenPGP certificates provided in relevant [`SystemUserMapping::AdminCredsHolder`] or
    /// [`SystemUserMapping::ShareHolder`] items of the Signstar configuration.
    /// The file path is user-specific when using
    /// [`AdministrativeSecretHandling::ShamirsSecretSharing`].
    ///
    /// # Note
    ///
    /// The system user `user` must be contained in the Signstar configuration
    /// ([`SystemUserMapping::AdminCredsHolder`] for [`AdministrativeSecretHandling::Plaintext`] and
    /// [`AdministrativeSecretHandling::SystemdCreds`] and [`SystemUserMapping::ShareHolder`] for
    /// [`AdministrativeSecretHandling::ShamirsSecretSharing`]).
    ///
    /// # Errors
    ///
    /// Returns an error, if the provided system user `user` cannot be found in the Signstar
    /// configuration.
    pub fn download_file_path(&self, user: &SystemUserId) -> Result<PathBuf, crate::Error> {
        Ok(match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => {
                if self.config.system().mappings().iter().any(|mapping| {
                    matches!(mapping,
                        SystemUserMapping::AdminCredsHolder { system_user, .. }
                            if user == system_user )
                }) {
                    return Err(Error::SystemUserDoesNotExist {
                        context: "looking up file name for administrative credentials download"
                            .to_string(),
                        system_user: user.clone(),
                    }
                    .into());
                }

                Self::credentials_download_dir()
                    .join(user.as_ref())
                    .join(format!(
                        "signstar-{}-{}.{}",
                        self.config.system().iteration(),
                        Self::PLAINTEXT_CREDENTIALS_FILE,
                        Self::ENCRYPTED_FILE_SUFFIX
                    ))
            }
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => {
                if !self.config.system().mappings().iter().any(|mapping| {
                    matches!(mapping,
                        SystemUserMapping::ShareHolder { system_user, .. }
                            if user == system_user)
                }) {
                    return Err(Error::SystemUserDoesNotExist {
                        context: "looking up file name for administrative credentials download"
                            .to_string(),
                        system_user: user.clone(),
                    }
                    .into());
                }

                Self::credentials_download_dir()
                    .join(user.as_ref())
                    .join(format!(
                        "signstar-{}-{}.{}.{}",
                        self.config.system().iteration(),
                        Self::PLAINTEXT_CREDENTIALS_FILE,
                        Self::SHARE_FILE_SUFFIX,
                        Self::ENCRYPTED_FILE_SUFFIX
                    ))
            }
        })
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
    pub fn create_system_credentials_dir() -> Result<(), crate::Error> {
        // Ensure, that the credentials base directory exists.
        let base_dir = Self::credentials_base_dir();
        DirBuilder::new()
            .recursive(true)
            .mode(0o0755)
            .create(&base_dir)
            .map_err(|source| crate::Error::IoPath {
                path: base_dir.clone(),
                context: "recursively creating the directory",
                source,
            })?;
        chown_between_dirs(Path::new(MAIN_SEPARATOR_STR), &base_dir, 0, 0)?;

        // Ensure, that the credentials directory exists.
        let system_dir = Self::credentials_system_dir();
        DirBuilder::new()
            .recursive(true)
            .mode(CREDENTIALS_DIR_MODE)
            .create(&system_dir)
            .map_err(|source| crate::Error::IoPath {
                path: system_dir.clone(),
                context: "creating the directory",
                source,
            })?;
        chown_between_dirs(&base_dir, &system_dir, 0, 0)?;

        Ok(())
    }

    /// Sets up the directories used for downloading (shares of) administrative credentials.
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
        let users: Vec<&SystemUserId> = match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => self
                .config
                .system()
                .mappings()
                .iter()
                .filter_map(|mapping| {
                    if let SystemUserMapping::AdminCredsHolder { system_user, .. } = mapping {
                        Some(system_user)
                    } else {
                        None
                    }
                })
                .collect(),
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => self
                .config
                .system()
                .mappings()
                .iter()
                .filter_map(|mapping| {
                    if let SystemUserMapping::ShareHolder { system_user, .. } = mapping {
                        Some(system_user)
                    } else {
                        None
                    }
                })
                .collect(),
        };

        for system_user_id in users {
            let user = User::try_from(system_user_id)?;
            let user_download_dir = Self::credentials_download_dir().join(system_user_id.as_ref());
            DirBuilder::new()
                .recursive(true)
                .mode(0o0750)
                .create(&user_download_dir)
                .map_err(|source| crate::Error::IoPath {
                    path: credentials_download_dir.clone(),
                    context: "creating the directory",
                    source,
                })?;
            chown_between_dirs(
                &credentials_download_dir,
                &user_download_dir,
                0,
                user.gid.as_raw(),
            )?;
        }

        Ok(())
    }
}
