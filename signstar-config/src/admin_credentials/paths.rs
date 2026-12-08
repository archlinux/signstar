//! Data and functions for using administrative credentials on a Signstar host.

use std::{
    fs::{DirBuilder, File, read_to_string},
    io::Read,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{MAIN_SEPARATOR_STR, Path, PathBuf},
};

use log::{debug, warn};
use nix::unistd::User;
use signstar_common::common::{chown_between_dirs, get_data_home};
use signstar_crypto::AdministrativeSecretHandling;

use super::Error;
use crate::{config::Config, system::SystemUserMapping, system_user::SystemUserId};

/// The file mode of the directory containing system credentials.
const CREDENTIALS_DIR_MODE: u32 = 0o0700;
/// The file mode of the normal directories.
const DEFAULT_DIR_MODE: u32 = 0o0755;
/// The file mode of the directory containing per-user credentials.
const USER_DIR_MODE: u32 = 0o0750;

/// The representation of a downloadable (share of) administrative credentials.
///
/// This tracks the file path when the file has first been requested, as well as a file handle.
#[derive(Debug)]
pub struct DownloadableAdministrativeCredentials {
    /// The path of the file, when first accessed.
    path: PathBuf,

    /// The file handle for the file.
    file: File,
}

impl DownloadableAdministrativeCredentials {
    /// Returns a reference to the path of the downloadable administrative credentials.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Reads the underlying file to a byte vector and consumes `self`.
    ///
    /// # Errors
    ///
    /// Returns an error, if reading the file to a buffer fails.
    pub fn to_bytes(mut self) -> Result<Vec<u8>, crate::Error> {
        let mut buf = Vec::new();
        self.file
            .read_to_end(&mut buf)
            .map_err(|source| crate::Error::IoPath {
                path: self.path,
                context: "reading the file to a buffer",
                source,
            })?;
        Ok(buf)
    }
}

impl AsRef<Path> for DownloadableAdministrativeCredentials {
    fn as_ref(&self) -> &Path {
        &self.path
    }
}

/// The representation of uploaded (shares of) administrative credentials.
#[derive(Debug)]
pub struct UploadedAdminCredentials<'config> {
    /// The path of the file, when first accessed.
    path: PathBuf,

    /// The file handle for the file.
    file: File,

    /// The iteration claimed for this data.
    iteration: u32,

    /// The system user, who owns the uploaded administrative credentials.
    system_user: &'config SystemUserId,
}

impl<'config> UploadedAdminCredentials<'config> {
    /// Returns the path of the [`UploadedAdminCredentials`].
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns the file handle of the [`UploadedAdminCredentials`].
    pub fn file(&self) -> &File {
        &self.file
    }

    /// Returns the iteration of the [`UploadedAdminCredentials`].
    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    /// Returns the system user of the [`UploadedAdminCredentials`].
    pub fn system_user(&self) -> &'config SystemUserId {
        self.system_user
    }
}

/// Checks whether a given Unix-style `mode` is considered world-writable.
///
/// This ensures, that the last octal of `mode` is not `2`, `3`, `6` or `7`.
fn permissions_world_writable(mode: u32) -> bool {
    mode & 0o002 != 0
}

/// Checks whether a given Unix-style `mode` is considered world-readable.
///
/// This ensures, that the last octal of `mode` is not `4`, `5`, `6` or `7`.
fn permissions_world_readable(mode: u32) -> bool {
    mode & 0o007 != 0
}

/// Checks, whether a `user` is a system user for handling administrative credentials in a `config`.
///
/// Returns `true`, if `user` is found in a [`SystemUserMapping::AdminCredsHolder`] (when using
/// [`AdministrativeSecretHandling::Plaintext`] or [`AdministrativeSecretHandling::SystemdCreds`]),
/// or in a [`SystemUserMapping::ShareHolder`] (when using
/// [`AdministrativeSecretHandling::ShamirsSecretSharing`]).
/// Returns `false` in all other cases.
fn system_user_is_in_config(config: &Config, user: &SystemUserId) -> bool {
    match config.system().admin_secret_handling() {
        AdministrativeSecretHandling::Plaintext | AdministrativeSecretHandling::SystemdCreds => {
            config.system().mappings().iter().any(|mapping| {
                matches!(mapping,
        SystemUserMapping::AdminCredsHolder {  system_user, .. } if system_user == user )
            })
        }
        AdministrativeSecretHandling::ShamirsSecretSharing { .. } => {
            config.system().mappings().iter().any(|mapping| {
                matches!(mapping,
        SystemUserMapping::ShareHolder{  system_user, .. } if system_user == user )
            })
        }
    }
}

/// Extracts an iteration value from a file name.
///
/// This function assumes, that iteration data is encoded in a file name as e.g.
/// `signstar-<iteration>-admin_credentials.conf`.
///
/// # Errors
///
/// Returns an an error, if
///
/// - `path` has no file name
/// - after splitting on dashes (`-`), the first part is not `signstar`
/// - after splitting on dashes (`-`), the second part cannot be parsed as a `u32` (the iteration)
/// - after splitting on dashes (`-`), the third part is not the administrative credentials file
///   base name
/// - after splitting on dashes (`-`), there are more than three parts
fn extract_iteration_from_path(path: impl AsRef<Path>) -> Result<u32, crate::Error> {
    let path = path.as_ref();
    let file_stem = if let Some(file_stem) = path.file_stem() {
        file_stem.to_string_lossy()
    } else {
        return Err(Error::PathHasNoFilename {
            path: path.to_path_buf(),
        }
        .into());
    };

    let iteration = {
        let mut parts = file_stem.splitn(3, '-');
        if parts.next() != Some("signstar") {
            return Err(Error::InvalidUploadFilename {
                path: path.to_path_buf(),
            }
            .into());
        };
        debug!("Found first part of file name");
        let iteration: u32 = if let Some(iteration) = parts.next() {
            debug!("Found second part (iteration): {iteration}");
            iteration
                .parse()
                .map_err(|_| Error::InvalidUploadFilename {
                    path: path.to_path_buf(),
                })?
        } else {
            return Err(Error::InvalidUploadFilename {
                path: path.to_path_buf(),
            }
            .into());
        };
        if let Some(part) = parts.next() {
            if part != AdminCredentialsPaths::CREDENTIALS_FILE_NAME_BASE {
                warn!(
                    "Found part {part} instead of {}",
                    AdminCredentialsPaths::CREDENTIALS_FILE_NAME_BASE
                );

                return Err(Error::InvalidUploadFilename {
                    path: path.to_path_buf(),
                }
                .into());
            }
        } else {
            warn!(
                "Found no part instead of {}",
                AdminCredentialsPaths::CREDENTIALS_FILE_NAME_BASE
            );

            return Err(Error::InvalidUploadFilename {
                path: path.to_path_buf(),
            }
            .into());
        }
        debug!(
            "Found third part: {}",
            AdminCredentialsPaths::CREDENTIALS_FILE_NAME_BASE
        );

        iteration
    };

    Ok(iteration)
}

/// Helper for creating, modifying and retrieving directories for administrative credentials.
///
/// ## Directory structure
///
/// This helper can work with a set of different directory structures, depending on the
/// [`AdministrativeSecretHandling`] used in the [`Config`] that it is used with.
///
/// In all of them, the leaf directories are group-writable by specific Unix users, but otherwise
/// root-owned.
///
/// While the download directories always contain (OpenPGP) encrypted (shares of) administrative
/// credentials, the upload directories may contain unencrypted (shares of) administrative
/// credentials for one successful configuration cycle.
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
///             │       ├── signstar-1-admin_credentials.conf.pgp
///             │       └── signstar-2-admin_credentials.conf.pgp
///             ├── system
///             │   └── admin_credentials.conf
///             └── upload
///                 └── admin-creds-holder
///                     └── signstar-2-admin_credentials.conf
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
///             │   │   ├── signstar-1-admin_credentials.share.pgp
///             │   │   └── signstar-2-admin_credentials.share.pgp
///             │   ├── shareholder2
///             │   │   ├── signstar-1-admin_credentials.share.pgp
///             │   │   └── signstar-2-admin_credentials.share.pgp
///             │   ├── shareholder3
///             │   │   ├── signstar-1-admin_credentials.share.pgp
///             │   │   └── signstar-2-admin_credentials.share.pgp
///             │   ├── shareholder4
///             │   │   ├── signstar-1-admin_credentials.share.pgp
///             │   │   └── signstar-2-admin_credentials.share.pgp
///             │   ├── shareholder5
///             │   │   ├── signstar-1-admin_credentials.share.pgp
///             │   │   └── signstar-2-admin_credentials.share.pgp
///             │   └── shareholder6
///             │       ├── signstar-1-admin_credentials.share.pgp
///             │       └── signstar-2-admin_credentials.share.pgp
///             ├── system
///             └── upload
///                 ├── shareholder1
///                 ├── shareholder2
///                 │   └── signstar-2-admin_credentials.share
///                 ├── shareholder3
///                 │   └── signstar-2-admin_credentials.share
///                 ├── shareholder4
///                 ├── shareholder5
///                 └── shareholder6
///                     └── signstar-2-admin_credentials.share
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
///             │       ├── signstar-1-admin_credentials.conf.pgp
///             │       └── signstar-2-admin_credentials.conf.pgp
///             ├── system
///             │   └── admin_credentials.conf.creds
///             └── upload
///                 └── admin-creds-holder
///                     └── signstar-2-admin_credentials.conf
/// ```
#[derive(Debug)]
pub struct AdminCredentialsPaths<'config> {
    config: &'config Config,
}

impl<'config> AdminCredentialsPaths<'config> {
    /// File name of plaintext administrative credentials.
    const CREDENTIALS_FILE_NAME_BASE: &str = "admin_credentials";

    /// File name of plaintext administrative credentials.
    const PLAINTEXT_FILE_SUFFIX: &str = "conf";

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
    fn credentials_base_dir() -> PathBuf {
        get_data_home().join(Self::CREDENTIALS_BASE_DIR)
    }

    /// Returns the path of the system directory in which administrative credentials reside.
    fn credentials_system_dir() -> PathBuf {
        Self::credentials_base_dir().join(Self::SYSTEM_DIR)
    }

    /// Returns the path of the directory from which (shares of) administrative credentials can be
    /// downloaded.
    fn credentials_download_dir() -> PathBuf {
        Self::credentials_base_dir().join(Self::DOWNLOAD_DIR)
    }

    /// Returns the path of the directory into which (shares of) administrative credentials can be
    /// uploaded.
    fn credentials_upload_dir() -> PathBuf {
        Self::credentials_base_dir().join(Self::UPLOAD_DIR)
    }

    /// Returns the path of the administrative credentials of the current system.
    ///
    /// Returns [`None`], when [`AdministrativeSecretHandling::ShamirsSecretSharing`] is used, as
    /// the administrative credentials are always assembled on the fly in that case.
    pub fn system_file_path(&self) -> Option<PathBuf> {
        match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext => {
                Some(Self::credentials_system_dir().join(format!(
                    "{}.{}",
                    Self::CREDENTIALS_FILE_NAME_BASE,
                    Self::PLAINTEXT_FILE_SUFFIX
                )))
            }
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => None,
            AdministrativeSecretHandling::SystemdCreds => {
                Some(Self::credentials_system_dir().join(format!(
                    "{}.{}.{}",
                    Self::CREDENTIALS_FILE_NAME_BASE,
                    Self::PLAINTEXT_FILE_SUFFIX,
                    Self::SYSTEMD_CREDS_FILE_SUFFIX
                )))
            }
        }
    }

    /// Returns a `user`'s current download path of (a share of) the administrative credentials.
    ///
    /// All files at the respective paths are considered to be *OpenPGP encrypted*, based on the
    /// OpenPGP certificates provided in relevant [`SystemUserMapping::AdminCredsHolder`] or
    /// [`SystemUserMapping::ShareHolder`] items of the Signstar configuration.
    /// The file path is always scoped according to the specific `user`.
    ///
    /// # Note
    ///
    /// The system user `user` must be contained in the Signstar configuration
    /// ([`SystemUserMapping::AdminCredsHolder`] for [`AdministrativeSecretHandling::Plaintext`] and
    /// [`AdministrativeSecretHandling::SystemdCreds`] and [`SystemUserMapping::ShareHolder`] for
    /// [`AdministrativeSecretHandling::ShamirsSecretSharing`]).
    ///
    /// This method only returns the path of (a share of) the administrative credentials scoped for
    /// the iteration currently set in [`Self`]'s [`Config`].
    /// It does *not* check for existence of the returned path.
    ///
    /// # Errors
    ///
    /// Returns an error, if the provided system user `user` cannot be found in the Signstar
    /// configuration.
    pub fn current_download_file_path_of_user(
        &self,
        user: &SystemUserId,
    ) -> Result<PathBuf, crate::Error> {
        if !system_user_is_in_config(self.config, user) {
            return Err(Error::SystemUserDoesNotExist {
                context: "looking up file name for administrative credentials download".to_string(),
                system_user: user.clone(),
            }
            .into());
        }
        let user_download_dir = Self::credentials_download_dir().join(user.as_ref());

        Ok(match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => user_download_dir.join(format!(
                "signstar-{}-{}.{}.{}",
                self.config.system().iteration(),
                Self::CREDENTIALS_FILE_NAME_BASE,
                Self::PLAINTEXT_FILE_SUFFIX,
                Self::ENCRYPTED_FILE_SUFFIX
            )),
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => {
                user_download_dir.join(format!(
                    "signstar-{}-{}.{}.{}",
                    self.config.system().iteration(),
                    Self::CREDENTIALS_FILE_NAME_BASE,
                    Self::SHARE_FILE_SUFFIX,
                    Self::ENCRYPTED_FILE_SUFFIX
                ))
            }
        })
    }

    /// Returns all download paths of (shares of) administrative credentials available to a `user`.
    ///
    /// All files at the respective paths are considered to be *OpenPGP encrypted*, based on the
    /// OpenPGP certificates provided in relevant [`SystemUserMapping::AdminCredsHolder`] or
    /// [`SystemUserMapping::ShareHolder`] items of the Signstar configuration.
    /// The file path is always scoped according to the specific `user`.
    ///
    /// # Note
    ///
    /// The system user `user` must be contained in the Signstar configuration
    /// ([`SystemUserMapping::AdminCredsHolder`] for [`AdministrativeSecretHandling::Plaintext`] and
    /// [`AdministrativeSecretHandling::SystemdCreds`] and [`SystemUserMapping::ShareHolder`] for
    /// [`AdministrativeSecretHandling::ShamirsSecretSharing`]).
    ///
    /// This method returns the paths of (all shares of) administrative credentials found for `user`
    /// (spanning potentially multiple iterations).
    ///
    /// Emits a warning, if the `user`'s download directory or any of the files contained in it are
    /// world-readable or world-writable.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - the provided system user `user` cannot be found in the Signstar configuration
    /// - the `user`'s download directory is not a directory
    /// - reading a file entry in the `user`'s download directory fails
    /// - opening a matching file for reading in the `user`'s download directory fails
    pub fn all_download_file_paths_of_user(
        &self,
        user: &'config SystemUserId,
    ) -> Result<Vec<DownloadableAdministrativeCredentials>, crate::Error> {
        // Ensure, that the `user` is setup in the Signstar configuration.
        if !system_user_is_in_config(self.config, user) {
            return Err(Error::SystemUserDoesNotExist {
                context: "retrieving all administrative credentials download paths for the user"
                    .to_string(),
                system_user: user.clone(),
            }
            .into());
        }

        // Ensure, that the user's download directory exists.
        let download_dir = {
            let download_dir = Self::credentials_download_dir().join(user.as_ref());
            let download_dir_metadata =
                download_dir
                    .symlink_metadata()
                    .map_err(|source| crate::Error::IoPath {
                        path: download_dir.clone(),
                        context: "retrieving metadata for a user's download directory for administrative credentials",
                        source,
                    })?;
            if !download_dir_metadata.is_dir() {
                return Err(Error::DownloadDirIsNotADir {
                    path: download_dir.clone(),
                    user: user.clone(),
                }
                .into());
            }
            // Emit a warning, if the download directory is world-readable or world-writable.
            let download_dir_mode = download_dir_metadata.permissions().mode();
            if permissions_world_readable(download_dir_mode) {
                warn!("The download directory {download_dir:?} of user {user} is world-readable!");
            }
            if permissions_world_writable(download_dir_mode) {
                warn!("The download directory {download_dir:?} of user {user} is world-writable!");
            }
            download_dir
        };

        // Collect all OpenPGP encrypted files in the user's download directory.
        let files = {
            let mut download_files = Vec::new();
            for entry in download_dir
                .read_dir()
                .map_err(|source| crate::Error::IoPath {
                    path: download_dir.clone(),
                    context: "reading the entries of a user's administrative credentials download directory",
                    source,
                })?
            {
                let path = entry
                    .map_err(|source| crate::Error::IoPath {
                        path: download_dir.clone(),
                        context: "reading an entry of a user's administrative credentials download directory",
                        source,
                    })?
                    .path();
                let entry_metadata = path.metadata().map_err(|source| crate::Error::IoPath {
                    path: path.clone(),
                    context: "retrieving metadata for an entry in a user's download directory for administrative credentials",
                    source,
                })?;
                if entry_metadata.is_file()
                    && path
                        .extension()
                        .is_some_and(|extension| extension == Self::ENCRYPTED_FILE_SUFFIX)
                {
                    // Emit a warning, if the file is world-readable or world-writable.
                    let mode = entry_metadata.permissions().mode();
                    if permissions_world_readable(mode) {
                        warn!("The downloadable administrative credentials file {path:?} of user {user} is world-readable!");
                    }
                    if permissions_world_writable(mode) {
                        warn!("The downloadable administrative credentials file {path:?} of user {user} is world-writable!");
                    }
                    let file = File::open(&path).map_err(|source| crate::Error::IoPath {
                        path: path.clone(),
                        context: "opening the file for reading",
                        source,
                    })?;
                    download_files.push(DownloadableAdministrativeCredentials { path, file });
                }
            }

            download_files
        };

        Ok(files)
    }

    /// Returns a `user`'s current upload path of (a share of) the administrative credentials.
    ///
    /// All files at the respective paths are considered to be *unencrypted*.
    /// The file path is always scoped according to the specific `user`.
    ///
    /// # Note
    ///
    /// The system user `user` must be contained in the Signstar configuration
    /// ([`SystemUserMapping::AdminCredsHolder`] for [`AdministrativeSecretHandling::Plaintext`] and
    /// [`AdministrativeSecretHandling::SystemdCreds`] and [`SystemUserMapping::ShareHolder`] for
    /// [`AdministrativeSecretHandling::ShamirsSecretSharing`]).
    ///
    /// This method only returns the path of (a share of) the administrative credentials scoped for
    /// the iteration currently set in [`Self`]'s [`Config`].
    ///
    /// # Errors
    ///
    /// Returns an error, if the provided system user `user` cannot be found in the Signstar
    /// configuration.
    pub fn current_upload_file_path_of_user(
        &self,
        user: &SystemUserId,
    ) -> Result<PathBuf, crate::Error> {
        Ok(match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => {
                if !self.config.system().mappings().iter().any(|mapping| {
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

                Self::credentials_upload_dir()
                    .join(user.as_ref())
                    .join(format!(
                        "signstar-{}-{}.{}",
                        self.config.system().iteration(),
                        Self::CREDENTIALS_FILE_NAME_BASE,
                        Self::PLAINTEXT_FILE_SUFFIX,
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

                Self::credentials_upload_dir()
                    .join(user.as_ref())
                    .join(format!(
                        "signstar-{}-{}.{}",
                        self.config.system().iteration(),
                        Self::CREDENTIALS_FILE_NAME_BASE,
                        Self::SHARE_FILE_SUFFIX,
                    ))
            }
        })
    }

    /// Returns all download paths of (shares of) administrative credentials available to a `user`.
    ///
    /// All files at the respective paths are considered to be *OpenPGP encrypted*, based on the
    /// OpenPGP certificates provided in relevant [`SystemUserMapping::AdminCredsHolder`] or
    /// [`SystemUserMapping::ShareHolder`] items of the Signstar configuration.
    /// The file path is always scoped according to the specific `user`.
    ///
    /// # Note
    ///
    /// The system user `user` must be contained in the Signstar configuration
    /// ([`SystemUserMapping::AdminCredsHolder`] for [`AdministrativeSecretHandling::Plaintext`] and
    /// [`AdministrativeSecretHandling::SystemdCreds`] and [`SystemUserMapping::ShareHolder`] for
    /// [`AdministrativeSecretHandling::ShamirsSecretSharing`]).
    ///
    /// This method returns the paths of (all shares of) administrative credentials found for `user`
    /// (spanning potentially multiple iterations).
    ///
    /// Emits a warning, if the `user`'s download directory is world-readable or world-writable.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - the provided system user `user` cannot be found in the Signstar configuration
    /// - the `user`'s download directory is not a directory
    /// - reading a file entry in the `user`'s download directory fails
    /// - opening a matching file for reading in the `user`'s download directory fails
    pub fn all_upload_file_paths(&self) -> Result<Vec<UploadedAdminCredentials<'_>>, crate::Error> {
        let system_users: Vec<&SystemUserId> = match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => self
                .config
                .system()
                .mappings()
                .iter()
                .filter_map(|mapping| match mapping {
                    SystemUserMapping::AdminCredsHolder { system_user, .. } => Some(system_user),
                    _ => None,
                })
                .collect(),
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => self
                .config
                .system()
                .mappings()
                .iter()
                .filter_map(|mapping| match mapping {
                    SystemUserMapping::ShareHolder { system_user, .. } => Some(system_user),
                    _ => None,
                })
                .collect(),
        };
        let file_extension = match self.config.system().admin_secret_handling() {
            AdministrativeSecretHandling::Plaintext
            | AdministrativeSecretHandling::SystemdCreds => Self::PLAINTEXT_FILE_SUFFIX,
            AdministrativeSecretHandling::ShamirsSecretSharing { .. } => Self::SHARE_FILE_SUFFIX,
        };

        let mut files = Vec::new();
        for system_user in system_users {
            // Ensure, that the user's upload directory exists.
            let upload_dir = {
                let dir = Self::credentials_upload_dir().join(system_user.as_ref());
                let dir_metadata = dir
                    .symlink_metadata()
                    .map_err(|source| crate::Error::IoPath {
                        path: dir.clone(),
                        context: "retrieving metadata for a user's administrative credentials upload directory",
                        source,
                    })?;
                if !dir_metadata.is_dir() {
                    return Err(Error::DownloadDirIsNotADir {
                        path: dir.clone(),
                        user: system_user.clone(),
                    }
                    .into());
                }

                // Emit a warning, if the upload directory is world-readable or world-writable.
                let download_dir_mode = dir_metadata.permissions().mode();
                if permissions_world_readable(download_dir_mode) {
                    warn!(
                        "The administrative credentials upload directory {dir:?} of user {system_user} is world-readable!"
                    );
                }
                if permissions_world_writable(download_dir_mode) {
                    warn!(
                        "The administrative credentials upload directory {dir:?} of user {system_user} is world-writable!"
                    );
                }

                dir
            };

            // Collect all files with matching file extensions in the user's upload directory.
            for entry in upload_dir
                .read_dir()
                .map_err(|source| crate::Error::IoPath {
                    path: upload_dir.clone(),
                    context: "reading the entries of a user's administrative credentials upload directory",
                    source,
                })?
            {
                let file_path = entry
                    .map_err(|source| crate::Error::IoPath {
                        path: upload_dir.clone(),
                        context: "reading an entry of a user's administrative credentials upload directory",
                        source,
                    })?
                    .path();
                let file_metadata = file_path.metadata().map_err(|source| crate::Error::IoPath {
                    path: file_path.clone(),
                    context: "retrieving metadata for an entry in a user's administrative credentials upload directory",
                    source,
                })?;

                // Emit a warning, if the file path is world-readable or world-writable.
                let mode = file_metadata.permissions().mode();
                if permissions_world_readable(mode) {
                    warn!(
                        "The uploaded administrative credentials file {file_path:?} of user {system_user} is world-readable!"
                    );
                }
                if permissions_world_writable(mode) {
                    warn!(
                        "The uploaded administrative credentials file {file_path:?} of user {system_user} is world-writable!"
                    );
                }

                if file_metadata.is_file()
                    && file_path
                        .extension()
                        .is_some_and(|extension| extension == file_extension)
                {
                    let iteration = extract_iteration_from_path(&file_path)?;
                    let file = File::open(&file_path).map_err(|source| crate::Error::IoPath {
                        path: file_path.clone(),
                        context: "opening the file for reading",
                        source,
                    })?;
                    files.push(UploadedAdminCredentials { path: file_path, file, iteration, system_user });
                }
            }
        }

        Ok(files)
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
            .mode(DEFAULT_DIR_MODE)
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
            .mode(DEFAULT_DIR_MODE)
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

        // Ensure, that the directory for single file, or SSS downloads exists.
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
                .mode(USER_DIR_MODE)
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

    /// Sets up the directories used for uploading (shares of) administrative credentials.
    ///
    /// # Errors
    ///
    /// Returns an error if
    ///
    /// - the credentials upload directory or one of its parents do not exist and cannot be created
    /// - the ownership of paths between file system root and the credentials upload directory
    ///   cannot be changed to root
    /// - a system user cannot be looked up on the system
    /// - the upload directory of a specific system user does not exist and cannot be created
    /// - the ownership of the upload directory of a specific system user cannot be changed to be
    ///   owned by root and group owned by the specific user
    pub fn create_credentials_upload_dirs(&self) -> Result<(), crate::Error> {
        // Ensure, that the credentials upload directory exists.
        let credentials_upload_dir = Self::credentials_upload_dir();
        DirBuilder::new()
            .recursive(true)
            .mode(DEFAULT_DIR_MODE)
            .create(&credentials_upload_dir)
            .map_err(|source| crate::Error::IoPath {
                path: credentials_upload_dir.clone(),
                context: "creating the directory",
                source,
            })?;
        chown_between_dirs(Path::new(MAIN_SEPARATOR_STR), &credentials_upload_dir, 0, 0)?;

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
                    credentials_upload_dir.as_os_str().to_string_lossy()
                )) {
                    on_tmpfs = true;
                }
            }

            if !on_tmpfs {
                warn!(
                    "The upload directory for administrative credentials {credentials_upload_dir:?} is not on tmpfs!"
                );
            }
        }

        // Ensure, that the directory for single file, or SSS uploads exists.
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
            let user_upload_dir = Self::credentials_upload_dir().join(system_user_id.as_ref());
            DirBuilder::new()
                .recursive(true)
                .mode(USER_DIR_MODE)
                .create(&user_upload_dir)
                .map_err(|source| crate::Error::IoPath {
                    path: credentials_upload_dir.clone(),
                    context: "creating the directory",
                    source,
                })?;
            chown_between_dirs(
                &credentials_upload_dir,
                &user_upload_dir,
                0,
                user.gid.as_raw(),
            )?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {

    use std::assert_matches;

    use log::LevelFilter;
    use rstest::rstest;
    use signstar_common::logging::setup_terminal_logging;
    use testresult::TestResult;

    use super::*;

    /// Ensures, that `extract_iteration_from_path` can extract iteration data from different types
    /// of paths.
    #[rstest]
    #[case::plaintext(
        PathBuf::from(
            "/var/lib/signstar/admin-creds/upload/admin-creds-holder1/signstar-1-admin_credentials.conf",
        ),
        1
    )]
    #[case::share(
        PathBuf::from(
            "/var/lib/signstar/admin-creds/upload/signstar-share-holder1/signstar-1-admin_credentials.share",
        ),
        1
    )]
    fn extract_iteration_from_path_succeeds(
        #[case] path: PathBuf,
        #[case] iteration: u32,
    ) -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        assert_eq!(extract_iteration_from_path(path)?, iteration);
        Ok(())
    }

    /// Ensures, that `extract_iteration_from_path` fails on paths without file name.
    #[test]
    fn extract_iteration_from_path_fails_on_no_filename() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        assert_matches!(
            extract_iteration_from_path(PathBuf::from("/",)),
            Err(crate::Error::AdminSecretHandling(
                Error::PathHasNoFilename { .. }
            ))
        );

        Ok(())
    }

    /// Ensures, that `extract_iteration_from_path` fails after splitting, if the first part is
    /// wrong.
    #[test]
    fn extract_iteration_from_path_fails_on_wrong_first_part() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        assert_matches!(
            extract_iteration_from_path(PathBuf::from(
                "/var/lib/signstar/admin-creds/upload/signstar-share-holder1/wrong-1-admin_credentials.share",
            )),
            Err(crate::Error::AdminSecretHandling(
                Error::InvalidUploadFilename { .. }
            ))
        );

        Ok(())
    }

    /// Ensures, that `extract_iteration_from_path` fails after splitting, if the second part is
    /// wrong.
    #[test]
    fn extract_iteration_from_path_fails_on_wrong_second_part() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        assert_matches!(
            extract_iteration_from_path(PathBuf::from(
                "/var/lib/signstar/admin-creds/upload/signstar-share-holder1/signstar-wrong-admin_credentials.share",
            )),
            Err(crate::Error::AdminSecretHandling(
                Error::InvalidUploadFilename { .. }
            ))
        );

        Ok(())
    }

    /// Ensures, that `extract_iteration_from_path` fails after splitting, if the third part is
    /// wrong.
    #[test]
    fn extract_iteration_from_path_fails_on_wrong_third_part() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        assert_matches!(
            extract_iteration_from_path(PathBuf::from(
                "/var/lib/signstar/admin-creds/upload/signstar-share-holder1/signstar-1-wrong.share",
            )),
            Err(crate::Error::AdminSecretHandling(
                Error::InvalidUploadFilename { .. }
            ))
        );

        Ok(())
    }
}
