//! Configuration format for administrative credentials.

use std::{
    fs::{OpenOptions, read_to_string, remove_file},
    io::Write,
    num::NonZeroUsize,
    os::{
        linux::fs::MetadataExt,
        unix::fs::{OpenOptionsExt, PermissionsExt, chown},
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

use change_user_run::get_command;
use garde::Validate;
use log::warn;
use serde::{Deserialize, Serialize};
use serde_saphyr::{ser_options, to_string_with_options};
use signstar_common::{
    admin_credentials::{
        create_credentials_dir,
        get_plaintext_credentials_file,
        get_systemd_creds_credentials_file,
    },
    common::SECRET_FILE_MODE,
};
use signstar_crypto::AdministrativeSecretHandling;
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(feature = "nethsm")]
use crate::nethsm::NetHsmAdminCredentials;
#[cfg(feature = "yubihsm2")]
use crate::yubihsm2::admin_credentials::YubiHsm2AdminCredentials;
use crate::{
    admin_credentials::Error,
    config::Config,
    utils::{fail_if_not_root, get_current_system_user},
};

/// Sanitizes the file path for a single administrative credentials file input.
///
/// # Note
///
/// Emits a warning, if `path` is not fully owned by root, or if the file permissions do not match
/// [`SECRET_FILE_MODE`].
///
/// # Errors
///
/// Returns an error, if
///
/// - `path` cannot be canonicalized
/// - `path` is not a file
fn sanitize_input_path(path: impl AsRef<Path>) -> Result<PathBuf, crate::Error> {
    let path = path
        .as_ref()
        .canonicalize()
        .map_err(|_source| Error::CredsFileMissing {
            path: path.as_ref().to_path_buf(),
        })?;

    let metadata = path
        .symlink_metadata()
        .map_err(|source| crate::Error::IoPath {
            path: path.clone(),
            context: "retrieving metadata from file",
            source,
        })?;
    if !metadata.is_file() {
        return Err(Error::CredsFileNotAFile {
            path: path.to_path_buf(),
        }
        .into());
    }
    if !(metadata.st_uid() == 0 && metadata.st_gid() == 0) {
        warn!(
            "The file {path:?} is not fully owned by root (UID: {}, GID: {})",
            metadata.st_uid(),
            metadata.st_gid()
        );
    }
    if metadata.permissions().mode() & 777 != SECRET_FILE_MODE & 777 {
        warn!(
            "The file {path:?} is has potentially unsafe file permissions ({:o} instead of {:o})",
            metadata.permissions().mode() & 777,
            SECRET_FILE_MODE & 777
        );
    }

    Ok(path)
}

/// Input for creating an [`AdminCredentials`].
#[derive(Debug)]
pub enum AdminCredentialsInput {
    /// The path to a file containing plaintext credentials.
    Plaintext(PathBuf),

    /// The path to a file containing systemd-creds encrypted credentials.
    SystemdCreds(PathBuf),

    /// The paths to files containing shares for a shared secret of credentials.
    ShamirsSecretSharing {
        /// The paths to files containing shares of a shared secret.
        data: Vec<PathBuf>,

        /// The total number of shares.
        number_of_shares: NonZeroUsize,

        /// The threshold number of shares required to decrypt a secret.
        threshold: NonZeroUsize,
    },
}

impl AdminCredentialsInput {
    /// Creates a new [`AdminCredentialsInput`] from system paths.
    pub fn from_system(handling: AdministrativeSecretHandling) -> Result<Self, crate::Error> {
        Ok(match handling {
            AdministrativeSecretHandling::Plaintext => {
                Self::Plaintext(sanitize_input_path(get_plaintext_credentials_file())?)
            }
            AdministrativeSecretHandling::SystemdCreds => {
                Self::SystemdCreds(sanitize_input_path(get_systemd_creds_credentials_file())?)
            }
            AdministrativeSecretHandling::ShamirsSecretSharing {
                number_of_shares: _,
                threshold: _,
            } => {
                // TODO: Assemble the paths of all shares that are available.
                unimplemented!("SSS not yet there")
            }
        })
    }
}

/// The storage possibility for administrative credentials on a Signstar host.
#[derive(Clone, Copy, Debug)]
pub enum AdminCredentialsForSystem {
    /// The administrative credentials are stored in plaintext.
    Plaintext,

    /// The administrative credentials are stored encrypted using [systemd-creds].
    ///
    /// [systemd-creds]: https://man.archlinux.org/man/systemd-creds.1
    SystemdCreds,
}

/// The storage possibility for administrative credentials in a download location on a Signstar
/// host.
#[derive(Clone, Copy, Debug)]
pub enum AdminCredentialsForDownload {
    /// The administrative credentials are stored as one file.
    SingleFile,

    /// The administrative credentials are stored as shares of a shared secret.
    ShamirsSecretSharing,
}

/// The filesystem ownership for a file.
///
/// This tracks UID and GID.
struct FileOwnership {
    uid: u32,
    gid: u32,
}

/// The administrative credentials data to be written to a path.
#[derive(Zeroize, ZeroizeOnDrop)]
struct DataPath {
    /// The (potentially encrypted) administrative credentials data to be written to `path`.
    data: Vec<u8>,

    /// The path to write `data` to.
    #[zeroize(skip)]
    path: PathBuf,

    /// The file mode for `path`.
    #[zeroize(skip)]
    mode: u32,

    /// The file ownership for `path`.
    #[zeroize(skip)]
    ownership: FileOwnership,
}

impl DataPath {
    /// Creates a new [`DataPath`].
    pub fn new(data: Vec<u8>, path: PathBuf, mode: u32, ownership: FileOwnership) -> Self {
        Self {
            data,
            path,
            mode,
            ownership,
        }
    }

    /// Writes the `data` to the `path` and consumes `self`.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - `path` exists, but it cannot be removed
    /// - creating a new file at `path` fails
    /// - writing `data` to `path` fails
    /// - changing the ownership of `path` to root fails
    pub fn write(self) -> Result<(), crate::Error> {
        // Remove any pre-existing file.
        // This ensures, that the path can not be e.g. a symlink to another file.
        if self.path.is_symlink() || self.path.exists() {
            remove_file(&self.path).map_err(|source| crate::Error::IoPath {
                path: self.path.clone(),
                context: "removing an existing secrets file",
                source,
            })?;
        }

        // Write administrative credentials to file and adjust permission and ownership
        // of file
        {
            let mut file = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(self.mode)
                .open(&self.path)
                .map_err(|source| crate::Error::IoPath {
                    path: self.path.clone(),
                    context: "creating a secrets file",
                    source,
                })?;
            file.write_all(&self.data)
                .map_err(|source| crate::Error::IoPath {
                    path: self.path.clone(),
                    context: "writing an administrative secrets file",
                    source,
                })?;
        }
        chown(
            &self.path,
            Some(self.ownership.uid),
            Some(self.ownership.gid),
        )
        .map_err(|source| crate::Error::IoPath {
            path: self.path.clone(),
            context: "changing ownership to root",
            source,
        })?;

        Ok(())
    }
}

/// Administrative credentials for Signstar backends in a specific iteration.
#[derive(Clone, Debug, Deserialize, Serialize, Validate)]
#[serde(rename_all = "snake_case")]
pub struct AdminCredentials {
    /// The iteration of the administrative credentials.
    #[garde(skip)]
    iteration: u32,

    /// The optional administrative credentials for NetHSM backends.
    #[cfg(feature = "nethsm")]
    #[garde(skip)]
    nethsm: NetHsmAdminCredentials,

    /// The optional administrative credentials for YubiHSM2 backends.
    #[cfg(feature = "yubihsm2")]
    #[garde(skip)]
    yubihsm2: YubiHsm2AdminCredentials,
}

impl AdminCredentials {
    /// Creates a new [`AdminCredentials`] from a YAML-encoded string.
    pub fn from_yaml_string(mut s: String) -> Result<Self, crate::Error> {
        let config: Self = serde_saphyr::from_str(&s).map_err(|source| Error::YamlDeserialize {
            context: "creating a Signstar configuration object".to_string(),
            source: Box::new(source),
        })?;
        s.zeroize();

        config
            .validate()
            .map_err(|source| crate::Error::Validation {
                context: "validating a Signstar configuration object".to_string(),
                source,
            })?;

        Ok(config)
    }

    /// Creates a new [`AdminCredentials`] from [`AdminCredentialsInput`].
    pub fn from_input(input: AdminCredentialsInput) -> Result<Self, crate::Error> {
        let config_string = match input {
            AdminCredentialsInput::Plaintext(path) => {
                read_to_string(&path).map_err(|source| crate::Error::IoPath {
                    path: path.clone(),
                    context: "reading plaintext administrative credentials to string",
                    source,
                })?
            }
            AdminCredentialsInput::SystemdCreds(path) => {
                // Decrypt the credentials using systemd-creds.
                let command_output = {
                    let mut command = Command::new(get_command("systemd-creds")?);
                    let command = command.arg("decrypt").arg(&path).arg("-");
                    let command_output =
                        command
                            .output()
                            .map_err(|source| crate::Error::CommandExec {
                                command: format!("{command:?}"),
                                source,
                            })?;
                    if !command_output.status.success() {
                        return Err(crate::Error::CommandNonZero {
                            command: format!("{command:?}"),
                            exit_status: command_output.status,
                            stderr: String::from_utf8_lossy(&command_output.stderr).into_owned(),
                        });
                    }

                    command_output
                };

                String::from_utf8(command_output.stdout).map_err(|source| {
                    crate::Error::Utf8String {
                        path: path.to_path_buf(),
                        context: "after decrypting".to_string(),
                        source,
                    }
                })?
            }
            AdminCredentialsInput::ShamirsSecretSharing { .. } => {
                unimplemented!("SSS is not yet implemented")
            }
        };

        Self::from_yaml_string(config_string)
    }

    /// Serializes `self` as a YAML string.
    ///
    /// # Errors
    ///
    /// Returns an error if serialization fails.
    pub fn to_yaml_string(&self) -> Result<String, crate::Error> {
        let options = ser_options! {
            compact_list_indent: false,
            prefer_block_scalars: false,
            indent_step: 2,
        };

        to_string_with_options(&self, options).map_err(|source| {
            Error::YamlSerialize {
                context: "serializing administrative credentials",
                source: Box::new(source),
            }
            .into()
        })
    }

    /// Writes `self` to the download directory.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - not running as root
    /// - the credentials directory cannot be created
    /// - `self` cannot be serialized as a YAML string
    /// -
    pub fn write_to_download_dir(
        &self,
        _handling: AdminCredentialsForDownload,
        _config: &Config,
    ) -> Result<(), crate::Error> {
        fail_if_not_root(&get_current_system_user()?)?;

        // TODO: create download dirs (also for SSS)

        Ok(())
    }

    /// Writes `self` to the data directory.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - not running as root
    /// - the credentials directory cannot be created
    /// - `self` cannot be serialized as a YAML string
    /// -
    pub fn write_to_data_dir(
        &self,
        handling: AdminCredentialsForSystem,
    ) -> Result<(), crate::Error> {
        fail_if_not_root(&get_current_system_user()?)?;

        // TODO: also create temporary dirs for SSS
        create_credentials_dir()?;

        let data_paths = {
            let config_string = self.to_yaml_string()?;
            match handling {
                AdminCredentialsForSystem::Plaintext => vec![DataPath::new(
                    config_string.as_bytes().to_vec(),
                    get_plaintext_credentials_file(),
                    SECRET_FILE_MODE,
                    FileOwnership { uid: 0, gid: 0 },
                )],
                AdminCredentialsForSystem::SystemdCreds => {
                    let command_output = {
                        let (mut command_child, command_str) = {
                            let mut command = Command::new(get_command("systemd-creds")?);
                            let command = command
                                .args(["encrypt", "-", "-"])
                                .stdin(Stdio::piped())
                                .stdout(Stdio::piped())
                                .stderr(Stdio::piped());

                            (
                                command.spawn().map_err(|source| {
                                    crate::Error::CommandBackground {
                                        command: format!("{command:?}"),
                                        source,
                                    }
                                })?,
                                format!("{command:?}"),
                            )
                        };

                        let stdin = command_child.stdin.as_mut().ok_or(
                            crate::Error::CommandAttachToStdin {
                                command: command_str.clone(),
                            },
                        )?;
                        stdin
                            .write_all(config_string.as_bytes())
                            .map_err(|source| crate::Error::CommandWriteToStdin {
                                command: command_str.clone(),
                                source,
                            })?;

                        let command_output =
                            command_child.wait_with_output().map_err(|source| {
                                crate::Error::CommandExec {
                                    command: command_str.clone(),
                                    source,
                                }
                            })?;

                        if !command_output.status.success() {
                            return Err(crate::Error::CommandNonZero {
                                command: command_str.clone(),
                                exit_status: command_output.status,
                                stderr: String::from_utf8_lossy(&command_output.stderr)
                                    .into_owned(),
                            });
                        }
                        command_output
                    };

                    vec![DataPath::new(
                        command_output.stdout,
                        get_systemd_creds_credentials_file(),
                        SECRET_FILE_MODE,
                        FileOwnership { uid: 0, gid: 0 },
                    )]
                }
            }
        };

        for data_path in data_paths {
            data_path.write()?;
        }

        Ok(())
    }
}
