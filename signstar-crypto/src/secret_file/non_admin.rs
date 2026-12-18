//! Reading and writing of non-administrative secrets.

use std::{
    fs::{DirBuilder, OpenOptions, read_to_string, remove_file},
    io::Write,
    os::{
        linux::fs::MetadataExt,
        unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt, chown},
    },
    path::Path,
    process::{Command, Stdio},
};

use change_user_run::get_command;
use log::{debug, info, warn};
use nix::unistd::{User, geteuid};
use serde::{Deserialize, Serialize};
use signstar_common::{
    common::{CREDENTIALS_DIR_MODE, SECRET_FILE_MODE, chown_between_dirs},
    system_user::{
        get_home_base_dir_path,
        get_plaintext_secret_file,
        get_systemd_creds_secret_file,
        get_user_secrets_dir,
        get_user_state_dir,
    },
};
use strum::{AsRefStr, EnumString};

use crate::{passphrase::Passphrase, secret_file::Error};

/// The handling of non-administrative secrets.
///
/// Non-administrative secrets represent passphrases for (non-administrator) HSM users and may be
/// handled in different ways (e.g. encrypted or not encrypted).
#[derive(
    AsRefStr,
    Clone,
    Copy,
    Debug,
    Default,
    Deserialize,
    strum::Display,
    EnumString,
    Eq,
    Ord,
    PartialEq,
    PartialOrd,
    Serialize,
)]
#[serde(rename_all = "kebab-case")]
#[strum(serialize_all = "kebab-case")]
pub enum NonAdministrativeSecretHandling {
    /// Each non-administrative secret is handled in a plaintext file in a non-volatile
    /// directory.
    ///
    /// ## Warning
    ///
    /// This variant should only be used in non-production test setups, as it implies the
    /// persistence of unencrypted non-administrative secrets on a file system.
    Plaintext,

    /// Each non-administrative secret is encrypted for a specific system user using
    /// [systemd-creds(1)] and the resulting files are stored in a non-volatile directory.
    ///
    /// ## Note
    ///
    /// Although secrets are stored as encrypted strings in dedicated files, they may be extracted
    /// under certain circumstances:
    ///
    /// - the root account is compromised
    ///   - decrypts and exfiltrates _all_ secrets
    ///   - the secret is not encrypted using a [TPM] and the file
    ///     `/var/lib/systemd/credential.secret` as well as _any_ encrypted secret is exfiltrated
    /// - a specific user is compromised, decrypts and exfiltrates its own secret
    ///
    /// It is therefore crucial to follow common best-practices:
    ///
    /// - rely on a [TPM] for encrypting secrets, so that files become host-specific
    /// - heavily guard access to all users, especially root
    ///
    /// [systemd-creds(1)]: https://man.archlinux.org/man/systemd-creds.1
    /// [TPM]: https://en.wikipedia.org/wiki/Trusted_Platform_Module
    #[default]
    SystemdCreds,
}

/// Writes a [`Passphrase`] to a secret file location of a system user.
///
/// The secret file location is established based on the chosen `secret_handling`, `system_user` and
/// `backend_user`.
///
/// # Note
///
/// This function must be run as root, as the secrets file is created for a specific `system_user`
/// and the ownership of the resulting secrets file is adjusted in such a way that the
/// `system_user` has access.
///
/// # Errors
///
/// Returns an error if
///
/// - the effective user ID of the calling user is not that of root
/// - the secret is a plaintext file, but reading it as a string fails
/// - the secret needs to be encrypted using [systemd-creds(1)], but
///   - [systemd-creds(1)] cannot be found or the [systemd-creds(1)] command
///   - cannot be spawned in the background
///   - cannot be attached to on stdin in the background
///   - cannot be written to on its stdin
///   - fails to execute
///   - returned with a non-zero exit code
/// - the file at `path` cannot be created
/// - the file at `path` cannot be written to
/// - the ownership of file at `path` cannot be changed to that of [systemd-creds(1)]
/// - the file permissions of the file at `path` cannot be adjusted
///
/// [systemd-creds(1)]: https://man.archlinux.org/man/systemd-creds.1
pub fn write_passphrase_to_secrets_file(
    secret_handling: NonAdministrativeSecretHandling,
    system_user: &User,
    backend_user: &str,
    passphrase: &Passphrase,
) -> Result<(), crate::Error> {
    let path = match secret_handling {
        NonAdministrativeSecretHandling::Plaintext => {
            get_plaintext_secret_file(&system_user.name, backend_user)
        }
        NonAdministrativeSecretHandling::SystemdCreds => {
            get_systemd_creds_secret_file(&system_user.name, backend_user)
        }
    };

    if !geteuid().is_root() {
        return Err(Error::NotRunningAsRoot {
            context: format!(
                "writing a passphrase to secrets file at path {path:?} for system user {} and backend user {backend_user}",
                system_user.name
            ),
        }
        .into());
    }

    info!(
        "Write passphrase to secrets file {path:?} of system user {} and backend user {backend_user}",
        system_user.name
    );

    create_secrets_dir(system_user)?;

    let secret = {
        // Create credentials files depending on secret handling
        match secret_handling {
            NonAdministrativeSecretHandling::Plaintext => {
                passphrase.expose_borrowed().as_bytes().to_vec()
            }
            NonAdministrativeSecretHandling::SystemdCreds => {
                // Create systemd-creds encrypted secret.
                let creds_command = get_command("systemd-creds")?;
                let mut command = Command::new(creds_command);
                let command = command
                    .arg("--user")
                    .arg("--name=")
                    .arg("--uid")
                    .arg(system_user.name.as_str())
                    .arg("encrypt")
                    .arg("-")
                    .arg("-")
                    .stdin(Stdio::piped())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped());
                let mut command_child =
                    command.spawn().map_err(|source| Error::CommandBackground {
                        command: format!("{command:?}"),
                        source,
                    })?;

                // write to stdin
                command_child
                    .stdin
                    .take()
                    .ok_or(Error::CommandAttachToStdin {
                        command: format!("{command:?}"),
                    })?
                    .write_all(passphrase.expose_borrowed().as_bytes())
                    .map_err(|source| Error::CommandWriteToStdin {
                        command: format!("{command:?}"),
                        source,
                    })?;

                let command_output =
                    command_child
                        .wait_with_output()
                        .map_err(|source| Error::CommandExec {
                            command: format!("{command:?}"),
                            source,
                        })?;

                if !command_output.status.success() {
                    return Err(Error::CommandNonZero {
                        command: format!("{command:?}"),
                        exit_status: command_output.status,
                        stderr: String::from_utf8_lossy(&command_output.stderr).into_owned(),
                    }
                    .into());
                }
                command_output.stdout
            }
        }
    };

    // Remove any pre-existing file.
    // This ensures, that the path can not be e.g. a symlink to another file.
    if path.is_symlink() || path.exists() {
        remove_file(&path).map_err(|source| crate::Error::IoPath {
            path: path.clone(),
            context: "removing an existing secrets file",
            source,
        })?;
    }

    // Write secret to file and adjust permission and ownership of file.
    {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(SECRET_FILE_MODE)
            .open(&path)
            .map_err(|source| Error::IoPath {
                path: path.clone(),
                context: "creating the secrets file",
                source,
            })?;
        file.write_all(&secret).map_err(|source| Error::IoPath {
            path: path.clone(),
            context: "writing to the secrets file",
            source,
        })?;
    }
    chown(
        &path,
        Some(system_user.uid.as_raw()),
        Some(system_user.gid.as_raw()),
    )
    .map_err(|source| Error::IoPath {
        path: path.clone(),
        context: "changing ownership of the secrets file",
        source,
    })?;

    Ok(())
}

/// Reads a secret from a secret file location of a user and returns it as a [`Passphrase`].
///
/// The secret file location is established based on the chosen `secret_handling`, `system_user` and
/// `backend_user`.
///
/// # Notes
///
/// This function must be called using an unprivileged user, as the `path` is assumed to be in that
/// user's home directory.
/// It emits a warning, if the secrets file is not fully owned by `system_user`, or if the file
/// permissions do not match [`SECRET_FILE_MODE`].
/// If [systemd-creds(1)] based encryption is used, then the same user used to encrypt the secret
/// must be used to decrypt the secret.
///
/// # Errors
///
/// Returns an error if
///
/// - the effective user ID of the calling user is that of root,
/// - the path of the secrets file cannot be canonicalized,
/// - retrieving metadata for the path of the secrets file fails,
/// - the path of the secrets file is not that of a file,
/// - the secret is a plaintext file, but reading it as a string fails,
/// - the secret is encrypted using [systemd-creds(1)], but
///   - [systemd-creds(1)] cannot be found,
///   - or the [systemd-creds(1)] command fails to execute,
///   - or the [systemd-creds(1)] command returned with a non-zero exit code,
///   - or the returned output cannot be converted into valid UTF-8 string
///
/// [systemd-creds(1)]: https://man.archlinux.org/man/systemd-creds.1
pub fn load_passphrase_from_secrets_file(
    secret_handling: NonAdministrativeSecretHandling,
    system_user: &User,
    backend_user: &str,
) -> Result<Passphrase, crate::Error> {
    if geteuid().is_root() {
        return Err(Error::RunningAsRoot {
            target_user: system_user.name.clone(),
            context: format!("loading a passphrase from secrets file for system user {} and backend user {backend_user}",
                system_user.name
            ),
        }
        .into());
    }

    let path = {
        let path = match secret_handling {
            NonAdministrativeSecretHandling::Plaintext => {
                get_plaintext_secret_file(&system_user.name, backend_user)
            }
            NonAdministrativeSecretHandling::SystemdCreds => {
                get_systemd_creds_secret_file(&system_user.name, backend_user)
            }
        };
        let path = path.canonicalize().map_err(|source| crate::Error::IoPath {
            path: path.clone(),
            context: "canonicalizing the path",
            source,
        })?;
        let metadata = path
            .symlink_metadata()
            .map_err(|source| crate::Error::IoPath {
                path: path.clone(),
                context: "retrieving metadata for the path",
                source,
            })?;
        if !metadata.is_file() {
            return Err(crate::secret_file::Error::SecretsFileNotAFile {
                path: path.to_path_buf(),
            }
            .into());
        }
        if !(metadata.st_uid() == system_user.uid.as_raw()
            && metadata.st_gid() == system_user.gid.as_raw())
        {
            warn!(
                "The secrets file {path:?} is not fully owned by the system user (UID({}), GID({})): UID({}), GID({})",
                system_user.uid.as_raw(),
                system_user.gid.as_raw(),
                metadata.st_uid(),
                metadata.st_gid()
            );
        }
        if metadata.permissions().mode() & 777 != SECRET_FILE_MODE & 777 {
            warn!(
                "The secrets file {path:?} has potentially unsafe permissions: {:o} instead of {:o}",
                metadata.permissions().mode() & 777,
                SECRET_FILE_MODE & 777
            );
        }

        path
    };

    info!(
        "Load passphrase from secrets file {path:?} for system user {} and backend user {backend_user}",
        system_user.name
    );

    match secret_handling {
        // Read from plaintext secrets file.
        NonAdministrativeSecretHandling::Plaintext => Ok(Passphrase::new(
            read_to_string(&path).map_err(|source| Error::IoPath {
                path: path.clone(),
                context: "reading the secrets file as a string",
                source,
            })?,
        )),
        // Read from systemd-creds encrypted secrets file.
        NonAdministrativeSecretHandling::SystemdCreds => {
            let creds_command = get_command("systemd-creds")?;
            let mut command = Command::new(creds_command);
            let command = command.arg("--user").arg("decrypt").arg(&path).arg("-");
            let command_output = command.output().map_err(|source| Error::CommandExec {
                command: format!("{command:?}"),
                source,
            })?;

            if !command_output.status.success() {
                return Err(Error::CommandNonZero {
                    command: format!("{command:?}"),
                    exit_status: command_output.status,
                    stderr: String::from_utf8_lossy(&command_output.stderr).into_owned(),
                }
                .into());
            }

            Ok(Passphrase::new(
                String::from_utf8(command_output.stdout).map_err(|source| Error::Utf8String {
                    path: path.clone(),
                    context: format!("converting stdout of {command:?} to string"),
                    source: Box::new(source),
                })?,
            ))
        }
    }
}

/// Creates the secrets directory for a [`User`].
///
/// Creates the secrets directory for the user and ensures correct ownership of it and all
/// parent directories up until the user's home directory.
///
/// # Note
///
/// Relies on [`get_user_secrets_dir`] to retrieve the secrets dir for the `system_user`.
///
/// # Errors
///
/// Returns an error if
///
/// - the effective user ID of the calling process is not that of root,
/// - the directory or one of its parents could not be created,
/// - the ownership of any directory between the user's home and the secrets directory can not be
///   changed
pub(crate) fn create_secrets_dir(system_user: &User) -> Result<(), crate::Error> {
    debug!("Create secrets dir for system user {}", system_user.name);

    if !geteuid().is_root() {
        return Err(Error::NotRunningAsRoot {
            context: format!("creating secrets dir for user {}", system_user.name),
        }
        .into());
    }

    // Ensure, that the home base dir for all users exists.
    let home_base_dir = get_home_base_dir_path();
    DirBuilder::new()
        .recursive(true)
        .mode(0o0755)
        .create(&home_base_dir)
        .map_err(|source| crate::secret_file::Error::IoPath {
            path: home_base_dir.clone(),
            context: "creating the home base dir",
            source,
        })?;
    chown_between_dirs(Path::new("/"), &home_base_dir, 0, 0)?;

    // Ensure, that the user's home directory exists.
    let user_home_dir = home_base_dir.join(&system_user.name);
    DirBuilder::new()
        .recursive(true)
        .mode(0o0700)
        .create(&user_home_dir)
        .map_err(|source| crate::secret_file::Error::IoPath {
            path: user_home_dir.clone(),
            context: "creating the user's home dir",
            source,
        })?;
    chown(
        &user_home_dir,
        Some(system_user.uid.as_raw()),
        Some(system_user.gid.as_raw()),
    )
    .map_err(|source| crate::secret_file::Error::IoPath {
        path: user_home_dir.clone(),
        context: "changing the ownership of the user's home dir",
        source,
    })?;

    // Ensure, that the user's state dir exists.
    let user_state_dir = get_user_state_dir(&system_user.name);
    DirBuilder::new()
        .recursive(true)
        .mode(0o0755)
        .create(&user_state_dir)
        .map_err(|source| crate::secret_file::Error::IoPath {
            path: user_state_dir.clone(),
            context: "creating the user's state dir",
            source,
        })?;
    chown_between_dirs(
        &user_home_dir,
        &user_state_dir,
        system_user.uid.as_raw(),
        system_user.gid.as_raw(),
    )?;

    // Ensure, that the user's secrets dir exists.
    let user_secrets_dir = get_user_secrets_dir(&system_user.name);
    DirBuilder::new()
        .recursive(true)
        .mode(CREDENTIALS_DIR_MODE)
        .create(&user_secrets_dir)
        .map_err(|source| crate::secret_file::Error::IoPath {
            path: user_secrets_dir.clone(),
            context: "creating the user's credentials dir",
            source,
        })?;
    chown_between_dirs(
        &user_state_dir,
        &user_secrets_dir,
        system_user.uid.as_raw(),
        system_user.gid.as_raw(),
    )?;

    Ok(())
}
