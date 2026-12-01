//! Data and functions for using administrative credentials on a Signstar host.
//!
//! # Examples
//!
//! ```
//! use signstar_common::admin_credentials::get_credentials_dir;
//!
//! // Get the directory path in which administrative credentials reside.
//! println!("{:?}", get_credentials_dir());
//! ```

use std::{
    fs::DirBuilder,
    os::unix::fs::DirBuilderExt,
    path::{MAIN_SEPARATOR_STR, Path, PathBuf},
};

use crate::common::{CREDENTIALS_DIR_MODE, chown_between_dirs, get_data_home};

/// File name of plaintext administrative credentials.
const PLAINTEXT_CREDENTIALS_FILE: &str = "admin-credentials.toml";

/// File name of systemd-creds encrypted administrative credentials.
const SYSTEMD_CREDS_CREDENTIALS_FILE: &str = "admin-credentials.creds";

/// The directory for administrative credentials (encrypted and unencrypted).
const CREDENTIALS_DIR: &str = "creds/";

/// Returns the path of the directory in which administrative credentials reside.
pub fn get_credentials_dir() -> PathBuf {
    get_data_home().join(PathBuf::from(CREDENTIALS_DIR))
}

/// Returns the file path for plaintext administrative credentials.
pub fn get_plaintext_credentials_file() -> PathBuf {
    get_credentials_dir().join(PathBuf::from(PLAINTEXT_CREDENTIALS_FILE))
}

/// Returns the file path for systemd-creds encrypted administrative credentials.
pub fn get_systemd_creds_credentials_file() -> PathBuf {
    get_credentials_dir().join(PathBuf::from(SYSTEMD_CREDS_CREDENTIALS_FILE))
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
/// - the ownership of paths between the data home directory and the credentials directory cannot be
///   changed to root
pub fn create_credentials_dir() -> Result<(), crate::Error> {
    // Ensure, that the data directory exists.
    let data_home = get_data_home();
    DirBuilder::new()
        .recursive(true)
        .mode(0o0755)
        .create(&data_home)
        .map_err(|source| crate::Error::IoPath {
            path: data_home.clone(),
            context: "creating the directory".to_string(),
            source,
        })?;
    chown_between_dirs(Path::new(MAIN_SEPARATOR_STR), &data_home, 0, 0)?;

    // Ensure, that the credentials directory exists.
    let credentials_dir = get_credentials_dir();
    DirBuilder::new()
        .recursive(true)
        .mode(CREDENTIALS_DIR_MODE)
        .create(&credentials_dir)
        .map_err(|source| crate::Error::IoPath {
            path: credentials_dir.clone(),
            context: "creating the directory".to_string(),
            source,
        })?;
    chown_between_dirs(&data_home, &credentials_dir, 0, 0)?;

    Ok(())
}
