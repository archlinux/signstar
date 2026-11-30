//! Common data for all Signstar functionalities.
//!
//! # Examples
//!
//! ```
//! use signstar_common::common::get_data_home;
//!
//! // Get the directory below which all Signstar related data is stored.
//! println!("{:?}", get_data_home());
//! ```

use std::{
    collections::BTreeSet,
    os::unix::fs::chown,
    path::{Path, PathBuf},
};

/// The directory below which o store all Signstar related data.
const DATA_HOME: &str = "/var/lib/signstar/";

/// The file mode of directories containing credentials.
pub const CREDENTIALS_DIR_MODE: u32 = 0o100700;

/// The file mode of secret files.
pub const SECRET_FILE_MODE: u32 = 0o100600;

/// Get the directory below which all Signstar related data is stored.
pub fn get_data_home() -> PathBuf {
    PathBuf::from(DATA_HOME)
}

/// Changes ownership of all directories between the paths `from` and `to`.
///
/// The ownership change excludes `from`.
///
/// # Note
///
/// The `from` path must be a parent of `to`.
///
/// # Errors
///
/// Returns an error, if
///
/// - `from` or `to` cannot be canonicalized
/// - `from` is not a parent of `to`
/// - changing ownership of a path between `from` and `to` (excluding `from`) fails
pub fn chown_between_dirs(
    from: impl AsRef<Path>,
    to: impl AsRef<Path>,
    uid: u32,
    gid: u32,
) -> Result<(), crate::Error> {
    let from_path = from
        .as_ref()
        .canonicalize()
        .map_err(|source| crate::Error::IoPath {
            path: from.as_ref().to_path_buf(),
            context: "canonicalizing the path".to_string(),
            source,
        })?;
    let to_path = to
        .as_ref()
        .canonicalize()
        .map_err(|source| crate::Error::IoPath {
            path: to.as_ref().to_path_buf(),
            context: "canonicalizing the path".to_string(),
            source,
        })?;

    if !to_path.starts_with(&from_path) {
        return Err(crate::Error::PathDoesNotStartWith {
            one: to_path.clone(),
            other: from_path.clone(),
        });
    }

    let paths = {
        let ancestors_from_path: BTreeSet<&Path> = from_path.ancestors().collect();
        let mut ancestors_to_path: BTreeSet<&Path> = to_path.ancestors().collect();
        ancestors_to_path.retain(|path| !ancestors_from_path.contains(path));
        ancestors_to_path
    };

    for path in paths.iter().rev() {
        chown(path, Some(uid), Some(gid)).map_err(|source| crate::Error::IoPath {
            path: path.to_path_buf(),
            context: format!("changing ownership to {uid}:{gid}"),
            source,
        })?;
    }

    Ok(())
}
