//! Error handling for administrative credentials.

use std::path::PathBuf;

use crate::system_user::SystemUserId;

/// An error that may occur when handling administrative credentials for a backend.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// There is no top-level administrator.
    #[error("There is no top-level administrator but at least one is required")]
    AdministratorMissing,

    /// There is no top-level administrator with the name "admin".
    #[error("The default top-level administrator \"admin\" is missing")]
    AdministratorNoDefault,

    /// A credentials file does not exist.
    #[error("The credentials file {path} does not exist")]
    CredsFileMissing {
        /// The path to a missing credentials file.
        path: PathBuf,
    },

    /// A credentials file is not a file.
    #[error("The credentials file {path} is not a file")]
    CredsFileNotAFile {
        /// The path to a credentials file that is not a file.
        path: PathBuf,
    },

    /// A download directory is not a directory.
    #[error(
        "The administrative credentials download directory {path} of user {user} is not a directory"
    )]
    DownloadDirIsNotADir {
        /// The path to the download directory of user.
        path: PathBuf,

        /// The system user of the download directory.
        user: SystemUserId,
    },

    /// A file path does not follow the naming convention for uploaded files.
    #[error(
        "The path {path} does not follow the naming convention for uploaded administrative credentials (signstar-<iteration>-admin_creds.{{conf,share}})"
    )]
    InvalidUploadFilename {
        /// The path of the file which does not follow the file naming convention for uploaded
        /// files.
        path: PathBuf,
    },

    /// A path does not have a filename.
    #[error("The path {path} has no filename")]
    PathHasNoFilename {
        /// The path which has no filename.
        path: PathBuf,
    },

    /// A system user cannot be found in the Signstar configuration.
    #[error(
        "Unable to find system user {system_user} in the Signstar configuration while {context}"
    )]
    SystemUserDoesNotExist {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "Unable to find system user {system_user} in the
        /// Signstar configuration while ".
        context: String,

        /// The system user that cannot be found in the Signstar configuration.
        system_user: SystemUserId,
    },

    /// An error occurred while deserializing an object as a YAML string.
    #[error("YAML deserialization error while {context}:\n{source}")]
    YamlDeserialize {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "YAML deserialization error while ".
        context: String,
        /// The error source.
        source: Box<serde_saphyr::Error>,
    },

    /// An error occurred while serializing an object as a YAML string.
    #[error("YAML serialization error while {context}:\n{source}")]
    YamlSerialize {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "YAML serialization error while ".
        context: &'static str,
        /// The error source.
        source: Box<serde_saphyr::ser_error::Error>,
    },
}
