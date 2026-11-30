//! Error handling.

use std::path::PathBuf;

/// An error that can occur when using the common Signstar functionalities.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An administrative credentials error occurred.
    #[error(transparent)]
    AdminCredentials(#[from] crate::admin_credentials::Error),

    /// A config error occurred.
    #[error(transparent)]
    Config(#[from] crate::config::Error),

    /// An I/O error occurred at a path.
    #[error("I/O error at {path} while {context}: {source}")]
    IoPath {
        /// The path to the file for which the error occurred.
        path: PathBuf,

        /// The context in which the error occurs.
        ///
        /// This is meant to complete the sentence "I/O error at path {path} while ".
        context: String,

        /// The error source.
        source: std::io::Error,
    },

    /// One path does not start with another (`one` is not a child of `other`).
    #[error("The path {one} is not a child of {other}")]
    PathDoesNotStartWith {
        /// The path that is not a child of `other`.
        one: PathBuf,

        /// The path that is not a parent of `one`.
        other: PathBuf,
    },

    /// A logging error occurred.
    #[cfg(feature = "logging")]
    #[error(transparent)]
    Logging(#[from] crate::logging::Error),

    /// A request/response error occurred.
    #[cfg(feature = "request-api")]
    #[error("Request/response error: {0}")]
    RequestResponse(#[from] crate::request_api::Error),
}
