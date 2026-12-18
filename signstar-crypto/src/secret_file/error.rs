//! Error type for secret file writing and reading.

use std::{path::PathBuf, process::ExitStatus, string::FromUtf8Error};

/// An error that may occur when working with cryptographic types for Signstar.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Unable to attach to stdin of a command.
    #[error("Unable to attach to stdin of command \"{command}\"")]
    CommandAttachToStdin {
        /// The command for which attaching to stdin failed.
        command: String,
    },

    /// A command exited unsuccessfully.
    #[error("The command \"{command}\" could not be started in the background:\n{source}")]
    CommandBackground {
        /// The command that could not be started in the background.
        command: String,
        /// The source error.
        source: std::io::Error,
    },

    /// A command could not be executed.
    #[error("The command \"{command}\" could not be executed:\n{source}")]
    CommandExec {
        /// The command that could not be executed.
        command: String,
        /// The source error.
        source: std::io::Error,
    },

    /// A command exited unsuccessfully.
    #[error(
        "The command \"{command}\" exited with non-zero status code \"{exit_status}\":\nstderr:\n{stderr}"
    )]
    CommandNonZero {
        /// The command that exited with a non-zero exit code.
        command: String,
        /// The exit status of `command`.
        exit_status: ExitStatus,
        /// The stderr of `command`.
        stderr: String,
    },

    /// Unable to write to stdin of a command.
    #[error("Unable to write to stdin of command \"{command}\"")]
    CommandWriteToStdin {
        /// The command for which writing to stdin failed.
        command: String,
        /// The source error.
        source: std::io::Error,
    },

    /// An I/O error occurred at a path.
    #[error("I/O error at {path} while {context}: {source}")]
    IoPath {
        /// The path to the file for which the error occurred.
        path: PathBuf,

        /// The context in which the error occurs.
        ///
        /// This is meant to complete the sentence "I/O error at path {path} while ".
        context: &'static str,

        /// The error source.
        source: std::io::Error,
    },

    /// The current user is an unprivileged user, but should be root.
    #[error("Not running as root while {context}")]
    NotRunningAsRoot {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "Not running as root while ".
        context: String,
    },

    /// The current user is root, but should be an unprivileged user.
    #[error("Running as root instead of user {target_user} while {context}")]
    RunningAsRoot {
        /// The unprivileged system user which should have been used instead.
        target_user: String,

        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "Running as root instead of user {target_user}
        /// while ".
        context: String,
    },

    /// A secrets file is not a file.
    #[error("Secrets file is not a file: {path}")]
    SecretsFileNotAFile {
        /// The path to a secrets file that is not a file.
        path: PathBuf,
    },

    /// A UTF-8 error occurred when trying to convert a byte vector to a string.
    #[error("Converting contents of {path} to string failed while {context}:\n{source}")]
    Utf8String {
        /// The path to a file for which conversion to UTF-8 string failed.
        path: PathBuf,
        /// The context in which the error occurred.
        ///
        /// Should complete the sentence "Converting contents of `path` to string failed while "
        context: String,
        /// The source error.
        source: Box<FromUtf8Error>,
    },
}
