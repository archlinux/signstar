//! Error handling for system users.

/// An error that may occur when dealing with system users.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// An entry in authorized_keys is invalid.
    #[error("The SSH authorized key is invalid: {entry}")]
    InvalidAuthorizedKeyEntry {
        /// A string that represents an invalid SSH public key.
        entry: String,
    },

    /// A system username is invalid
    #[error("The system user name {name} is invalid")]
    InvalidSystemUserName {
        /// The invalid system user name.
        name: String,
    },

    /// A [`nix::errno::Errno`] occurred.
    #[error(transparent)]
    NixErrno(#[from] nix::errno::Errno),
}
