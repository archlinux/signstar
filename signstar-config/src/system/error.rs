//! Error handling for system configuration objects.

use std::{
    collections::{BTreeMap, BTreeSet},
    string::FromUtf8Error,
};

use jiff::Timestamp;
use pgp::types::{Fingerprint, TimestampError};

use crate::system_user::SystemUserId;

/// An error that may occur when using a Signstar system config.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// One or more OpenPGP certificates with the same fingerprint are in use.
    #[error(
        "Duplicate OpenPGP certificate fingerprints used by several system users:\n{}",
        duplicates
            .iter()
            .map(|(fingerprint, users)|
                format!(
                    "{fingerprint}: {}",
                    users
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")))
            .collect::<Vec<_>>()
            .join("\n")
    )]
    DuplicateOpenpgpCertificateFingerprint {
        /// The map of OpenPGP fingerprints and the system users assigned to them.
        duplicates: BTreeMap<String, BTreeSet<SystemUserId>>,
    },

    /// One or more OpenPGP component keys for encryption are used in more than one OpenPGP
    /// certificate of a system user.
    #[error(
        "Duplicate OpenPGP component keys (for encryption) used by several certificates and system users:\n{}",
        duplicates
            .iter()
            .map(|(component_fingerprint, cert_set)|
                format!(
                    "{component_fingerprint}:\n  {}",
                    cert_set
                        .iter()
                        .map(|(fingerprint, user)| format!("{fingerprint} ({user})"))
                        .collect::<Vec<_>>()
                        .join("\n  ")))
            .collect::<Vec<_>>()
            .join("\n")
    )]
    DuplicateOpenpgpEncryptionComponentKey {
        /// The map of OpenPGP fingerprints and the set of OpenPGP certificate fingerprints and
        /// system users assigned to them.
        duplicates: BTreeMap<String, BTreeSet<(String, SystemUserId)>>,
    },

    /// A jiff error occurred.
    #[error("Time error while {context}: {source}")]
    Jiff {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "Time error while ".
        context: String,

        /// The error source.
        source: jiff::Error,
    },

    /// An OpenPGP certificate has no valid encryption component keys.
    #[error(
        "The OpenPGP certificate with fingerprint {fingerprint} has no valid component key for encryption at {timestamp}"
    )]
    OpenpgpNoValidEncryptionComponentKey {
        /// The timestamp at which the certificate with `fingerprint` has no valid encryption
        /// component key.
        timestamp: Timestamp,

        /// The OpenPGP fingerprint of the certificate without valid encryption component key.
        fingerprint: Fingerprint,
    },

    /// An error occurred while using OpenPGP.
    #[error("OpenPGP error while {context}: {source}")]
    Pgp {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "OpenPGP error while ".
        context: String,

        /// The error source.
        source: pgp::errors::Error,
    },

    /// An error occurred while using OpenPGP timestamps.
    #[error("OpenPGP timestamp error while {context}: {source}")]
    PgpTimestamp {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "OpenPGP timestamp error while ".
        context: String,

        /// The error source.
        source: TimestampError,
    },

    /// An error occurred while using rpgpie,
    #[error("OpenPGP error while {context}: {source}")]
    Rpgpie {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "OpenPGP error while ".
        context: String,

        /// The error source.
        source: rpgpie::Error,
    },

    /// A UTF-8 error occurred when trying to convert a byte vector to a string.
    #[error("Failed converting bytes to string while {context}: {source}")]
    Utf8String {
        /// The context in which the error occurred.
        ///
        /// Should complete the sentence "Failed converting bytes to string while "
        context: String,

        /// The source error.
        source: FromUtf8Error,
    },

    /// A garde validation error occurred.
    #[error("Validation error while {context}: {source}")]
    Validation {
        /// The context in which the error occurred.
        ///
        /// This is meant to complete the sentence "Validation error while ".
        context: String,

        /// The error source.
        source: garde::Report,
    },
}
