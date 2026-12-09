//! Error handling for system configuration objects.

/// An error that may occur when using a Signstar system config.
#[derive(Debug, thiserror::Error)]
pub enum Error {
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
