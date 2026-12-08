//! Administrative credentials handling for an HSM backend.

pub mod config;
mod error;
pub mod paths;
mod traits;

pub use error::Error;
pub use traits::AdminCredentials;
