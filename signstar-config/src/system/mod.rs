//! Configuration objects for system users and functionality.

mod config;
mod error;

pub use config::{SystemConfig, SystemUserDiff, SystemUserMapping};
pub use error::Error;
