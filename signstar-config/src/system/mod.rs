//! Configuration objects for system users and functionality.

mod config;
mod error;

pub use config::{DuplicateOpenpgpComponentKeyCluster, SystemConfig, SystemUserMapping};
pub use error::Error;
