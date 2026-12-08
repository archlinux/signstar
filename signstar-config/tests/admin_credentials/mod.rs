//! Integration tests for [`signstar_config::admin_credentials`].

#[cfg(all(feature = "nethsm", not(feature = "yubihsm2")))]
pub mod nethsm;
#[cfg(all(not(feature = "nethsm"), not(feature = "yubihsm2")))]
pub mod no_backend;
#[cfg(feature = "yubihsm2")]
pub mod yubihsm2;
