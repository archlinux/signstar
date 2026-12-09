//! Impls for [`UserBackendConnection`] and [`Config`] when using all HSM backends.
//!
//! # Note
//!
//! This module with `impl` blocks is only used, if all HSM backend features are used:
//!
//! - `nethsm`: for NetHSM backends
//! - `yubihsm2`: for YubiHSM2 backends

use std::collections::HashSet;

use signstar_common::backend::BackendType;
use signstar_crypto::{
    AdministrativeSecretHandling,
    NonAdministrativeSecretHandling,
    traits::UserWithPassphrase,
};

use crate::{
    config::{
        AuthorizedKeyEntry,
        Config,
        ConfigAuthorizedKeyEntries,
        ConfigBuilder,
        ConfigSystemUserData,
        ConfigSystemUserIds,
        MappingAuthorizedKeyEntry,
        MappingBackendUserSecrets,
        MappingSystemUserId,
        SystemUserData,
        SystemUserId,
        UserBackendConnection,
        UserBackendConnectionFilter,
        traits::NonAdminBackendUserIdFilter,
    },
    nethsm::NetHsmUserMapping,
    system::SystemConfig,
    yubihsm2::YubiHsm2UserMapping,
};

impl UserBackendConnection {
    /// Returns the administrative secret handling of this [`UserBackendConnection`].
    pub fn admin_secret_handling(&self) -> AdministrativeSecretHandling {
        match self {
            Self::NetHsm {
                admin_secret_handling,
                ..
            } => *admin_secret_handling,
            Self::YubiHsm2 {
                admin_secret_handling,
                ..
            } => *admin_secret_handling,
        }
    }

    /// Returns the non-administrative secret handling of this [`UserBackendConnection`].
    pub fn non_admin_secret_handling(&self) -> NonAdministrativeSecretHandling {
        match self {
            Self::NetHsm {
                non_admin_secret_handling,
                ..
            } => *non_admin_secret_handling,
            Self::YubiHsm2 {
                non_admin_secret_handling,
                ..
            } => *non_admin_secret_handling,
        }
    }

    /// Creates on-disk secrets for non-administrative backend users of the mapping.
    ///
    /// # Note
    ///
    /// Delegates to [`MappingBackendUserSecrets::create_non_admin_backend_user_secrets`].
    ///
    /// # Errors
    ///
    /// Returns an error if [`MappingBackendUserSecrets::create_non_admin_backend_user_secrets`]
    /// fails.
    pub fn create_non_admin_backend_user_secrets(
        &self,
    ) -> Result<Option<Vec<Box<dyn UserWithPassphrase>>>, crate::Error> {
        match self {
            Self::NetHsm {
                non_admin_secret_handling,
                mapping,
                ..
            } => mapping.create_non_admin_backend_user_secrets(*non_admin_secret_handling),
            Self::YubiHsm2 {
                non_admin_secret_handling,
                mapping,
                ..
            } => mapping.create_non_admin_backend_user_secrets(*non_admin_secret_handling),
        }
    }

    /// Loads secrets for each backend user matching a `filter`.
    ///
    /// # Note
    ///
    /// Delegates to [`MappingBackendUserSecrets::load_non_admin_backend_user_secrets`].
    ///
    /// # Errors
    ///
    /// Returns an error if [`MappingBackendUserSecrets::load_non_admin_backend_user_secrets`]
    /// fails.
    pub fn load_non_admin_backend_user_secrets(
        &self,
        filter: NonAdminBackendUserIdFilter,
    ) -> Result<Option<Vec<Box<dyn UserWithPassphrase>>>, crate::Error> {
        match self {
            Self::NetHsm {
                non_admin_secret_handling,
                mapping,
                ..
            } => mapping.load_non_admin_backend_user_secrets(*non_admin_secret_handling, filter),
            Self::YubiHsm2 {
                non_admin_secret_handling,
                mapping,
                ..
            } => mapping.load_non_admin_backend_user_secrets(*non_admin_secret_handling, filter),
        }
    }
}

impl MappingSystemUserId for UserBackendConnection {
    fn system_user_id(&self) -> Option<&SystemUserId> {
        match self {
            Self::NetHsm { mapping, .. } => mapping.system_user_id(),
            Self::YubiHsm2 { mapping, .. } => mapping.system_user_id(),
        }
    }
}

impl MappingAuthorizedKeyEntry for UserBackendConnection {
    fn authorized_key_entry(&self) -> Option<&AuthorizedKeyEntry> {
        match self {
            Self::NetHsm { mapping, .. } => mapping.authorized_key_entry(),
            Self::YubiHsm2 { mapping, .. } => mapping.authorized_key_entry(),
        }
    }
}

impl Config {
    /// Returns the optional [`UserBackendConnection`] matching a [`SystemUserId`].
    pub fn user_backend_connection(&self, user: &SystemUserId) -> Option<UserBackendConnection> {
        if let Some(nethsm_config) = self.nethsm.as_ref()
            && let Some(mapping) = nethsm_config
                .mappings()
                .iter()
                .find(|mapping| mapping.system_user_id().is_some_and(|id| id == user))
        {
            return Some(UserBackendConnection::NetHsm {
                admin_secret_handling: *self.system.admin_secret_handling(),
                non_admin_secret_handling: *self.system.non_admin_secret_handling(),
                connections: nethsm_config.connections().clone(),
                mapping: mapping.clone(),
            });
        }

        if let Some(yubihsm2_config) = self.yubihsm2.as_ref()
            && let Some(mapping) = yubihsm2_config
                .mappings()
                .iter()
                .find(|mapping| mapping.system_user_id().is_some_and(|id| id == user))
        {
            return Some(UserBackendConnection::YubiHsm2 {
                admin_secret_handling: *self.system.admin_secret_handling(),
                non_admin_secret_handling: *self.system.non_admin_secret_handling(),
                connections: yubihsm2_config.connections().clone(),
                mapping: mapping.clone(),
            });
        }

        None
    }

    /// Returns a list of [`UserBackendConnection`] objects matching a set of `filters`.
    ///
    /// If no `filters` are provided, returns all available [`UserBackendConnection`] objects of all
    /// backends.
    ///
    /// Beyond filtering for specific backend types, it is possible to only return administrative or
    /// non-administrative objects.
    pub fn user_backend_connections(
        &self,
        filters: &[UserBackendConnectionFilter],
    ) -> Vec<UserBackendConnection> {
        let mut user_backend_connections = Vec::new();

        if let Some(nethsm_config) = &self.nethsm
            && (filters.is_empty()
                || filters.contains(&UserBackendConnectionFilter::Backend(BackendType::NetHsm))
                || !filters
                    .iter()
                    .any(|filter| matches!(filter, UserBackendConnectionFilter::Backend(_))))
        {
            let mappings = nethsm_config
                .mappings()
                .iter()
                .filter(|mapping| {
                    filters.is_empty()
                        || matches!(filters, &[UserBackendConnectionFilter::Backend(_)])
                        || (matches!(mapping, NetHsmUserMapping::Admin(_))
                            && filters.contains(&UserBackendConnectionFilter::Admin))
                        || match mapping {
                            NetHsmUserMapping::Backup { .. }
                            | NetHsmUserMapping::CertificateRetrieval { .. }
                            | NetHsmUserMapping::HermeticMetrics { .. }
                            | NetHsmUserMapping::Metrics { .. }
                            | NetHsmUserMapping::Signing { .. } => {
                                filters.contains(&UserBackendConnectionFilter::NonAdmin)
                            }
                            NetHsmUserMapping::Admin(_) => false,
                        }
                })
                .collect::<Vec<_>>();
            for mapping in mappings {
                user_backend_connections.push(UserBackendConnection::NetHsm {
                    admin_secret_handling: *self.system.admin_secret_handling(),
                    non_admin_secret_handling: *self.system.non_admin_secret_handling(),
                    connections: nethsm_config.connections().clone(),
                    mapping: mapping.clone(),
                });
            }
        }

        if let Some(yubihsm2_config) = &self.yubihsm2
            && (filters.is_empty()
                || filters.contains(&UserBackendConnectionFilter::Backend(BackendType::YubiHsm2))
                || !filters
                    .iter()
                    .any(|filter| matches!(filter, UserBackendConnectionFilter::Backend(_))))
        {
            let mappings = yubihsm2_config
                .mappings()
                .iter()
                .filter(|mapping| {
                    filters.is_empty()
                        || matches!(filters, &[UserBackendConnectionFilter::Backend(_)])
                        || (matches!(mapping, YubiHsm2UserMapping::Admin { .. })
                            && filters.contains(&UserBackendConnectionFilter::Admin))
                        || match mapping {
                            YubiHsm2UserMapping::AuditLog { .. }
                            | YubiHsm2UserMapping::Backup { .. }
                            | YubiHsm2UserMapping::CertificateRetrieval { .. }
                            | YubiHsm2UserMapping::HermeticAuditLog { .. }
                            | YubiHsm2UserMapping::Signing { .. } => {
                                filters.contains(&UserBackendConnectionFilter::NonAdmin)
                            }
                            YubiHsm2UserMapping::Admin { .. } => false,
                        }
                })
                .collect::<Vec<_>>();
            for mapping in mappings {
                user_backend_connections.push(UserBackendConnection::YubiHsm2 {
                    admin_secret_handling: *self.system.admin_secret_handling(),
                    non_admin_secret_handling: *self.system.non_admin_secret_handling(),
                    connections: yubihsm2_config.connections().clone(),
                    mapping: mapping.clone(),
                });
            }
        }

        user_backend_connections
    }
}

impl ConfigAuthorizedKeyEntries for Config {
    fn authorized_key_entries(&self) -> HashSet<&AuthorizedKeyEntry> {
        let mut output = self.system.authorized_key_entries();
        if let Some(nethsm) = &self.nethsm {
            output.extend(nethsm.authorized_key_entries());
        }
        if let Some(yubihsm2) = &self.yubihsm2 {
            output.extend(yubihsm2.authorized_key_entries());
        }

        output
    }
}

impl<'a> ConfigSystemUserData<'a> for Config {
    fn system_user_data(&'a self) -> HashSet<SystemUserData<'a>> {
        let mut output = HashSet::new();

        for mapping in self.system.mappings() {
            output.insert(mapping.into());
        }

        if let Some(config) = self.nethsm() {
            for mapping in config.mappings() {
                output.insert(mapping.into());
            }
        }

        if let Some(config) = self.yubihsm2() {
            for mapping in config.mappings() {
                output.insert(mapping.into());
            }
        }

        output
    }
}

impl ConfigSystemUserIds for Config {
    fn system_user_ids(&self) -> HashSet<&SystemUserId> {
        let mut output = self.system.system_user_ids();
        if let Some(nethsm) = &self.nethsm {
            output.extend(nethsm.system_user_ids());
        }
        if let Some(yubihsm2) = &self.yubihsm2 {
            output.extend(yubihsm2.system_user_ids());
        }

        output
    }
}

impl ConfigBuilder {
    /// Creates a new [`ConfigBuilder`].
    pub fn new(system: SystemConfig) -> Self {
        Self(Config {
            system,
            nethsm: None,
            yubihsm2: None,
        })
    }
}
