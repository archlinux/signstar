//! Configuration objects for system users and functionality.

use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    fmt::Display,
    hash::Hash,
    str::FromStr,
    time::SystemTime,
};

use garde::Validate;
use jiff::Timestamp as JiffTimestamp;
use log::debug;
use pgp::{
    composed::{Deserializable, SignedPublicKey},
    types::{Fingerprint, KeyDetails, Timestamp},
};
use rpgpie::{
    certificate::{Certificate, Checked},
    key::ComponentKeyPub,
};
use serde::{Deserialize, Serialize, ser::Error as SerdeSerError};
use signstar_crypto::{AdministrativeSecretHandling, NonAdministrativeSecretHandling};

use super::Error;
use crate::{
    config::{
        ConfigAuthorizedKeyEntries,
        ConfigSystemUserIds,
        MappingAuthorizedKeyEntry,
        MappingSystemUserId,
        duplicate_authorized_keys,
        duplicate_system_user_ids,
    },
    system_user::{AuthorizedKeyEntry, SystemUserData, SystemUserId},
};

/// An OpenPGP certificate as an ASCII-armored string.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq)]
#[serde(try_from = "String")]
pub struct OpenpgpCertificate(Box<Certificate>);

impl OpenpgpCertificate {
    /// Writes `self` as an ASCII armored string.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - saving `self` as an ASCII armored byte vector fails
    /// - the created ASCII armored byte vector contains non-UTF-8 characters
    pub fn to_armored_string(&self) -> Result<String, crate::Error> {
        let buffer = {
            let mut buffer = Vec::new();
            self.0
                .save(true, &mut buffer)
                .map_err(|source| Error::Rpgpie {
                    context: "saving an OpenPGP certificate as ASCII armored string".to_string(),
                    source,
                })?;

            buffer
        };

        Ok(
            String::from_utf8(buffer).map_err(|source| Error::Utf8String {
                context: "converting an ASCII armored OpenPGP certificate to a string".to_string(),
                source,
            })?,
        )
    }

    /// Returns all valid component keys for encryption at a `timestamp`.
    ///
    /// # Errors
    ///
    /// Returns an error, if `timestamp` cannot be converted to an OpenPGP timestamp.
    pub(crate) fn valid_encryption_keys_at(
        &self,
        timestamp: JiffTimestamp,
    ) -> Result<Vec<ComponentKeyPub>, crate::Error> {
        let checked_certificate = Checked::new(*self.0.clone());

        let timestamp = {
            let system_time = SystemTime::try_from(timestamp).map_err(|source| Error::Jiff {
                context: "converting a jiff timestamp into system time".to_string(),
                source,
            })?;
            Timestamp::try_from(system_time).map_err(|source| Error::PgpTimestamp {
                context: "creating an OpenPGP timestamp from a system timestamp".to_string(),
                source,
            })?
        };

        Ok(checked_certificate.valid_encryption_capable_component_keys_at(timestamp))
    }
}

impl FromStr for OpenpgpCertificate {
    type Err = crate::Error;

    /// Creates a new [`OpenpgpCertificate`] from an ASCII-armored string.
    ///
    /// # Errors
    ///
    /// Returns an error, if parsing a single OpenPGP certificate from `s` fails.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (public_key, _headers) =
            SignedPublicKey::from_armor_single(s.as_bytes()).map_err(|source| Error::Pgp {
                context: "parsing an OpenPGP public key from string".to_string(),
                source,
            })?;

        Ok(Self(Box::new(Certificate::from(public_key))))
    }
}

impl Hash for OpenpgpCertificate {
    /// Feeds `self` into the given hasher.
    ///
    /// # Warning
    ///
    /// This is a naive implementation of [`Hash`], as it only relies on the certificate's
    /// fingerprint. This does not guard against encryption component keys being used in several
    /// certificates. Separate validation ensures, that no two certificates use the same component
    /// key for encryption.
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.0.fingerprint().hash(state)
    }
}

impl Serialize for OpenpgpCertificate {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let string = self
            .to_armored_string()
            .map_err(|source| SerdeSerError::custom(source.to_string()))?;
        serializer.serialize_str(string.as_str())
    }
}

impl TryFrom<String> for OpenpgpCertificate {
    type Error = crate::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

/// Mappings for system users.
///
/// # Note
///
/// None of the variants are mapped to backend users.
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemUserMapping {
    /// A user for up and downloading the administrative credentials.
    AdminCredsHolder {
        /// The OpenPGP certificate for which the administrative credentials will be encrypted.
        openpgp_cert: OpenpgpCertificate,

        /// The SSH public key used for connecting to the `system_user`.
        ssh_authorized_key: AuthorizedKeyEntry,

        /// The name of the system user.
        system_user: SystemUserId,
    },

    /// A user for up and downloading shares of a shared secret.
    ShareHolder {
        /// The OpenPGP certificate for which the share will be encrypted.
        openpgp_cert: OpenpgpCertificate,

        /// The list of SSH public keys used for connecting to the `system_user`.
        ssh_authorized_key: AuthorizedKeyEntry,

        /// The name of the system user.
        system_user: SystemUserId,
    },

    /// A system user, with SSH access, not mapped to any backend user, that is used for downloading
    /// the WireGuard configuration of the host.
    WireguardDownload {
        /// The list of SSH public keys used for connecting to the `system_user`.
        ssh_authorized_key: AuthorizedKeyEntry,

        /// The name of the system user.
        system_user: SystemUserId,
    },
}

impl Ord for SystemUserMapping {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match (self, other) {
            (
                SystemUserMapping::AdminCredsHolder {
                    system_user: self_system_user,
                    ..
                },
                SystemUserMapping::AdminCredsHolder {
                    system_user: other_system_user,
                    ..
                },
            ) => self_system_user.cmp(other_system_user),
            (
                SystemUserMapping::ShareHolder {
                    system_user: self_system_user,
                    ..
                },
                SystemUserMapping::ShareHolder {
                    system_user: other_system_user,
                    ..
                },
            ) => self_system_user.cmp(other_system_user),
            (
                SystemUserMapping::WireguardDownload {
                    system_user: self_system_user,
                    ..
                },
                SystemUserMapping::WireguardDownload {
                    system_user: other_system_user,
                    ..
                },
            ) => self_system_user.cmp(other_system_user),
            (
                SystemUserMapping::AdminCredsHolder { .. },
                SystemUserMapping::WireguardDownload { .. },
            )
            | (SystemUserMapping::AdminCredsHolder { .. }, SystemUserMapping::ShareHolder { .. })
            | (
                SystemUserMapping::ShareHolder { .. },
                SystemUserMapping::WireguardDownload { .. },
            ) => std::cmp::Ordering::Less,
            (
                SystemUserMapping::WireguardDownload { .. },
                SystemUserMapping::ShareHolder { .. },
            )
            | (SystemUserMapping::ShareHolder { .. }, SystemUserMapping::AdminCredsHolder { .. })
            | (
                SystemUserMapping::WireguardDownload { .. },
                SystemUserMapping::AdminCredsHolder { .. },
            ) => std::cmp::Ordering::Greater,
        }
    }
}

impl PartialOrd for SystemUserMapping {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl MappingAuthorizedKeyEntry for SystemUserMapping {
    fn authorized_key_entry(&self) -> Option<&AuthorizedKeyEntry> {
        match self {
            Self::AdminCredsHolder {
                ssh_authorized_key, ..
            }
            | Self::ShareHolder {
                ssh_authorized_key, ..
            }
            | Self::WireguardDownload {
                ssh_authorized_key, ..
            } => Some(ssh_authorized_key),
        }
    }
}

impl MappingSystemUserId for SystemUserMapping {
    fn system_user_id(&self) -> Option<&SystemUserId> {
        match self {
            Self::AdminCredsHolder { system_user, .. }
            | Self::ShareHolder { system_user, .. }
            | Self::WireguardDownload { system_user, .. } => Some(system_user),
        }
    }
}

impl<'a> From<&'a SystemUserMapping> for SystemUserData<'a> {
    fn from(value: &'a SystemUserMapping) -> Self {
        match value {
            SystemUserMapping::AdminCredsHolder {
                ssh_authorized_key,
                system_user,
                ..
            } => Self::HostAdminCredsHolder {
                system_user,
                ssh_authorized_key,
            },
            SystemUserMapping::ShareHolder {
                system_user,
                ssh_authorized_key,
                ..
            } => Self::HostShareholder {
                system_user,
                ssh_authorized_key,
            },
            SystemUserMapping::WireguardDownload {
                system_user,
                ssh_authorized_key,
            } => Self::HostDownloadNetworkConfig {
                system_user,
                ssh_authorized_key,
            },
        }
    }
}

/// Validates a set of [`SystemUserMapping`] objects against [`AdministrativeSecretHandling`].
///
/// Ensures that `value` is not empty.
///
/// Ensures that in `mappings` there are
///
/// - no duplicate system users
/// - no duplicate SSH authorized keys (by comparing the actual SSH public keys)
/// - enough shareholders for SSS, if SSS is configured in `admin_secret_handling`
/// - no shareholders for SSS, if SSS is _not_ configured in `admin_secret_handling`
///
/// # Errors
///
/// Returns an error if there are
///
/// - duplicate system users
/// - duplicate SSH authorized keys (by comparing the actual SSH public keys)
/// - not enough shareholders for SSS, if SSS is configured in `admin_secret_handling`
/// - shareholders for SSS, if SSS is _not_ configured in `admin_secret_handling`
fn validate_system_config_mappings(
    admin_secret_handling: &AdministrativeSecretHandling,
) -> impl FnOnce(&BTreeSet<SystemUserMapping>, &()) -> garde::Result + '_ {
    move |mappings, _| {
        // Collect all duplicate system user IDs.
        let duplicate_system_user_ids = duplicate_system_user_ids(mappings);

        // Collect all duplicate SSH public keys used as authorized_keys.
        let duplicate_authorized_keys = duplicate_authorized_keys(mappings);

        // Get the number of user mappings that represent a shareholder for SSS.
        let num_shares = mappings
            .iter()
            .filter(|mapping| matches!(mapping, SystemUserMapping::ShareHolder { .. }))
            .count();

        // Get the number of user mappings that represent the holder of entire administrative
        // credentials.
        let num_admin_creds_holder = mappings
            .iter()
            .filter(|mapping| matches!(mapping, SystemUserMapping::AdminCredsHolder { .. }))
            .count();

        // Collect issues around the use of SSS shareholders and administrative credential holders.
        let (mismatching_admin_creds_holder, mismatching_sss_shares) = match admin_secret_handling {
            AdministrativeSecretHandling::Plaintext => (
                if num_admin_creds_holder != 1 {
                    Some(format!(
                        "{num_admin_creds_holder} holders of the complete administrative credentials, but required is exactly one for plaintext administrative credentials"
                    ))
                } else {
                    None
                },
                if num_shares != 0 {
                    Some(format!(
                        "{num_shares} SSS shareholders, but the administrative secret handling is plaintext"
                    ))
                } else {
                    None
                },
            ),
            AdministrativeSecretHandling::ShamirsSecretSharing {
                number_of_shares, ..
            } => (
                if num_admin_creds_holder != 0 {
                    Some(format!(
                        "{num_admin_creds_holder} holders of the complete administrative credentials, but there should be none, as Shamir's Secret Sharing is used"
                    ))
                } else {
                    None
                },
                if number_of_shares.get() > num_shares {
                    Some(format!(
                        "only {num_shares} shareholders, but the SSS setup requires {}",
                        number_of_shares.get()
                    ))
                } else {
                    None
                },
            ),
            AdministrativeSecretHandling::SystemdCreds => (
                if num_admin_creds_holder != 1 {
                    Some(format!(
                        "{num_admin_creds_holder} holders of the complete administrative credentials, but required is exactly one for systemd-creds encrypted administrative credentials"
                    ))
                } else {
                    None
                },
                if num_shares != 0 {
                    Some(format!(
                        "{num_shares} SSS shareholders, but the administrative secret handling is systemd-creds"
                    ))
                } else {
                    None
                },
            ),
        };

        let messages = [
            duplicate_system_user_ids,
            duplicate_authorized_keys,
            mismatching_admin_creds_holder,
            mismatching_sss_shares,
        ];
        let error_messages = {
            let mut error_messages = Vec::new();

            for message in messages.iter().flatten() {
                error_messages.push(message.as_str());
            }

            error_messages
        };

        match error_messages.len() {
            0 => Ok(()),
            1 => Err(garde::Error::new(format!(
                "contains {}",
                error_messages.join("\n")
            ))),
            _ => Err(garde::Error::new(format!(
                "contains multiple issues:\n⤷ {}",
                error_messages.join("\n⤷ ")
            ))),
        }
    }
}

/// Validates a set of [`SystemUserMapping`] to contain only unique OpenPGP certificates.
///
/// # Errors
///
/// Returns an error, if any of the OpenPGP certificates found in `value` does not have a unique
/// OpenPGP fingerprint.
fn validate_unique_openpgp_certs(
    value: &BTreeSet<SystemUserMapping>,
    _context: &(),
) -> garde::Result {
    let certificates_and_users = value
        .iter()
        .filter_map(|mapping| {
            if let SystemUserMapping::ShareHolder {
                openpgp_cert,
                system_user,
                ..
            } = mapping
            {
                Some((openpgp_cert, system_user))
            } else {
                None
            }
        })
        .collect::<Vec<_>>();
    // Ensures that there are no duplicate certificate fingerprints.
    let cert_fingerprints = {
        let mut cert_fingerprints: BTreeMap<String, BTreeSet<&SystemUserId>> = BTreeMap::new();
        certificates_and_users
            .iter()
            .for_each(|(certificate, system_user)| {
                cert_fingerprints
                    .entry(certificate.0.fingerprint().to_string())
                    .or_default()
                    .insert(*system_user);
            });
        cert_fingerprints
    };
    let duplicate_cert_fingerprints: BTreeMap<String, BTreeSet<SystemUserId>> = cert_fingerprints
        .into_iter()
        .filter_map(|(fingerprint, users)| {
            if users.len() > 1 {
                Some((
                    fingerprint,
                    users.into_iter().cloned().collect::<BTreeSet<_>>(),
                ))
            } else {
                None
            }
        })
        .collect();

    if !duplicate_cert_fingerprints.is_empty() {
        return Err(garde::Error::new(format!(
            "contains duplicate OpenPGP certificates:\n{}",
            duplicate_cert_fingerprints
                .iter()
                .map(|(fingerprint, users)| {
                    format!(
                        "  {fingerprint}: {}",
                        users
                            .iter()
                            .map(ToString::to_string)
                            .collect::<Vec<_>>()
                            .join(", ")
                    )
                })
                .collect::<Vec<_>>()
                .join("\n"),
        )));
    }

    Ok(())
}

/// Helper type for tracking data of an OpenPGP component key per system user.
#[derive(Debug)]
struct OpenpgpComponentKeyPerUser<'user_list> {
    /// The OpenPGP fingerprint of the certificate that `component_key` ias part of.
    pub cert_fingerprint: Fingerprint,

    /// The public key data of the component key.
    pub component_key: ComponentKeyPub,

    /// The system user associated with the OpenPGP certificate.
    pub system_user: &'user_list SystemUserId,
}

impl<'user_list> PartialEq for OpenpgpComponentKeyPerUser<'user_list> {
    fn eq(&self, other: &Self) -> bool {
        self.cert_fingerprint == other.cert_fingerprint
            && self.component_key.public_params() == other.component_key.public_params()
            && self.system_user == other.system_user
    }
}

impl<'user_list> OpenpgpComponentKeyPerUser<'user_list> {
    /// Returns a [`OpenpgpComponentKeyUserData`] for `self`, if `other` has matching public key
    /// parameters.
    ///
    /// Only considers `other`, if their [`Self::cert_fingerprint`] and [`Self::system_user`] do not
    /// match that of `self`.
    pub fn matches_params(
        &self,
        other: &OpenpgpComponentKeyPerUser,
    ) -> Option<OpenpgpComponentKeyUserData> {
        if self.cert_fingerprint != other.cert_fingerprint
            && self.system_user != other.system_user
            && self.component_key.public_params() == other.component_key.public_params()
        {
            return Some(self.into());
        }

        None
    }
}

impl<'user_list> From<&OpenpgpComponentKeyPerUser<'user_list>> for OpenpgpComponentKeyUserData {
    fn from(value: &OpenpgpComponentKeyPerUser<'user_list>) -> Self {
        OpenpgpComponentKeyUserData {
            cert_fingerprint: value.cert_fingerprint.clone(),
            component_key_fingerprint: value.component_key.fingerprint(),
            system_user: value.system_user.clone(),
        }
    }
}

/// OpenPGP fingerprints of an OpenPGP certificate associated with a system user.
///
/// Tracks the OpenPGP fingerprint of the certificate and that of a single component key.
#[derive(Debug)]
struct OpenpgpComponentKeyUserData {
    /// The OpenPGP fingerprint of the OpenPGP certificate.
    pub cert_fingerprint: Fingerprint,

    /// The OpenPGP fingerprint of the component key.
    pub component_key_fingerprint: Fingerprint,

    /// The system user associated with the OpenPGP certificate.
    pub system_user: SystemUserId,
}

/// A cluster of duplicate OpenPGP component keys.
///
/// Tracks a list of OpenPGP component keys, each providing information on their own OpenPGP
/// fingerprint, the OpenPGP fingerprint of the certificate they are part of, as well as the system
/// user name associated with the OpenPGP certificate.
#[derive(Debug)]
pub struct DuplicateOpenpgpComponentKeyCluster {
    duplicates: Vec<OpenpgpComponentKeyUserData>,
}

impl Display for DuplicateOpenpgpComponentKeyCluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "The following OpenPGP component keys are the same:")?;
        for duplicate in self.duplicates.iter() {
            writeln!(
                f,
                "  ⤷ {} {} ({})",
                duplicate.component_key_fingerprint,
                duplicate.cert_fingerprint,
                duplicate.system_user
            )?;
        }

        Ok(())
    }
}

/// System-wide configuration items.
///
/// This struct tracks various items:
///
/// - the `iteration` (version) of the configuration
/// - the `admin_secret_handling` which describes how administrative secrets are stored/handled on
///   the system
/// - the `non_admin_secret_handling` which describes how non-administrative secrets are stored on
///   the system
/// - the `mappings` which describe user mappings for system users (e.g. SSS shareholders or users
///   for downloading wireguard configurations)
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize, Validate)]
#[serde(rename_all = "snake_case")]
pub struct SystemConfig {
    #[garde(skip)]
    iteration: u32,

    #[garde(skip)]
    admin_secret_handling: AdministrativeSecretHandling,

    #[garde(skip)]
    non_admin_secret_handling: NonAdministrativeSecretHandling,

    #[garde(custom(validate_system_config_mappings(&self.admin_secret_handling)))]
    #[garde(custom(validate_unique_openpgp_certs))]
    mappings: BTreeSet<SystemUserMapping>,
}

impl SystemConfig {
    /// Creates a new [`SystemConfig`].
    pub fn new(
        iteration: u32,
        admin_secret_handling: AdministrativeSecretHandling,
        non_admin_secret_handling: NonAdministrativeSecretHandling,
        mappings: BTreeSet<SystemUserMapping>,
    ) -> Result<Self, crate::Error> {
        let config = Self {
            iteration,
            admin_secret_handling,
            non_admin_secret_handling,
            mappings,
        };
        config.validate().map_err(|source| Error::Validation {
            context: "validating a system configuration object".to_string(),
            source,
        })?;

        Ok(config)
    }

    /// Returns the iteration of the configuration.
    pub fn iteration(&self) -> u32 {
        self.iteration
    }

    /// Returns a reference to the [`AdministrativeSecretHandling`].
    pub fn admin_secret_handling(&self) -> &AdministrativeSecretHandling {
        &self.admin_secret_handling
    }

    /// Returns a reference to the [`NonAdministrativeSecretHandling`].
    pub fn non_admin_secret_handling(&self) -> &NonAdministrativeSecretHandling {
        &self.non_admin_secret_handling
    }

    /// Returns a reference to the set of [`SystemUserMapping`] objects.
    pub fn mappings(&self) -> &BTreeSet<SystemUserMapping> {
        &self.mappings
    }

    /// Validates the OpenPGP component keys used for encryption in all system user mappings at
    /// `timestamp`.
    ///
    /// # Errors
    ///
    /// Returns an error, if
    ///
    /// - any OpenPGP certificate does not have a valid component key for encryption
    /// - any OpenPGP component key for encryption is used in more than one OpenPGP certificate
    pub fn validate_openpgp_encryption_component_keys(
        &self,
        timestamp: JiffTimestamp,
    ) -> Result<(), crate::Error> {
        debug!("Validating the OpenPGP component keys for encryption at {timestamp}");

        let certificates_users = self
            .mappings()
            .iter()
            .filter_map(|mapping| match mapping {
                SystemUserMapping::AdminCredsHolder {
                    openpgp_cert,
                    system_user,
                    ..
                }
                | SystemUserMapping::ShareHolder {
                    openpgp_cert,
                    system_user,
                    ..
                } => Some((openpgp_cert, system_user)),
                _ => None,
            })
            .collect::<Vec<_>>();

        // Assembles a list of data on all OpenPGP component keys used for encryption.
        // Ensures, that each OpenPGP certificate has at least one valid component key for
        // encryption at `timestamp`.
        let encryption_component_keys = {
            let mut encryption_component_keys: Vec<OpenpgpComponentKeyPerUser> = Vec::new();
            let mut certificates_without_encryption: BTreeMap<String, SystemUserId> =
                BTreeMap::new();

            for (certificate, system_user) in certificates_users {
                let encryption_keys = certificate.valid_encryption_keys_at(timestamp)?;
                if encryption_keys.is_empty() {
                    certificates_without_encryption
                        .insert(certificate.0.fingerprint().to_string(), system_user.clone());
                    continue;
                }

                encryption_keys.into_iter().for_each(|encryption_key| {
                    encryption_component_keys.push(OpenpgpComponentKeyPerUser {
                        cert_fingerprint: certificate.0.fingerprint(),
                        component_key: encryption_key,
                        system_user,
                    })
                });
            }

            if !certificates_without_encryption.is_empty() {
                return Err(Error::OpenpgpNoValidEncryptionComponentKey {
                    timestamp,
                    certificates_and_users: certificates_without_encryption,
                }
                .into());
            }

            encryption_component_keys
        };

        // Collect unique clusters of OpenPGP component keys with the same public parameters.
        // Ensures, that each OpenPGP component key for encryption is only used in a single
        // certificate.
        let duplicates = {
            let mut duplicates: Vec<DuplicateOpenpgpComponentKeyCluster> = Vec::new();
            let mut checked_component_keys: Vec<&OpenpgpComponentKeyPerUser> = Vec::new();

            for component_key in encryption_component_keys.iter() {
                checked_component_keys.push(component_key);
                let mut duplicate_component_keys: Vec<OpenpgpComponentKeyUserData> =
                    encryption_component_keys
                        .iter()
                        .filter_map(|other_component_key| {
                            // Only report on unique clusters of duplicate component keys.
                            if checked_component_keys.contains(&other_component_key) {
                                return None;
                            }
                            if let Some(duplicate) =
                                other_component_key.matches_params(component_key)
                            {
                                checked_component_keys.push(other_component_key);
                                Some(duplicate)
                            } else {
                                None
                            }
                        })
                        .collect();

                if !duplicate_component_keys.is_empty() {
                    duplicate_component_keys.push(OpenpgpComponentKeyUserData {
                        cert_fingerprint: component_key.cert_fingerprint.clone(),
                        component_key_fingerprint: component_key.component_key.fingerprint(),
                        system_user: component_key.system_user.clone(),
                    });
                    duplicates.push(DuplicateOpenpgpComponentKeyCluster {
                        duplicates: duplicate_component_keys,
                    });
                }
            }

            duplicates
        };

        if !duplicates.is_empty() {
            return Err(Error::DuplicateOpenpgpEncryptionComponentKey { duplicates }.into());
        }

        Ok(())
    }
}

impl ConfigAuthorizedKeyEntries for SystemConfig {
    fn authorized_key_entries(&self) -> HashSet<&AuthorizedKeyEntry> {
        self.mappings
            .iter()
            .filter_map(|mapping| mapping.authorized_key_entry())
            .collect()
    }
}

impl ConfigSystemUserIds for SystemConfig {
    fn system_user_ids(&self) -> HashSet<&SystemUserId> {
        self.mappings
            .iter()
            .filter_map(|mapping| mapping.system_user_id())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::{num::NonZeroUsize, thread::current};

    use insta::{assert_snapshot, with_settings};
    use log::LevelFilter;
    use rstest::{fixture, rstest};
    use signstar_common::logging::setup_terminal_logging;
    use signstar_crypto::secret_file::{SSS_DEFAULT_NUMBER_OF_SHARES, SSS_DEFAULT_THRESHOLD};
    use testresult::TestResult;

    use super::*;

    const OPENPGP_CERT_SHAREHOLDER1: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/shareholder1.tpk"
    ));
    const OPENPGP_CERT_SHAREHOLDER2: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/shareholder2.tpk"
    ));
    const OPENPGP_CERT_SHAREHOLDER3: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/shareholder3.tpk"
    ));
    const OPENPGP_CERT_SHAREHOLDER4: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/shareholder4.tpk"
    ));
    const OPENPGP_CERT_SHAREHOLDER5: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/shareholder5.tpk"
    ));
    const OPENPGP_CERT_SHAREHOLDER6: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/shareholder6.tpk"
    ));
    const OPENPGP_CERT_SIGNING_ONLY1: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/signing-only1.tpk"
    ));
    const OPENPGP_CERT_DUPLICATE_ENCRYPTION_AS_SHAREHOLDER1: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/duplicate-encryption-as-shareholder1.tpk"
    ));
    const OPENPGP_CERT_SAME_ENCRYPTION_MATERIAL_AS_SHAREHOLDER1: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/same-encryption-material-as-shareholder1.tpk"
    ));
    const OPENPGP_CERT_ADMIN_CREDS_HOLDER1: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/admin-creds-holder1.tpk"
    ));
    const OPENPGP_CERT_ADMIN_CREDS_HOLDER2: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../fixtures/openpgp/admin-creds-holder2.tpk"
    ));

    #[test]
    fn administrative_secret_handling_default() {
        assert_eq!(
            AdministrativeSecretHandling::default(),
            AdministrativeSecretHandling::ShamirsSecretSharing {
                number_of_shares: SSS_DEFAULT_NUMBER_OF_SHARES,
                threshold: SSS_DEFAULT_THRESHOLD,
            },
        )
    }

    #[rstest]
    #[case::shamirs_secret_sharing_plaintext(
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        NonAdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::shamirs_secret_sharing_systemd_creds(
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        NonAdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::systemd_creds_plaintext(
        AdministrativeSecretHandling::SystemdCreds,
        NonAdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::systemd_creds_systemd_creds(
        AdministrativeSecretHandling::SystemdCreds,
        NonAdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::plaintext_plaintext(
        AdministrativeSecretHandling::Plaintext,
        NonAdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::plaintext_systemd_creds(
        AdministrativeSecretHandling::Plaintext,
        NonAdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    fn system_config_new_succeeds(
        #[case] administrative_secret_handling: AdministrativeSecretHandling,
        #[case] non_administrative_secret_handling: NonAdministrativeSecretHandling,
        #[case] mappings: BTreeSet<SystemUserMapping>,
    ) -> TestResult {
        assert!(
            SystemConfig::new(
                1,
                administrative_secret_handling,
                non_administrative_secret_handling,
                mappings,
            )
            .is_ok()
        );

        Ok(())
    }

    #[rstest]
    #[case::duplicate_user_ids(
        "Error message for SystemConfig::new with duplicate system user IDs",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::duplicate_ssh_public_keys(
        "Error message for SystemConfig::new with duplicate SSH public keys as authorized_keys",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user2@host3".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::too_few_sss_shares(
        "Error message for SystemConfig::new with too few SSS shareholders",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::plaintext_admin_creds_with_sss_shareholders(
        "Error message for SystemConfig::new with SSS shareholders but plaintext based admin credentials handling",
        AdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::systemd_creds_admin_creds_with_sss_shareholders(
        "Error message for SystemConfig::new with SSS shareholders but systemd-creds based admin credentials handling",
        AdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::multiple_issues(
        "Error message for SystemConfig::new with SSS shareholders but plaintext based admin credentials handling, duplicate system user IDs and SSH public keys",
        AdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user1@host5".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user2@host3".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::duplicate_openpgp_certificates(
        "Error message for SystemConfig::new with duplicate system user IDs",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::no_admin_creds_holders(
        "Error message for SystemConfig::new with no mappings for holding administrative credentials",
        AdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::multiple_admin_creds_holders(
        "Error message for SystemConfig::new with duplicate mappings for holding administrative credentials",
        AdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER2.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMfct/eltK/9wC4tcE1Cc0PJic0V06PfRYjmDG2AyjUr user@host".parse()?,
                system_user: "admin-creds-holder2".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    fn system_config_new_fails_validation(
        #[case] description: &str,
        #[case] admin_secret_handling: AdministrativeSecretHandling,
        #[case] mappings: BTreeSet<SystemUserMapping>,
    ) -> TestResult {
        let error_msg = match SystemConfig::new(
            1,
            admin_secret_handling,
            NonAdministrativeSecretHandling::default(),
            mappings,
        ) {
            Err(crate::Error::SystemConfig(Error::Validation { source, .. })) => source.to_string(),
            Ok(config) => {
                panic!("Expected to fail with Error::Validation, but succeeded instead: {config:?}")
            }
            Err(error) => {
                panic!(
                    "Expected to fail with Error::Validation, but failed with a different error instead: {error}"
                )
            }
        };

        with_settings!({
            description => description,
            prepend_module_to_snapshot => false,
        }, {
            assert_snapshot!(
                current().name().expect("current thread should have a name").to_string().replace("::", "__"),
                error_msg,
            );
        });
        Ok(())
    }

    /// Ensures, that [`SystemConfig::validate_openpgp_encryption_component_keys`] succeeds "now".
    #[rstest]
    #[case::shamirs_secret_sharing_plaintext(
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        NonAdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::shamirs_secret_sharing_systemd_creds(
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        NonAdministrativeSecretHandling::SystemdCreds,
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::plaintext_plaintext(
        AdministrativeSecretHandling::Plaintext,
        NonAdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::systemd_creds_plaintext(
        AdministrativeSecretHandling::SystemdCreds,
        NonAdministrativeSecretHandling::Plaintext,
        BTreeSet::from_iter([
            SystemUserMapping::AdminCredsHolder {
                openpgp_cert: OPENPGP_CERT_ADMIN_CREDS_HOLDER1.parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAICc0ao/ZsdXvW7yov3nJEaaTHbq7TGNEB8g8Gnx8/ENA user@host".parse()?,
                system_user: "admin-creds-holder1".parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    fn system_config_validate_openpgp_encryption_component_keys_succeeds_now(
        #[case] administrative_secret_handling: AdministrativeSecretHandling,
        #[case] non_administrative_secret_handling: NonAdministrativeSecretHandling,
        #[case] mappings: BTreeSet<SystemUserMapping>,
    ) -> TestResult {
        let system_config = SystemConfig::new(
            1,
            administrative_secret_handling,
            non_administrative_secret_handling,
            mappings,
        )?;

        system_config.validate_openpgp_encryption_component_keys(JiffTimestamp::now())?;

        Ok(())
    }

    /// Ensures, that [`SystemConfig::validate_openpgp_encryption_component_keys`] fails on invalid
    /// collections of OpenPGP certificates.
    #[rstest]
    #[case::signing_only_key(
        "Error message for SystemConfig::validate_openpgp_encryption_component_keys failing on a signing-only key",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SIGNING_ONLY1.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::duplicate_encryption_key_fingerprint(
        "Error message for SystemConfig::validate_openpgp_encryption_component_keys failing on a duplicate encryption key fingerprint (two certs using the same subkey)",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_DUPLICATE_ENCRYPTION_AS_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    #[case::same_encryption_key_fingerprint(
        "Error message for SystemConfig::validate_openpgp_encryption_component_keys failing on the same encryption key (two certs using the same subkey, but differing fingerprints)",
        AdministrativeSecretHandling::ShamirsSecretSharing {
            number_of_shares: NonZeroUsize::new(3).expect("3 is larger than 0"),
            threshold: NonZeroUsize::new(2).expect("2 is larger than 0"),
        },
        BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SAME_ENCRYPTION_MATERIAL_AS_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]),
    )]
    fn system_config_validate_openpgp_encryption_component_keys_fails(
        #[case] description: &str,
        #[case] admin_secret_handling: AdministrativeSecretHandling,
        #[case] mappings: BTreeSet<SystemUserMapping>,
    ) -> TestResult {
        setup_terminal_logging(LevelFilter::Info)?;
        let system_config = SystemConfig::new(
            1,
            admin_secret_handling,
            NonAdministrativeSecretHandling::default(),
            mappings,
        )?;
        let Err(error) = system_config
            .validate_openpgp_encryption_component_keys("2026-12-20 14:30:00.00Z".parse()?)
        else {
            panic!("Expected to fail, but succeeded instead")
        };

        with_settings!({
            description => description,
            prepend_module_to_snapshot => false,
        }, {
            assert_snapshot!(
                current().name().expect("current thread should have a name").to_string().replace("::", "__"),
                &error.to_string(),
            );
        });

        Ok(())
    }

    #[fixture]
    fn administrative_secret_handling() -> AdministrativeSecretHandling {
        AdministrativeSecretHandling::default()
    }

    #[fixture]
    fn non_administrative_secret_handling() -> NonAdministrativeSecretHandling {
        NonAdministrativeSecretHandling::default()
    }

    #[fixture]
    fn mappings() -> TestResult<BTreeSet<SystemUserMapping>> {
        Ok(BTreeSet::from_iter([
            SystemUserMapping::ShareHolder {
                system_user: "share-holder1".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAN54Gd1jMz+yNDjBRwX1SnOtWuUsVF64RJIeYJ8DI7b user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER1.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder2".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPDgwGfIRBAsOUuDEZw/uJQZSwOYr4sg2DAZpcc7MfOj user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER2.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder3".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILWqWyMCk5BdSl1c3KYoLEokKr7qNVPbI1IbBhgEBQj5 user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER3.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder4".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINsej5PBntjmthtYKXUrPKwYKadruZMhvZE3EmVxbOwL user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER4.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder5".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJMmh08ZQTPRQS9NDNJY6zRVdjwSBwcPcefiXnAEtsgE user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER5.parse()?,
            },
            SystemUserMapping::ShareHolder {
                system_user: "share-holder6".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJAW0YOVnJHm5qqiZBvIwPc0GH1D7ALDGwDRsBZHWbGU user@host".parse()?,
                openpgp_cert: OPENPGP_CERT_SHAREHOLDER6.parse()?,
            },
            SystemUserMapping::WireguardDownload {
                system_user: "wireguard-downloader".parse()?,
                ssh_authorized_key: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?,
            },
        ]))
    }

    #[fixture]
    fn system_config(
        administrative_secret_handling: AdministrativeSecretHandling,
        non_administrative_secret_handling: NonAdministrativeSecretHandling,
        mappings: TestResult<BTreeSet<SystemUserMapping>>,
    ) -> TestResult<SystemConfig> {
        let mappings = mappings?;
        Ok(SystemConfig::new(
            1,
            administrative_secret_handling,
            non_administrative_secret_handling,
            mappings,
        )?)
    }

    #[rstest]
    fn system_config_iteration(system_config: TestResult<SystemConfig>) -> TestResult {
        let system_config = system_config?;
        assert_eq!(system_config.iteration(), 1);

        Ok(())
    }

    #[rstest]
    fn system_config_admin_secret_handling(
        system_config: TestResult<SystemConfig>,
        administrative_secret_handling: AdministrativeSecretHandling,
    ) -> TestResult {
        let system_config = system_config?;
        assert_eq!(
            system_config.admin_secret_handling(),
            &administrative_secret_handling
        );

        Ok(())
    }

    #[rstest]
    fn system_config_non_admin_secret_handling(
        system_config: TestResult<SystemConfig>,
        non_administrative_secret_handling: NonAdministrativeSecretHandling,
    ) -> TestResult {
        let system_config = system_config?;
        assert_eq!(
            system_config.non_admin_secret_handling(),
            &non_administrative_secret_handling
        );

        Ok(())
    }

    #[rstest]
    fn system_config_mappings(
        system_config: TestResult<SystemConfig>,
        mappings: TestResult<BTreeSet<SystemUserMapping>>,
    ) -> TestResult {
        let system_config = system_config?;
        let mappings = mappings?;
        assert_eq!(system_config.mappings(), &mappings);

        Ok(())
    }

    #[rstest]
    fn system_config_authorized_key_entries(
        system_config: TestResult<SystemConfig>,
        mappings: TestResult<BTreeSet<SystemUserMapping>>,
    ) -> TestResult {
        let system_config = system_config?;
        let mappings = mappings?;
        let authorized_keys = mappings
            .iter()
            .filter_map(|mapping| mapping.authorized_key_entry())
            .collect::<HashSet<_>>();
        assert_eq!(system_config.authorized_key_entries(), authorized_keys);

        Ok(())
    }

    #[rstest]
    fn system_config_system_user_ids(
        system_config: TestResult<SystemConfig>,
        mappings: TestResult<BTreeSet<SystemUserMapping>>,
    ) -> TestResult {
        let system_config = system_config?;
        let mappings = mappings?;
        let system_user_ids = mappings
            .iter()
            .filter_map(|mapping| mapping.system_user_id())
            .collect::<HashSet<_>>();
        assert_eq!(system_config.system_user_ids(), system_user_ids);

        Ok(())
    }
}
