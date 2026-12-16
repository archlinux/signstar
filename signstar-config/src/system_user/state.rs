//! Handling for system users.

use std::{collections::HashSet, fmt::Display, fs::read_to_string, path::PathBuf, str::FromStr};

use nix::unistd::User;
use signstar_common::{ssh::get_ssh_authorized_key_base_dir, system_user::get_home_base_dir_path};
use uzers::all_users;

use super::{AuthorizedKeyEntry, Error, SystemUserId};
use crate::{
    config::{Config, ConfigSystemUserData},
    state::{
        StateDiff,
        StateDiffFailure,
        StateDiffFailureTarget,
        StateDiffReport,
        StateOrigin,
        StateOriginInfo,
    },
};

/// The available data on system users on a Signstar host or its configuration.
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum SystemUserData<'a> {
    /// The system user is used to do administrative tasks on a Signstar backend.
    ///
    /// # Note
    ///
    /// This user must not be setup for remote login.
    BackendAdmin {
        /// The system user.
        system_user: SystemUserId,
    },

    /// The system user is used to handle backup tasks for a Signstar backend.
    BackendBackup {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used to retrieve certificates from a Signstar backend.
    BackendCertificateRetrieval {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used to deal with the metrics of a Signstar backend.
    ///
    /// # Note
    ///
    /// This user must not be setup for remote login.
    BackendHermeticMetrics {
        /// The system user.
        system_user: &'a SystemUserId,
    },

    /// The system user is used to deal with the metrics of a Signstar backend.
    BackendMetrics {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used for signing operations with a Signstar backend.
    BackendSign {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used for the upload of Signstar backend firmware updates.
    BackendUpdate {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used to download network config data.
    HostDownloadNetworkConfig {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used to up and download the admin credentials.
    HostAdminCredsHolder {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// The system user is used to handle shares of a shared secret.
    HostShareholder {
        /// The system user.
        system_user: &'a SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_key: &'a AuthorizedKeyEntry,
    },

    /// It is not known what the system user is used for.
    ///
    /// # Note
    ///
    /// This variant is commonly used for all system user information derived from a host.
    Unknown {
        /// The system user.
        system_user: SystemUserId,
        /// The SSH authorized key for `system_user`.
        ssh_authorized_keys: Vec<AuthorizedKeyEntry>,
        /// The home directory of `system_user`.
        home_dir: PathBuf,
    },
}

impl<'a> SystemUserData<'a> {
    /// Returns a reference to the tracked [`SystemUserId`].
    pub fn system_user(&'a self) -> &'a SystemUserId {
        match self {
            Self::BackendAdmin { system_user } | Self::Unknown { system_user, .. } => system_user,
            Self::BackendBackup { system_user, .. }
            | Self::BackendCertificateRetrieval { system_user, .. }
            | Self::BackendHermeticMetrics { system_user }
            | Self::BackendMetrics { system_user, .. }
            | Self::BackendSign { system_user, .. }
            | Self::BackendUpdate { system_user, .. }
            | Self::HostAdminCredsHolder { system_user, .. }
            | Self::HostDownloadNetworkConfig { system_user, .. }
            | Self::HostShareholder { system_user, .. } => system_user,
        }
    }

    /// Returns a list of references to tracked [`AuthorizedKeyEntry`].
    pub fn ssh_authorized_keys(&'a self) -> Vec<&'a AuthorizedKeyEntry> {
        match self {
            Self::BackendAdmin { .. } | Self::BackendHermeticMetrics { .. } => Vec::new(),
            Self::BackendBackup {
                ssh_authorized_key, ..
            }
            | Self::BackendCertificateRetrieval {
                ssh_authorized_key, ..
            }
            | Self::BackendMetrics {
                ssh_authorized_key, ..
            }
            | Self::BackendSign {
                ssh_authorized_key, ..
            }
            | Self::HostAdminCredsHolder {
                ssh_authorized_key, ..
            }
            | Self::HostDownloadNetworkConfig {
                ssh_authorized_key, ..
            }
            | Self::HostShareholder {
                ssh_authorized_key, ..
            }
            | Self::BackendUpdate {
                ssh_authorized_key, ..
            } => vec![ssh_authorized_key],
            Self::Unknown {
                ssh_authorized_keys,
                ..
            } => ssh_authorized_keys.iter().collect::<Vec<_>>(),
        }
    }
}

impl<'a> Display for SystemUserData<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "system user {} ", self.system_user())?;
        let ssh_authorized_keys = self.ssh_authorized_keys();
        if let Self::Unknown { home_dir, .. } = self {
            write!(f, "in home dir {home_dir:?} ")?;
        }
        if !ssh_authorized_keys.is_empty() {
            write!(
                f,
                "with ssh keys {} ",
                ssh_authorized_keys
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(", ")
            )?;
        }

        write!(
            f,
            "{}",
            match self {
                Self::BackendAdmin { .. } => "for backend administration",
                Self::BackendBackup { .. } => "for backend backups",
                Self::BackendCertificateRetrieval { .. } => "for backend certificate retrieval",
                Self::BackendHermeticMetrics { .. } => "for hermetic backend metrics",
                Self::BackendMetrics { .. } => "for backend metrics",
                Self::BackendSign { .. } => "for signing using a backend",
                Self::BackendUpdate { .. } => "for backend updates",
                Self::HostAdminCredsHolder { .. } => "for handling of admin credentials",
                Self::HostDownloadNetworkConfig { .. } => "for downloading host network config",
                Self::HostShareholder { .. } => "for handling shares of a shared secret",
                Self::Unknown { .. } => "for unknown use",
            }
        )
    }
}

/// The state of system users according to a Signstar configuration.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SystemUserConfigState<'a> {
    pub(crate) system_user_data: HashSet<SystemUserData<'a>>,
}

impl<'a> SystemUserConfigState<'a> {
    /// The name of the origin for the state.
    pub const STATE_NAME: &'static str = "config";
}

impl<'a> From<&'a Config> for SystemUserConfigState<'a> {
    fn from(value: &'a Config) -> Self {
        Self {
            system_user_data: value.system_user_data(),
        }
    }
}

impl<'a> StateOriginInfo for SystemUserConfigState<'a> {
    fn state_name(&self) -> &str {
        Self::STATE_NAME
    }

    fn state_origin(&self) -> StateOrigin {
        StateOrigin::Config
    }
}

/// The state of a host.
#[derive(Debug, Eq, PartialEq)]
pub struct SystemUserHostState<'a> {
    pub(crate) system_user_data: HashSet<SystemUserData<'a>>,
}

impl<'a> SystemUserHostState<'a> {
    /// The name of the origin for the state.
    pub const STATE_NAME: &'static str = "system";

    /// Creates a new [`SystemUserHostState`] from system users and associated data on the host.
    ///
    /// # Note
    ///
    /// The user data collected from the current system is always of the form
    /// [`SystemUserData::Unknown`], because without further context we cannot know (yet) whether a
    /// given system user is supposed to be used by the Signstar system or not.
    ///
    /// # Safety
    ///
    /// Uses `unsafe` functions to retrieve the user data on the current system (see
    /// [`uzers::all_users`] for details).
    ///
    /// # Errors
    ///
    /// Returns an error if
    ///
    /// - a user record cannot be created from an item in `/etc/passwd`
    /// - a file with SSH authorized keys cannot be read
    /// - a file with SSH authorized keys contains an invalid SSH authorized key
    pub fn new() -> Result<Self, crate::Error> {
        let user_data = unsafe { all_users() }.collect::<Vec<_>>();
        let mut system_user_data = HashSet::new();

        for user in user_data {
            let user = User::from_name(&user.name().to_string_lossy())
                .map_err(|_source| Error::InvalidSystemUserName {
                    name: user.name().to_string_lossy().to_string(),
                })?
                .ok_or(Error::InvalidSystemUserName {
                    name: user.name().to_string_lossy().to_string(),
                })?;

            // Retrieve all SSH authorized keys that can be found for the user.
            let ssh_authorized_keys = {
                let mut ssh_authorized_keys = Vec::new();

                let files = [
                    // The Signstar authorized_keys configuration location.
                    get_ssh_authorized_key_base_dir()
                        .join(format!("signstar-user-{}.authorized_keys", user.name)),
                    // The default SSH authorized_keys configuration location.
                    get_home_base_dir_path()
                        .join(&user.name)
                        .join(".ssh")
                        .join("authorized_keys"),
                ];

                for file in files {
                    if file.is_file() {
                        for line in read_to_string(&file)
                            .map_err(|source| crate::Error::IoPath {
                                path: file,
                                context: "reading the file to string",
                                source,
                            })?
                            .lines()
                        {
                            ssh_authorized_keys.push(AuthorizedKeyEntry::from_str(line)?);
                        }
                    }
                }

                ssh_authorized_keys
            };

            system_user_data.insert(SystemUserData::Unknown {
                system_user: SystemUserId::try_from(&user)?,
                ssh_authorized_keys,
                home_dir: user.dir,
            });
        }

        Ok(Self { system_user_data })
    }

    /// Returns a reference to the set of [`SystemUserData`].
    pub fn system_user_data(&self) -> &HashSet<SystemUserData<'a>> {
        &self.system_user_data
    }
}

impl<'a> StateOriginInfo for SystemUserHostState<'a> {
    fn state_name(&self) -> &str {
        Self::STATE_NAME
    }

    fn state_origin(&self) -> StateOrigin {
        StateOrigin::System
    }
}

/// The diff between [`SystemUserConfigState`] and [`SystemUserHostState`].
#[derive(Debug)]
pub struct SystemUserDiff<'a, 'b> {
    /// The state of system users according to a configuration.
    pub config: &'a SystemUserConfigState<'a>,

    /// The state of system users on the host.
    pub system: &'b SystemUserHostState<'b>,
}

impl<'a, 'b> StateDiff<'a, 'b> for SystemUserDiff<'a, 'b> {
    fn diff(&self) -> StateDiffReport<'a, 'b> {
        let user_state_discrepancies = {
            let mut matched_config_states = Vec::new();
            let mut state_discrepancies = Vec::new();

            'outer: for host_user_state in self.system.system_user_data.iter() {
                for config_user_state in self.config.system_user_data.iter() {
                    // The `SystemUserData` on the host side are unknown but fully map to an
                    // existing system user in the configuration.
                    if let &SystemUserData::Unknown {
                        system_user,
                        ssh_authorized_keys,
                        home_dir,
                    } = &host_user_state
                        && config_user_state.system_user() == system_user
                        && config_user_state.ssh_authorized_keys()
                            == ssh_authorized_keys.iter().collect::<Vec<_>>()
                        && *home_dir
                            == get_home_base_dir_path()
                                .join(config_user_state.system_user().as_ref())
                    {
                        matched_config_states.push(config_user_state);
                        continue 'outer;
                    }

                    // The unique system user name matches, but not the remaining data.
                    if host_user_state.system_user() == config_user_state.system_user() {
                        matched_config_states.push(config_user_state);
                        state_discrepancies.push(StateDiffFailure::Mismatch {
                            one_state: host_user_state.to_string(),
                            one: Box::new(self.config),
                            other_state: config_user_state.to_string(),
                            other: Box::new(self.system),
                        });
                        continue 'outer;
                    }
                }
                // NOTE: We ignore unmatched users on the host, as they are not relevant to the
                // Signstar system.
            }

            // Unmatched other states.
            self.config
                .system_user_data
                .iter()
                .filter(|data| !matched_config_states.contains(data))
                .for_each(|data| {
                    state_discrepancies.push(StateDiffFailure::DoesNotExist {
                        one: Box::new(self.config),
                        other: Box::new(self.system),
                        target: StateDiffFailureTarget::Other,
                        state: data.to_string(),
                    })
                });

            state_discrepancies
        };

        if user_state_discrepancies.is_empty() {
            return StateDiffReport::Success;
        }

        StateDiffReport::Failure {
            messages: user_state_discrepancies,
        }
    }
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use testresult::TestResult;

    use super::*;

    #[rstest]
    #[case::backend_admin(SystemUserData::BackendAdmin{system_user: SystemUserId::new("root".to_string())?}, SystemUserId::new("root".to_string())?)]
    #[case::backend_backup(SystemUserData::BackendBackup { system_user: &SystemUserId::new("backup".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, SystemUserId::new("backup".to_string())?)]
    #[case::backend_hermetic_metrics(SystemUserData::BackendHermeticMetrics { system_user: &SystemUserId::new("hermetic-metrics".to_string())?}, SystemUserId::new("hermetic-metrics".to_string())?)]
    #[case::backend_metrics(SystemUserData::BackendMetrics { system_user: &SystemUserId::new("metrics".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, SystemUserId::new("metrics".to_string())?)]
    #[case::backend_sign(SystemUserData::BackendSign { system_user: &SystemUserId::new("sign".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, SystemUserId::new("sign".to_string())?)]
    #[case::backend_update(SystemUserData::BackendUpdate { system_user: &SystemUserId::new("update".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, SystemUserId::new("update".to_string())?)]
    #[case::host_download_network_config(SystemUserData::HostDownloadNetworkConfig { system_user: &SystemUserId::new("network-download".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, SystemUserId::new("network-download".to_string())?)]
    #[case::host_shareholder(SystemUserData::HostShareholder { system_user: &SystemUserId::new("shareholder".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, SystemUserId::new("shareholder".to_string())?)]
    #[case::unknown(SystemUserData::Unknown { system_user: SystemUserId::new("someone".to_string())?, ssh_authorized_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?], home_dir: PathBuf::from("/home/someone") }, SystemUserId::new("someone".to_string())?)]
    fn system_user_data_system_user<'a>(
        #[case] system_user_data: SystemUserData<'a>,
        #[case] system_user: SystemUserId,
    ) -> TestResult {
        assert_eq!(system_user_data.system_user(), &system_user);
        Ok(())
    }

    #[rstest]
    #[case::backend_admin(SystemUserData::BackendAdmin{system_user: SystemUserId::new("root".to_string())?}, Vec::new())]
    #[case::backend_backup(SystemUserData::BackendBackup { system_user: &SystemUserId::new("backup".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    #[case::backend_hermetic_metrics(SystemUserData::BackendHermeticMetrics { system_user: &SystemUserId::new("hermetic-metrics".to_string())?}, Vec::new())]
    #[case::backend_metrics(SystemUserData::BackendMetrics { system_user: &SystemUserId::new("metrics".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    #[case::backend_sign(SystemUserData::BackendSign { system_user: &SystemUserId::new("sign".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    #[case::backend_update(SystemUserData::BackendUpdate { system_user: &SystemUserId::new("update".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    #[case::host_download_network_config(SystemUserData::HostDownloadNetworkConfig { system_user: &SystemUserId::new("network-download".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    #[case::host_shareholder(SystemUserData::HostShareholder { system_user: &SystemUserId::new("shareholder".to_string())?, ssh_authorized_key: &"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()? }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    #[case::unknown(SystemUserData::Unknown { system_user: SystemUserId::new("someone".to_string())?, ssh_authorized_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?], home_dir: PathBuf::from("/home/someone") }, vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPkpXKiNhy39A3bZ1u19a5d4sFwYMBkWQyCbzgUfdKBm user@host".parse()?])]
    fn system_user_data_ssh_authorized_keys<'a>(
        #[case] system_user_data: SystemUserData<'a>,
        #[case] ssh_authorized_keys: Vec<AuthorizedKeyEntry>,
    ) -> TestResult {
        assert_eq!(
            system_user_data.ssh_authorized_keys(),
            ssh_authorized_keys.iter().collect::<Vec<_>>()
        );
        Ok(())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn system_user_host_state_new_contains_root() -> TestResult {
        let state = SystemUserHostState::new()?;

        assert!(state.system_user_data.contains(&SystemUserData::Unknown {
            system_user: SystemUserId::root(),
            ssh_authorized_keys: Vec::new(),
            home_dir: PathBuf::from("/root"),
        }));

        Ok(())
    }
}
