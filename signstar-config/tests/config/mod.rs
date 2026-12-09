//! Integration tests for [`signstar_config::config`].
use std::{
    fs::{File, create_dir_all},
    path::PathBuf,
};

use log::{LevelFilter, debug};
use nix::unistd::{User, geteuid};
use rstest::rstest;
use signstar_common::logging::setup_terminal_logging;
use signstar_config::{config::Config, system_user::SystemUserId};
use testresult::TestResult;

/// Ensure that [`SystemUserId`] can be created from the current Unix user ("root").
#[cfg(target_os = "linux")]
#[test]
fn system_user_id_from_unix_user() -> TestResult {
    let current_user = User::from_uid(geteuid())?.expect("root is a valid system user");
    assert_eq!(
        SystemUserId::new("root".to_string())?,
        SystemUserId::try_from(current_user)?
    );
    Ok(())
}

/// Ensures, that [`Config::first_existing_system_path`] reports a file in the correct location.
#[rstest]
#[case(Config::DEFAULT_CONFIG_DIR)]
#[case(Config::RUN_OVERRIDE_CONFIG_DIR)]
#[case(Config::ETC_OVERRIDE_CONFIG_DIR)]
fn config_first_existing_system_path(#[case] dir: &str) -> TestResult {
    create_dir_all(dir)?;
    let _file = File::create(PathBuf::from(dir).join(format!("{}.yaml", Config::CONFIG_NAME)));

    assert_eq!(
        Config::first_existing_system_path()?,
        PathBuf::from(dir).join(format!("{}.yaml", Config::CONFIG_NAME))
    );

    Ok(())
}

/// Ensures, that [`Config::first_existing_system_path`] fails on missing configuration file.
#[test]
fn config_first_existing_system_path_fails_on_missing_config() -> TestResult {
    match Config::first_existing_system_path() {
        Ok(config) => panic!(
            "Expected to fail with ConfigError::ConfigIsMissing but succeeded instead:\n{config:?}"
        ),
        Err(signstar_config::Error::Config(signstar_config::config::Error::ConfigIsMissing)) => {}
        Err(error) => panic!(
            "Expected to fail with ConfigError::ConfigIsMissing but failed with a different error instead:\n{error}"
        ),
    }

    Ok(())
}

/// Tests for when using no backend.
#[cfg(all(not(feature = "nethsm"), not(feature = "yubihsm2")))]
mod no_backend {
    use signstar_common::system_user::get_home_base_dir_path;
    use signstar_config::{
        state::{StateDiff, StateDiffReport},
        system_user::{SystemUserConfigState, SystemUserData, SystemUserDiff, SystemUserHostState},
        test::{
            ConfigFileConfig,
            ConfigFileLocation,
            ConfigFileVariant,
            SystemPrepareConfig,
            SystemUserConfig,
            SystemUserConfigSettings,
        },
    };

    use super::*;

    /// Ensures, that [`SystemUserHostState`] can be created from a running system and contains
    /// system user data of the Signstar config in use.
    #[test]
    fn system_user_host_state_new() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;

        let config = SystemPrepareConfig {
            machine_id: false,
            credentials_socket: false,
            signstar_config: ConfigFileConfig {
                location: Some(ConfigFileLocation::UsrShare),
                variant: ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
                system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                    create_ssh_authorized_keys: true,
                })),
            },
        };
        config.apply()?;

        let system_user_host_state = SystemUserHostState::new()?;
        let expected_system_user_data = [
            SystemUserData::Unknown {
                system_user: "signstar-wireguard-download".parse()?,
                ssh_authorized_keys: vec!["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOh9BTe81DC6A0YZALsq9dWcyl6xjjqlxWPwlExTFgBt user@host".parse()?],
                home_dir: get_home_base_dir_path().join("signstar-wireguard-download"),
            },
        ];

        debug!("Compare the system user host state with raw system user data...");

        for expected in expected_system_user_data.iter() {
            assert!(system_user_host_state.system_user_data().contains(expected));
        }

        Ok(())
    }

    /// Ensures, that [`SystemUserDiff::diff`] successfully matches for a config and a properly
    /// setup host.
    #[test]
    fn system_user_diff_diff_matches() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;

        let prepare_config = SystemPrepareConfig {
            machine_id: false,
            credentials_socket: false,
            signstar_config: ConfigFileConfig {
                location: Some(ConfigFileLocation::UsrShare),
                variant: ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
                system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                    create_ssh_authorized_keys: true,
                })),
            },
        };
        prepare_config.apply()?;
        let config = prepare_config.signstar_config.variant.to_config()?;
        let system_user_config_state = SystemUserConfigState::from(&config);

        let system_user_host_state = SystemUserHostState::new()?;

        let system_user_diff = SystemUserDiff {
            config: &system_user_config_state,
            system: &system_user_host_state,
        };

        debug!("Compare the system user state of the config with that of the host...");
        match system_user_diff.diff() {
            StateDiffReport::Success => {
                debug!("The state diff matches.")
            }
            StateDiffReport::Failure { messages } => {
                panic!(
                    "The diff between config and host contained the following failures:\n{}",
                    messages
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
        }

        Ok(())
    }

    /// Ensures, that [`SystemUserDiff::diff`] does not matches for a config and a host where no
    /// specific users have been setup.
    #[test]
    fn system_user_diff_diff_missing_system_users() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;

        let prepare_config = SystemPrepareConfig {
            machine_id: false,
            credentials_socket: false,
            signstar_config: ConfigFileConfig {
                location: Some(ConfigFileLocation::UsrShare),
                variant: ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
                system_user_config: None,
            },
        };
        prepare_config.apply()?;
        let config = prepare_config.signstar_config.variant.to_config()?;
        let system_user_config_state = SystemUserConfigState::from(&config);

        let system_user_host_state = SystemUserHostState::new()?;

        let system_user_diff = SystemUserDiff {
            config: &system_user_config_state,
            system: &system_user_host_state,
        };

        debug!("Compare the system user state of the config with that of the host...");
        match system_user_diff.diff() {
            StateDiffReport::Success => {
                panic!("No system users have been created on the host, but the state diff matches!")
            }
            StateDiffReport::Failure { messages } => {
                debug!(
                    "The diff between config and host should not match and contains the following failures:\n{}",
                    messages
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
        }

        Ok(())
    }
}

/// Tests for when using only the NetHSM backend.
#[cfg(all(feature = "nethsm", not(feature = "yubihsm2")))]
mod nethsm_backend {
    use std::collections::HashMap;

    use change_user_run::{
        COVERAGE_ENV_LIST,
        CommandOutput,
        collect_coverage_data,
        run_command_as_user,
    };
    use signstar_config::{
        config::ConfigSystemUserIds,
        test::{
            ConfigFileConfig,
            ConfigFileLocation,
            ConfigFileVariant,
            SystemPrepareConfig,
            SystemUserConfig,
            SystemUserConfigSettings,
        },
    };

    use super::*;
    use crate::LLVM_PROFILE_FILE;

    /// The example executable to call during tests.
    const PAYLOAD: &str = "/usr/local/bin/examples/config-non-admin-backend-user-secrets";

    /// Creates secrets for all configured non-administrative backend users.
    ///
    /// Afterwards, loads the secrets of each configured backend user by calling as the specific
    /// configured system user associated.
    #[rstest]
    #[case::admin_plaintext_non_admin_plaintext(SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyNetHsmBackendAdminPlaintextNonAdminPlaintext,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    #[case::admin_plaintext_non_admin_systemd_creds(SystemPrepareConfig {
        machine_id: true,
        credentials_socket: true,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyNetHsmBackendAdminPlaintextNonAdminSystemdCreds,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    #[case::admin_systemd_creds_non_admin_plaintext(SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyNetHsmBackendAdminSystemdCredsNonAdminPlaintext,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    #[case::admin_systemd_creds_non_admin_systemd_creds(SystemPrepareConfig {
        machine_id: true,
        credentials_socket: true,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyNetHsmBackendAdminSystemdCredsNonAdminSystemdCreds,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    fn create_and_load_non_admin_secrets(
        #[case] mut system_prepare_config: SystemPrepareConfig,
    ) -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        let _socket = system_prepare_config.apply()?;
        let config = system_prepare_config.signstar_config.variant.to_config()?;

        let users = config
            .system_user_ids()
            .iter()
            .cloned()
            .map(|id| id.as_ref())
            .collect::<Vec<_>>();

        let CommandOutput {
            status,
            command,
            stderr,
            stdout,
        } = run_command_as_user(
            PAYLOAD,
            &["create"],
            None,
            COVERAGE_ENV_LIST,
            Some(HashMap::from([(
                "LLVM_PROFILE_FILE".to_string(),
                LLVM_PROFILE_FILE.to_string(),
            )])),
            "root",
        )?;
        debug!("{stdout}");

        if !status.success() {
            panic!(
                "{}",
                signstar_config::Error::CommandNonZero {
                    command,
                    exit_status: status,
                    stderr,
                }
            );
        }

        collect_coverage_data("/tmp")?;

        for user in users {
            let CommandOutput {
                status,
                command,
                stderr,
                stdout,
            } = run_command_as_user(
                PAYLOAD,
                &["load", user],
                None,
                COVERAGE_ENV_LIST,
                Some(HashMap::from([(
                    "LLVM_PROFILE_FILE".to_string(),
                    LLVM_PROFILE_FILE.to_string(),
                )])),
                user,
            )?;
            debug!("{stdout}");

            if !status.success() {
                panic!(
                    "{}",
                    signstar_config::Error::CommandNonZero {
                        command,
                        exit_status: status,
                        stderr,
                    }
                );
            }

            collect_coverage_data("/tmp")?;
        }

        Ok(())
    }
}

/// Tests for when using only the YubiHSM2 backend.
#[cfg(all(feature = "yubihsm2", not(feature = "nethsm")))]
mod yubihsm2_backend {
    use std::collections::HashMap;

    use change_user_run::{
        COVERAGE_ENV_LIST,
        CommandOutput,
        collect_coverage_data,
        run_command_as_user,
    };
    use signstar_config::{
        config::ConfigSystemUserIds,
        test::{
            ConfigFileConfig,
            ConfigFileLocation,
            ConfigFileVariant,
            SystemPrepareConfig,
            SystemUserConfig,
            SystemUserConfigSettings,
        },
    };

    use super::*;
    use crate::LLVM_PROFILE_FILE;

    /// The example executable to call during tests.
    const PAYLOAD: &str = "/usr/local/bin/examples/config-non-admin-backend-user-secrets";

    /// Creates secrets for all configured non-administrative backend users.
    ///
    /// Afterwards, loads the secrets of each configured backend user by calling as the specific
    /// configured system user associated.
    #[rstest]
    #[case::admin_plaintext_non_admin_plaintext(SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyYubiHsm2BackendAdminPlaintextNonAdminPlaintext,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    #[case::admin_plaintext_non_admin_systemd_creds(SystemPrepareConfig {
        machine_id: true,
        credentials_socket: true,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyYubiHsm2BackendAdminPlaintextNonAdminSystemdCreds,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    #[case::admin_systemd_creds_non_admin_plaintext(SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyYubiHsm2BackendAdminSystemdCredsNonAdminPlaintext,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    #[case::admin_systemd_creds_non_admin_systemd_creds(SystemPrepareConfig {
        machine_id: true,
        credentials_socket: true,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::OnlyYubiHsm2BackendAdminSystemdCredsNonAdminSystemdCreds,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                        create_secrets: true,
                        create_ssh_authorized_keys: true,
                    })),
        },
    })]
    fn create_and_load_non_admin_secrets(
        #[case] mut system_prepare_config: SystemPrepareConfig,
    ) -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        let _socket = system_prepare_config.apply()?;
        let config = system_prepare_config.signstar_config.variant.to_config()?;

        let users = config
            .system_user_ids()
            .iter()
            .cloned()
            .map(|id| id.as_ref())
            .collect::<Vec<_>>();

        let CommandOutput {
            status,
            command,
            stderr,
            stdout,
        } = run_command_as_user(
            PAYLOAD,
            &["create"],
            None,
            COVERAGE_ENV_LIST,
            Some(HashMap::from([(
                "LLVM_PROFILE_FILE".to_string(),
                LLVM_PROFILE_FILE.to_string(),
            )])),
            "root",
        )?;
        debug!("{stdout}");

        if !status.success() {
            panic!(
                "{}",
                signstar_config::Error::CommandNonZero {
                    command,
                    exit_status: status,
                    stderr,
                }
            );
        }

        collect_coverage_data("/tmp")?;

        for user in users {
            let CommandOutput {
                status,
                command,
                stderr,
                stdout,
            } = run_command_as_user(
                PAYLOAD,
                &["load", user],
                None,
                COVERAGE_ENV_LIST,
                Some(HashMap::from([(
                    "LLVM_PROFILE_FILE".to_string(),
                    LLVM_PROFILE_FILE.to_string(),
                )])),
                user,
            )?;
            debug!("{stdout}");

            if !status.success() {
                panic!(
                    "{}",
                    signstar_config::Error::CommandNonZero {
                        command,
                        exit_status: status,
                        stderr,
                    }
                );
            }

            collect_coverage_data("/tmp")?;
        }

        Ok(())
    }
}

/// Tests for when using all backends at the same time.
#[cfg(all(feature = "nethsm", feature = "yubihsm2"))]
mod all_backends {
    use std::collections::HashMap;

    use change_user_run::{
        COVERAGE_ENV_LIST,
        CommandOutput,
        collect_coverage_data,
        run_command_as_user,
    };
    use signstar_config::{
        config::ConfigSystemUserIds,
        state::{StateDiff, StateDiffReport},
        system_user::{SystemUserConfigState, SystemUserDiff, SystemUserHostState},
        test::{
            ConfigFileConfig,
            ConfigFileLocation,
            ConfigFileVariant,
            SystemPrepareConfig,
            SystemUserConfig,
            SystemUserConfigSettings,
        },
    };

    use super::*;
    use crate::LLVM_PROFILE_FILE;

    /// The example executable to call during tests.
    const PAYLOAD: &str = "/usr/local/bin/examples/config-non-admin-backend-user-secrets";

    /// Creates secrets for all configured non-administrative backend users.
    ///
    /// Afterwards, loads the secrets of each configured backend user by calling as the specific
    /// configured system user associated.
    #[rstest]
    #[case::admin_plaintext_non_admin_plaintext(SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::AllBackendsAdminPlaintextNonAdminPlaintext,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings { create_secrets: true, create_ssh_authorized_keys: true })),
        },
    })]
    #[case::admin_plaintext_non_admin_systemd_creds(SystemPrepareConfig {
        machine_id: true,
        credentials_socket: true,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::AllBackendsAdminPlaintextNonAdminSystemdCreds,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings { create_secrets: true, create_ssh_authorized_keys: true })),
        },
    })]
    #[case::admin_systemd_creds_non_admin_plaintext(SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::AllBackendsAdminSystemdCredsNonAdminPlaintext,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings { create_secrets: true, create_ssh_authorized_keys: true })),
        },
    })]
    #[case::admin_systemd_creds_non_admin_systemd_creds(SystemPrepareConfig {
        machine_id: true,
        credentials_socket: true,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: ConfigFileVariant::AllBackendsAdminSystemdCredsNonAdminSystemdCreds,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings { create_secrets: true, create_ssh_authorized_keys: true })),
        },
    })]
    fn create_and_load_non_admin_secrets(
        #[case] mut system_prepare_config: SystemPrepareConfig,
    ) -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;
        let _socket = system_prepare_config.apply()?;
        let config = system_prepare_config.signstar_config.variant.to_config()?;

        // Create all Unix users and their homes.
        let users = config
            .system_user_ids()
            .iter()
            .cloned()
            .map(|id| id.as_ref())
            .collect::<Vec<_>>();

        let CommandOutput {
            status,
            command,
            stderr,
            stdout,
        } = run_command_as_user(
            PAYLOAD,
            &["create"],
            None,
            COVERAGE_ENV_LIST,
            Some(HashMap::from([(
                "LLVM_PROFILE_FILE".to_string(),
                LLVM_PROFILE_FILE.to_string(),
            )])),
            "root",
        )?;
        debug!("{stdout}");

        if !status.success() {
            panic!(
                "{}",
                signstar_config::Error::CommandNonZero {
                    command,
                    exit_status: status,
                    stderr,
                }
            );
        }

        collect_coverage_data("/tmp")?;

        for user in users {
            let CommandOutput {
                status,
                command,
                stderr,
                stdout,
            } = run_command_as_user(
                PAYLOAD,
                &["load", user],
                None,
                COVERAGE_ENV_LIST,
                Some(HashMap::from([(
                    "LLVM_PROFILE_FILE".to_string(),
                    LLVM_PROFILE_FILE.to_string(),
                )])),
                user,
            )?;
            debug!("{stdout}");

            if !status.success() {
                panic!(
                    "{}",
                    signstar_config::Error::CommandNonZero {
                        command,
                        exit_status: status,
                        stderr,
                    }
                );
            }

            collect_coverage_data("/tmp")?;
        }

        Ok(())
    }

    /// Ensures, that [`SystemUserDiff::diff`] successfully matches for a config and a properly
    /// setup host.
    #[test]
    fn system_user_diff_mismatching_users() -> TestResult {
        setup_terminal_logging(LevelFilter::Debug)?;

        // setup the system with one backend...
        let mut prepare_config = SystemPrepareConfig {
            machine_id: false,
            credentials_socket: false,
            signstar_config: ConfigFileConfig {
                location: Some(ConfigFileLocation::UsrShare),
                variant: ConfigFileVariant::OnlyNetHsmBackendAdminPlaintextNonAdminPlaintext,
                system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                    create_secrets: false,
                    create_ssh_authorized_keys: true,
                })),
            },
        };
        prepare_config.apply()?;

        // .. but then use another for comparison.
        let config =
            ConfigFileVariant::OnlyYubiHsm2BackendAdminPlaintextNonAdminPlaintext.to_config()?;
        let system_user_config_state = SystemUserConfigState::from(&config);

        let system_user_host_state = SystemUserHostState::new()?;

        let system_user_diff = SystemUserDiff {
            config: &system_user_config_state,
            system: &system_user_host_state,
        };

        debug!("Compare the system user state of the config with that of the host...");
        match system_user_diff.diff() {
            StateDiffReport::Success => {
                panic!(
                    "The setup of the host has been done with a different config from the one we are comparing with, yet the state diff matches!"
                )
            }
            StateDiffReport::Failure { messages } => {
                debug!(
                    "The diff between config and host contained the following failures:\n{}",
                    messages
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join("\n")
                );
            }
        }

        Ok(())
    }
}
