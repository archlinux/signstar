//! Containerized integration tests when not using any backend.

use std::{fs::write, path::PathBuf};

use log::LevelFilter;
use rstest::rstest;
use signstar_common::logging::setup_terminal_logging;
use signstar_config::{
    admin_credentials::paths::AdminCredentialsPaths,
    config::Config,
    system_user::SystemUserId,
    test::{
        ConfigFileConfig,
        ConfigFileLocation,
        ConfigFileVariant,
        SystemPrepareConfig,
        SystemUserConfig,
        SystemUserConfigSettings,
    },
};
use testresult::TestResult;

/// Ensures, that [`AdminCredentialsPaths::system_file_path`] returns expected paths.
#[rstest]
#[case(
    ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
    Some(PathBuf::from("/var/lib/signstar/admin-creds/system/admin_credentials.conf"))
)]
#[case(
    ConfigFileVariant::NoBackendAdminSystemdCredsNonAdminPlaintext,
    Some(PathBuf::from("/var/lib/signstar/admin-creds/system/admin_credentials.conf.creds"))
)]
#[case(ConfigFileVariant::NoBackendAdminSssNonAdminPlaintext, None)]
fn admin_credentials_paths_system_file_path(
    #[case] config_file_variant: ConfigFileVariant,
    #[case] expected_path: Option<PathBuf>,
) -> TestResult {
    setup_terminal_logging(LevelFilter::Debug)?;

    let prepare_config = SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: config_file_variant,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                create_ssh_authorized_keys: true,
            })),
        },
    };
    prepare_config.apply()?;

    let config = Config::from_system_path()?;
    let paths = AdminCredentialsPaths::new(&config);
    assert_eq!(paths.system_file_path(), expected_path);

    Ok(())
}

/// Ensures, that [`AdminCredentialsPaths::current_download_file_path_of_user`] returns expected
/// paths.
#[rstest]
#[case(
    ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/download/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf.pgp")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSystemdCredsNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/download/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf.pgp")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSssNonAdminPlaintext,
    "signstar-share-holder1".parse()?,
    PathBuf::from(
        "/var/lib/signstar/admin-creds/download/signstar-share-holder1/signstar-1-admin_credentials.share.pgp"
    )
)]
fn admin_credentials_paths_current_download_file_path_of_user(
    #[case] config_file_variant: ConfigFileVariant,
    #[case] system_user: SystemUserId,
    #[case] expected_path: PathBuf,
) -> TestResult {
    setup_terminal_logging(LevelFilter::Debug)?;

    let prepare_config = SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: config_file_variant,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                create_ssh_authorized_keys: true,
            })),
        },
    };
    prepare_config.apply()?;

    let config = Config::from_system_path()?;
    let paths = AdminCredentialsPaths::new(&config);
    assert_eq!(
        paths.current_download_file_path_of_user(&system_user)?,
        expected_path
    );

    Ok(())
}

/// Ensures, that [`AdminCredentialsPaths::all_download_file_paths_of_user`] returns expected
/// paths.
#[rstest]
#[case(
    ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/download/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf.pgp")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSystemdCredsNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/download/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf.pgp")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSssNonAdminPlaintext,
    "signstar-share-holder1".parse()?,
    PathBuf::from(
        "/var/lib/signstar/admin-creds/download/signstar-share-holder1/signstar-1-admin_credentials.share.pgp"
    )
)]
fn admin_credentials_paths_all_download_file_paths_of_user(
    #[case] config_file_variant: ConfigFileVariant,
    #[case] system_user: SystemUserId,
    #[case] expected_path: PathBuf,
) -> TestResult {
    setup_terminal_logging(LevelFilter::Debug)?;

    let prepare_config = SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: config_file_variant,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                create_ssh_authorized_keys: true,
            })),
        },
    };
    prepare_config.apply()?;

    let config = Config::from_system_path()?;
    let paths = AdminCredentialsPaths::new(&config);

    // Without creating the directories, retrieval fails.
    assert!(paths.all_download_file_paths_of_user(&system_user).is_err());

    // After creation of the download directory, there are no downloadable files yet.
    paths.create_credentials_download_dirs()?;
    assert!(
        paths
            .all_download_file_paths_of_user(&system_user)?
            .is_empty(),
    );

    // After writing dummy data to the default downloadable file, it is picked up.
    write(
        paths.current_download_file_path_of_user(&system_user)?,
        "dummy data",
    )?;
    let download_paths = paths
        .all_download_file_paths_of_user(&system_user)?
        .iter()
        .map(|download_path| download_path.path().to_path_buf())
        .collect::<Vec<_>>();
    assert_eq!(download_paths, [expected_path]);

    Ok(())
}

/// Ensures, that [`AdminCredentialsPaths::current_upload_file_path_of_user`] returns expected
/// paths.
#[rstest]
#[case(
    ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/upload/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSystemdCredsNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/upload/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSssNonAdminPlaintext,
    "signstar-share-holder1".parse()?,
    PathBuf::from(
        "/var/lib/signstar/admin-creds/upload/signstar-share-holder1/signstar-1-admin_credentials.share"
    )
)]
fn admin_credentials_paths_current_upload_file_path_of_user(
    #[case] config_file_variant: ConfigFileVariant,
    #[case] system_user: SystemUserId,
    #[case] expected_path: PathBuf,
) -> TestResult {
    setup_terminal_logging(LevelFilter::Info)?;

    let prepare_config = SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: config_file_variant,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                create_ssh_authorized_keys: true,
            })),
        },
    };
    prepare_config.apply()?;

    let config = Config::from_system_path()?;
    let paths = AdminCredentialsPaths::new(&config);
    assert_eq!(
        paths.current_upload_file_path_of_user(&system_user)?,
        expected_path
    );

    Ok(())
}

/// Ensures, that [`AdminCredentialsPaths::all_upload_file_paths_of_user`] returns expected
/// paths.
#[rstest]
#[case(
    ConfigFileVariant::NoBackendAdminPlaintextNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/upload/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSystemdCredsNonAdminPlaintext,
    "signstar-admin-creds-holder1".parse()?,
    PathBuf::from("/var/lib/signstar/admin-creds/upload/signstar-admin-creds-holder1/signstar-1-admin_credentials.conf")
)]
#[case(
    ConfigFileVariant::NoBackendAdminSssNonAdminPlaintext,
    "signstar-share-holder1".parse()?,
    PathBuf::from(
        "/var/lib/signstar/admin-creds/upload/signstar-share-holder1/signstar-1-admin_credentials.share"
    )
)]
fn admin_credentials_paths_all_upload_file_paths_of_user(
    #[case] config_file_variant: ConfigFileVariant,
    #[case] system_user: SystemUserId,
    #[case] expected_path: PathBuf,
) -> TestResult {
    setup_terminal_logging(LevelFilter::Debug)?;

    let prepare_config = SystemPrepareConfig {
        machine_id: false,
        credentials_socket: false,
        signstar_config: ConfigFileConfig {
            location: Some(ConfigFileLocation::UsrShare),
            variant: config_file_variant,
            system_user_config: Some(SystemUserConfig::new(SystemUserConfigSettings {
                create_ssh_authorized_keys: true,
            })),
        },
    };
    prepare_config.apply()?;

    let config = Config::from_system_path()?;
    let paths = AdminCredentialsPaths::new(&config);

    // Without creating the directories, retrieval fails.
    assert!(paths.all_upload_file_paths().is_err());

    // After creation of the upload directory, there are no uploaded files yet.
    paths.create_credentials_upload_dirs()?;
    assert!(paths.all_upload_file_paths()?.is_empty(),);

    // After writing dummy data to the default uploadable file, it is picked up.
    write(
        paths.current_upload_file_path_of_user(&system_user)?,
        "dummy data",
    )?;
    let upload_paths = paths
        .all_upload_file_paths()?
        .iter()
        .map(|upload_path| upload_path.path().to_path_buf())
        .collect::<Vec<_>>();
    assert_eq!(upload_paths, [expected_path]);

    Ok(())
}
