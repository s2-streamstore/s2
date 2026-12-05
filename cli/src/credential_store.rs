#[cfg(unix)]
use std::fs::File;
use std::{
    fs,
    io::Write as _,
    path::{Path, PathBuf},
};

use base64ct::{Base64UrlUnpadded, Encoding as _};
use miette::Diagnostic;
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    config::{CredentialStore, config_path},
    error::CliConfigError,
};

const KEYRING_SERVICE: &str = "s2-cli";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialKind {
    AccessToken,
    OAuth,
}

impl CredentialKind {
    fn storage_key_prefix(self) -> &'static str {
        match self {
            Self::AccessToken => "access-token",
            Self::OAuth => "oauth",
        }
    }
}

#[derive(Debug, Error, Diagnostic)]
pub enum CredentialStoreError {
    #[error("The OS credential store is unavailable: {message}")]
    #[diagnostic(help(
        "Unlock or enable the OS credential store and retry. To explicitly use a private plaintext file, pass `--insecure-storage` (e.g. `s2 login --insecure-storage` or `s2 auth access-token set --insecure-storage`)."
    ))]
    SecureStorageUnavailable { message: String, transient: bool },

    #[error("Failed to access the OS credential store: {0}")]
    CredentialStore(String),

    #[error("Stored credential was not found")]
    #[diagnostic(help(
        "Run `s2 login` again for browser authentication, or `s2 auth access-token set` for an access token."
    ))]
    CredentialNotFound,

    #[error("Failed to {action} the credentials file")]
    CredentialFile {
        action: &'static str,
        #[source]
        source: std::io::Error,
    },

    #[error("Invalid credential path")]
    InvalidPath,

    #[cfg(unix)]
    #[error("The private credential file is not safely protected: {0}")]
    #[diagnostic(help(
        "Restrict the credential directory to the current user and the file to mode 0600, or remove it and authenticate again."
    ))]
    UnsafeCredentialFile(&'static str),

    #[error(transparent)]
    #[diagnostic(transparent)]
    Config(#[from] CliConfigError),
}

impl CredentialStoreError {
    pub fn is_transient(&self) -> bool {
        match self {
            Self::SecureStorageUnavailable { transient, .. } => *transient,
            Self::CredentialFile { .. } => true,
            Self::CredentialStore(_)
            | Self::CredentialNotFound
            | Self::InvalidPath
            | Self::Config(_) => false,
            #[cfg(unix)]
            Self::UnsafeCredentialFile(_) => false,
        }
    }
}

pub fn save(
    kind: CredentialKind,
    credential_id: &str,
    store: CredentialStore,
    bytes: &[u8],
) -> Result<(), CredentialStoreError> {
    match store {
        CredentialStore::Keyring => {
            let value = std::str::from_utf8(bytes)
                .expect("credential JSON serialization always produces valid UTF-8");
            let entry = keyring_entry(kind, credential_id)?;
            entry
                .set_password(value)
                .map_err(|error| map_keyring_error(error, None))
        }
        CredentialStore::File => {
            write_private_file(&credential_file_path(kind, credential_id)?, bytes)
        }
    }
}

pub fn load(
    kind: CredentialKind,
    credential_id: &str,
    store: CredentialStore,
) -> Result<Vec<u8>, CredentialStoreError> {
    match store {
        CredentialStore::Keyring => {
            let entry = keyring_entry(kind, credential_id)?;
            entry
                .get_password()
                .map(String::into_bytes)
                .map_err(|error| match error {
                    keyring::Error::NoEntry => CredentialStoreError::CredentialNotFound,
                    error => map_keyring_error(error, None),
                })
        }
        CredentialStore::File => {
            let path = credential_file_path(kind, credential_id)?;
            secure_private_file_for_read(&path)?;
            fs::read(path).map_err(|source| {
                if source.kind() == std::io::ErrorKind::NotFound {
                    CredentialStoreError::CredentialNotFound
                } else {
                    CredentialStoreError::CredentialFile {
                        action: "read",
                        source,
                    }
                }
            })
        }
    }
}

pub fn delete(
    kind: CredentialKind,
    credential_id: &str,
    store: CredentialStore,
) -> Result<(), CredentialStoreError> {
    match store {
        CredentialStore::Keyring => {
            let entry = keyring_entry(kind, credential_id)?;
            match entry.delete_credential() {
                Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
                Err(error) => Err(map_keyring_error(error, None)),
            }
        }
        CredentialStore::File => {
            let path = credential_file_path(kind, credential_id)?;
            match fs::remove_file(&path) {
                Ok(()) => {
                    let parent = path.parent().ok_or(CredentialStoreError::InvalidPath)?;
                    // Deletion already committed; a directory-sync failure is not recoverable.
                    let _ = sync_directory(parent);
                    Ok(())
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(source) => Err(CredentialStoreError::CredentialFile {
                    action: "delete",
                    source,
                }),
            }
        }
    }
}

pub fn credential_file_path(
    kind: CredentialKind,
    credential_id: &str,
) -> Result<PathBuf, CredentialStoreError> {
    let digest = Sha256::digest(credential_id.as_bytes());
    let filename = format!(
        "{}-{}.json",
        kind.storage_key_prefix(),
        Base64UrlUnpadded::encode_string(digest.as_slice())
    );
    Ok(config_path()?.with_file_name(filename))
}

pub fn credential_location(
    kind: CredentialKind,
    credential_id: &str,
    store: CredentialStore,
) -> String {
    match store {
        CredentialStore::Keyring => format!(
            "OS credential store service `{KEYRING_SERVICE}`, account `{}`",
            keyring_account(kind, credential_id)
        ),
        CredentialStore::File => credential_file_path(kind, credential_id)
            .map(|path| path.display().to_string())
            .unwrap_or_else(|_| format!("credential ID `{credential_id}`")),
    }
}

fn keyring_entry(
    kind: CredentialKind,
    credential_id: &str,
) -> Result<keyring::Entry, CredentialStoreError> {
    keyring::Entry::new(KEYRING_SERVICE, &keyring_account(kind, credential_id))
        .map_err(|error| map_keyring_error(error, keyring::Entry::store_status().as_ref().err()))
}

fn map_keyring_error(
    error: keyring::Error,
    store_init_error: Option<&keyring::Error>,
) -> CredentialStoreError {
    match error {
        // `keyring` v1 initializes the platform store once in a process-wide LazyLock; a
        // `NoDefaultStore` error is permanent for the lifetime of this process.
        keyring::Error::NoDefaultStore => CredentialStoreError::SecureStorageUnavailable {
            message: store_init_error.map_or_else(|| error.to_string(), ToString::to_string),
            transient: false,
        },
        keyring::Error::NoStorageAccess(_) | keyring::Error::PlatformFailure(_) => {
            CredentialStoreError::SecureStorageUnavailable {
                message: error.to_string(),
                transient: true,
            }
        }
        keyring::Error::NotSupportedByStore(_) | keyring::Error::TooLong(_, _) => {
            CredentialStoreError::SecureStorageUnavailable {
                message: error.to_string(),
                transient: false,
            }
        }
        error => CredentialStoreError::CredentialStore(error.to_string()),
    }
}

fn keyring_account(kind: CredentialKind, credential_id: &str) -> String {
    format!("{}:{credential_id}", kind.storage_key_prefix())
}

fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), CredentialStoreError> {
    let parent = path.parent().ok_or(CredentialStoreError::InvalidPath)?;
    fs::create_dir_all(parent).map_err(|source| CredentialStoreError::CredentialFile {
        action: "create the parent directory for",
        source,
    })?;
    secure_directory(parent)?;

    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|source| {
        CredentialStoreError::CredentialFile {
            action: "create",
            source,
        }
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        temp.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|source| CredentialStoreError::CredentialFile {
                action: "secure",
                source,
            })?;
    }
    temp.write_all(bytes)
        .and_then(|()| temp.as_file_mut().sync_all())
        .map_err(|source| CredentialStoreError::CredentialFile {
            action: "write",
            source,
        })?;
    temp.persist(path)
        .map_err(|error| CredentialStoreError::CredentialFile {
            action: "replace",
            source: error.error,
        })?;
    // Rename committed the credential; a directory-sync failure cannot be rolled back.
    let _ = sync_directory(parent);
    Ok(())
}

#[cfg(unix)]
fn secure_private_file_for_read(path: &Path) -> Result<(), CredentialStoreError> {
    use std::os::unix::fs::PermissionsExt as _;

    let parent = path.parent().ok_or(CredentialStoreError::InvalidPath)?;
    let directory = fs::symlink_metadata(parent).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            CredentialStoreError::CredentialNotFound
        } else {
            CredentialStoreError::CredentialFile {
                action: "inspect the parent directory for",
                source,
            }
        }
    })?;
    if !directory.file_type().is_dir() {
        return Err(CredentialStoreError::UnsafeCredentialFile(
            "the parent path is not a directory",
        ));
    }
    if directory.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|source| {
            CredentialStoreError::CredentialFile {
                action: "secure the parent directory for",
                source,
            }
        })?;
    }

    let file = fs::symlink_metadata(path).map_err(|source| {
        if source.kind() == std::io::ErrorKind::NotFound {
            CredentialStoreError::CredentialNotFound
        } else {
            CredentialStoreError::CredentialFile {
                action: "inspect",
                source,
            }
        }
    })?;
    if !file.file_type().is_file() {
        return Err(CredentialStoreError::UnsafeCredentialFile(
            "the credential path is not a regular file",
        ));
    }
    if file.permissions().mode() & 0o077 != 0 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            CredentialStoreError::CredentialFile {
                action: "secure",
                source,
            }
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn secure_private_file_for_read(_path: &Path) -> Result<(), CredentialStoreError> {
    Ok(())
}

#[cfg(unix)]
fn secure_directory(path: &Path) -> Result<(), CredentialStoreError> {
    use std::os::unix::fs::PermissionsExt as _;

    // `symlink_metadata` does not follow symlinks, so a symlinked credential
    // directory is rejected before anything is written through it. This
    // mirrors the check in `secure_private_file_for_read`; the alternative of
    // `fs::metadata` + `set_permissions` would silently operate on the
    // symlink's target.
    let directory =
        fs::symlink_metadata(path).map_err(|source| CredentialStoreError::CredentialFile {
            action: "inspect the parent directory for",
            source,
        })?;
    if !directory.file_type().is_dir() {
        return Err(CredentialStoreError::UnsafeCredentialFile(
            "the parent path is not a directory",
        ));
    }
    // The write path needs owner rwx in addition to no group/other access, so
    // repair to exactly 0700 rather than only when group/other bits are set.
    if directory.permissions().mode() & 0o777 != 0o700 {
        fs::set_permissions(path, fs::Permissions::from_mode(0o700)).map_err(|source| {
            CredentialStoreError::CredentialFile {
                action: "secure the parent directory for",
                source,
            }
        })?;
    }
    Ok(())
}

#[cfg(not(unix))]
fn secure_directory(_path: &Path) -> Result<(), CredentialStoreError> {
    Ok(())
}

#[cfg(unix)]
fn sync_directory(path: &Path) -> Result<(), CredentialStoreError> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|source| CredentialStoreError::CredentialFile {
            action: "sync the parent directory for",
            source,
        })
}

#[cfg(not(unix))]
fn sync_directory(_path: &Path) -> Result<(), CredentialStoreError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use rstest::rstest;

    use super::*;

    #[rstest]
    #[case::no_default_store(keyring::Error::NoDefaultStore, true, false)]
    #[case::no_storage_access(
        keyring::Error::NoStorageAccess(Box::new(std::io::Error::other("locked"))),
        true,
        true
    )]
    #[case::platform_failure(
        keyring::Error::PlatformFailure(Box::new(std::io::Error::other("daemon failed"))),
        true,
        true
    )]
    #[case::not_supported(
        keyring::Error::NotSupportedByStore("unsupported".to_owned()),
        true,
        false
    )]
    #[case::too_long(keyring::Error::TooLong("password".to_owned(), 2560), true, false)]
    #[case::bad_encoding(keyring::Error::BadEncoding(b"secret".to_vec()), false, false)]
    #[case::bad_data_format(
        keyring::Error::BadDataFormat(b"secret".to_vec(), Box::new(std::io::Error::other("bad"))),
        false,
        false
    )]
    #[case::bad_store_format(
        keyring::Error::BadStoreFormat("malformed".to_owned()),
        false,
        false
    )]
    #[case::invalid(
        keyring::Error::Invalid("user".to_owned(), "empty".to_owned()),
        false,
        false
    )]
    #[case::ambiguous(keyring::Error::Ambiguous(Vec::new()), false, false)]
    fn keyring_errors_classify_availability_help_and_transience(
        #[case] keyring_error: keyring::Error,
        #[case] unavailable: bool,
        #[case] transient: bool,
    ) {
        let error = map_keyring_error(keyring_error, None);
        assert_eq!(
            matches!(error, CredentialStoreError::SecureStorageUnavailable { .. }),
            unavailable,
            "{error:?}"
        );
        assert_eq!(error.is_transient(), transient, "{error:?}");
        if unavailable {
            let help = error.help().expect("help text").to_string();
            assert!(help.contains("--insecure-storage"), "{help}");
        } else {
            assert!(error.help().is_none());
        }
    }

    #[test]
    fn no_default_store_surfaces_store_init_error() {
        let init_error =
            keyring::Error::PlatformFailure(Box::new(std::io::Error::other("dbus unavailable")));
        let error = map_keyring_error(keyring::Error::NoDefaultStore, Some(&init_error));
        assert!(!error.is_transient());
        assert!(error.to_string().contains("dbus unavailable"), "{error}");
    }

    #[test]
    fn keyring_data_errors_do_not_expose_secret_bytes() {
        let secret = b"super-secret-token";
        for keyring_error in [
            keyring::Error::BadEncoding(secret.to_vec()),
            keyring::Error::BadDataFormat(
                secret.to_vec(),
                Box::new(std::io::Error::other("corrupt")),
            ),
        ] {
            let error = map_keyring_error(keyring_error, None);
            assert!(!error.to_string().contains("super-secret-token"));
            assert!(!format!("{error:?}").contains("super-secret-token"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn private_file_is_atomically_replaced_with_user_only_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let credential_directory = directory.path().join("s2");
        let path = credential_directory.join("credential.json");

        write_private_file(&path, b"first").unwrap();
        write_private_file(&path, b"second").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"second");
        assert_eq!(
            fs::metadata(&credential_directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&credential_directory).unwrap().count(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn private_file_permissions_are_repaired_before_reading() {
        let directory = tempfile::tempdir().unwrap();
        let credential_directory = directory.path().join("s2");
        let path = credential_directory.join("credential.json");
        write_private_file(&path, b"secret").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        fs::set_permissions(&credential_directory, fs::Permissions::from_mode(0o755)).unwrap();

        secure_private_file_for_read(&path).unwrap();

        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            fs::metadata(&credential_directory)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }

    #[cfg(unix)]
    #[test]
    fn private_file_symlinks_are_rejected() {
        let directory = tempfile::tempdir().unwrap();
        let credential_directory = directory.path().join("s2");
        fs::create_dir(&credential_directory).unwrap();
        fs::set_permissions(&credential_directory, fs::Permissions::from_mode(0o700)).unwrap();
        let target = credential_directory.join("target.json");
        fs::write(&target, b"secret").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        let link = credential_directory.join("credential.json");
        symlink(&target, &link).unwrap();

        assert!(matches!(
            secure_private_file_for_read(&link),
            Err(CredentialStoreError::UnsafeCredentialFile(_))
        ));
    }
}
