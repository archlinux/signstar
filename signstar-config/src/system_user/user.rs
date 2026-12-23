//! System user handling.

use std::{fmt::Display, str::FromStr};

use nix::unistd::User;
use serde::{Deserialize, Serialize};

use super::Error;
use crate::utils::get_current_system_user;

/// The name of a user on a Unix system
///
/// The username may only contain characters in the set of alphanumeric ASCII characters and the
/// `-`, or `_` character.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(into = "String", try_from = "String")]
pub struct SystemUserId(String);

impl SystemUserId {
    /// The name of the root user.
    const ROOT: &str = "root";

    /// Creates a new [`SystemUserId`]
    ///
    /// # Errors
    ///
    /// Returns an error if `user` contains chars other than alphanumeric ones, `-`, or `_`.
    ///
    /// # Examples
    ///
    /// ```
    /// use signstar_config::system_user::SystemUserId;
    ///
    /// # fn main() -> testresult::TestResult {
    /// SystemUserId::new("user1".to_string())?;
    /// SystemUserId::new("User_1".to_string())?;
    /// assert!(SystemUserId::new("?ser-1".to_string()).is_err());
    /// # Ok(())
    /// # }
    /// ```
    pub fn new(user: String) -> Result<Self, crate::Error> {
        if user.is_empty()
            || !(user
                .chars()
                .all(|char| char.is_ascii_alphanumeric() || char == '_' || char == '-'))
        {
            return Err(Error::InvalidSystemUserName { name: user }.into());
        }
        Ok(Self(user))
    }

    /// Returns the root user.
    pub fn root() -> Self {
        Self(Self::ROOT.to_string())
    }

    /// Creates a new [`SystemUserId`] from the currently calling Unix user.
    ///
    /// # Errors
    ///
    /// Returns an error if
    ///
    /// - the currently calling Unix user cannot be determined
    /// - the String representation of the currently calling Unix user cannot be used to create a
    ///   new [`SystemUserId`]
    pub fn from_current_unix_user() -> Result<Self, crate::Error> {
        let current_unix_user = get_current_system_user()?;
        Self::try_from(current_unix_user)
    }
}

impl AsRef<str> for SystemUserId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl Display for SystemUserId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl From<SystemUserId> for String {
    fn from(value: SystemUserId) -> Self {
        value.0
    }
}

impl FromStr for SystemUserId {
    type Err = crate::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::new(s.to_string())
    }
}

impl TryFrom<String> for SystemUserId {
    type Error = crate::Error;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl TryFrom<&User> for SystemUserId {
    type Error = crate::Error;

    fn try_from(value: &User) -> Result<Self, Self::Error> {
        Self::new(value.name.clone())
    }
}

impl TryFrom<User> for SystemUserId {
    type Error = crate::Error;

    fn try_from(value: User) -> Result<Self, Self::Error> {
        Self::new(value.name)
    }
}

impl TryFrom<&SystemUserId> for User {
    type Error = crate::Error;

    fn try_from(value: &SystemUserId) -> Result<Self, Self::Error> {
        let Some(user) = User::from_name(value.as_ref()).map_err(Error::NixErrno)? else {
            return Err(Error::InvalidSystemUserName {
                name: value.to_string(),
            }
            .into());
        };

        Ok(user)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_user_id_new_fails() {
        assert!(SystemUserId::new("üser".to_string()).is_err());
    }
}
