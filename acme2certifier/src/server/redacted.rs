//! Database errors shown without the database password.

use std::{error::Error, fmt};

/// An error whose [`Display`](fmt::Display) and [`Debug`] leave out a
/// password: database drivers may quote the whole connection URL.
///
/// The error itself is kept as it is. Its [`source`](Error::source) is that
/// of the error, and is not redacted: only the error's own messages are.
pub struct Redacted<E> {
    error: E,
    password: Option<String>,
}

impl<E> Redacted<E> {
    /// `error`, shown without the password of the connection URL `url`.
    pub fn new(error: E, url: &str) -> Self {
        Self {
            error,
            password: password(url).map(str::to_owned),
        }
    }

    pub fn get_ref(&self) -> &E {
        &self.error
    }

    pub fn into_inner(self) -> E {
        self.error
    }

    fn redact(&self, message: String) -> String {
        match &self.password {
            Some(password) => message.replace(password.as_str(), "***"),
            None => message,
        }
    }
}

impl<E> fmt::Display for Redacted<E>
where
    E: fmt::Display,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.redact(self.error.to_string()))
    }
}

impl<E> fmt::Debug for Redacted<E>
where
    E: fmt::Debug,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let message = if f.alternate() {
            format!("{:#?}", self.error)
        } else {
            format!("{:?}", self.error)
        };
        f.write_str(&self.redact(message))
    }
}

impl<E> Error for Redacted<E>
where
    E: Error,
{
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.error.source()
    }
}

/// The password in a URL's userinfo, if it has a non-empty one.
fn password(url: &str) -> Option<&str> {
    let rest = &url[url.find("://")? + 3..];
    let authority = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    let userinfo = &authority[..authority.rfind('@')?];
    let (_, password) = userinfo.split_once(':')?;
    (!password.is_empty()).then_some(password)
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    #[test]
    fn finds_the_password() {
        assert_eq!(password("postgresql://u:secret@host/db"), Some("secret"));
        assert_eq!(password("postgresql://u:p@ss@host"), Some("p@ss"));
        assert_eq!(password("postgresql://u@host/db"), None);
        assert_eq!(password("postgresql://host/db?a=b@c:d"), None);
        assert_eq!(password("sqlite:/tmp/a:b@c"), None);
    }

    #[test]
    fn redacts_display_and_debug() {
        let url = "postgresql://u:secret@host";
        let error = Redacted::new(io::Error::other(format!("bad url={url}")), url);
        for message in [
            error.to_string(),
            format!("{error:?}"),
            format!("{error:#?}"),
        ] {
            assert!(!message.contains("secret"), "{message}");
            assert!(message.contains("postgresql://u:***@host"), "{message}");
        }
    }

    #[test]
    fn keeps_the_error() {
        let cause = io::Error::other("the cause");
        let error = Redacted::new(io::Error::new(io::ErrorKind::InvalidInput, cause), "x");
        assert_eq!(error.get_ref().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.source().map(ToString::to_string),
            error.get_ref().source().map(ToString::to_string)
        );
        assert_eq!(error.into_inner().kind(), io::ErrorKind::InvalidInput);
    }
}
