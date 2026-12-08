use std::time::Duration;

/// A successful answer to a request, to be rendered as an HTTP response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response<T> {
    /// HTTP status code.
    pub status: u16,
    pub body: T,
    /// Value of the `Location` header, if any.
    pub location: Option<String>,
    /// `Link` headers.
    pub links: Vec<Link>,
    /// Value of the `Retry-After` header, if any.
    pub retry_after: Option<Duration>,
}

/// A `Link` header: `<url>;rel="rel"`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Link {
    pub url: String,
    pub rel: &'static str,
}

impl<T> Response<T> {
    pub(crate) fn new(status: u16, body: T) -> Self {
        Self {
            status,
            body,
            location: None,
            links: Vec::new(),
            retry_after: None,
        }
    }

    pub(crate) fn location(mut self, url: String) -> Self {
        self.location = Some(url);
        self
    }

    pub(crate) fn link(mut self, url: String, rel: &'static str) -> Self {
        self.links.push(Link { url, rel });
        self
    }

    pub(crate) fn retry_after(mut self, delay: Option<Duration>) -> Self {
        self.retry_after = delay;
        self
    }
}
