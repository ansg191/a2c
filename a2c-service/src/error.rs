use a2c_api::{BoxError, CaError, StoreError};
use a2c_proto::{ErrorType, Problem};

/// A refused or failed request, to be rendered as an
/// `application/problem+json` response.
#[derive(Debug, thiserror::Error)]
#[error("{problem}")]
pub struct Error {
    /// What to tell the client. Its `status` is always set and is the HTTP
    /// status code of the response. Boxed to keep `Result`s small.
    pub problem: Box<Problem>,
    /// Value of the `Location` header, if any.
    pub location: Option<String>,
    /// For internal errors, the backend failure behind it. Never shown to
    /// the client; log it.
    #[source]
    pub source: Option<BoxError>,
}

impl Error {
    /// The HTTP status code of the response.
    #[must_use]
    pub fn status(&self) -> u16 {
        self.problem.status.unwrap_or(500)
    }

    pub(crate) fn new(kind: ErrorType, detail: impl Into<String>) -> Self {
        Problem::new(kind, detail).into()
    }

    pub(crate) fn malformed(detail: impl Into<String>) -> Self {
        Self::new(ErrorType::Malformed, detail)
    }

    pub(crate) fn unauthorized(detail: impl Into<String>) -> Self {
        Self::new(ErrorType::Unauthorized, detail)
    }

    pub(crate) fn not_found(what: &str) -> Self {
        Self::malformed(format!("{what} not found")).with_status(404)
    }

    pub(crate) fn internal(source: impl Into<BoxError>) -> Self {
        let mut error = Self::new(ErrorType::ServerInternal, "internal server error");
        error.source = Some(source.into());
        error
    }

    pub(crate) fn with_status(mut self, status: u16) -> Self {
        self.problem.status = Some(status);
        self
    }

    pub(crate) fn with_location(mut self, url: String) -> Self {
        self.location = Some(url);
        self
    }
}

/// The HTTP status code a problem type is reported with, unless the flow
/// says otherwise.
fn default_status(kind: &ErrorType) -> u16 {
    match kind {
        ErrorType::Unauthorized | ErrorType::UserActionRequired | ErrorType::OrderNotReady => 403,
        ErrorType::AlreadyReplaced => 409,
        ErrorType::RateLimited => 429,
        ErrorType::ServerInternal => 500,
        _ => 400,
    }
}

impl From<Problem> for Error {
    fn from(mut problem: Problem) -> Self {
        problem
            .status
            .get_or_insert_with(|| default_status(&problem.kind));
        Self {
            problem: Box::new(problem),
            location: None,
            source: None,
        }
    }
}

impl From<StoreError> for Error {
    fn from(error: StoreError) -> Self {
        Self::internal(error)
    }
}

impl From<CaError> for Error {
    fn from(error: CaError) -> Self {
        match error {
            CaError::Rejected(problem) => (*problem).into(),
            CaError::Failed(source) => Self::internal(source),
        }
    }
}
