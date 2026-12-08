//! The body of an ACME POST.

use a2c_proto::{ErrorType, FlattenedJws};
use axum::{
    body::Bytes,
    extract::{FromRequest, Request, rejection::BytesRejection},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

use crate::reply::Rejection;

const JOSE_JSON: &str = "application/jose+json";

/// Extracts the flattened JWS an ACME POST carries (RFC 8555 Section 6.2).
#[derive(Debug, Clone)]
pub struct Jws(pub FlattenedJws);

/// Why a request carries no usable [`Jws`]. Answered with a problem
/// document.
#[derive(Debug, thiserror::Error)]
pub enum JwsRejection {
    /// The `Content-Type` is not `application/jose+json` (415).
    #[error("the request body must be {JOSE_JSON}")]
    UnsupportedMediaType,
    /// The body could not be read, e.g. because it is too large.
    #[error(transparent)]
    Body(#[from] BytesRejection),
    /// The body is not a flattened JWS (400).
    #[error("the request body is not a flattened JWS: {0}")]
    NotJws(#[from] serde_json::Error),
}

impl From<JwsRejection> for Rejection {
    fn from(rejection: JwsRejection) -> Self {
        let detail = rejection.to_string();
        let status = match &rejection {
            JwsRejection::UnsupportedMediaType => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            JwsRejection::Body(error) => error.status(),
            JwsRejection::NotJws(_) => StatusCode::BAD_REQUEST,
        };
        Self::new(ErrorType::Malformed, detail, status)
    }
}

impl IntoResponse for JwsRejection {
    fn into_response(self) -> Response {
        Rejection::from(self).into_response()
    }
}

impl<S: Send + Sync> FromRequest<S> for Jws {
    type Rejection = JwsRejection;

    async fn from_request(request: Request, state: &S) -> Result<Self, Self::Rejection> {
        let content_type = request
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        if !is_jose_json(content_type) {
            return Err(JwsRejection::UnsupportedMediaType);
        }
        let body = Bytes::from_request(request, state).await?;
        Ok(Self(serde_json::from_slice(&body)?))
    }
}

/// Whether a `Content-Type` is `application/jose+json`, parameters and case
/// aside.
fn is_jose_json(content_type: &str) -> bool {
    let essence = content_type.split(';').next().unwrap_or_default().trim();
    essence.eq_ignore_ascii_case(JOSE_JSON)
}

#[cfg(test)]
mod tests {
    use super::is_jose_json;

    #[test]
    fn content_type() {
        assert!(is_jose_json("application/jose+json"));
        assert!(is_jose_json("Application/JOSE+JSON"));
        assert!(is_jose_json("application/jose+json; charset=utf-8"));
        assert!(!is_jose_json("application/json"));
        assert!(!is_jose_json("application/jose"));
        assert!(!is_jose_json(""));
    }
}
