//! Rendering [`a2c_service`] results as HTTP responses.

use a2c_proto::{ErrorType, Problem};
use a2c_service::{Error, Response};
use axum::{
    body::Body,
    http::{HeaderName, HeaderValue, StatusCode, header},
    response::IntoResponse,
};
use serde::Serialize;

pub const REPLAY_NONCE: HeaderName = HeaderName::from_static("replay-nonce");

pub const JSON: &str = "application/json";
const PROBLEM_JSON: &str = "application/problem+json";
pub const PEM_CHAIN: &str = "application/pem-certificate-chain";

/// The HTTP response a handler answers with.
pub type Reply = Result<axum::response::Response, Rejection>;

/// A refused or failed request, rendered as a problem document.
pub struct Rejection(pub Error);

impl Rejection {
    /// A problem found before the request reached the service.
    pub fn new(kind: ErrorType, detail: impl Into<String>, status: StatusCode) -> Self {
        let mut problem = Problem::new(kind, detail);
        problem.status = Some(status.as_u16());
        Self(problem.into())
    }
}

impl From<Error> for Rejection {
    fn from(error: Error) -> Self {
        Self(error)
    }
}

impl IntoResponse for Rejection {
    fn into_response(self) -> axum::response::Response {
        let error = self.0;
        let status =
            StatusCode::from_u16(error.status()).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        if status.is_server_error() {
            tracing::error!(error = %error, source = ?error.source, "ACME request failed");
        } else {
            tracing::debug!(error = %error, "ACME request refused");
        }
        let mut response = (
            status,
            [(header::CONTENT_TYPE, HeaderValue::from_static(PROBLEM_JSON))],
            to_json(&error.problem),
        )
            .into_response();
        if let Some(location) = error.location {
            insert_header(&mut response, header::LOCATION, &location);
        }
        response
    }
}

/// Builds the HTTP response for `response`, with `body` as its rendered body.
pub fn render<T>(
    response: &Response<T>,
    content_type: Option<&'static str>,
    body: Vec<u8>,
) -> axum::response::Response {
    let status = StatusCode::from_u16(response.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    let mut rendered = (status, Body::from(body)).into_response();
    if let Some(content_type) = content_type {
        rendered
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    }
    if let Some(location) = &response.location {
        insert_header(&mut rendered, header::LOCATION, location);
    }
    for link in &response.links {
        append_header(
            &mut rendered,
            header::LINK,
            &format!("<{}>;rel=\"{}\"", link.url, link.rel),
        );
    }
    if let Some(delay) = response.retry_after {
        // Rounded up, so that a client never comes back too early.
        let seconds = delay.as_secs() + u64::from(delay.subsec_nanos() > 0);
        rendered
            .headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from(seconds));
    }
    rendered
}

pub fn to_json<T: Serialize + ?Sized>(value: &T) -> Vec<u8> {
    // The protocol types serialize to JSON without fail: they are plain
    // data with string keys.
    serde_json::to_vec(value).expect("ACME objects serialize to JSON")
}

/// Sets a header whose value comes from the service. URLs built from the
/// configured base URL are valid header values; anything else is dropped
/// rather than failing the whole response.
pub fn insert_header(response: &mut axum::response::Response, name: HeaderName, value: &str) {
    match HeaderValue::from_str(value) {
        Ok(value) => {
            response.headers_mut().insert(name, value);
        }
        Err(_) => tracing::warn!(header = %name, value, "dropped an invalid header value"),
    }
}

fn append_header(response: &mut axum::response::Response, name: HeaderName, value: &str) {
    match HeaderValue::from_str(value) {
        Ok(value) => {
            response.headers_mut().append(name, value);
        }
        Err(_) => tracing::warn!(header = %name, value, "dropped an invalid header value"),
    }
}
