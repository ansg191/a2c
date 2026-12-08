//! One handler per ACME resource, each a thin wrapper around the
//! [`Service`] method of the same name.

use std::sync::Arc;

use a2c_api::{
    AccountId, AuthorizationId, CaHandler, CertificateId, ChallengeId, ChallengeValidator, OrderId,
    Store,
};
use a2c_proto::ChallengeStatus;
use a2c_service::Service;
use axum::{
    extract::{Path, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};

use crate::{
    Jws,
    reply::{JSON, PEM_CHAIN, REPLAY_NONCE, Reply, insert_header, render, to_json},
};

type Shared<S, C, V> = State<Arc<Service<S, C, V>>>;

/// Adds a `Replay-Nonce` to every response to a POST that does not carry
/// one yet, error responses included (RFC 8555 Section 6.5).
pub async fn replay_nonce<S, C, V>(
    State(service): Shared<S, C, V>,
    request: Request,
    next: Next,
) -> Response
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let is_post = request.method() == Method::POST;
    let mut response = next.run(request).await;
    if is_post && !response.headers().contains_key(REPLAY_NONCE) {
        match service.new_nonce().await {
            Ok(nonce) => insert_header(&mut response, REPLAY_NONCE, &nonce),
            // The response stands without a nonce: the client fetches one
            // from newNonce.
            Err(error) => tracing::error!(
                error = %error,
                source = ?error.source,
                "failed to issue a nonce for a response",
            ),
        }
    }
    response
}

pub async fn directory<S, C, V>(State(service): Shared<S, C, V>) -> Response
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.directory();
    render(&response, Some(JSON), to_json(&response.body))
}

/// The newNonce resource (RFC 8555 Section 7.2): a nonce, which must not be
/// cached, and a link to the directory.
async fn new_nonce<S, C, V>(service: &Service<S, C, V>, status: StatusCode) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let nonce = service.new_nonce().await?;
    let mut response = status.into_response();
    insert_header(&mut response, REPLAY_NONCE, &nonce);
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    let index = format!("<{}>;rel=\"index\"", service.urls().directory());
    insert_header(&mut response, header::LINK, &index);
    Ok(response)
}

pub async fn new_nonce_get<S, C, V>(State(service): Shared<S, C, V>) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    new_nonce(&service, StatusCode::NO_CONTENT).await
}

pub async fn new_nonce_head<S, C, V>(State(service): Shared<S, C, V>) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    new_nonce(&service, StatusCode::OK).await
}

pub async fn new_account<S, C, V>(State(service): Shared<S, C, V>, Jws(jws): Jws) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.new_account(&jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn account<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.account(&AccountId::new(id), &jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn account_orders<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.account_orders(&AccountId::new(id), &jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn key_change<S, C, V>(State(service): Shared<S, C, V>, Jws(jws): Jws) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.key_change(&jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn new_order<S, C, V>(State(service): Shared<S, C, V>, Jws(jws): Jws) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.new_order(&jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn order<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.order(&OrderId::new(id), &jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn finalize<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.finalize(&OrderId::new(id), &jws).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn authorization<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service
        .authorization(&AuthorizationId::new(id), &jws)
        .await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

/// A challenge resource. A challenge left processing is validated on a
/// spawned task, after the client has its answer.
pub async fn challenge<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store + 'static,
    C: CaHandler + 'static,
    V: ChallengeValidator + 'static,
{
    let id = ChallengeId::new(id);
    let response = service.challenge(&id, &jws).await?;
    if response.body.status == ChallengeStatus::Processing {
        let service = Arc::clone(&service);
        tokio::spawn(async move {
            if let Err(error) = service.validate_challenge(&id).await {
                tracing::error!(
                    challenge = %id,
                    error = %error,
                    source = ?error.source,
                    "challenge validation failed",
                );
            }
        });
    }
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}

pub async fn certificate<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(id): Path<String>,
    Jws(jws): Jws,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.certificate(&CertificateId::new(id), &jws).await?;
    Ok(render(
        &response,
        Some(PEM_CHAIN),
        response.body.as_bytes().to_vec(),
    ))
}

pub async fn revoke_certificate<S, C, V>(State(service): Shared<S, C, V>, Jws(jws): Jws) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.revoke_certificate(&jws).await?;
    Ok(render(&response, None, Vec::new()))
}

pub async fn renewal_info<S, C, V>(
    State(service): Shared<S, C, V>,
    Path(cert_id): Path<String>,
) -> Reply
where
    S: Store,
    C: CaHandler,
    V: ChallengeValidator,
{
    let response = service.renewal_info(&cert_id).await?;
    Ok(render(&response, Some(JSON), to_json(&response.body)))
}
