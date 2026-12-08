//! Runs the same checks of the `Store` contract against every database whose
//! feature is enabled.
//!
//! SQLite and Turso run in memory or in a temporary file. The servers need a
//! database to talk to, so their tests pass without doing anything unless a
//! URL is given:
//!
//! - `A2C_TEST_POSTGRESQL_URL`, e.g.
//!   `postgresql://postgres:pw@localhost/postgres`
//! - `A2C_TEST_MYSQL_URL`, e.g. `mysql://root:pw@localhost/test`
//! - `A2C_TEST_MARIADB_URL`, e.g. `mariadb://root:pw@localhost/test`
//!
//! Each run creates its tables under a fresh name prefix and leaves them
//! behind, so point these at a throwaway database.

use std::sync::atomic::{AtomicU32, Ordering};

use a2c_api::{
    Account, AccountId, Authorization, AuthorizationId, Certificate, CertificateId, Challenge,
    ChallengeId, Order, OrderId, Revocation, Store, StoreError,
};
use a2c_proto::{
    AccountStatus, AuthorizationStatus, Base64Url, CertId, ChallengeStatus, ChallengeType,
    ErrorType, Identifier, Jwk, OrderStatus, Problem, RevocationReason, Timestamp,
};
use a2c_store_toasty::{ToastyStore, toasty::Db};

// --- Fixtures ---

/// A point in time with a sub-microsecond part, which the native timestamp
/// columns of some databases would round away.
fn at(second: i64) -> Timestamp {
    Timestamp::new(second, 123_456_789).unwrap()
}

fn account(id: &str, thumbprint: &str) -> Account {
    Account {
        id: AccountId::new(id),
        key: Jwk::Ec {
            crv: "P-256".to_owned(),
            x: Base64Url(vec![1; 32]),
            y: Base64Url(vec![2; 32]),
        },
        thumbprint: thumbprint.to_owned(),
        status: AccountStatus::Valid,
        contact: vec!["mailto:admin@example.org".to_owned()],
        terms_of_service_agreed: true,
        created_at: at(1_000),
    }
}

fn order(id: &str, account_id: &str, authorization_ids: &[&str]) -> Order {
    Order {
        id: OrderId::new(id),
        account_id: AccountId::new(account_id),
        status: OrderStatus::Pending,
        expires: at(5_000),
        identifiers: vec![
            Identifier::dns("example.org"),
            Identifier::dns("*.example.org"),
        ],
        not_before: None,
        not_after: None,
        error: None,
        authorization_ids: authorization_ids
            .iter()
            .copied()
            .map(AuthorizationId::new)
            .collect(),
        certificate_id: None,
        replaces: None,
        issuance_token: None,
        created_at: at(1_000),
    }
}

fn authorization(id: &str, account_id: &str, order_id: &str) -> Authorization {
    Authorization {
        id: AuthorizationId::new(id),
        account_id: AccountId::new(account_id),
        order_id: OrderId::new(order_id),
        identifier: Identifier::dns("example.org"),
        wildcard: false,
        status: AuthorizationStatus::Pending,
        expires: at(5_000),
    }
}

fn challenge(id: &str, authorization_id: &str, kind: ChallengeType) -> Challenge {
    Challenge {
        id: ChallengeId::new(id),
        authorization_id: AuthorizationId::new(authorization_id),
        kind,
        token: format!("token-{id}"),
        status: ChallengeStatus::Pending,
        validated: None,
        error: None,
    }
}

fn cert_id(serial: u8) -> CertId {
    CertId {
        key_identifier: Base64Url(vec![0xaa; 20]),
        serial: Base64Url(vec![0, serial]),
    }
}

fn certificate(id: &str, serial: u8) -> Certificate {
    Certificate {
        id: CertificateId::new(id),
        order_id: OrderId::new("order"),
        account_id: AccountId::new("account"),
        chain: vec![vec![serial; 700], vec![0x30, 0x82], vec![]],
        fingerprint: [serial; 32],
        cert_id: Some(cert_id(serial)),
        not_before: at(1_000),
        // "No well-defined expiration date" (RFC 5280 Section 4.1.2.5).
        not_after: Timestamp::MAX,
        issued_at: at(1_001),
        revocation: None,
        replaced_by: None,
    }
}

// --- The checks ---

async fn nonces(store: &ToastyStore) {
    store.insert_nonce("fresh", at(100)).await.unwrap();
    store.insert_nonce("stale", at(100)).await.unwrap();

    assert!(!store.consume_nonce("unknown", at(50)).await.unwrap());

    assert!(store.consume_nonce("fresh", at(50)).await.unwrap());
    assert!(!store.consume_nonce("fresh", at(50)).await.unwrap());

    // A nonce that expires exactly now is expired, and is removed even
    // though it was not accepted.
    assert!(!store.consume_nonce("stale", at(100)).await.unwrap());
    assert!(!store.consume_nonce("stale", at(50)).await.unwrap());

    // The nanoseconds decide between instants within one second.
    let expires = Timestamp::new(200, 500).unwrap();
    store.insert_nonce("early", expires).await.unwrap();
    store.insert_nonce("late", expires).await.unwrap();
    let just_before = Timestamp::new(200, 499).unwrap();
    assert!(store.consume_nonce("early", just_before).await.unwrap());
    assert_eq!(store.delete_expired_nonces(just_before).await.unwrap(), 0);
    assert_eq!(store.delete_expired_nonces(expires).await.unwrap(), 1);
    assert!(!store.consume_nonce("late", just_before).await.unwrap());

    store.insert_nonce("a", at(300)).await.unwrap();
    store.insert_nonce("b", at(301)).await.unwrap();
    store.insert_nonce("c", at(302)).await.unwrap();
    assert_eq!(store.delete_expired_nonces(at(301)).await.unwrap(), 2);
    assert!(store.consume_nonce("c", at(301)).await.unwrap());
}

/// Of many concurrent attempts to consume one nonce, exactly one succeeds.
async fn nonce_race(store: &ToastyStore) {
    for round in 0..5 {
        let nonce = format!("raced-{round}");
        store.insert_nonce(&nonce, at(100)).await.unwrap();

        let attempts: Vec<_> = (0..16)
            .map(|_| {
                let store = store.clone();
                let nonce = nonce.clone();
                tokio::spawn(async move { store.consume_nonce(&nonce, at(50)).await.unwrap() })
            })
            .collect();
        let mut accepted = 0;
        for attempt in attempts {
            accepted += u32::from(attempt.await.unwrap());
        }
        assert_eq!(accepted, 1);
    }
}

async fn accounts(store: &ToastyStore) {
    let alice = account("alice", "thumb-alice");
    store.insert_account(&alice).await.unwrap();
    assert_eq!(
        store.account(&alice.id).await.unwrap().as_ref(),
        Some(&alice)
    );
    assert_eq!(
        store
            .account_by_thumbprint("thumb-alice")
            .await
            .unwrap()
            .as_ref(),
        Some(&alice)
    );
    assert_eq!(
        store.account(&AccountId::new("nobody")).await.unwrap(),
        None
    );
    assert_eq!(store.account_by_thumbprint("nothing").await.unwrap(), None);

    // The thumbprint is unique among accounts.
    let impostor = account("impostor", "thumb-alice");
    assert!(matches!(
        store.insert_account(&impostor).await,
        Err(StoreError::Conflict)
    ));
    assert_eq!(store.account(&impostor.id).await.unwrap(), None);

    // Inserting an account that is already stored fails, but the row holding
    // the thumbprint is the account's own, so it is no conflict.
    assert!(matches!(
        store.insert_account(&alice).await,
        Err(StoreError::Backend(_))
    ));

    // Every field is replaced, and keeping one's own thumbprint is fine.
    let mut changed = Account {
        key: Jwk::Okp {
            crv: "Ed25519".to_owned(),
            x: Base64Url(vec![3; 32]),
        },
        status: AccountStatus::Deactivated,
        contact: Vec::new(),
        terms_of_service_agreed: false,
        created_at: at(2_000),
        ..alice.clone()
    };
    store.update_account(&changed).await.unwrap();
    assert_eq!(
        store.account(&alice.id).await.unwrap().as_ref(),
        Some(&changed)
    );

    // A key rollover moves the thumbprint, but not onto another account's.
    let bob = account("bob", "thumb-bob");
    store.insert_account(&bob).await.unwrap();
    changed.thumbprint = "thumb-bob".to_owned();
    assert!(matches!(
        store.update_account(&changed).await,
        Err(StoreError::Conflict)
    ));
    changed.thumbprint = "thumb-alice-2".to_owned();
    store.update_account(&changed).await.unwrap();
    assert_eq!(
        store.account_by_thumbprint("thumb-alice").await.unwrap(),
        None
    );
    assert_eq!(
        store
            .account_by_thumbprint("thumb-alice-2")
            .await
            .unwrap()
            .as_ref(),
        Some(&changed)
    );
    assert_eq!(store.account(&bob.id).await.unwrap().as_ref(), Some(&bob));

    assert!(matches!(
        store
            .update_account(&account("nobody", "thumb-nobody"))
            .await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(
        store.account_by_thumbprint("thumb-nobody").await.unwrap(),
        None
    );
}

async fn orders(store: &ToastyStore) {
    // The authorizations are handed over in another order than the one the
    // order lists them in, and the challenges of two authorizations
    // interleaved.
    let first = order("o-first", "carol", &["az-2", "az-1"]);
    let authorizations = [
        authorization("az-1", "carol", "o-first"),
        Authorization {
            identifier: Identifier::dns("example.org"),
            wildcard: true,
            ..authorization("az-2", "carol", "o-first")
        },
    ];
    let challenges = [
        challenge("ch-z", "az-1", ChallengeType::Http01),
        challenge("ch-y", "az-2", ChallengeType::Dns01),
        challenge("ch-x", "az-1", ChallengeType::Dns01),
        challenge("ch-w", "az-1", ChallengeType::from("future-01")),
    ];
    store
        .insert_order(&first, &authorizations, &challenges)
        .await
        .unwrap();

    assert_eq!(store.order(&first.id).await.unwrap().as_ref(), Some(&first));
    assert_eq!(store.order(&OrderId::new("none")).await.unwrap(), None);
    for authorization in &authorizations {
        assert_eq!(
            store
                .authorization(&authorization.id)
                .await
                .unwrap()
                .as_ref(),
            Some(authorization)
        );
    }
    for challenge in &challenges {
        assert_eq!(
            store.challenge(&challenge.id).await.unwrap().as_ref(),
            Some(challenge)
        );
    }
    assert_eq!(
        store
            .authorization(&AuthorizationId::new("none"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store.challenge(&ChallengeId::new("none")).await.unwrap(),
        None
    );

    // Authorizations come back as the order lists them, challenges as they
    // were inserted.
    let by_order = store.authorizations_by_order(&first.id).await.unwrap();
    assert_eq!(
        by_order,
        [authorizations[1].clone(), authorizations[0].clone()]
    );
    let by_authorization = store
        .challenges_by_authorization(&authorizations[0].id)
        .await
        .unwrap();
    assert_eq!(
        by_authorization,
        [
            challenges[0].clone(),
            challenges[2].clone(),
            challenges[3].clone()
        ]
    );
    assert!(
        store
            .authorizations_by_order(&OrderId::new("none"))
            .await
            .unwrap()
            .is_empty()
    );
    assert!(
        store
            .challenges_by_authorization(&AuthorizationId::new("none"))
            .await
            .unwrap()
            .is_empty()
    );

    // An order without authorizations is accepted too.
    let second = Order {
        created_at: at(900),
        ..order("o-second", "carol", &[])
    };
    store.insert_order(&second, &[], &[]).await.unwrap();
    let third = Order {
        created_at: Timestamp::new(900, 5).unwrap(),
        ..order("o-third", "carol", &[])
    };
    store.insert_order(&third, &[], &[]).await.unwrap();
    store
        .insert_order(&order("o-other", "dave", &[]), &[], &[])
        .await
        .unwrap();

    // Oldest first, whatever the order of insertion.
    assert_eq!(
        store
            .orders_by_account(&AccountId::new("carol"))
            .await
            .unwrap(),
        [third.id.clone(), second.id.clone(), first.id.clone()]
    );
    assert!(
        store
            .orders_by_account(&AccountId::new("nobody"))
            .await
            .unwrap()
            .is_empty()
    );

    // Every field of each object is replaced.
    let updated = Order {
        status: OrderStatus::Invalid,
        expires: at(6_000),
        identifiers: vec![Identifier::dns("example.net")],
        not_before: Some(at(10)),
        not_after: Some(at(20)),
        error: Some(Problem::new(ErrorType::Unauthorized, "no \"luck\"")),
        authorization_ids: vec![AuthorizationId::new("az-1")],
        certificate_id: Some(CertificateId::new("cert")),
        replaces: Some(cert_id(7)),
        issuance_token: Some("token".to_owned()),
        created_at: at(1_500),
        ..first.clone()
    };
    store.update_order(&updated).await.unwrap();
    assert_eq!(
        store.order(&first.id).await.unwrap().as_ref(),
        Some(&updated)
    );
    store.update_order(&first).await.unwrap();
    assert_eq!(store.order(&first.id).await.unwrap().as_ref(), Some(&first));

    let updated = Authorization {
        identifier: Identifier::dns("example.net"),
        wildcard: true,
        status: AuthorizationStatus::Valid,
        expires: at(7_000),
        ..authorizations[0].clone()
    };
    assert!(
        store
            .update_authorization(&updated, AuthorizationStatus::Pending)
            .await
            .unwrap()
    );
    assert_eq!(
        store.authorization(&updated.id).await.unwrap().as_ref(),
        Some(&updated)
    );

    // Updating a challenge keeps its place among the others.
    let updated = Challenge {
        kind: ChallengeType::TlsAlpn01,
        token: "other".to_owned(),
        status: ChallengeStatus::Invalid,
        validated: Some(at(3_000)),
        error: Some(Problem::new(ErrorType::Connection, "refused")),
        ..challenges[2].clone()
    };
    assert!(
        store
            .update_challenge(&updated, ChallengeStatus::Pending)
            .await
            .unwrap()
    );
    assert_eq!(
        store.challenge(&updated.id).await.unwrap().as_ref(),
        Some(&updated)
    );
    let by_authorization = store
        .challenges_by_authorization(&authorizations[0].id)
        .await
        .unwrap();
    assert_eq!(
        by_authorization,
        [challenges[0].clone(), updated, challenges[3].clone()]
    );

    assert!(matches!(
        store.update_order(&order("none", "carol", &[])).await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store
            .update_authorization(
                &authorization("none", "carol", "o-first"),
                AuthorizationStatus::Pending
            )
            .await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        store
            .update_challenge(
                &challenge("none", "az-1", ChallengeType::Http01),
                ChallengeStatus::Pending
            )
            .await,
        Err(StoreError::NotFound)
    ));
    assert_eq!(store.order(&OrderId::new("none")).await.unwrap(), None);
}

/// Challenges and authorizations are only written while they have the
/// status the writer expects, so of concurrent writers from the same status
/// exactly one gets through.
async fn compare_and_set(store: &ToastyStore) {
    let pending = authorization("cas-az", "carol", "cas-order");
    let first = challenge("cas-ch", "cas-az", ChallengeType::Http01);
    store
        .insert_order(
            &order("cas-order", "carol", &["cas-az"]),
            std::slice::from_ref(&pending),
            std::slice::from_ref(&first),
        )
        .await
        .unwrap();

    let valid = Authorization {
        status: AuthorizationStatus::Valid,
        ..pending.clone()
    };
    assert!(
        !store
            .update_authorization(&valid, AuthorizationStatus::Deactivated)
            .await
            .unwrap()
    );
    assert_eq!(
        store.authorization(&pending.id).await.unwrap().as_ref(),
        Some(&pending)
    );
    assert!(
        store
            .update_authorization(&valid, AuthorizationStatus::Pending)
            .await
            .unwrap()
    );
    assert!(
        !store
            .update_authorization(&pending, AuthorizationStatus::Pending)
            .await
            .unwrap()
    );
    assert_eq!(
        store.authorization(&pending.id).await.unwrap().as_ref(),
        Some(&valid)
    );

    let processing = Challenge {
        status: ChallengeStatus::Processing,
        ..first.clone()
    };
    assert!(
        !store
            .update_challenge(&processing, ChallengeStatus::Valid)
            .await
            .unwrap()
    );
    assert!(
        store
            .update_challenge(&processing, ChallengeStatus::Pending)
            .await
            .unwrap()
    );
    assert!(
        !store
            .update_challenge(&processing, ChallengeStatus::Pending)
            .await
            .unwrap()
    );
    assert_eq!(
        store.challenge(&first.id).await.unwrap().as_ref(),
        Some(&processing)
    );

    for round in 0..5 {
        let order_id = format!("cas-race-order-{round}");
        let authorization_id = format!("cas-race-az-{round}");
        let authorization = authorization(&authorization_id, "carol", &order_id);
        let challenge = challenge(
            &format!("cas-race-ch-{round}"),
            &authorization_id,
            ChallengeType::Http01,
        );
        store
            .insert_order(
                &order(&order_id, "carol", &[&authorization_id]),
                std::slice::from_ref(&authorization),
                std::slice::from_ref(&challenge),
            )
            .await
            .unwrap();

        let claims: Vec<_> = (0..16)
            .map(|_| {
                let store = store.clone();
                let processing = Challenge {
                    status: ChallengeStatus::Processing,
                    ..challenge.clone()
                };
                tokio::spawn(async move {
                    store
                        .update_challenge(&processing, ChallengeStatus::Pending)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut won = 0;
        for claim in claims {
            won += u32::from(claim.await.unwrap());
        }
        assert_eq!(won, 1);

        // Settling the authorization races the same way, whatever it is
        // settled to.
        let settles: Vec<_> = [AuthorizationStatus::Valid, AuthorizationStatus::Invalid]
            .into_iter()
            .cycle()
            .take(16)
            .map(|status| {
                let store = store.clone();
                let settled = Authorization {
                    status,
                    ..authorization.clone()
                };
                tokio::spawn(async move {
                    store
                        .update_authorization(&settled, AuthorizationStatus::Pending)
                        .await
                        .unwrap()
                })
            })
            .collect();
        let mut won = 0;
        for settle in settles {
            won += u32::from(settle.await.unwrap());
        }
        assert_eq!(won, 1);
    }
}

/// An order is stored with all of its authorizations and challenges or not
/// at all.
async fn order_insert_is_atomic(store: &ToastyStore) {
    store
        .insert_order(
            &order("o-taken", "erin", &["az-taken"]),
            &[authorization("az-taken", "erin", "o-taken")],
            &[challenge("ch-taken", "az-taken", ChallengeType::Http01)],
        )
        .await
        .unwrap();

    // The last challenge collides with one that exists.
    let result = store
        .insert_order(
            &order("o-new", "erin", &["az-new"]),
            &[authorization("az-new", "erin", "o-new")],
            &[
                challenge("ch-new", "az-new", ChallengeType::Http01),
                challenge("ch-taken", "az-new", ChallengeType::Dns01),
            ],
        )
        .await;
    assert!(matches!(result, Err(StoreError::Backend(_))));

    assert_eq!(store.order(&OrderId::new("o-new")).await.unwrap(), None);
    assert_eq!(
        store
            .authorization(&AuthorizationId::new("az-new"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store.challenge(&ChallengeId::new("ch-new")).await.unwrap(),
        None
    );
    assert_eq!(
        store
            .orders_by_account(&AccountId::new("erin"))
            .await
            .unwrap(),
        [OrderId::new("o-taken")]
    );
}

async fn housekeeping(store: &ToastyStore) {
    let ids = |mut ids: Vec<String>| {
        ids.sort();
        ids
    };

    let with = |id: &str, status: OrderStatus, expires: Timestamp, token: Option<&str>| Order {
        status,
        expires,
        issuance_token: token.map(str::to_owned),
        ..order(id, "frank", &[])
    };
    let now = Timestamp::new(4_000, 500).unwrap();
    let before = Timestamp::new(4_000, 499).unwrap();
    let after = Timestamp::new(4_000, 501).unwrap();
    for order in [
        with("h-pending-old", OrderStatus::Pending, before, None),
        with("h-pending-now", OrderStatus::Pending, now, None),
        with("h-pending-new", OrderStatus::Pending, after, None),
        with("h-ready-old", OrderStatus::Ready, at(1), None),
        with("h-processing-old", OrderStatus::Processing, at(1), None),
        with(
            "h-processing-token",
            OrderStatus::Processing,
            at(1),
            Some("t"),
        ),
        with("h-valid-old", OrderStatus::Valid, at(1), None),
        with("h-invalid-old", OrderStatus::Invalid, at(1), None),
        with("h-ready-token", OrderStatus::Ready, after, Some("t")),
    ] {
        store.insert_order(&order, &[], &[]).await.unwrap();
    }

    let expired = store.expired_orders(now).await.unwrap();
    assert_eq!(
        ids(expired.iter().map(|o| o.id.to_string()).collect()),
        ["h-pending-now", "h-pending-old", "h-ready-old"]
    );
    let awaiting = store.orders_awaiting_issuance().await.unwrap();
    assert_eq!(
        ids(awaiting.iter().map(|o| o.id.to_string()).collect()),
        ["h-processing-token"]
    );
    assert_eq!(
        awaiting[0],
        with(
            "h-processing-token",
            OrderStatus::Processing,
            at(1),
            Some("t")
        )
    );

    let with = |id: &str, status: AuthorizationStatus, expires: Timestamp| Authorization {
        status,
        expires,
        ..authorization(id, "frank", "h-holder")
    };
    let authorizations = [
        with("h-az-pending-old", AuthorizationStatus::Pending, before),
        with("h-az-pending-now", AuthorizationStatus::Pending, now),
        with("h-az-pending-new", AuthorizationStatus::Pending, after),
        with("h-az-valid-old", AuthorizationStatus::Valid, at(1)),
        with("h-az-expired-old", AuthorizationStatus::Expired, at(1)),
    ];
    store
        .insert_order(&order("h-holder", "frank", &[]), &authorizations, &[])
        .await
        .unwrap();

    let expired = store.expired_authorizations(now).await.unwrap();
    assert_eq!(
        ids(expired.iter().map(|a| a.id.to_string()).collect()),
        ["h-az-pending-now", "h-az-pending-old"]
    );

    // Once the server core has moved them on they are no longer reported.
    for mut authorization in expired {
        authorization.status = AuthorizationStatus::Expired;
        assert!(
            store
                .update_authorization(&authorization, AuthorizationStatus::Pending)
                .await
                .unwrap()
        );
    }
    assert!(store.expired_authorizations(now).await.unwrap().is_empty());
}

async fn certificates(store: &ToastyStore) {
    let first = certificate("c-1", 1);
    store.insert_certificate(&first).await.unwrap();
    // One without an Authority Key Identifier has no RFC 9773 identifier.
    let bare = Certificate {
        cert_id: None,
        chain: vec![vec![9; 10]],
        ..certificate("c-2", 2)
    };
    store.insert_certificate(&bare).await.unwrap();

    // The fingerprint is unique: the same certificate is not stored twice.
    let again = Certificate {
        id: CertificateId::new("c-again"),
        ..first.clone()
    };
    assert!(store.insert_certificate(&again).await.is_err());
    assert_eq!(store.certificate(&again.id).await.unwrap(), None);

    // So is the RFC 9773 identifier: a CA that repeats a serial is refused.
    let repeated_serial = Certificate {
        cert_id: first.cert_id.clone(),
        ..certificate("c-repeat", 3)
    };
    assert!(store.insert_certificate(&repeated_serial).await.is_err());
    assert_eq!(store.certificate(&repeated_serial.id).await.unwrap(), None);

    // Certificates without one do not collide with each other.
    let also_bare = Certificate {
        cert_id: None,
        ..certificate("c-bare-2", 4)
    };
    store.insert_certificate(&also_bare).await.unwrap();

    assert_eq!(
        store.certificate(&first.id).await.unwrap().as_ref(),
        Some(&first)
    );
    assert_eq!(
        store.certificate(&bare.id).await.unwrap().as_ref(),
        Some(&bare)
    );
    assert_eq!(
        store
            .certificate(&CertificateId::new("none"))
            .await
            .unwrap(),
        None
    );
    assert_eq!(
        store
            .certificate_by_fingerprint(&[1; 32])
            .await
            .unwrap()
            .as_ref(),
        Some(&first)
    );
    assert_eq!(
        store
            .certificate_by_fingerprint(&[2; 32])
            .await
            .unwrap()
            .as_ref(),
        Some(&bare)
    );
    assert_eq!(
        store.certificate_by_fingerprint(&[3; 32]).await.unwrap(),
        None
    );
    assert_eq!(
        store
            .certificate_by_cert_id(&cert_id(1))
            .await
            .unwrap()
            .as_ref(),
        Some(&first)
    );
    assert_eq!(
        store.certificate_by_cert_id(&cert_id(2)).await.unwrap(),
        None
    );

    let revoked = Certificate {
        revocation: Some(Revocation {
            revoked_at: at(2_000),
            reason: Some(RevocationReason::KeyCompromise),
        }),
        replaced_by: Some(OrderId::new("renewal")),
        ..first.clone()
    };
    store.update_certificate(&revoked).await.unwrap();
    assert_eq!(
        store.certificate(&first.id).await.unwrap().as_ref(),
        Some(&revoked)
    );

    // A revocation without a reason is still a revocation.
    let revoked = Certificate {
        revocation: Some(Revocation {
            revoked_at: at(2_500),
            reason: None,
        }),
        ..revoked
    };
    store.update_certificate(&revoked).await.unwrap();
    assert_eq!(
        store.certificate(&first.id).await.unwrap().as_ref(),
        Some(&revoked)
    );

    store.update_certificate(&first).await.unwrap();
    assert_eq!(
        store.certificate(&first.id).await.unwrap().as_ref(),
        Some(&first)
    );

    assert!(matches!(
        store.update_certificate(&certificate("none", 4)).await,
        Err(StoreError::NotFound)
    ));
}

/// Values at the size limits of what they hold, which are past the size of
/// a plain `VARCHAR` or `BLOB` column on MySQL.
async fn large_values(store: &ToastyStore) {
    // The longest DNS name: four labels of 63 characters, one of 61.
    let label = "a".repeat(63);
    let long_name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(long_name.len(), 253);
    let long_order = Order {
        identifiers: vec![Identifier::dns(&long_name)],
        ..order("o-long", "dave", &["az-long"])
    };
    let long_authorization = Authorization {
        identifier: Identifier::dns(&long_name),
        ..authorization("az-long", "dave", "o-long")
    };
    let long_challenge = challenge("ch-long", "az-long", ChallengeType::Http01);
    store
        .insert_order(
            &long_order,
            std::slice::from_ref(&long_authorization),
            std::slice::from_ref(&long_challenge),
        )
        .await
        .unwrap();
    assert_eq!(
        store.order(&long_order.id).await.unwrap().as_ref(),
        Some(&long_order)
    );
    assert_eq!(
        store
            .authorization(&long_authorization.id)
            .await
            .unwrap()
            .as_ref(),
        Some(&long_authorization)
    );

    // A chain past 64 KiB, as of a certificate with many long names.
    let big = Certificate {
        chain: vec![vec![0x30; 100 * 1024], vec![0x31; 2 * 1024]],
        ..certificate("c-big", 200)
    };
    store.insert_certificate(&big).await.unwrap();
    assert_eq!(
        store.certificate(&big.id).await.unwrap().as_ref(),
        Some(&big)
    );
}

async fn check(store: &ToastyStore) {
    nonces(store).await;
    nonce_race(store).await;
    accounts(store).await;
    orders(store).await;
    order_insert_is_atomic(store).await;
    compare_and_set(store).await;
    housekeeping(store).await;
    certificates(store).await;
    large_values(store).await;
}

// --- The databases ---

/// A name no other run or test has used.
fn unique(what: &str) -> String {
    static NEXT: AtomicU32 = AtomicU32::new(0);

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    format!("{what}_{nanos:x}_{n}_")
}

/// A store with freshly created tables in the database of the server at the
/// URL in the environment variable `variable`. `None` if it is not set.
#[allow(dead_code, reason = "unused without the feature of a database server")]
async fn server(variable: &str) -> Option<ToastyStore> {
    let Ok(url) = std::env::var(variable) else {
        eprintln!("{variable} is not set: skipping");
        return None;
    };
    let db = Db::builder()
        .models(ToastyStore::models())
        .table_name_prefix(&unique("a2c"))
        .connect(&url)
        .await
        .unwrap();
    let store = ToastyStore::new(db);
    store.push_schema().await.unwrap();
    Some(store)
}

#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_in_memory() {
    let store = ToastyStore::connect("sqlite::memory:").await.unwrap();
    assert!(store.migrate().await.unwrap() > 0);
    check(&store).await;
}

/// Migrating a database that is up to date changes nothing.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_migrate_twice() {
    let store = ToastyStore::connect("sqlite::memory:").await.unwrap();
    store.migrate().await.unwrap();
    assert_eq!(store.migrate().await.unwrap(), 0);
    check(&store).await;
}

/// The migrations create unprefixed tables, which a prefixed `Db` would not
/// find.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_migrate_prefixed() {
    let db = Db::builder()
        .models(ToastyStore::models())
        .table_name_prefix("a2c_")
        .connect("sqlite::memory:")
        .await
        .unwrap();
    let store = ToastyStore::new(db);
    assert!(store.migrate().await.unwrap_err().is_unsupported_feature());
}

/// Unlike an in-memory database, a file is open on several connections.
#[cfg(feature = "sqlite")]
#[tokio::test(flavor = "multi_thread")]
async fn sqlite_file() {
    let directory = std::env::temp_dir().join(unique("a2c_store_toasty"));
    std::fs::create_dir(&directory).unwrap();
    let url = format!("sqlite:{}", directory.join("store.db").display());

    let store = ToastyStore::connect(&url).await.unwrap();
    store.push_schema().await.unwrap();
    check(&store).await;

    // What was written is there for whoever opens the file next.
    drop(store);
    let store = ToastyStore::connect(&url).await.unwrap();
    assert!(
        store
            .account(&AccountId::new("bob"))
            .await
            .unwrap()
            .is_some()
    );

    drop(store);
    std::fs::remove_dir_all(&directory).unwrap();
}

#[cfg(feature = "turso")]
#[tokio::test(flavor = "multi_thread")]
async fn turso_in_memory() {
    let store = ToastyStore::connect("turso::memory:").await.unwrap();
    assert!(store.migrate().await.unwrap() > 0);
    check(&store).await;
}

#[cfg(feature = "postgresql")]
#[tokio::test(flavor = "multi_thread")]
async fn postgresql() {
    if let Some(store) = server("A2C_TEST_POSTGRESQL_URL").await {
        check(&store).await;
    }
}

#[cfg(feature = "mysql")]
#[tokio::test(flavor = "multi_thread")]
async fn mysql() {
    if let Some(store) = server("A2C_TEST_MYSQL_URL").await {
        check(&store).await;
    }
}

#[cfg(feature = "mariadb")]
#[tokio::test(flavor = "multi_thread")]
async fn mariadb() {
    if let Some(store) = server("A2C_TEST_MARIADB_URL").await {
        check(&store).await;
    }
}
