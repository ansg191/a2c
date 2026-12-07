//! Round-trips the JSON examples from the RFCs through the wire types.

use a2c_proto::*;
use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

/// Parses `json` as `T` and checks that serializing it gives `json` back, so
/// no field was dropped or renamed.
#[track_caller]
fn roundtrip<T: Serialize + DeserializeOwned>(json: Value) -> T {
    let parsed: T = serde_json::from_value(json.clone()).expect("deserialize");
    assert_eq!(serde_json::to_value(&parsed).expect("serialize"), json);
    parsed
}

#[test]
fn directory() {
    let dir: Directory = roundtrip(json!({
        "newNonce": "https://example.com/acme/new-nonce",
        "newAccount": "https://example.com/acme/new-account",
        "newOrder": "https://example.com/acme/new-order",
        "newAuthz": "https://example.com/acme/new-authz",
        "revokeCert": "https://example.com/acme/revoke-cert",
        "keyChange": "https://example.com/acme/key-change",
        "renewalInfo": "https://example.com/acme/renewal-info",
        "meta": {
            "termsOfService": "https://example.com/acme/terms/2017-5-30",
            "website": "https://www.example.com/",
            "caaIdentities": ["example.com"],
            "externalAccountRequired": true
        }
    }));
    assert!(dir.meta.unwrap().external_account_required);

    // Only the mandatory resources.
    roundtrip::<Directory>(json!({
        "newNonce": "https://example.com/acme/new-nonce",
        "newAccount": "https://example.com/acme/new-account",
        "newOrder": "https://example.com/acme/new-order",
        "revokeCert": "https://example.com/acme/revoke-cert",
        "keyChange": "https://example.com/acme/key-change"
    }));
}

#[test]
fn account() {
    let account: Account = roundtrip(json!({
        "status": "valid",
        "contact": ["mailto:cert-admin@example.org", "mailto:admin@example.org"],
        "termsOfServiceAgreed": true,
        "orders": "https://example.com/acme/orders/rzGoeA"
    }));
    assert_eq!(account.status, AccountStatus::Valid);

    roundtrip::<NewAccount>(json!({
        "termsOfServiceAgreed": true,
        "contact": ["mailto:admin@example.org"],
        "externalAccountBinding": {
            "protected": "eyJhbGciOiJIUzI1NiJ9",
            "payload": "e30",
            "signature": "AQID"
        }
    }));
    roundtrip::<NewAccount>(json!({ "onlyReturnExisting": true }));

    let deactivate: AccountUpdate = roundtrip(json!({ "status": "deactivated" }));
    assert_eq!(deactivate.contact, None);
    let clear: AccountUpdate = roundtrip(json!({ "contact": [] }));
    assert_eq!(clear.contact, Some(vec![]));
}

#[test]
fn order() {
    let order: Order = roundtrip(json!({
        "status": "valid",
        "expires": "2016-01-20T14:09:07.99Z",
        "identifiers": [
            { "type": "dns", "value": "www.example.org" },
            { "type": "ip", "value": "2001:db8::1" },
            { "type": "email", "value": "alexey@example.com" },
            { "type": "permanent-identifier", "value": "x" }
        ],
        "notBefore": "2016-01-01T00:00:00Z",
        "notAfter": "2016-01-08T00:00:00Z",
        "authorizations": ["https://example.com/acme/authz/PAniVnsZcis"],
        "finalize": "https://example.com/acme/order/TOlocE8rfgo/finalize",
        "certificate": "https://example.com/acme/cert/mAt3xBGaobw",
        "replaces": "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
    }));
    assert_eq!(order.identifiers[0], Identifier::dns("www.example.org"));
    assert_eq!(
        order.identifiers[1],
        Identifier::ip("2001:db8::1".parse().unwrap())
    );
    assert_eq!(
        order.identifiers[3].kind,
        IdentifierType::Other("permanent-identifier".into())
    );
    assert_eq!(
        order.replaces.unwrap().serial.0,
        [0x00, 0x87, 0x65, 0x43, 0x21]
    );

    roundtrip::<NewOrder>(json!({
        "identifiers": [{ "type": "dns", "value": "*.example.org" }],
        "replaces": "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE"
    }));
    roundtrip::<Finalize>(json!({ "csr": "MIIBPTCBxAIBADBFMQ" }));
}

#[test]
fn timestamps_with_offsets_are_accepted() {
    let order: NewOrder = serde_json::from_value(json!({
        "identifiers": [],
        "notBefore": "2016-01-01T01:00:00+01:00"
    }))
    .unwrap();
    assert_eq!(
        order.not_before.unwrap(),
        "2016-01-01T00:00:00Z".parse::<Timestamp>().unwrap()
    );
}

#[test]
fn authorization() {
    let authz: Authorization = roundtrip(json!({
        "identifier": { "type": "dns", "value": "example.org" },
        "status": "valid",
        "expires": "2015-03-01T14:09:07.99Z",
        "challenges": [
            {
                "type": "http-01",
                "url": "https://example.com/acme/chall/prV_B7yEyA4",
                "status": "valid",
                "validated": "2014-12-01T12:05:13.72Z",
                "token": "DGyRejmCefe7v4NfDGDKfA"
            },
            {
                "type": "tls-alpn-01",
                "url": "https://example.com/acme/chall/WrV_H87EyD3",
                "status": "pending",
                "token": "evaGxfADs6pSRb2LAv9IZf17Dt3juxGJ-PCt92wr-oA"
            },
            {
                "type": "email-reply-00",
                "url": "https://example.com/acme/chall/ABprV_B7yEyA4f",
                "status": "pending",
                "from": "acme-challenge+2i211oi1204310@example.com",
                "token": "DGyRejmCefe7v4NfDGDKfA"
            },
            {
                "type": "device-attest-01",
                "url": "https://example.com/acme/chall/x",
                "status": "invalid",
                "error": {
                    "type": "urn:ietf:params:acme:error:unauthorized",
                    "detail": "nope"
                }
            }
        ],
        "wildcard": true
    }));
    let kinds: Vec<_> = authz.challenges.iter().map(|c| c.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "http-01",
            "tls-alpn-01",
            "email-reply-00",
            "device-attest-01"
        ]
    );
    assert_eq!(authz.challenges[0].kind, ChallengeType::Http01);

    roundtrip::<AuthorizationUpdate>(json!({ "status": "deactivated" }));
    roundtrip::<NewAuthorization>(json!({
        "identifier": { "type": "dns", "value": "example.org" }
    }));
    roundtrip::<ChallengeResponse>(json!({}));
}

#[test]
fn unknown_status_is_rejected() {
    serde_json::from_value::<AuthorizationUpdate>(json!({ "status": "bogus" })).unwrap_err();
}

#[test]
fn problem() {
    let problem: Problem = roundtrip(json!({
        "type": "urn:ietf:params:acme:error:malformed",
        "detail": "Some of the identifiers requested were rejected",
        "subproblems": [
            {
                "type": "urn:ietf:params:acme:error:malformed",
                "detail": "Invalid underscore in DNS name \"_example.org\"",
                "identifier": { "type": "dns", "value": "_example.org" }
            },
            {
                "type": "urn:ietf:params:acme:error:rejectedIdentifier",
                "detail": "This CA will not issue for \"example.net\"",
                "identifier": { "type": "dns", "value": "example.net" }
            }
        ]
    }));
    assert_eq!(problem.kind, ErrorType::Malformed);
    assert_eq!(problem.subproblems[1].kind, ErrorType::RejectedIdentifier);
    assert_eq!(
        problem.to_string(),
        "urn:ietf:params:acme:error:malformed: Some of the identifiers requested were rejected"
    );

    let problem: Problem = roundtrip(json!({
        "type": "urn:ietf:params:acme:error:badSignatureAlgorithm",
        "status": 400,
        "algorithms": ["ES256", "EdDSA", "ML-DSA-65"]
    }));
    assert_eq!(
        problem.algorithms[2],
        SignatureAlgorithm::Other("ML-DSA-65".into())
    );

    // RFC 7807: a missing type means about:blank.
    let problem: Problem = serde_json::from_value(json!({ "title": "Not Found" })).unwrap();
    assert_eq!(problem.kind, ErrorType::AboutBlank);

    assert_eq!(
        serde_json::to_value(Problem::new(ErrorType::AlreadyReplaced, "gone")).unwrap(),
        json!({ "type": "urn:ietf:params:acme:error:alreadyReplaced", "detail": "gone" })
    );
}

#[test]
fn jws() {
    let header = json!({
        "alg": "ES256",
        "kid": "https://example.com/acme/acct/evOfKhNU60wg",
        "nonce": "5XJ1L3lEkMG7tR6pA00clA",
        "url": "https://example.com/acme/new-order"
    });
    let payload = json!({ "identifiers": [{ "type": "dns", "value": "example.org" }] });
    let b64 = |v: &Value| Base64Url(v.to_string().into_bytes()).encode();

    let jws: FlattenedJws = roundtrip(json!({
        "protected": b64(&header),
        "payload": b64(&payload),
        "signature": "H6ZXtGjTZyUnPeKn"
    }));
    assert!(!jws.is_post_as_get());
    assert_eq!(
        jws.signing_input(),
        format!("{}.{}", b64(&header), b64(&payload))
    );

    let decoded = jws.header().unwrap();
    assert_eq!(decoded.alg, SignatureAlgorithm::Es256);
    assert_eq!(
        decoded.key(),
        Some(JwsKey::Kid("https://example.com/acme/acct/evOfKhNU60wg"))
    );
    assert_eq!(serde_json::to_value(&decoded).unwrap(), header);
    assert_eq!(
        jws.payload::<NewOrder>().unwrap().identifiers,
        [Identifier::dns("example.org")]
    );

    let post_as_get = FlattenedJws {
        payload: String::new(),
        ..jws
    };
    assert!(post_as_get.is_post_as_get());
    assert!(matches!(
        post_as_get.payload::<Value>(),
        Err(JwsDecodeError::Json(_))
    ));
}

#[test]
fn protected_header_key_must_be_unambiguous() {
    let jwk = json!({ "kty": "OKP", "crv": "Ed25519", "x": "AQID" });
    let header = |extra: Value| -> ProtectedHeader {
        let mut h = json!({ "alg": "EdDSA", "url": "https://example.com/acme/new-account" });
        h.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        serde_json::from_value(h).unwrap()
    };

    assert!(matches!(
        header(json!({ "jwk": jwk })).key(),
        Some(JwsKey::Jwk(Jwk::Okp { .. }))
    ));
    assert_eq!(header(json!({})).key(), None);
    assert_eq!(header(json!({ "jwk": jwk, "kid": "x" })).key(), None);
}

#[test]
fn jwk() {
    roundtrip::<Jwk>(json!({ "kty": "OKP", "crv": "Ed25519", "x": "AQID" }));
    roundtrip::<KeyChange>(json!({
        "account": "https://example.com/acme/acct/evOfKhNU60wg",
        "oldKey": { "kty": "EC", "crv": "P-256", "x": "AQID", "y": "BAUG" }
    }));

    // Optional members are dropped and the thumbprint input is canonical.
    let rsa: Jwk = serde_json::from_value(json!({
        "kty": "RSA", "n": "0vx7agoebGcQSuuA", "e": "AQAB", "alg": "RS256", "kid": "2011-04-29"
    }))
    .unwrap();
    assert_eq!(
        rsa.thumbprint_input(),
        r#"{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuA"}"#
    );
    let ec = Jwk::Ec {
        crv: "P-256".into(),
        x: Base64Url(vec![1, 2, 3]),
        y: Base64Url(vec![4, 5, 6]),
    };
    assert_eq!(
        ec.thumbprint_input(),
        r#"{"crv":"P-256","kty":"EC","x":"AQID","y":"BAUG"}"#
    );

    serde_json::from_value::<Jwk>(json!({ "kty": "oct", "k": "AQID" })).unwrap_err();
}

#[test]
fn base64url_is_strict() {
    assert_eq!(Base64Url::decode("-_8").unwrap().0, [0xfb, 0xff]);
    Base64Url::decode("-_8=").unwrap_err(); // padding
    Base64Url::decode("+/8").unwrap_err(); // standard alphabet
    Base64Url::decode("-_9").unwrap_err(); // non-zero trailing bits
}

#[test]
fn revocation() {
    let revoke: RevokeCertificate = roundtrip(json!({
        "certificate": "MIIEDTCCAvegAwIBAgIRAP8",
        "reason": 4
    }));
    assert_eq!(revoke.reason, Some(RevocationReason::Superseded));
    roundtrip::<RevokeCertificate>(json!({ "certificate": "MIIEDTCCAvegAwIBAgIRAP8" }));

    for bad in [7, 11, 255] {
        serde_json::from_value::<RevokeCertificate>(json!({ "certificate": "", "reason": bad }))
            .unwrap_err();
    }
}

#[test]
fn renewal_info() {
    let info: RenewalInfo = roundtrip(json!({
        "suggestedWindow": {
            "start": "2025-01-02T04:00:00Z",
            "end": "2025-01-03T04:00:00Z"
        },
        "explanationURL": "https://acme.example.com/docs/ari"
    }));
    assert!(info.suggested_window.start < info.suggested_window.end);
}

#[test]
fn cert_id() {
    let id: CertId = "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE".parse().unwrap();
    assert_eq!(id.key_identifier.0.len(), 20);
    assert_eq!(id.serial.0, [0x00, 0x87, 0x65, 0x43, 0x21]);
    assert_eq!(id.to_string(), "aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE");

    for bad in [
        "",
        "aYhb",
        ".AIdlQyE",
        "aYhb.",
        "aYhb.AId.lQyE",
        "aYhb=.AIdlQyE",
    ] {
        bad.parse::<CertId>().unwrap_err();
    }
}
