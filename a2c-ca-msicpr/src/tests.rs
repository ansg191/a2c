use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
};

use a2c_proto::{Identifier, Timestamp};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, CustomExtension, DnType,
    ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, PublicKeyData as _, SanType,
};
use sspi::{
    BufferType, CredentialUse, DataRepresentation, SecurityBuffer, SecurityStatus,
    ServerRequestFlags, Sspi as _, SspiImpl as _,
};
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::{TcpListener, TcpStream},
};

use super::*;
use crate::rpc::{
    AuthTrailer, EPM_INTERFACE, Pdu, PduType, REQUEST_HEADER_LEN, TRAILER_HEADER_LEN, decrypt,
    encrypt, flags,
    ndr::{REFERENT, Reader, Writer},
};

/// 2026-12-08T00:00:00Z.
const NOW: Timestamp = Timestamp::constant(1_796_688_000, 0);
const USERNAME: &str = "svc-a2c";
const DOMAIN: &str = "CORP";
const PASSWORD: &str = "correct horse";
const CA_NAME: &str = "Corp Issuing CA";
const TEMPLATE: &str = "AcmeWebServer";
/// Large enough for a response to take several fragments.
const FRAGMENT_STUB: usize = 512;
/// The security provider ID of NTLM.
const NTLM: u8 = 10;
const NTLM_TOKEN_LEN: usize = 16;

/// How the fake CA answers a call.
enum Reply {
    Results(Vec<u8>),
    /// The results without encryption or signature.
    Unprotected(Vec<u8>),
    /// The results, changed after they were signed.
    Tampered(Vec<u8>),
    Fault(u32),
    /// Nothing at all.
    Silence,
}

/// A CA host: the endpoint mapper and `ICertPassage` on one port, the
/// latter requiring NTLM and encryption.
struct FakeCa {
    port: u16,
    calls: Arc<Mutex<Vec<Vec<u8>>>>,
}

impl FakeCa {
    async fn start(replies: impl IntoIterator<Item = Reply>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut replies: VecDeque<_> = replies.into_iter().collect();
        let recorded = Arc::clone(&calls);
        tokio::spawn(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                serve(stream, port, &mut replies, &recorded).await;
            }
        });
        Self { port, calls }
    }

    fn builder_with(&self, password: &str) -> MsicprCaBuilder {
        MsicprCa::builder("127.0.0.1", CA_NAME, TEMPLATE, ntlm(password))
            .endpoint_mapper_port(self.port)
    }

    fn client(&self) -> MsicprCa {
        self.builder_with(PASSWORD).build().unwrap()
    }

    /// The arguments of the calls so far.
    fn calls(&self) -> Vec<Vec<u8>> {
        self.calls.lock().unwrap().clone()
    }
}

fn ntlm(password: &str) -> Credentials {
    Credentials::Ntlm {
        username: USERNAME.to_owned(),
        domain: DOMAIN.to_owned(),
        password: password.to_owned(),
    }
}

/// Serves one connection, until the client is done with it.
async fn serve(
    mut stream: TcpStream,
    port: u16,
    replies: &mut VecDeque<Reply>,
    calls: &Mutex<Vec<Vec<u8>>>,
) {
    let bind = read_pdu(&mut stream).await.unwrap();
    assert_eq!(bind.kind(), Some(PduType::Bind));
    // Behind the fragment sizes, the association group and the counts.
    let interface = &bind.body()[16..32];
    if interface == EPM_INTERFACE.uuid {
        answer_bind(&mut stream, &bind, None).await;
        let request = read_pdu(&mut stream).await.unwrap();
        let results = endpoint(port);
        send_results(&mut stream, request.call_id(), &results, None, false).await;
        return;
    }
    assert_eq!(interface, icpr::INTERFACE.uuid);

    let mut context = sspi::Ntlm::new();
    let token = accept(&mut context, bind.trailer().unwrap().token);
    answer_bind(&mut stream, &bind, Some(token)).await;
    let auth3 = read_pdu(&mut stream).await.unwrap();
    assert_eq!(auth3.kind(), Some(PduType::Auth3));
    accept(&mut context, auth3.trailer().unwrap().token);

    let mut arguments = Vec::new();
    let call_id = loop {
        let mut request = read_pdu(&mut stream).await.unwrap();
        assert_eq!(request.kind(), Some(PduType::Request));
        let parts = request.parts_mut().expect("the request is protected");
        if decrypt(&mut context, parts, true).is_err() {
            send_fault(&mut stream, request.call_id(), 5).await;
            return;
        }
        arguments.extend_from_slice(request.stub().unwrap());
        if request.flags() & flags::LAST != 0 {
            break request.call_id();
        }
    };
    calls.lock().unwrap().push(arguments);

    match replies.pop_front().expect("a call more than expected") {
        Reply::Results(results) => {
            send_results(&mut stream, call_id, &results, Some(&mut context), false).await;
        }
        Reply::Tampered(results) => {
            send_results(&mut stream, call_id, &results, Some(&mut context), true).await;
        }
        Reply::Unprotected(results) => {
            send_results(&mut stream, call_id, &results, None, false).await;
        }
        Reply::Fault(status) => send_fault(&mut stream, call_id, status).await,
        Reply::Silence => {
            // Until the client gives up.
            let _ = stream.read_u8().await;
        }
    }
}

/// The server's step of NTLM. A wrong password only shows in the messages
/// that follow.
fn accept(context: &mut sspi::Ntlm, token: Vec<u8>) -> Vec<u8> {
    let identity = AuthIdentity {
        username: Username::new(USERNAME, Some(DOMAIN)).unwrap(),
        password: PASSWORD.to_owned().into(),
    };
    let mut credentials = context
        .acquire_credentials_handle()
        .with_credential_use(CredentialUse::Inbound)
        .with_auth_data(&identity)
        .execute(context)
        .unwrap()
        .credentials_handle;
    let mut input = [SecurityBuffer::new(token, BufferType::Token)];
    let mut output = [SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let builder = context
        .accept_security_context()
        .with_credentials_handle(&mut credentials)
        .with_context_requirements(ServerRequestFlags::ALLOCATE_MEMORY)
        .with_target_data_representation(DataRepresentation::Native)
        .with_input(&mut input)
        .with_output(&mut output);
    let status = context
        .accept_security_context_impl(builder)
        .unwrap()
        .resolve_to_result()
        .unwrap()
        .status;
    if status != SecurityStatus::ContinueNeeded {
        // Fails for a wrong password, as will the messages.
        let _ = context.complete_auth_token(&mut output);
    }
    let [output] = output;
    output.buffer
}

async fn read_pdu(stream: &mut TcpStream) -> Option<Pdu> {
    let mut header = [0; 16];
    stream.read_exact(&mut header).await.ok()?;
    let mut bytes = vec![0; Pdu::length(&header).unwrap()];
    bytes[..16].copy_from_slice(&header);
    stream.read_exact(&mut bytes[16..]).await.ok()?;
    Some(Pdu::from_bytes(bytes).unwrap())
}

async fn send(stream: &mut TcpStream, pdu: &Pdu) {
    stream.write_all(pdu.as_bytes()).await.unwrap();
}

async fn answer_bind(stream: &mut TcpStream, bind: &Pdu, token: Option<Vec<u8>>) {
    let mut body = bind.body()[..4].to_vec(); // fragment sizes
    body.extend_from_slice(&[1, 0, 0, 0]); // association group
    body.extend_from_slice(&[4, 0, b'1', b'3', b'5', 0, 0, 0]); // address
    body.extend_from_slice(&[1, 0, 0, 0, 0, 0, 0, 0]); // accepted
    body.extend_from_slice(&bind.body()[bind.body().len() - 20..]); // NDR
    let trailer = token.map(|token| AuthTrailer {
        provider: NTLM,
        padding: 0,
        token,
    });
    let pdu = Pdu::new(
        PduType::BindAck,
        bind.flags(),
        bind.call_id(),
        &body,
        trailer.as_ref(),
    );
    send(stream, &pdu.unwrap()).await;
}

async fn send_fault(stream: &mut TcpStream, call_id: u32, status: u32) {
    let mut body = vec![0; 8];
    body.extend_from_slice(&status.to_le_bytes());
    body.extend_from_slice(&[0; 4]);
    let whole = flags::FIRST | flags::LAST;
    let pdu = Pdu::new(PduType::Fault, whole, call_id, &body, None).unwrap();
    send(stream, &pdu).await;
}

/// Sends a response, in fragments and protected if there is a `context`.
async fn send_results(
    stream: &mut TcpStream,
    call_id: u32,
    results: &[u8],
    mut context: Option<&mut sspi::Ntlm>,
    tamper: bool,
) {
    let chunks: Vec<_> = results.chunks(FRAGMENT_STUB).collect();
    for (index, chunk) in chunks.iter().enumerate() {
        let mut position = 0;
        if index == 0 {
            position |= flags::FIRST;
        }
        if index == chunks.len() - 1 {
            position |= flags::LAST;
        }
        let mut body = vec![0; 8];
        body.extend_from_slice(chunk);
        let Some(context) = context.as_deref_mut() else {
            let pdu = Pdu::new(PduType::Response, position, call_id, &body, None).unwrap();
            send(stream, &pdu).await;
            continue;
        };
        let padding = chunk.len().next_multiple_of(16) - chunk.len();
        body.resize(body.len() + padding, 0);
        let trailer = AuthTrailer {
            provider: NTLM,
            padding: padding.try_into().unwrap(),
            token: vec![0; NTLM_TOKEN_LEN],
        };
        let mut pdu =
            Pdu::new(PduType::Response, position, call_id, &body, Some(&trailer)).unwrap();
        encrypt(context, pdu.parts_mut().unwrap(), true).unwrap();
        let mut bytes = pdu.as_bytes().to_vec();
        if tamper {
            bytes[REQUEST_HEADER_LEN] ^= 1;
        }
        assert!(bytes.len() > REQUEST_HEADER_LEN + TRAILER_HEADER_LEN);
        stream.write_all(&bytes).await.unwrap();
    }
}

/// What the endpoint mapper answers: one tower, whose TCP floor has `port`.
fn endpoint(port: u16) -> Vec<u8> {
    let mut tower = vec![1, 0, 1, 0, 7, 2, 0];
    tower.extend_from_slice(&port.to_be_bytes());
    let mut writer = Writer::new();
    writer.bytes(&[0; 20]); // entry handle
    for value in [1, 4, 0, 1, REFERENT] {
        writer.u32(value);
    }
    writer.len(tower.len());
    writer.len(tower.len());
    writer.bytes(&tower);
    writer.u32(0);
    writer.into_bytes()
}

/// What `CertServerRequest` returns.
struct Results {
    request_id: u32,
    disposition: u32,
    chain: Vec<u8>,
    certificate: Vec<u8>,
    message: &'static str,
    status: u32,
}

impl Results {
    fn new(disposition: u32, message: &'static str) -> Self {
        Self {
            request_id: 42,
            disposition,
            chain: Vec::new(),
            certificate: Vec::new(),
            message,
            status: 0,
        }
    }

    fn issued(certificate: Vec<u8>, chain: Vec<u8>) -> Self {
        Self {
            chain,
            certificate,
            ..Self::new(3, "Issued")
        }
    }

    fn marshal(&self) -> Vec<u8> {
        let message: Vec<u8> = self
            .message
            .encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut writer = Writer::new();
        writer.u32(self.request_id);
        writer.u32(self.disposition);
        for blob in [&self.chain, &self.certificate, &message] {
            writer.len(blob.len());
            if blob.is_empty() {
                writer.u32(0);
            } else {
                writer.u32(REFERENT);
                writer.len(blob.len());
                writer.bytes(blob);
            }
        }
        writer.u32(self.status);
        writer.into_bytes()
    }

    fn reply(&self) -> Reply {
        Reply::Results(self.marshal())
    }
}

/// The certificates of a two-tier CA and one it issued.
struct Pki {
    root: Vec<u8>,
    issuing: Vec<u8>,
    leaf: Vec<u8>,
}

fn pki() -> Pki {
    let ca = |name: &str| {
        let mut params = CertificateParams::default();
        params.distinguished_name.push(DnType::CommonName, name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params.use_authority_key_identifier_extension = true;
        params
    };
    let root =
        CertifiedIssuer::self_signed(ca("Corp Root CA"), KeyPair::generate().unwrap()).unwrap();
    let issuing =
        CertifiedIssuer::signed_by(ca(CA_NAME), KeyPair::generate().unwrap(), &root).unwrap();
    let mut params = CertificateParams::new(vec!["example.org".to_owned()]).unwrap();
    params.use_authority_key_identifier_extension = true;
    let leaf = params
        .signed_by(&KeyPair::generate().unwrap(), &issuing)
        .unwrap();
    Pki {
        root: root.der().to_vec(),
        issuing: issuing.der().to_vec(),
        leaf: leaf.der().to_vec(),
    }
}

fn der(tag: u8, contents: &[&[u8]]) -> Vec<u8> {
    let contents = contents.concat();
    let mut out = vec![tag, 0x82];
    out.extend_from_slice(&u16::try_from(contents.len()).unwrap().to_be_bytes());
    out.extend_from_slice(&contents);
    out
}

/// A degenerate `SignedData` that only carries certificates.
fn cms(certificates: &[&[u8]]) -> Vec<u8> {
    let signed_data_oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
    let data_oid = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01";
    let signed_data = der(
        0x30,
        &[
            &[2, 1, 1],
            &der(0x31, &[]),
            &der(0x30, &[data_oid]),
            &der(0xa0, certificates),
            &der(0x31, &[]),
        ],
    );
    der(0x30, &[signed_data_oid, &der(0xa0, &[&signed_data])])
}

fn csr_from(params: &CertificateParams) -> Vec<u8> {
    let key = KeyPair::generate().unwrap();
    params.serialize_request(&key).unwrap().der().to_vec()
}

fn csr_params() -> CertificateParams {
    CertificateParams::new(vec!["example.org".to_owned()]).unwrap()
}

fn request() -> IssuanceRequest {
    request_for(csr_from(&csr_params()))
}

fn request_for(csr: Vec<u8>) -> IssuanceRequest {
    IssuanceRequest {
        order_id: "order".into(),
        account_id: "account".into(),
        identifiers: vec![Identifier::dns("example.org")],
        csr,
        not_before: None,
        not_after: None,
        now: NOW,
    }
}

fn rejection<T: std::fmt::Debug>(result: Result<T, CaError>) -> Problem {
    match result {
        Err(CaError::Rejected(problem)) => *problem,
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// The error and its sources.
fn failure<T: std::fmt::Debug>(result: Result<T, CaError>) -> String {
    let error = match result {
        Err(CaError::Failed(error)) => error,
        other => panic!("expected a failure, got {other:?}"),
    };
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text = format!("{text}: {cause}");
        source = cause.source();
    }
    text
}

#[tokio::test]
async fn issues() {
    let Pki {
        root,
        issuing,
        leaf,
    } = pki();
    // CAs give no order to the certificates.
    let chain = cms(&[&root, &leaf, &issuing]);
    let results = Results::issued(leaf.clone(), chain);
    assert!(results.marshal().len() > 2 * FRAGMENT_STUB);
    let fake = FakeCa::start([results.reply()]).await;

    let request = request();
    let issuance = fake.client().issue(&request).await.unwrap();
    assert_eq!(issuance, Issuance::Issued(vec![leaf, issuing, root]));
    assert_eq!(
        fake.calls(),
        [icpr::submit(CA_NAME, TEMPLATE, &request.csr)]
    );
}

#[tokio::test]
async fn large_request_is_fragmented() {
    let mut params = csr_params();
    for index in 0..400 {
        let name = format!("host-{index}.example.org").try_into().unwrap();
        params.subject_alt_names.push(SanType::DnsName(name));
    }
    let request = request_for(csr_from(&params));
    assert!(request.csr.len() > 6000);
    let fake = FakeCa::start([Results::new(5, "Taken Under Submission").reply()]).await;
    fake.client().issue(&request).await.unwrap();
    assert_eq!(
        fake.calls(),
        [icpr::submit(CA_NAME, TEMPLATE, &request.csr)]
    );
}

#[tokio::test]
async fn pending_until_approved() {
    let Pki { issuing, leaf, .. } = pki();
    let pending = Results::new(5, "Taken Under Submission");
    let issued = Results::issued(leaf.clone(), cms(&[&issuing]));
    let fake = FakeCa::start([pending.reply(), pending.reply(), issued.reply()]).await;
    let ca = fake.client();

    let token = "42".to_owned();
    let issuance = ca.issue(&request()).await.unwrap();
    assert_eq!(issuance, Issuance::Pending(token.clone()));
    let issuance = ca.poll(&token).await.unwrap();
    assert_eq!(issuance, Issuance::Pending(token.clone()));
    let issuance = ca.poll(&token).await.unwrap();
    assert_eq!(issuance, Issuance::Issued(vec![leaf, issuing]));
    let calls = fake.calls();
    assert_eq!(calls[1], icpr::inspect(CA_NAME, 42));
    assert_eq!(calls[2], calls[1]);
    // The request ID, after the flags and the CA's name.
    let mut reader = Reader::new(&calls[1]);
    reader.bytes(4 + 16 + 2 * (CA_NAME.len() + 1)).unwrap();
    assert_eq!(reader.u32().unwrap(), 42);

    assert!(failure(ca.poll("x").await).contains("not a request ID"));
}

#[tokio::test]
async fn denials_are_rejections() {
    for (disposition, kind) in [
        (2, ErrorType::Unauthorized),
        (0x8009_4014, ErrorType::Unauthorized),
        (0x8009_4811, ErrorType::BadPublicKey),
        (0x8009_4001, ErrorType::BadCsr),
    ] {
        let fake = FakeCa::start([Results::new(disposition, "Denied by CORP\\alice").reply()]);
        let problem = rejection(fake.await.client().issue(&request()).await);
        assert_eq!(problem.kind, kind, "{disposition:#x}");
        // What the CA says is for the operator alone.
        assert!(!problem.to_string().contains("alice"), "{problem}");
    }
}

#[tokio::test]
async fn other_dispositions_are_failures() {
    // CERTSRV_E_UNSUPPORTED_CERT_TYPE.
    let unsupported = Results::new(0x8009_4800, "Denied by Policy Module");
    let without_certificate = Results::issued(Vec::new(), Vec::new());
    let mut failed = Results::new(0, "");
    failed.status = 0x8007_0057;
    let fake = FakeCa::start([
        unsupported.reply(),
        without_certificate.reply(),
        failed.reply(),
    ])
    .await;
    let ca = fake.client();
    let text = failure(ca.issue(&request()).await);
    assert!(
        text.contains("0x80094800: Denied by Policy Module"),
        "{text}"
    );
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("without returning the certificate"), "{text}");
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("0x80070057"), "{text}");
}

#[tokio::test]
async fn completes_the_chain_from_the_configured_one() {
    let Pki {
        root,
        issuing,
        leaf,
    } = pki();
    let unrelated = pki().issuing;
    let fake = FakeCa::start([
        // No chain, garbage, and nothing but the certificate itself.
        Results::issued(leaf.clone(), Vec::new()).reply(),
        Results::issued(leaf.clone(), b"garbage".to_vec()).reply(),
        Results::issued(leaf.clone(), cms(&[&leaf])).reply(),
    ])
    .await;
    let ca = fake
        .builder_with(PASSWORD)
        // The other CA has the same name but another key.
        .chain(vec![unrelated, root.clone(), issuing.clone()])
        .build()
        .unwrap();
    for _ in 0..3 {
        assert_eq!(
            ca.issue(&request()).await.unwrap(),
            Issuance::Issued(vec![leaf.clone(), issuing.clone(), root.clone()])
        );
    }
}

#[tokio::test]
async fn a_lone_certificate_is_still_issued() {
    let leaf = pki().leaf;
    let fake = FakeCa::start([Results::issued(leaf.clone(), Vec::new()).reply()]).await;
    assert_eq!(
        fake.client().issue(&request()).await.unwrap(),
        Issuance::Issued(vec![leaf])
    );
}

#[tokio::test]
async fn responses_must_be_protected() {
    let results = Results::new(5, "Taken Under Submission").marshal();
    let fake = FakeCa::start([
        Reply::Unprotected(results.clone()),
        Reply::Tampered(results),
    ])
    .await;
    let ca = fake.client();
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("unprotected"), "{text}");
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("failed to protect a message"), "{text}");
}

#[tokio::test]
async fn wrong_password_is_a_failure() {
    let fake = FakeCa::start([]).await;
    let ca = fake.builder_with("wrong").build().unwrap();
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("access denied"), "{text}");
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn faults_silence_and_no_server_are_failures() {
    let fake = FakeCa::start([Reply::Fault(5), Reply::Silence]).await;
    let ca = fake.client();
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("0x00000005 (access denied)"), "{text}");

    let ca = fake
        .builder_with(PASSWORD)
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains("did not answer within 500ms"), "{text}");

    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let ca = MsicprCa::builder("127.0.0.1", CA_NAME, TEMPLATE, ntlm(PASSWORD))
        .endpoint_mapper_port(port)
        .build()
        .unwrap();
    let text = failure(ca.issue(&request()).await);
    assert!(text.contains(&format!("127.0.0.1:{port}")), "{text}");
}

/// Refused requests never get to the CA, which would fail the test.
#[tokio::test]
async fn refuses_a_requested_validity() {
    let fake = FakeCa::start([]).await;
    let ca = fake.client();
    for (not_before, not_after) in [(Some(NOW), None), (None, Some(NOW))] {
        let request = IssuanceRequest {
            not_before,
            not_after,
            ..request()
        };
        let problem = rejection(ca.issue(&request).await);
        assert_eq!(problem.kind, ErrorType::Malformed);
    }
    assert!(fake.calls().is_empty());
}

#[tokio::test]
async fn cannot_revoke() {
    let fake = FakeCa::start([]).await;
    let problem = rejection(fake.client().revoke(b"certificate", None).await);
    assert_eq!(problem.kind, ErrorType::ServerInternal);
}

#[test]
fn accepts_ordinary_csrs() {
    csr::check(&csr_from(&csr_params())).unwrap();

    let mut params = csr_params();
    params
        .distinguished_name
        .push(DnType::CommonName, "example.org");
    params
        .subject_alt_names
        .push(SanType::IpAddress([192, 0, 2, 1].into()));
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![
        ExtendedKeyUsagePurpose::ServerAuth,
        ExtendedKeyUsagePurpose::ClientAuth,
    ];
    // Must-Staple.
    params.custom_extensions = vec![extension(
        &[1, 3, 6, 1, 5, 5, 7, 1, 24],
        b"\x30\x03\x02\x01\x05",
    )];
    csr::check(&csr_from(&params)).unwrap();
}

fn extension(oid: &[u64], contents: &[u8]) -> CustomExtension {
    CustomExtension::from_oid_content(oid, contents.to_vec())
}

#[tokio::test]
async fn refuses_csrs_that_ask_for_more() {
    type Change = fn(&mut CertificateParams);
    let cases: [(&str, Change); 10] = [
        ("subject", |params| {
            params
                .distinguished_name
                .push(DnType::OrganizationName, "Corp");
        }),
        ("email address", |params| {
            let name = "alice@example.org".try_into().unwrap();
            params.subject_alt_names.push(SanType::Rfc822Name(name));
        }),
        ("user principal name", |params| {
            params.subject_alt_names.push(SanType::OtherName((
                vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 3],
                "administrator@corp.test".into(),
            )));
        }),
        ("CA key usage", |params| {
            params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        }),
        ("code signing", |params| {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::CodeSigning];
        }),
        ("any extended key usage", |params| {
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Any];
        }),
        // Smart card logon.
        ("other extended key usage", |params| {
            let logon = vec![1, 3, 6, 1, 4, 1, 311, 20, 2, 2];
            params.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(logon)];
        }),
        // The template by name, the application policies of CVE-2024-49019
        // and the account's security identifier.
        ("certificate template", |params| {
            params.custom_extensions =
                vec![extension(&[1, 3, 6, 1, 4, 1, 311, 20, 2], b"\x1e\x02\0A")];
        }),
        ("application policies", |params| {
            params.custom_extensions = vec![extension(
                &[1, 3, 6, 1, 4, 1, 311, 21, 10],
                b"\x30\x0c\x30\x0a\x06\x08\x2b\x06\x01\x05\x05\x07\x03\x02",
            )];
        }),
        ("security identifier", |params| {
            params.custom_extensions =
                vec![extension(&[1, 3, 6, 1, 4, 1, 311, 25, 2], b"\x30\x00")];
        }),
    ];
    let fake = FakeCa::start([]).await;
    let ca = fake.client();
    for (what, change) in cases {
        let mut params = csr_params();
        change(&mut params);
        let problem = rejection(ca.issue(&request_for(csr_from(&params))).await);
        assert_eq!(problem.kind, ErrorType::BadCsr, "{what}");
    }
    assert!(fake.calls().is_empty());
}

#[test]
fn refuses_malformed_csrs() {
    let csr = csr_from(&csr_params());
    let trailing = [&csr[..], b"\0"].concat();
    for csr in [&b""[..], b"garbage", &trailing] {
        assert_eq!(csr::check(csr).unwrap_err().kind, ErrorType::BadCsr);
    }
}

/// Other attributes than the extension request, a duplicate extension
/// request and a duplicate extension, which rcgen does not make.
#[test]
fn refuses_unusual_attributes() {
    // RequestAttributes (1.3.6.1.4.1.311.13.2.1), the name-value pairs AD CS
    // takes the template and names from.
    let name_value: &[u8] = b"\x06\x0a\x2b\x06\x01\x04\x01\x82\x37\x0d\x02\x01";
    let extension_request: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x09\x0e";
    // Basic constraints of no CA.
    let extension = der(0x30, &[b"\x06\x03\x55\x1d\x13\x04\x02\x30\x00"]);
    let one = der(
        0x30,
        &[extension_request, &der(0x31, &[&der(0x30, &[&extension])])],
    );
    let twice = der(
        0x30,
        &[
            extension_request,
            &der(0x31, &[&der(0x30, &[&extension, &extension])]),
        ],
    );
    let other = der(0x30, &[name_value, &der(0x31, &[&der(0x30, &[])])]);

    let key = KeyPair::generate().unwrap();
    // The key's SubjectPublicKeyInfo.
    let spki = key.subject_public_key_info();
    let csr = |attributes: &[&[u8]]| {
        let info = der(
            0x30,
            &[&[2, 1, 0], &[0x30, 0], &spki, &der(0xa0, attributes)],
        );
        // ecdsa-with-SHA256; the signature is not checked here.
        let algorithm = b"\x30\x0a\x06\x08\x2a\x86\x48\xce\x3d\x04\x03\x02";
        der(0x30, &[&info, algorithm, b"\x03\x02\x00\x00"])
    };
    csr::check(&csr(&[])).unwrap();
    csr::check(&csr(&[&one])).unwrap();
    for (attributes, detail) in [
        (vec![&other[..]], "attribute 1.3.6.1.4.1.311.13.2.1"),
        (vec![&one, &other], "attribute 1.3.6.1.4.1.311.13.2.1"),
        (vec![&one, &one], "more than one extension request"),
        (vec![&twice], "duplicate extension"),
    ] {
        let problem = csr::check(&csr(&attributes)).unwrap_err();
        assert_eq!(problem.kind, ErrorType::BadCsr);
        assert!(problem.to_string().contains(detail), "{problem}");
    }
}

fn kerberos(kdc: Option<&str>, secret: KerberosSecret) -> Credentials {
    Credentials::Kerberos {
        username: USERNAME.to_owned(),
        domain: "corp.test".to_owned(),
        secret,
        kdc: kdc.map(str::to_owned),
    }
}

fn password() -> KerberosSecret {
    KerberosSecret::Password(PASSWORD.to_owned())
}

#[test]
fn builder_checks_the_settings() {
    let build = |host, ca_name, template, credentials| {
        MsicprCa::builder(host, ca_name, template, credentials).build()
    };
    let error = build("", CA_NAME, TEMPLATE, ntlm(PASSWORD)).unwrap_err();
    assert!(matches!(error, BuildError::Empty("host")), "{error:?}");
    let error = build("ca", "", TEMPLATE, ntlm(PASSWORD)).unwrap_err();
    assert!(matches!(error, BuildError::Empty("CA name")), "{error:?}");
    let error = build("ca", CA_NAME, "Web\nSAN:dns=x", ntlm(PASSWORD)).unwrap_err();
    assert!(
        matches!(error, BuildError::ControlCharacter("template")),
        "{error:?}"
    );
    let error = build("ca", CA_NAME, TEMPLATE, ntlm("")).unwrap_err();
    assert!(matches!(error, BuildError::Empty("password")), "{error:?}");

    let error = build("ca", CA_NAME, TEMPLATE, kerberos(Some(""), password())).unwrap_err();
    assert!(matches!(error, BuildError::Kdc(_)), "{error:?}");
    let keytab = KerberosSecret::Keytab(b"garbage".to_vec());
    let error = build("ca", CA_NAME, TEMPLATE, kerberos(None, keytab)).unwrap_err();
    assert!(matches!(error, BuildError::Keytab(_)), "{error:?}");

    for kdc in [
        None,
        Some("dc1.corp.test"),
        Some("dc1.corp.test:8888"),
        Some("192.0.2.1"),
        Some("[2001:db8::1]:88"),
    ] {
        build("ca", CA_NAME, TEMPLATE, kerberos(kdc, password())).unwrap();
    }
}

#[test]
fn debug_hides_secrets() {
    for credentials in [ntlm(PASSWORD), kerberos(None, password())] {
        let builder = MsicprCa::builder("ca", CA_NAME, TEMPLATE, credentials);
        let text = format!("{builder:?}");
        assert!(
            text.contains(USERNAME) && !text.contains(PASSWORD),
            "{text}"
        );
        let text = format!("{:?}", builder.build().unwrap());
        assert!(!text.contains(PASSWORD), "{text}");
    }
}
