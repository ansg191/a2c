use super::codec::Instant;

#[derive(Debug, toasty::Model)]
#[table = "nonces"]
pub struct NonceRow {
    #[key]
    pub nonce: String,
    pub expires: Instant,
}
